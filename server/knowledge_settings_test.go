package server

// PG test: needs a PostgreSQL database (ARTEX_PG_DSN); skipped without one.
// The knowledge embedder settings are exposed on the settings surface with the
// api key sealed at rest: invalid values are rejected before any write, the mode
// is stored lowercased, the api key is write-only (masked on re-PUT keeps the
// stored ciphertext), and pgvector availability is echoed as a boolean.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPutSettingsKnowledgeEmbedder(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()

	// Own the knowledge rows for this test, both before and after, so a run is
	// independent of anything left behind and leaves nothing for the next.
	keys := []string{
		db.SettingKnowledgeEmbedMode,
		db.SettingKnowledgeEmbedProfileID,
		db.SettingKnowledgeEmbedBaseURL,
		db.SettingKnowledgeEmbedAPIKey,
		db.SettingKnowledgeEmbedModel,
	}
	clearKnowledge := func() {
		for _, k := range keys {
			if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
				t.Errorf("clear %s: %v", k, err)
			}
		}
	}
	clearKnowledge()
	t.Cleanup(clearKnowledge)

	// rawStored reads the value column as stored, bypassing GetSetting's decrypt.
	// The second return is false when the row is absent.
	rawStored := func(k string) (string, bool) {
		t.Helper()
		var v string
		if err := pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, k).Scan(&v); err != nil {
			return "", false
		}
		return v, true
	}
	echo := func() map[string]any {
		t.Helper()
		resp := request("GET", "/api/settings", "")
		if resp.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: HTTP %d %s", resp.Code, resp.Body)
		}
		var got map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode settings: %v (%s)", err, resp.Body)
		}
		return got
	}

	// 1. An unrecognised mode is refused before any write: 400 with the fixed
	//    message, no settings row, and the echo still reports the off default.
	t.Run("invalid_mode_rejected_before_write", func(t *testing.T) {
		resp := request("PUT", "/api/settings", `{"knowledge_embed_mode":"magic"}`)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("PUT magic mode: HTTP %d %s, want 400", resp.Code, resp.Body)
		}
		if !strings.Contains(resp.Body.String(), "knowledge_embed_mode must be off, profile or direct") {
			t.Fatalf("PUT magic mode body = %s, want the mode message", resp.Body)
		}
		if _, ok := rawStored(db.SettingKnowledgeEmbedMode); ok {
			t.Fatal("the rejected request stored a knowledge_embed_mode row")
		}
		if m := echo()["knowledge_embed_mode"]; m != "off" {
			t.Fatalf("mode echo after rejection = %v, want off", m)
		}
	})

	// 2. An uppercase mode is accepted and stored lowercased.
	t.Run("uppercase_mode_stored_lowercase", func(t *testing.T) {
		resp := request("PUT", "/api/settings", `{"knowledge_embed_mode":"DIRECT"}`)
		if resp.Code != http.StatusOK {
			t.Fatalf("PUT DIRECT mode: HTTP %d %s, want 200", resp.Code, resp.Body)
		}
		if m := echo()["knowledge_embed_mode"]; m != "direct" {
			t.Fatalf("mode echo = %v, want direct", m)
		}
		if raw, ok := rawStored(db.SettingKnowledgeEmbedMode); !ok || raw != "direct" {
			t.Fatalf("stored mode = %q (present %v), want direct", raw, ok)
		}
	})

	// 3. The api key is sealed: GET never echoes it in clear, key_set is true,
	//    and the stored row is an enc:v1: ciphertext without the plaintext.
	var cipher string
	t.Run("api_key_sealed_at_rest", func(t *testing.T) {
		resp := request("PUT", "/api/settings", `{"knowledge_embed_api_key":"sk-test-secret"}`)
		if resp.Code != http.StatusOK {
			t.Fatalf("PUT api key: HTTP %d %s, want 200", resp.Code, resp.Body)
		}
		get := request("GET", "/api/settings", "")
		if get.Code != http.StatusOK {
			t.Fatalf("GET: HTTP %d", get.Code)
		}
		if strings.Contains(get.Body.String(), "sk-test-secret") {
			t.Fatal("GET /api/settings returned the api key in clear")
		}
		if ks := echo()["knowledge_embed_key_set"]; ks != true {
			t.Fatalf("knowledge_embed_key_set = %v, want true", ks)
		}
		raw, ok := rawStored(db.SettingKnowledgeEmbedAPIKey)
		if !ok || !strings.HasPrefix(raw, "enc:v1:") {
			t.Fatalf("api key stored as %q (present %v), want an enc:v1: ciphertext", raw, ok)
		}
		if strings.Contains(raw, "sk-test-secret") {
			t.Fatal("the stored ciphertext contains the plaintext key")
		}
		cipher = raw
	})

	// 4. Re-PUTting the masked placeholder keeps the stored ciphertext: the row is
	//    byte-identical and still decrypts to the original key.
	t.Run("masked_reput_keeps_ciphertext", func(t *testing.T) {
		resp := request("PUT", "/api/settings", `{"knowledge_embed_api_key":"__masked__"}`)
		if resp.Code != http.StatusOK {
			t.Fatalf("PUT masked api key: HTTP %d %s, want 200", resp.Code, resp.Body)
		}
		raw, ok := rawStored(db.SettingKnowledgeEmbedAPIKey)
		if !ok || raw != cipher {
			t.Fatalf("masked re-PUT changed the ciphertext from %q to %q", cipher, raw)
		}
		if v, _, err := pg.GetSetting(db.SettingKnowledgeEmbedAPIKey); err != nil || v != "sk-test-secret" {
			t.Fatalf("stored key decrypts to %q (%v), want sk-test-secret", v, err)
		}
	})

	// 5. A non-http(s) base_url and a non-positive profile_id are refused, and
	//    neither stores a row (validate-all-before-write, like noise_profile).
	t.Run("bad_base_url_and_profile_id_rejected", func(t *testing.T) {
		for _, tc := range []struct{ body, want string }{
			{`{"knowledge_embed_base_url":"ftp://x"}`, "knowledge_embed_base_url must be an http(s) URL"},
			{`{"knowledge_embed_profile_id":0}`, "knowledge_embed_profile_id must be positive"},
		} {
			resp := request("PUT", "/api/settings", tc.body)
			if resp.Code != http.StatusBadRequest {
				t.Errorf("PUT %s: HTTP %d %s, want 400", tc.body, resp.Code, resp.Body)
			}
			if !strings.Contains(resp.Body.String(), tc.want) {
				t.Errorf("PUT %s body = %s, want %q", tc.body, resp.Body, tc.want)
			}
		}
		if _, ok := rawStored(db.SettingKnowledgeEmbedBaseURL); ok {
			t.Error("the rejected base_url stored a row")
		}
		if _, ok := rawStored(db.SettingKnowledgeEmbedProfileID); ok {
			t.Error("the rejected profile_id stored a row")
		}
	})

	// 6. The settings echo carries knowledge_vector_available as a boolean. The
	//    test path does not run the pgvector probe, so it reads false here; the
	//    contract is that the key is present and typed as a bool.
	t.Run("vector_available_echoed_as_bool", func(t *testing.T) {
		got := echo()
		v, ok := got["knowledge_vector_available"]
		if !ok {
			t.Fatal("knowledge_vector_available missing from the settings echo")
		}
		if _, isBool := v.(bool); !isBool {
			t.Fatalf("knowledge_vector_available = %v (%T), want a boolean", v, v)
		}
	})
}
