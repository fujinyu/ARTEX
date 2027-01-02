package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// testDB hands out an isolated, freshly migrated database per test. The scratch
// clone path (db/migrate_test.go:381) is used instead of Open(testDSN(t))
// because the shared per-package test database carries a stale recorded
// checksum for knowledge_docs.sql from an intermediate Task-1 state; opening it
// fails closed before any assertion runs. Scratch clones apply migrations from
// scratch, so they always match the published files.
func testDB(t *testing.T) *DB {
	t.Helper()
	return openScratchMigratedDB(t, "knowledge")
}

func newKnowledgeTestDoc(t *testing.T, d *DB, scope string, taskID int64) int64 {
	t.Helper()
	hash := HashKnowledgeContent("body text")
	doc := &KnowledgeDoc{Scope: scope, TaskID: taskID, Title: t.Name(), Source: "manual", ContentHash: hash}
	id, err := d.InsertKnowledgeDoc(context.Background(), doc, []string{"body", "text two"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM knowledge_docs WHERE id=$1`, id)
	})
	return id
}

func TestHashKnowledgeContentStable(t *testing.T) {
	a := HashKnowledgeContent("x")
	b := HashKnowledgeContent("x")
	if a != b || len(a) != 64 {
		t.Fatalf("hash unstable or wrong length: %q %q", a, b)
	}
	if HashKnowledgeContent("y") == a {
		t.Fatal("different content same hash")
	}
}

func TestInsertKnowledgeDocRejectsBadShapes(t *testing.T) {
	d := testDB(t)
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "task", Title: "t", ContentHash: "h"}, []string{"a"}); err == nil {
		t.Fatal("task scope without task id accepted")
	}
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "global", Title: "t", ContentHash: "h"}, []string{strings.Repeat("字", MaxKnowledgeChunkRunes+1)}); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "global", Title: "t", ContentHash: "h"}, nil); err == nil {
		t.Fatal("empty chunk list accepted")
	}
}

func TestListAndDeleteKnowledgeDocs(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	views, total, err := d.ListKnowledgeDocs(context.Background(), "global", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total < 1 || len(views) < 1 {
		t.Fatalf("list empty: total=%d views=%d", total, len(views))
	}
	var found bool
	for _, v := range views {
		if v.ID == id {
			found = true
			if v.ChunkCount != 2 || v.EmbeddedCount != 0 {
				t.Fatalf("counts wrong: %+v", v)
			}
		}
	}
	if !found {
		t.Fatal("doc not listed")
	}
	if err := d.DeleteKnowledgeDoc(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteKnowledgeDoc(context.Background(), id); !errors.Is(err, ErrKnowledgeDocNotFound) {
		t.Fatalf("second delete err=%v", err)
	}
}

func TestGlobalKnowledgeDocUnchanged(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	defer func() { _, _ = d.Exec(`DELETE FROM knowledge_docs WHERE id=$1`, id) }()
	hash := HashKnowledgeContent("body text")
	existing, ok, err := d.GlobalKnowledgeDocUnchanged(context.Background(), t.Name(), hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || existing != id {
		t.Fatalf("unchanged detection failed: id=%d ok=%v", existing, ok)
	}
	if _, ok, _ := d.GlobalKnowledgeDocUnchanged(context.Background(), t.Name(), "deadbeef"); ok {
		t.Fatal("different hash reported unchanged")
	}
}

func TestEmbedQueueClaimAndLease(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	defer func() { _, _ = d.Exec(`DELETE FROM knowledge_docs WHERE id=$1`, id) }()

	chunks, err := d.ClaimUnembeddedChunks(context.Background(), 16, 60)
	if err != nil {
		t.Fatal(err)
	}
	var mine int
	for _, c := range chunks {
		if c.DocID == id {
			mine++
		}
	}
	if mine == 0 {
		t.Fatal("fresh chunks not claimable")
	}
	// The claim leased the rows: a second immediate claim must not see them.
	chunks2, err := d.ClaimUnembeddedChunks(context.Background(), 16, 60)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks2 {
		for _, first := range chunks {
			if c.ID == first.ID {
				t.Fatalf("leased chunk re-claimed: %d", c.ID)
			}
		}
	}
	// Retry releases with a backoff; a negative-lease release makes it claimable again.
	if err := d.RetryChunkEmbed(context.Background(), chunks[0].ID, 0); err != nil {
		t.Fatal(err)
	}
	// Skip parks the row out of the queue window for good (infinity lease).
	if err := d.SkipChunkEmbedForever(context.Background(), chunks[len(chunks)-1].ID); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := d.QueryRow(`SELECT embed_attempts FROM knowledge_chunks WHERE id=$1`, chunks[0].ID).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("claim must bump attempts, got %d", attempts)
	}
}

func TestSetChunkEmbeddingGuardsVectorAvailability(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	// Seed one doc so the claim below has rows on every database shape; the
	// guarded write path is only exercised when a chunk can be claimed.
	newKnowledgeTestDoc(t, d, "global", 0)
	// Whatever the local column shape is, SetChunkEmbedding must refuse while
	// the availability flag is false, and must reject dimension drift always.
	_, _ = d.Exec(`INSERT INTO settings(key, value) VALUES ($1,'false')
		ON CONFLICT (key) DO UPDATE SET value='false'`, SettingKnowledgeVectorAvailable)
	if err := d.SetChunkEmbedding(ctx, 1, "m", make([]float32, KnowledgeEmbedDim)); !errors.Is(err, ErrVectorUnavailable) {
		t.Fatalf("flag-off write err=%v", err)
	}
	chunks, err := d.ClaimUnembeddedChunks(ctx, 4, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) > 0 {
		_, _ = d.Exec(`INSERT INTO settings(key, value) VALUES ($1,'true')
			ON CONFLICT (key) DO UPDATE SET value='true'`, SettingKnowledgeVectorAvailable)
		defer func() {
			_, _ = d.Exec(`INSERT INTO settings(key, value) VALUES ($1,'false')
				ON CONFLICT (key) DO UPDATE SET value='false'`, SettingKnowledgeVectorAvailable)
		}()
		var vecType bool
		if err := d.QueryRow(`SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); !vecType {
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetChunkEmbedding(ctx, chunks[0].ID, "m", make([]float32, KnowledgeEmbedDim)); err == nil {
				t.Fatal("write accepted on jsonb shadow column")
			}
		} else if err := d.SetChunkEmbedding(ctx, chunks[0].ID, "m", make([]float32, 3)); err == nil {
			t.Fatal("wrong dimension accepted")
		}
	}
}

func TestLogKnowledgeRetrieval(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	hits := []KnowledgeHit{{ChunkID: 1, DocID: 2, Score: 0.5}}
	if err := d.LogKnowledgeRetrieval(ctx, "q", "keyword_fallback", 5, hits, 0, "agent"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM knowledge_retrieval_logs WHERE query='q'`) }()
	var mode, kind string
	var topK int
	if err := d.QueryRow(`SELECT mode, top_k, trigger_kind FROM knowledge_retrieval_logs
		WHERE query='q' ORDER BY id DESC LIMIT 1`).Scan(&mode, &topK, &kind); err != nil {
		t.Fatal(err)
	}
	if mode != "keyword_fallback" || topK != 5 || kind != "agent" {
		t.Fatalf("log row wrong: %s %d %s", mode, topK, kind)
	}
}
