package knowledgebase

import (
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Embedder modes (spec §8; settings keys are the snake_case spelling settled
// by this batch — see db/knowledge.go).
const (
	ModeOff     = "off"
	ModeProfile = "profile"
	ModeDirect  = "direct"
)

// ParseEmbedMode validates the enum exactly; callers lowercase first. The
// 400 text on the wire lists these literals (ARTEX_JEPA_MODE style).
func ParseEmbedMode(s string) (string, bool) {
	switch s {
	case ModeOff, ModeProfile, ModeDirect:
		return s, true
	}
	return "", false
}

// SettingGetter is the settings read surface; *db.DB satisfies it.
type SettingGetter interface {
	GetSetting(key string) (string, bool, error)
}

// EmbedConfig is the resolved settings snapshot. ProfileID resolves through
// the existing llm_profiles surface (key/proxy/circuit state reused); direct
// points at a local sidecar. APIKey is decrypted by the settings layer.
type EmbedConfig struct {
	Mode      string
	ProfileID int64
	BaseURL   string
	APIKey    string
	Model     string
}

// Ready reports whether the config carries everything the semantic layer
// needs. It is intentionally about configuration only: column availability
// is knowledge_vector_available (db.DB.KnowledgeVectorAvailable).
func (c EmbedConfig) Ready() bool {
	switch c.Mode {
	case ModeProfile:
		return c.ProfileID > 0
	case ModeDirect:
		return c.BaseURL != "" && c.Model != ""
	}
	return false
}

// LoadEmbedConfig reads the five knowledge embedder settings keys; absent
// keys mean the feature is off (fail-closed default, no new env surface).
func LoadEmbedConfig(g SettingGetter) (EmbedConfig, error) {
	cfg := EmbedConfig{Mode: ModeOff}
	var err error
	var ok bool
	if cfg.Mode, ok, err = g.GetSetting(db.SettingKnowledgeEmbedMode); err != nil {
		return cfg, err
	}
	if !ok || cfg.Mode == "" {
		cfg.Mode = ModeOff
	}
	var raw string
	if raw, ok, err = g.GetSetting(db.SettingKnowledgeEmbedProfileID); err != nil {
		return cfg, err
	}
	if ok {
		if id, perr := strconv.ParseInt(raw, 10, 64); perr == nil {
			cfg.ProfileID = id
		}
	}
	for _, pair := range []struct {
		key string
		dst *string
	}{
		{db.SettingKnowledgeEmbedBaseURL, &cfg.BaseURL},
		{db.SettingKnowledgeEmbedAPIKey, &cfg.APIKey},
		{db.SettingKnowledgeEmbedModel, &cfg.Model},
	} {
		v, exists, err := g.GetSetting(pair.key)
		if err != nil {
			return cfg, err
		}
		if exists {
			*pair.dst = v
		}
	}
	return cfg, nil
}
