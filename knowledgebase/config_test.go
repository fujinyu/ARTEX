package knowledgebase

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeSettings map[string]string

func (f fakeSettings) GetSetting(key string) (string, bool, error) {
	v, ok := f[key]
	return v, ok, nil
}

type brokenSettings struct{}

func (brokenSettings) GetSetting(string) (string, bool, error) {
	return "", false, errors.New("db down")
}

func TestParseEmbedMode(t *testing.T) {
	for _, good := range []string{ModeOff, ModeProfile, ModeDirect} {
		if _, ok := ParseEmbedMode(good); !ok {
			t.Fatalf("%q rejected", good)
		}
	}
	if _, ok := ParseEmbedMode("AUTO"); ok {
		t.Fatal("mode parsing must be exact lowercase (caller lowercases first)")
	}
	if _, ok := ParseEmbedMode("magic"); ok {
		t.Fatal("unknown mode accepted")
	}
}

func TestLoadEmbedConfigDefaultsToOff(t *testing.T) {
	cfg, err := LoadEmbedConfig(fakeSettings{})
	if err != nil || cfg.Mode != ModeOff || cfg.Ready() {
		t.Fatalf("defaults wrong: %+v err=%v", cfg, err)
	}
}

func TestLoadEmbedConfigReady(t *testing.T) {
	cfg, err := LoadEmbedConfig(fakeSettings{
		db.SettingKnowledgeEmbedMode:    ModeDirect,
		db.SettingKnowledgeEmbedBaseURL: "http://tei:80",
		db.SettingKnowledgeEmbedModel:   "bge-m3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Ready() {
		t.Fatal("direct config with url+model must be ready")
	}
	if _, err := LoadEmbedConfig(brokenSettings{}); err == nil {
		t.Fatal("getter error must surface")
	}
	cfg, _ = LoadEmbedConfig(fakeSettings{db.SettingKnowledgeEmbedMode: ModeProfile})
	if cfg.Ready() {
		t.Fatal("profile mode without a positive id is not ready")
	}
}
