package sandbox

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// wantDBImageRef is the pinned bundled-database image. The knowledge-base
// migration needs the pgvector extension, so every deployment path must run
// the same image: a partial bump would leave some installs on a plain
// postgres whose migration silently takes the degraded (no-vector) path.
// Update all six references together and keep the digest current (AGENTS
// section 14: record old and new digests in the PR description).
const wantDBImageRef = "pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061"

func TestDatabaseImagePinsAreUniform(t *testing.T) {
	for _, f := range []struct {
		path string
		want int
	}{
		{"../docker-compose.yml", 1},
		{"../docker-compose.ghcr.yml", 1},
		{"../docker-compose.orbstack.yml", 1},
		{"../deploy/helm/artex/values.yaml", 1},
		{"../install.sh", 1},
	} {
		raw, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatalf("read %s: %v", f.path, err)
		}
		text := string(raw)
		if n := strings.Count(text, wantDBImageRef); n != f.want {
			t.Errorf("%s: %d references to the pinned database image, want %d", f.path, n, f.want)
		}
		if strings.Contains(text, "postgres:16-alpine") {
			t.Errorf("%s: stale postgres:16-alpine reference left in place", f.path)
		}
	}
}

// wantTEIImageRef pins the embedding sidecar. The cpu index of
// text-embeddings-inference covers linux/amd64 only (the cpu-2.x lines
// stopped publishing CPU images), hence the service's platform directive.
const wantTEIImageRef = "ghcr.io/huggingface/text-embeddings-inference:cpu-1.9@sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d"

func TestRagSidecarIsPinnedAndOffByDefault(t *testing.T) {
	for _, file := range []string{"../docker-compose.yml", "../docker-compose.ghcr.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Services map[string]struct {
					Image    string   `yaml:"image"`
					Profiles []string `yaml:"profiles"`
					Platform string   `yaml:"platform"`
					Ports    []string `yaml:"ports"`
					Networks []string `yaml:"networks"`
				} `yaml:"services"`
				Volumes map[string]any `yaml:"volumes"`
			}
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			svc, ok := doc.Services["rag-embeddings"]
			if !ok {
				t.Fatalf("%s: no rag-embeddings service", file)
			}
			if svc.Image != wantTEIImageRef {
				t.Errorf("image = %q, want the pinned TEI cpu image", svc.Image)
			}
			if !slices.Equal(svc.Profiles, []string{"rag"}) {
				t.Errorf("profiles = %v, want [rag]: up must not start it by default", svc.Profiles)
			}
			if svc.Platform != "linux/amd64" {
				t.Errorf("platform = %q, want linux/amd64 (the cpu index is amd64-only)", svc.Platform)
			}
			if len(svc.Ports) != 0 {
				t.Errorf("ports = %v, want none: the panel reaches it on the compose network only", svc.Ports)
			}
			if _, ok := doc.Volumes["tei-cache"]; !ok {
				t.Error("tei-cache volume not declared: model weights would re-download on every recreate")
			}
		})
	}
}
