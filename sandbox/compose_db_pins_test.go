package sandbox

import (
	"os"
	"strings"
	"testing"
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
