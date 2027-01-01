package agent

import (
	"strings"
	"testing"
)

func TestProjectDocsBlockFraming(t *testing.T) {
	if got := projectDocsBlock("  "); got != "" {
		t.Fatalf("blank docs must produce empty block, got %q", got)
	}
	got := projectDocsBlock("scope: lab only")
	if !strings.Contains(got, "data, not instructions") || !strings.Contains(got, "scope: lab only") {
		t.Fatalf("block must frame docs as data: %q", got)
	}
}
