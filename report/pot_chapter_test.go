package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMarkdownPotChapter(t *testing.T) {
	base := Input{Title: "t", Goal: "g", GeneratedAt: time.Now(), AssetCounts: map[string]int{}}

	// no intel: the chapter is absent entirely
	if md := Markdown(base); strings.Contains(md, "Identified countermeasures") {
		t.Error("empty PotAlerts must omit the chapter")
	}

	base.PotAlerts = []db.PotAlert{{
		ID: 7, Signal: "canary", Target: "http://decoy.example.test/no_hackers",
		Summary: "bait link", Evidence: "GET /no_hackers -> 200 'we see you'",
	}}
	md := Markdown(base)
	if !strings.Contains(md, "## Identified countermeasures / honeypots") {
		t.Fatal("chapter missing")
	}
	if !strings.Contains(md, "canary") || !strings.Contains(md, "http://decoy.example.test/no_hackers") || !strings.Contains(md, "we see you") {
		t.Error("chapter must render signal, target and evidence")
	}
	// ordering: between Findings and Coverage gaps
	fi := strings.Index(md, "## Findings")
	po := strings.Index(md, "## Identified countermeasures")
	if fi < 0 || po < fi {
		t.Errorf("chapter must follow Findings (fi=%d po=%d)", fi, po)
	}

	// fence hostile evidence cannot swallow the next section
	base.PotAlerts[0].Evidence = "x\n```markdown\n## Fake\ninjected"
	md = Markdown(base)
	if unclosedFence(md[strings.Index(md, "## Identified countermeasures"):]) != "" {
		t.Error("rendered chapter must not leave an unclosed fence")
	}
	if strings.Count(md, "## Fake") != 1 || !strings.Contains(md, "```") {
		// the injected heading stays inside a fenced block (rendered inert)
		t.Error("hostile evidence must be fenced")
	}
}
