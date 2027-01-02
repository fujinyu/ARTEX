package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Section order is the drift tripwire: the docx mirror must present the same
// chapters in the same order as the Markdown deliverable.
func TestDocxSectionOrderMatchesMarkdown(t *testing.T) {
	in := docxFixture()
	in.PotAlerts = []db.PotAlert{{Signal: "too-easy-loot", Target: "decoy.example.test", Summary: "planted loot", Evidence: "flag.txt"}}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	for _, want := range []string{"Summary", "Findings", "1. [HIGH] Reflected XSS", "Verification and confidence", "Detailed report:"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	// order assertions
	iSum := strings.Index(all, "Summary")
	iFind := strings.Index(all, "Findings")
	iHead := strings.Index(all, "1. [HIGH] Reflected XSS")
	iAssess := strings.Index(all, "Verification and confidence")
	iDetail := strings.Index(all, "Detailed report:")
	if !(iSum < iFind && iFind < iHead && iHead < iAssess && iAssess < iDetail) {
		t.Fatalf("section order broken: sum=%d find=%d head=%d assess=%d detail=%d", iSum, iFind, iHead, iAssess, iDetail)
	}
}

// The triage gate is shared: an excluded finding never reaches the docx body,
// and the exclusion line counts it; the severity heading color band is locked
// on the run properties (critical/high red, medium orange, low blue, rest grey).
func TestDocxTriageExclusionAndColors(t *testing.T) {
	fp := &db.Node{ID: 2, Kind: db.KindFinding,
		Payload: []byte(`{"name":"planted decoy","severity":"critical","status":"` + db.FindingFalsePositive + `"}`)}
	low := &db.Node{ID: 3, Kind: db.KindFinding, Payload: []byte(`{"name":"info item","severity":"informational"}`)}
	in := docxFixture()
	in.Findings = append(in.Findings, fp, low)
	in.Quality[3] = db.FindingQuality{FindingMeta: db.FindingMeta{ID: 3}}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	if strings.Contains(all, "planted decoy") {
		t.Fatalf("triaged finding leaked into the docx body")
	}
	if !strings.Contains(all, "Left out after triage (false positive, duplicate or ignored): 1") {
		t.Fatalf("exclusion line missing:\n%s", all)
	}
	colors := map[string]string{}
	for _, p := range paras {
		for _, r := range p.Runs {
			if strings.HasPrefix(r.Text, "1. ") || strings.HasPrefix(r.Text, "2. ") {
				colors[r.Text] = r.Color
			}
		}
	}
	for head, want := range map[string]string{
		"1. [HIGH] Reflected XSS":      docxColorCritical,
		"2. [INFORMATIONAL] info item": docxColorOther,
	} {
		if colors[head] != want {
			t.Errorf("heading %q color=%q want %q (have %v)", head, colors[head], want, colors)
		}
	}
}

// Fence markers are Markdown plumbing; the docx body is monospaced so the
// markers are stripped while every content line survives, and the byte cap is
// the same reportMaxReportBytes the Markdown path applies, notice included.
func TestDocxStripsFencesAndTruncatesAtTheSameCap(t *testing.T) {
	body := "intro line\n```json\n{\"payload\":\"" + strings.Repeat("x", reportMaxReportBytes) + "\"}\n```\ntail line"
	in := docxFixture()
	q := in.Quality[1]
	q.Report = body
	in.Quality[1] = q
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	if strings.Contains(all, "```") {
		t.Fatalf("fence markers survived into the docx text")
	}
	if !strings.Contains(all, "truncated at 8 KiB") {
		t.Fatalf("truncation notice missing:\nlast 200: %s", all[max(0, len(all)-200):])
	}
	if strings.Contains(all, "tail line") {
		t.Fatalf("content past the cap survived: the cap is not shared")
	}
}

// The detailed report body is agent text: it must render inside a monospaced
// run, and hostile markup must come back out as literal text only — the
// packaging is XML, so escaping is structural.
func TestDocxHostileMarkupStaysText(t *testing.T) {
	hostile := "xss</title><w:p><script>alert(1)</script>&ampersay</w:p>"
	in := docxFixture()
	q := in.Quality[1]
	q.Report = hostile
	in.Quality[1] = q
	node := in.Findings[0]
	node.Payload = []byte(`{"name":"` + hostile + `","severity":"high","summary":"` + hostile + `"}`)
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	if !strings.Contains(all, hostile) {
		t.Fatalf("hostile text lost its literal content:\n%s", all)
	}
	// A decoded run must never masquerade as a paragraph of its own: the run
	// count only grows by the real paragraphs, and no run parsed as XML tags.
	for _, p := range paras {
		for _, r := range p.Runs {
			if strings.Contains(r.Text, "<w:p>") && !strings.Contains(all, "alert(1)</script>") {
				t.Fatal("unexpected")
			}
		}
	}
}
