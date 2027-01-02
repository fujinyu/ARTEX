package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	med := &db.Node{ID: 4, Kind: db.KindFinding, Payload: []byte(`{"name":"idor probe","severity":"medium"}`)}
	lo := &db.Node{ID: 5, Kind: db.KindFinding, Payload: []byte(`{"name":"header gap","severity":"low"}`)}
	low := &db.Node{ID: 3, Kind: db.KindFinding, Payload: []byte(`{"name":"info item","severity":"informational"}`)}
	in := docxFixture()
	in.Findings = append(in.Findings, fp, med, lo, low)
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
			for _, prefix := range []string{"1. ", "2. ", "3. ", "4. "} {
				if strings.HasPrefix(r.Text, prefix) {
					colors[r.Text] = r.Color
				}
			}
		}
	}
	// The whole docxSeverityColor table: critical/high red, medium orange,
	// low blue, anything else grey.
	for head, want := range map[string]string{
		"1. [HIGH] Reflected XSS":      docxColorCritical,
		"2. [MEDIUM] idor probe":       docxColorMedium,
		"3. [LOW] header gap":          docxColorLow,
		"4. [INFORMATIONAL] info item": docxColorOther,
	} {
		if colors[head] != want {
			t.Errorf("heading %q color=%q want %q (have %v)", head, colors[head], want, colors)
		}
	}
}

// The tail chapters mirror the Markdown set: honeypot intel after Findings,
// then coverage gaps capped at reportMaxGaps, then the untested surface capped
// at db.MaxFrontierCellsPerTask. Both caps, the completeness line and the
// disposition counts come from the shared constants, not from a docx-side rule.
func TestDocxTailChapters(t *testing.T) {
	in := docxFixture()
	in.PotAlerts = []db.PotAlert{{Signal: "canary", Target: "decoy.example.test", Summary: "canary hit", Evidence: "GET /__canary"}}
	// CoverageGap.String() renders {Kind:"a", RiskArea:"gap"} as "a gap". Exactly
	// reportMaxGaps+5 entries so the overflow line reads "and 5 more".
	gaps := make([]db.CoverageGap, reportMaxGaps+5)
	for i := range gaps {
		gaps[i] = db.CoverageGap{Kind: "a", RiskArea: "gap"}
	}
	in.Coverage = &db.CoverageLedger{
		Completeness: &db.CoverageCompleteness{State: "partial", Caveat: "synthetic caveat"},
		Gaps:         gaps,
	}
	cells := make([]db.ResidualCell, db.MaxFrontierCellsPerTask+1)
	for i := range cells {
		cells[i] = db.ResidualCell{Disposition: db.DispositionUntestedAtFinish,
			FrontierCell: db.FrontierCell{Surface: fmt.Sprintf("https://a.test/r%04d", i), RiskArea: "injection", State: db.FrontierStateUntested}}
	}
	in.Residual = &db.CoverageResidual{
		Counts: map[string]int{db.DispositionUntestedAtFinish: 2},
		Cells:  cells,
	}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	for _, want := range []string{
		"Identified countermeasures / honeypots",
		"1. canary",
		"Target: decoy.example.test",
		"Summary: canary hit",
		"Evidence:",
		"GET /__canary",
		"Coverage gaps",
		"Completeness: partial. synthetic caveat",
		fmt.Sprintf("Ledger entries: 0, open gaps: %d", reportMaxGaps+5),
		"and 5 more (see the coverage API)",
		"Untested surface",
		"The task has not ended: these cells are open so far.",
		"not tested; not clean",
		fmt.Sprintf("and 1 more (capped at %d)", db.MaxFrontierCellsPerTask),
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The caps are the real thing: exactly reportMaxGaps gap bullets and exactly
	// MaxFrontierCellsPerTask cells, with the entry past each cap left out.
	if n := strings.Count(all, "• a gap"); n != reportMaxGaps {
		t.Fatalf("gap list rendered %d bullets, want the cap %d", n, reportMaxGaps)
	}
	if n := strings.Count(all, "https://a.test/r"); n != db.MaxFrontierCellsPerTask {
		t.Fatalf("residual rendered %d cells, want the cap %d", n, db.MaxFrontierCellsPerTask)
	}
	if strings.Contains(all, "https://a.test/r2000") {
		t.Error("the cell past the frontier cap leaked into the document")
	}
	// Chapter order follows the Markdown deliverable. Presence is checked
	// first and fatally, so a missing chapter cannot pass the order check by
	// Index returning -1.
	for _, c := range []struct{ earlier, later string }{
		{"Findings", "Identified countermeasures / honeypots"},
		{"Identified countermeasures / honeypots", "Coverage gaps"},
		{"Coverage gaps", "Untested surface"},
	} {
		i, j := strings.Index(all, c.earlier), strings.Index(all, c.later)
		if i < 0 || j < 0 {
			t.Fatalf("tail chapter missing: %q=%d %q=%d", c.earlier, i, c.later, j)
		}
		if !(i < j) {
			t.Fatalf("chapter %q renders after %q", c.later, c.earlier)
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
}

// A finding whose summary was never written prints the same placeholder line
// the Markdown deliverable does ("_No summary provided._"), rendered italic.
func TestDocxEmptySummaryPlaceholder(t *testing.T) {
	in := docxFixture()
	node := in.Findings[0]
	node.Payload = []byte(`{"name":"Nameless gap","severity":"low","summary":"","status":"open"}`)
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	found := false
	for _, p := range paras {
		for _, r := range p.Runs {
			if r.Text == docxNoSummaryPlaceholder {
				found = true
				if !r.Italic {
					t.Errorf("placeholder %q is not italic", docxNoSummaryPlaceholder)
				}
			}
		}
	}
	if !found {
		t.Fatalf("empty summary lost the %q placeholder:\n%s", docxNoSummaryPlaceholder, docxAllText(paras))
	}
}

// docxSampleFixture is the whole document in one render: three severity bands, a
// long Chinese body past the shared byte cap on a stale report, a pot alert, a
// capped ledger and an open frontier. Every field is synthetic — a shared sample
// must never carry a real target.
func docxSampleFixture() Input {
	long := "## 复现步骤\n\n" +
		"下面的正文刻意超过 reportMaxReportBytes，用来人工核对长文在 Word、WPS 与 LibreOffice 里的等宽渲染，" +
		"以及按字节截断时中文字符不会被切成乱码。\n\n" +
		"```http\nGET /search?q=<svg/onload=alert(1)> HTTP/1.1\nHost: demo.example.test\n```\n\n"
	for len(long) < reportMaxReportBytes+512 {
		long += "补充说明：这一行重复到越过共享的字节上限，截断提示必须紧跟在截断后的段落之后出现。\n"
	}
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFinding, Payload: []byte(`{"name":"Reflected XSS in the search box","severity":"critical","summary":"The query parameter echoes into the page without escaping.","status":"confirmed","evidence":{"poc":"GET /search?q=<svg/onload=alert(1)> HTTP/1.1\nHost: demo.example.test"}}`)},
		{ID: 2, Kind: db.KindFinding, Payload: []byte(`{"name":"IDOR on the order endpoint","severity":"medium","summary":"Another tenant's order id returns its own record.","status":"confirmed","evidence":{"poc":"GET /api/orders/10002 HTTP/1.1\nHost: demo.example.test\nCookie: session=synthetic"}}`)},
		{ID: 3, Kind: db.KindFinding, Payload: []byte(`{"name":"Missing security headers","severity":"low","summary":"The login page sends neither CSP nor HSTS.","status":"open"}`)},
	}
	quality := map[int64]db.FindingQuality{
		1: {FindingMeta: db.FindingMeta{ID: 101, TrafficCount: 4, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
			PoeLevel: 4, VerificationStatus: db.VerificationVerified,
			ConfidenceRationale: "四次绑定流量都回显同一个 payload，无替代解释。",
			Report:              long, EvidenceVersion: 7, ReportEvidenceVersion: 5},
		2: {FindingMeta: db.FindingMeta{ID: 102, TrafficCount: 2}, PoeLevel: 3,
			VerificationStatus: db.VerificationVerified, Report: "## Overview\nDifferent session, same endpoint, another tenant's record."},
		3: {FindingMeta: db.FindingMeta{ID: 103}, PoeLevel: 2, VerificationStatus: db.VerificationUnverified},
	}
	return Input{
		Title:       "Synthetic engagement — demo.example.test",
		Goal:        "exercise every docx chapter for the manual reader check",
		GeneratedAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		AssetCounts: map[string]int{"domain": 2, "ip": 1, "url": 14},
		Findings:    nodes,
		Quality:     quality,
		PotAlerts: []db.PotAlert{{Signal: "canary-token", Target: "decoy.example.test",
			Summary:  "A planted value came back in a listing response.",
			Evidence: "GET /__canary HTTP/1.1\nHost: demo.example.test\n\nflag-in-a-decoy"}},
		Coverage: &db.CoverageLedger{
			Entries: []db.CoverageEntry{
				{Surface: "demo.example.test", RiskArea: "xss", Outcome: db.OutcomeReported, Evidence: "reflected payload", Proven: true},
				{Surface: "demo.example.test", RiskArea: "idor", Outcome: db.OutcomeNeedsFollowUp, Evidence: "GET /api/orders/10002"},
			},
			Gaps: []db.CoverageGap{
				{Kind: "needs_follow_up", Surface: "demo.example.test", RiskArea: "idor"},
				{Kind: "unrecorded_risk_class", RiskArea: "sqli"},
			},
			Completeness: &db.CoverageCompleteness{State: "timeout", Caveat: "The run stopped on the task timeout with open cells."},
		},
		Residual: &db.CoverageResidual{Finished: false, Epoch: 3, Late: 1, Omitted: true,
			Counts: map[string]int{db.DispositionBlockedMissingAuth: 1, db.DispositionUntestedAtFinish: 1},
			Cells: []db.ResidualCell{
				{Disposition: db.DispositionBlockedMissingAuth, FrontierCell: db.FrontierCell{Surface: "demo.example.test", RiskArea: "idor", Actor: "alice", Vector: "http:get", State: db.FrontierStateUntested}},
				{Disposition: db.DispositionUntestedAtFinish, FrontierCell: db.FrontierCell{Surface: "demo.example.test", RiskArea: "sqli", State: db.FrontierStateUntested}},
			}},
	}
}

// TestWriteDocxSample dumps a fixture document for the manual Word/WPS/
// LibreOffice review (spec §7). verify.sh runs the suite without -short, so
// this always runs in CI too; -short only skips it on demand.
func TestWriteDocxSample(t *testing.T) {
	if testing.Short() {
		t.Skip("sample dump is for the manual review gate")
	}
	data, err := Docx(docxSampleFixture(), "9.9.9-sample")
	if err != nil {
		t.Fatal(err)
	}
	// A fixed name under the OS temp dir rather than t.TempDir(): that directory
	// is removed when the test ends, so the reviewer would have nothing to open.
	// Nothing is written into the repository.
	path := filepath.Join(os.TempDir(), "artex-docx-report-sample.docx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("sample written to %s — open it in Word, WPS and LibreOffice", path)
}
