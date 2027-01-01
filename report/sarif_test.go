package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// decodeSARIF round-trips the rendered document so every assertion below reads
// the same structure a consuming platform would.
func decodeSARIF(t *testing.T, data []byte) sarifDoc {
	t.Helper()
	var doc sarifDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("rendered SARIF does not parse: %v", err)
	}
	return doc
}

func sarifResults(t *testing.T, data []byte) []sarifResult {
	t.Helper()
	doc := decodeSARIF(t, data)
	if len(doc.Runs) != 1 {
		t.Fatalf("want exactly one run, got %d", len(doc.Runs))
	}
	return doc.Runs[0].Results
}

func TestFindingsSARIFDocumentShape(t *testing.T) {
	data := FindingsSARIF([]*db.DBFinding{
		{ID: 1, Name: "Reflected XSS", Severity: "high", VulnClass: "CWE-79"},
	}, nil, "v9.9.9")
	doc := decodeSARIF(t, data)

	if doc.Schema != sarifSchemaURL || doc.Version != "2.1.0" {
		t.Errorf("schema/version = %q/%q", doc.Schema, doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("want one run, got %d", len(doc.Runs))
	}
	driver := doc.Runs[0].Tool.Driver
	if driver.Name != "ARTEX" || driver.Version != "v9.9.9" || driver.InformationURI == "" {
		t.Errorf("driver = %+v", driver)
	}
	if len(driver.Rules) != 1 || driver.Rules[0].ID != "artex/CWE-79" {
		t.Errorf("rules = %+v", driver.Rules)
	}
	if !strings.HasSuffix(string(data), "}\n") {
		t.Error("document should end with a newline")
	}
}

func TestFindingsSARIFLevelMapping(t *testing.T) {
	var fs []*db.DBFinding
	for i, severity := range []string{"critical", " High ", "medium", "moderate", "low", "informational", ""} {
		fs = append(fs, &db.DBFinding{ID: int64(i + 1), Name: "n" + string(rune('a'+i)), Severity: severity})
	}
	want := map[int64]string{1: "error", 2: "error", 3: "warning", 4: "warning", 5: "note", 6: "note", 7: "note"}
	for _, r := range sarifResults(t, FindingsSARIF(fs, nil, "")) {
		if got := want[r.Properties.FindingID]; r.Level != got {
			t.Errorf("finding %d: level = %q, want %q", r.Properties.FindingID, r.Level, got)
		}
	}
}

// The class and the title both come from the agent and are derived from what
// the target returned, so the slug must survive a BiDi override, whitespace,
// separators-only text and an overlong string without producing a rule id that
// collides or breaks a platform's rule list.
func TestSARIFRuleIDSanitizesUntrustedText(t *testing.T) {
	long := strings.Repeat("x", 400)
	cases := []struct{ class, title, want string }{
		{"CWE-79", "Reflected XSS", "artex/CWE-79"},
		{"SQL injection", "n", "artex/SQL-injection"},
		{"\u202EelbasreveR\u202C XSS", "n", "artex/elbasreveR-XSS"},
		{"  ", "DOM XSS", "artex/DOM-XSS"},
		{"///", "DOM XSS", "artex/DOM-XSS"},
		{"///", "///", sarifUncategorizedRule},
		{long, "n", "artex/" + strings.Repeat("x", sarifRuleIDMaxRunes)},
	}
	for _, c := range cases {
		got := sarifRuleID(c.class, c.title)
		if got != c.want {
			t.Errorf("sarifRuleID(%q, %q) = %q, want %q", c.class, c.title, got, c.want)
		}
		if r := []rune(got); len(r) > sarifRuleIDMaxRunes+len("artex/") {
			t.Errorf("sarifRuleID(%q, %q) is %d runes, over the bound", c.class, c.title, len(r))
		}
	}
}

// A finding whose class and title are both unusable still gets a rule, since a
// result without a ruleId is not valid SARIF.
func TestFindingsSARIFUncategorizedFindingStillRenders(t *testing.T) {
	fs := []*db.DBFinding{{ID: 1, Name: "///", Severity: "low", VulnClass: "///"}}
	if got := sarifResults(t, FindingsSARIF(fs, nil, ""))[0].RuleID; got != sarifUncategorizedRule {
		t.Errorf("ruleId = %q, want %q", got, sarifUncategorizedRule)
	}
}

func TestFindingsSARIFLocationPrefersTrafficThenAsset(t *testing.T) {
	port := 8443
	assets := map[int64]*db.Asset{
		7: {ID: 7, URL: "https://svc.example/app"},
		8: {ID: 8, Domain: "host.example", Port: &port},
		9: {ID: 9, IP: "203.0.113.9"},
	}
	cases := []struct {
		name string
		f    *db.DBFinding
		want string
	}{
		{"traffic binding wins", &db.DBFinding{ID: 1, AssetIDs: []int64{7}, TrafficBindings: []db.FindingTrafficBinding{
			{Snapshot: db.TrafficEvidenceSnapshot{URL: "https://target.example/q?id=1"}},
		}}, "https://target.example/q?id=1"},
		{"empty binding falls through", &db.DBFinding{ID: 2, AssetIDs: []int64{7}, TrafficBindings: []db.FindingTrafficBinding{
			{Snapshot: db.TrafficEvidenceSnapshot{URL: "   "}},
		}}, "https://svc.example/app"},
		{"asset domain and port", &db.DBFinding{ID: 3, AssetIDs: []int64{8}}, "host.example:8443"},
		{"asset ip only", &db.DBFinding{ID: 4, AssetIDs: []int64{9}}, "203.0.113.9"},
		{"nothing recorded", &db.DBFinding{ID: 5}, "artex://finding/5"},
		{"unresolved asset id", &db.DBFinding{ID: 6, AssetIDs: []int64{404}}, "artex://finding/6"},
	}
	for _, c := range cases {
		got := sarifResults(t, FindingsSARIF([]*db.DBFinding{c.f}, assets, ""))[0].
			Locations[0].PhysicalLocation.ArtifactLocation.URI
		if got != c.want {
			t.Errorf("%s: uri = %q, want %q", c.name, got, c.want)
		}
	}
}

// A platform diffs alerts on the fingerprint, so re-exporting the same issue
// must not mint a new alert, while a re-run that records the same issue under a
// new finding id must still match.
func TestFindingsSARIFFingerprintIsStableAcrossExports(t *testing.T) {
	base := &db.DBFinding{ID: 11, Name: "Reflected XSS", Severity: "high", VulnClass: "CWE-79",
		TrafficBindings: []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{URL: "https://t.example/q"}}}}
	first := sarifResults(t, FindingsSARIF([]*db.DBFinding{base}, nil, ""))[0]
	again := sarifResults(t, FindingsSARIF([]*db.DBFinding{base}, nil, ""))[0]
	if first.PartialFingerprints[sarifFingerprintKey] != again.PartialFingerprints[sarifFingerprintKey] {
		t.Error("the same export produced different fingerprints")
	}

	rerun := *base
	rerun.ID = 99
	rerunResult := sarifResults(t, FindingsSARIF([]*db.DBFinding{&rerun}, nil, ""))[0]
	if rerunResult.PartialFingerprints[sarifFingerprintKey] != first.PartialFingerprints[sarifFingerprintKey] {
		t.Error("a new finding id changed the fingerprint")
	}

	other := *base
	other.Name = "Stored XSS"
	otherResult := sarifResults(t, FindingsSARIF([]*db.DBFinding{&other}, nil, ""))[0]
	if otherResult.PartialFingerprints[sarifFingerprintKey] == first.PartialFingerprints[sarifFingerprintKey] {
		t.Error("a different title kept the same fingerprint")
	}
}

// The deliverable report leaves out a finding triaged as false positive,
// duplicate or ignored. A CI gate reading SARIF has no triage column, so those
// rows must say they do not apply instead of failing the build.
func TestFindingsSARIFTriageMarksInvalidatedFindingsNotApplicable(t *testing.T) {
	for _, status := range []string{db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored} {
		fs := []*db.DBFinding{{ID: 1, Name: "n", Severity: "critical", Status: status}}
		if got := sarifResults(t, FindingsSARIF(fs, nil, ""))[0].Kind; got != "notApplicable" {
			t.Errorf("status %q: kind = %q, want notApplicable", status, got)
		}
	}
	for _, status := range []string{"", db.FindingPending, db.FindingConfirmed, db.FindingFixed, db.FindingRiskAccepted} {
		fs := []*db.DBFinding{{ID: 1, Name: "n", Severity: "critical", Status: status}}
		if got := sarifResults(t, FindingsSARIF(fs, nil, ""))[0].Kind; got != "" {
			t.Errorf("status %q: kind = %q, want it omitted", status, got)
		}
	}
}

func TestFindingsSARIFCWERelationshipAndSecuritySeverity(t *testing.T) {
	vector := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	doc := decodeSARIF(t, FindingsSARIF([]*db.DBFinding{
		{ID: 1, Name: "Reflected XSS", Severity: "critical", VulnClass: "CWE-79", CVSSVector: vector},
	}, nil, ""))
	rule := doc.Runs[0].Tool.Driver.Rules[0]
	if len(rule.Relationships) != 1 || rule.Relationships[0].Target != "CWE-79" ||
		rule.Relationships[0].ToolComponentRef.Name != sarifCWETaxonomy {
		t.Errorf("relationships = %+v", rule.Relationships)
	}
	if rule.Properties.SecuritySeverity != "9.8" {
		t.Errorf("security-severity = %q, want 9.8", rule.Properties.SecuritySeverity)
	}
	if got := sarifResults(t, FindingsSARIF([]*db.DBFinding{
		{ID: 1, Name: "n", Severity: "low", VulnClass: "CWE-79", CVSSVector: vector},
	}, nil, ""))[0].Properties.CVSSVector; got != vector {
		t.Errorf("result cvss vector = %q", got)
	}

	// Free-form class text is not a CWE, and a malformed vector must not invent
	// a score: both fields stay absent rather than carrying a wrong value.
	doc = decodeSARIF(t, FindingsSARIF([]*db.DBFinding{
		{ID: 2, Name: "n", Severity: "low", VulnClass: "cross-site scripting", CVSSVector: "CVSS:3.1/AV:N"},
	}, nil, ""))
	rule = doc.Runs[0].Tool.Driver.Rules[0]
	if len(rule.Relationships) != 0 || rule.Properties.SecuritySeverity != "" {
		t.Errorf("unexpected rule metadata: %+v", rule)
	}
}

func TestFindingsSARIFMessageCollapsesAndTruncatesSummary(t *testing.T) {
	multi := &db.DBFinding{ID: 1, Name: "Reflected XSS", Severity: "low",
		Summary: "line one\n\n  line two\ttabbed"}
	if got := sarifResults(t, FindingsSARIF([]*db.DBFinding{multi}, nil, ""))[0].Message.Text; got != "Reflected XSS: line one line two tabbed" {
		t.Errorf("message = %q", got)
	}

	long := &db.DBFinding{ID: 2, Name: "n", Severity: "low", Summary: strings.Repeat("a", 4000)}
	got := sarifResults(t, FindingsSARIF([]*db.DBFinding{long}, nil, ""))[0].Message.Text
	if !strings.HasPrefix(got, "n: ") || len(got) > len("n: ")+sarifSummaryMaxBytes {
		t.Errorf("message length = %d, want at most %d", len(got), len("n: ")+sarifSummaryMaxBytes)
	}

	// A multibyte summary must not be cut mid-rune.
	wide := &db.DBFinding{ID: 3, Name: "n", Severity: "low", Summary: strings.Repeat("漏", 400)}
	got = sarifResults(t, FindingsSARIF([]*db.DBFinding{wide}, nil, ""))[0].Message.Text
	if !strings.HasSuffix(got, "漏") {
		t.Errorf("message ends mid-rune: %q", got[len(got)-8:])
	}

	empty := &db.DBFinding{ID: 4, Name: "Reflected XSS", Severity: "low", Summary: "   "}
	if got := sarifResults(t, FindingsSARIF([]*db.DBFinding{empty}, nil, ""))[0].Message.Text; got != "Reflected XSS" {
		t.Errorf("message = %q, want the title alone", got)
	}
}

func TestFindingsSARIFDedupesRulesAndSortsThem(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "Reflected XSS", Severity: "high", VulnClass: "CWE-79"},
		{ID: 2, Name: "DOM XSS", Severity: "medium", VulnClass: "CWE-79"},
		{ID: 3, Name: "SQL injection", Severity: "critical", VulnClass: "CWE-89"},
	}
	doc := decodeSARIF(t, FindingsSARIF(fs, nil, ""))
	rules := doc.Runs[0].Tool.Driver.Rules
	if len(rules) != 2 || rules[0].ID != "artex/CWE-79" || rules[1].ID != "artex/CWE-89" {
		t.Fatalf("rules = %+v", rules)
	}
	// The first finding of a class fixes the rule's own metadata, and the
	// selection is sorted by severity first, so that is the most severe one.
	if rules[1].DefaultConfig.Level != "error" {
		t.Errorf("CWE-89 rule level = %q", rules[1].DefaultConfig.Level)
	}
	if len(doc.Runs[0].Results) != 3 {
		t.Errorf("results = %d, want 3", len(doc.Runs[0].Results))
	}
}

func TestFindingsSARIFEmptySelection(t *testing.T) {
	doc := decodeSARIF(t, FindingsSARIF(nil, nil, ""))
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 || len(doc.Runs[0].Tool.Driver.Rules) != 0 {
		t.Errorf("empty selection rendered %+v", doc.Runs)
	}
}

func TestFindingsSARIFDoesNotMutateTheSelection(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "low", Severity: "low", CreatedAt: time.Unix(100, 0)},
		{ID: 2, Name: "critical", Severity: "critical", CreatedAt: time.Unix(200, 0)},
	}
	FindingsSARIF(fs, nil, "")
	if fs[0].ID != 1 || fs[1].ID != 2 {
		t.Errorf("the caller's slice was reordered: %d, %d", fs[0].ID, fs[1].ID)
	}
}
