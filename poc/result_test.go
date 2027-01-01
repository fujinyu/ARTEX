package poc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The hit file is the only thing this layer hands the rest of the platform, and the
// agent feeds it to an existing parser written for the nuclei shape. A renamed field
// does not fail here; it silently drops a lead in the graph. These tests pin the wire
// names, the host shape and the credential stripping for that reason.

func hitResult(t *testing.T) Result {
	t.Helper()
	return Result{
		Verdict: VerdictHit,
		Target:  Target{Scheme: "http", Host: "target.invalid", Port: 8080},
		Poc: &Poc{
			ID:       "cnvd-2023-00001",
			File:     "CNVD/2023/CNVD-2023-00001.yaml",
			Severity: SeverityHigh,
			Info:     Info{Name: "Example product remote code execution"},
		},
		Class:     ClassProbe,
		Rule:      "r0",
		URL:       "http://target.invalid:8080/admin/login",
		Transport: "http",
		Results:   []Extracted{{Name: "version", Value: "3.2.1"}},
		Evid: []Evidence{{
			Rule: "r0", Request: []byte("GET /admin/login HTTP/1.1\r\n\r\n"),
			Response: []byte("HTTP/1.1 200 OK\r\n\r\n<ttl>done</ttl>"), Status: 200,
		}},
	}
}

func TestHitOfRejectsEveryNonHit(t *testing.T) {
	for _, v := range []Verdict{VerdictNoHit, VerdictInconclusive, VerdictSkipped} {
		r := hitResult(t)
		r.Verdict = v
		if _, ok := HitOf(r, "run-1"); ok {
			t.Fatalf("a %q verdict produced a hit line", v)
		}
	}
	r := hitResult(t)
	r.Verdict = VerdictHit
	r.Poc = nil
	if _, ok := HitOf(r, "run-1"); ok {
		t.Fatal("a result with no template produced a hit line")
	}
}

func TestHitOfFieldNamesMatchTheIngestParser(t *testing.T) {
	h, ok := HitOf(hitResult(t), "run-7")
	if !ok {
		t.Fatal("a hit produced no record")
	}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// These are the keys agent/scan_ingest.go reads. Renaming any of them is a
	// breaking change to a consumer in another package.
	for _, key := range []string{"template-id", "info", "host", "matched-at", "matcher-name", "extracted-results"} {
		if _, present := got[key]; !present {
			t.Fatalf("record is missing %s: %s", key, raw)
		}
	}
	if got["template-id"] != "cnvd-2023-00001" || got["matched-at"] != "http://target.invalid:8080/admin/login" {
		t.Fatalf("identity fields = %v / %v", got["template-id"], got["matched-at"])
	}
	if got["host"] != "http://target.invalid:8080" {
		t.Fatalf("host = %v, want the base URL so the ingest records a service asset", got["host"])
	}
	info, _ := got["info"].(map[string]any)
	if info["name"] != "Example product remote code execution" || info["severity"] != "high" {
		t.Fatalf("info = %v", info)
	}
	extracted, _ := got["extracted-results"].([]any)
	if len(extracted) != 1 || extracted[0] != "version=3.2.1" {
		t.Fatalf("extracted-results = %v, want name=value pairs", got["extracted-results"])
	}
	if got["matcher-name"] != "r0" || got["artex-run-id"] != "run-7" || got["artex-class"] != "probe" {
		t.Fatalf("extras = %v / %v / %v", got["matcher-name"], got["artex-run-id"], got["artex-class"])
	}
	if got["matched-line"] != "HTTP/1.1 200 OK" {
		t.Fatalf("matched-line = %v, want the first response line", got["matched-line"])
	}
}

// TestHitOfHostShapeFollowsTheTransport is the difference between the graph learning
// about a web service and learning about an open port.
func TestHitOfHostShapeFollowsTheTransport(t *testing.T) {
	r := hitResult(t)
	r.Transport = "tcp"
	r.URL = ""
	h, _ := HitOf(r, "run-1")
	if h.Host != "target.invalid:8080" {
		t.Fatalf("host = %q, want host:port for a service probe", h.Host)
	}
	if h.MatchedAt != "target.invalid:8080" {
		t.Fatalf("matched-at = %q, want the target named when no URL decided the match", h.MatchedAt)
	}
	// The transport decides, not the string: a URL-shaped target still reads as an
	// address when the exchange that hit was raw, because the alternative is the
	// ingest recording an HTTP service on a non-HTTP port.
	r2 := hitResult(t)
	r2.Transport = "tcp"
	r2.URL = "http://target.invalid:8080/x"
	h2, _ := HitOf(r2, "run-1")
	if h2.Host != "target.invalid:8080" || h2.MatchedAt != "target.invalid:8080" {
		t.Fatalf("raw record = %q on %q, want host:port in both fields", h2.MatchedAt, h2.Host)
	}
}

func TestHitOfTemplateIDFallsBackToTheFileName(t *testing.T) {
	r := hitResult(t)
	r.Poc.ID = ""
	h, _ := HitOf(r, "run-1")
	if h.TemplateID != "CNVD-2023-00001" {
		t.Fatalf("template-id = %q, want the file stem", h.TemplateID)
	}
}

func TestWriteHitsOrdersAndSkipsNonHits(t *testing.T) {
	b, c := hitResult(t), hitResult(t)
	b.Target = Target{Scheme: "http", Host: "b.invalid", Port: 80}
	c.Target = Target{Scheme: "http", Host: "a.invalid", Port: 80}
	skip := hitResult(t)
	skip.Verdict = VerdictSkipped
	skip.Poc.ID = "a"
	var buf strings.Builder
	n, err := WriteHits(&buf, []Result{b, skip, c}, "run-1")
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if n != 2 || len(lines) != 2 {
		t.Fatalf("wrote %d lines, want 2 hits out of 3 results", n)
	}
	if !strings.Contains(lines[0], `"host":"http://a.invalid:80"`) {
		t.Fatalf("first line = %s, want the targets in a fixed order", lines[0])
	}
	if !strings.HasPrefix(lines[1], `{"template-id":"cnvd-2023-00001"`) {
		t.Fatalf("second line = %s", lines[1])
	}
}

func TestWriteEvidenceNamesAndModes(t *testing.T) {
	dir := t.TempDir()
	r := hitResult(t)
	r.Evid = append(r.Evid, Evidence{Rule: "", Request: []byte("second"), Response: []byte("answer")})
	names, err := WriteEvidence(dir, r)
	if err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	if len(names) != 4 {
		t.Fatalf("names = %v, want a request and a response per exchange", names)
	}
	if names[0] != filepath.Join("target.invalid_8080", "1-r0-cnvd-2023-00001.req") {
		t.Fatalf("first name = %q", names[0])
	}
	if names[2] != filepath.Join("target.invalid_8080", "2-r0-cnvd-2023-00001.req") {
		t.Fatalf("unnamed rule = %q, want a placeholder rather than a blank segment", names[2])
	}
	for _, rel := range names {
		full := filepath.Join(dir, rel)
		data, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("read back %s: %v", rel, err)
		}
		if len(data) == 0 {
			t.Fatalf("%s is empty", rel)
		}
	}
	// A template body carries credentials for authenticated probes, so these files
	// must not be world-readable. Windows reports nothing useful here and ACLs are
	// not the mode bits, so the assertion runs where the mode means what it says.
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(dir, "target.invalid_8080"))
		if err != nil {
			t.Fatalf("stat directory: %v", err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode = %v, want 0700", st.Mode().Perm())
		}
		st, err = os.Stat(filepath.Join(dir, names[0]))
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("file mode = %v, want 0600", st.Mode().Perm())
		}
	}
	// Nothing to write is not an error: most results have no evidence at all.
	if got, err := WriteEvidence(dir, Result{}); err != nil || got != nil {
		t.Fatalf("empty result produced %v, %v", got, err)
	}
}

func TestSlugRefusesPathSeparators(t *testing.T) {
	cases := map[string]string{
		"CVE-2020-1234":            "CVE-2020-1234",
		`../../etc/passwd`:         "etc_passwd",
		`a/b\c`:                    "a_b_c",
		"redis:6379":               "redis_6379",
		"  ":                       "x",
		strings.Repeat("x", 200):   strings.Repeat("x", 80) + "...",
		"模板-cve":                   "-cve",
		"..":                       "x",
		"host.example.com:80/path": "host.example.com_80_path",
	}
	for in, want := range cases {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
	// The property that matters is not the exact spelling, it is that nothing an
	// untrusted template id contains can select a directory.
	for _, in := range []string{"../../x", "/abs", "\\\\server\\share", "a\x00b"} {
		if strings.ContainsAny(slug(in), `/\`) || strings.Contains(slug(in), "..") {
			t.Fatalf("slug(%q) = %q, still a path", in, slug(in))
		}
	}
}

func TestClipRunesNeverCutsAMultiByteRune(t *testing.T) {
	if got := clipRunes("abcdef", 10); got != "abcdef" {
		t.Fatalf("short string changed: %q", got)
	}
	// A banner in Chinese is the realistic case: cutting on a byte boundary would
	// put an invalid UTF-8 sequence into the hit file and break the JSON line.
	banner := "用友软件-未授权访问-u8"
	got := clipRunes(banner, 10)
	if !strings.HasSuffix(got, "...") {
		t.Fatalf("clipped value %q lost its marker", got)
	}
	if !json.Valid([]byte(`{"x":"` + got + `"}`)) {
		t.Fatalf("clipped value is not valid JSON text: %q", got)
	}
	if len([]rune(got)) > len([]rune(banner)) {
		t.Fatal("clipping grew the value")
	}
}

func TestStripUserinfoFromEveryShape(t *testing.T) {
	cases := map[string]string{
		"http://admin:s3cret@target.invalid:8080/x?a=1": "http://target.invalid:8080/x?a=1",
		"https://u:p@target.invalid/":                   "https://target.invalid/",
		"target.invalid:8080":                           "target.invalid:8080",
		"admin:s3cret@target.invalid:8080":              "target.invalid:8080",
		// An @ inside the path is not an authority, and stripping at it would mangle
		// the URL the reader needs.
		"http://target.invalid/a@b":   "http://target.invalid/a@b",
		"http://target.invalid/x@y/z": "http://target.invalid/x@y/z",
		"":                            "",
	}
	for in, want := range cases {
		if got := stripUserinfo(in); got != want {
			t.Errorf("stripUserinfo(%q) = %q, want %q", in, got, want)
		}
	}
	if got := removeAuth("a/b@c"); got != "a/b@c" {
		t.Fatalf("removeAuth touched a path component: %q", got)
	}
}

func TestSortResultsIsStableAndGroupedByTarget(t *testing.T) {
	mk := func(host, id, rule string) Result {
		r := hitResult(t)
		r.Target = Target{Scheme: "http", Host: host, Port: 80}
		r.Poc.ID = id
		r.Rule = rule
		return r
	}
	got := []Result{mk("b.invalid", "a", "r1"), mk("a.invalid", "z", "r0"), mk("a.invalid", "a", "r1"), mk("a.invalid", "a", "r0")}
	SortResults(got)
	want := [][3]string{
		{"a.invalid", "a", "r0"}, {"a.invalid", "a", "r1"}, {"a.invalid", "z", "r0"}, {"b.invalid", "a", "r1"},
	}
	for i, w := range want {
		if got[i].Target.Host != w[0] || got[i].Poc.ID != w[1] || got[i].Rule != w[2] {
			t.Fatalf("position %d = %s/%s/%s, want %v", i, got[i].Target.Host, got[i].Poc.ID, got[i].Rule, w)
		}
	}
}

func TestHitOfExtractedValueIsBounded(t *testing.T) {
	r := hitResult(t)
	r.Results = []Extracted{{Name: "banner", Value: strings.Repeat("A", MaxExtractedValueBytes+500)}}
	h, _ := HitOf(r, "run-1")
	if len(h.Extracted) != 1 {
		t.Fatalf("extracted = %v", h.Extracted)
	}
	if len(h.Extracted[0]) > MaxExtractedValueBytes+3 {
		t.Fatalf("value length = %d, want the ceiling plus the marker at most", len(h.Extracted[0]))
	}
	if !strings.HasSuffix(h.Extracted[0], "...") {
		t.Fatalf("a capped value lost its marker: %q", h.Extracted[0])
	}
	// A cap that only applies where the value is printed would leak the whole thing
	// into the file. The record is where the bound has to already hold.
	raw, _ := json.Marshal(h)
	if strings.Contains(string(raw), strings.Repeat("A", 300)) {
		t.Fatal("the full value reached the record")
	}
}

func TestHitOfKeepsDurationAndErrorsOutOfTheRecord(t *testing.T) {
	// The record is a claim about the target. How long the scan took and what the
	// engine found awkward belongs to the run summary, and putting it here would put
	// template internals into an ingested artifact.
	r := hitResult(t)
	r.Duration = 3 * time.Second
	r.Errors = []string{"extractor x: bad regex"}
	h, _ := HitOf(r, "run-1")
	raw, _ := json.Marshal(h)
	if strings.Contains(string(raw), "bad regex") || strings.Contains(string(raw), "Duration") {
		t.Fatalf("record leaked run internals: %s", raw)
	}
}
