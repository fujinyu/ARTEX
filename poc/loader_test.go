package poc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const demoPoc = `id: demo-rce
info:
  name: Demo RCE
  author: example
  severity: high
  description: demo template
  tags: rce, http, demo
  reference:
    - https://example.com/advisory
set:
  rand: randomLowercase(8)
  flag: "1"
payloads:
  continue: false
  payloads:
    p: ["a", "b"]
rules:
  r0:
    request:
      method: POST
      path: /api?x={{rand}}
      headers:
        Content-Type: application/json
        X-Test: "{{rand}}"
      body: '{"p":"{{p}}"}'
      follow_redirects: true
    expression: response.status == 200 && response.body.bcontains(b"ok")
    output:
      token: response.body.submatch("\"token\":\"(?P<t>[^\"]+)\"")["t"]
    extractors:
      - name: ver
        type: regex
        part: body
        regex: 'v=([\d.]+)'
        group: 1
    stop_if_match: true
  r1:
    request:
      type: tcp
      data: "PING\r\n"
      read-size: 128
      read-timeout: 2
    expression: response.raw.bcontains(b"+PONG")
expression: r0() || r1()
extractors:
  - name: final
    type: cel
    value: response.status
`

func TestParseBasic(t *testing.T) {
	p, err := Parse([]byte(demoPoc), "demo.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if p.ID != "demo-rce" || p.Name() != "Demo RCE" {
		t.Fatalf("wrong metadata: %+v", p)
	}
	if p.SeverityOf() != SeverityHigh {
		t.Fatalf("severity = %v", p.SeverityOf())
	}
	if len(p.Tags) != 3 || !p.HasTag("HTTP") {
		t.Fatalf("tags = %v", p.Tags)
	}
	if len(p.Rules) != 2 || p.Rules[0].Key != "r0" || p.Rules[1].Key != "r1" {
		t.Fatalf("wrong rule order: %+v", p.Rules)
	}

	r0 := p.Rules[0]
	if r0.Request.Method != "POST" || !strings.Contains(r0.Request.Path, "{{rand}}") {
		t.Fatalf("wrong request parse: %+v", r0.Request)
	}
	if len(r0.Request.Headers) != 2 || r0.Request.Headers[0].Key != "Content-Type" {
		t.Fatalf("wrong header order/content: %+v", r0.Request.Headers)
	}
	if !r0.Request.FollowRedirects || r0.StopIfMatch == false {
		t.Fatal("follow_redirects / stop_if_match parsed wrongly")
	}
	if len(r0.Output) != 1 || r0.Output[0].Name != "token" || r0.Output[0].Type != "cel" {
		t.Fatalf("wrong output parse: %+v", r0.Output)
	}
	if len(r0.Extractors) != 1 || r0.Extractors[0].Type != "regex" || r0.Extractors[0].Group != "1" {
		t.Fatalf("wrong extractors parse: %+v", r0.Extractors)
	}
	if len(p.Set) != 2 || p.Set[0].Key != "rand" || p.Set[1].Key != "flag" {
		t.Fatalf("wrong set parse: %+v", p.Set)
	}
	if len(p.Payloads) != 1 || p.Payloads[0].Key != "p" {
		t.Fatalf("wrong payloads parse: %+v", p.Payloads)
	}
	if got := p.Payloads[0].Value.([]any); len(got) != 2 {
		t.Fatalf("payload value = %v", p.Payloads[0].Value)
	}

	r1 := p.Rules[1]
	if r1.Request.Type != "tcp" || r1.Request.Data != "PING\r\n" || r1.Request.ReadSize != 128 {
		t.Fatalf("wrong tcp request parse: %+v", r1.Request)
	}
	if len(p.Extractors) != 1 || p.Extractors[0].Type != "cel" {
		t.Fatalf("wrong template-level extractors parse: %+v", p.Extractors)
	}
	if problems := p.Validate(); len(problems) != 0 {
		t.Fatalf("validation should not fail: %v", problems)
	}
}

func TestParseRawRequest(t *testing.T) {
	src := `id: raw-demo
info:
  name: Raw Demo
  severity: medium
rules:
  r0:
    request:
      raw: |
        GET /admin HTTP/1.1
        Host: {{host}}
        User-Agent: example-agent
    expression: response.status == 200
expression: r0()
`
	p, err := Parse([]byte(src), "raw.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if p.Rules[0].Request.Raw == "" || !strings.Contains(p.Rules[0].Request.Raw, "GET /admin") {
		t.Fatalf("raw parsed wrongly: %q", p.Rules[0].Request.Raw)
	}
}

func TestParseBrute(t *testing.T) {
	src := `id: brute-demo
info: {name: Brute, severity: high}
rules:
  r0:
    brute:
      mode: pitchfork
      commit: winner
      continue: true
      username: ["admin", "root"]
      password: ["123456", "admin"]
    request:
      method: POST
      path: /login
      body: u={{username}}&p={{password}}
    expression: response.status == 302
expression: r0()
`
	p, err := Parse([]byte(src), "brute.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	b := p.Rules[0].Brute
	if b.Mode != "pitchfork" || b.Commit != "winner" || !b.Continue {
		t.Fatalf("wrong brute config: %+v", b)
	}
	if len(b.Vars) != 2 || b.Vars[0].Key != "username" || b.Vars[1].Key != "password" {
		t.Fatalf("wrong brute variable order: %+v", b.Vars)
	}
}

func TestSkipUnsupported(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("oob.yaml", `id: oob-demo
info: {name: OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?x={{oob.DNS}}
    expression: oobCheck(oob.ProtocolDNS, 5)
expression: r0()
`)
	write("js.yaml", `id: js-demo
info: {name: JS, severity: high}
rules:
  r0:
    request:
      type: javascript
      code: "1"
    expression: true
expression: r0()
`)
	write("good.yaml", demoPoc)
	write("bad.yaml", `id: bad
info: {name: Bad}
rules: {}
`)
	col, err := LoadPath(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 1 || col.Pocs[0].ID != "demo-rce" {
		t.Fatalf("only demo-rce should be loaded, got %d: %+v", len(col.Pocs), col.Pocs)
	}
	reasons := make([]string, 0, len(col.Skipped))
	for _, s := range col.Skipped {
		reasons = append(reasons, s.Reason)
	}
	joined := strings.Join(reasons, "\n")
	for _, want := range []string{"OOB callback", "javascript", "validation failed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("skip reasons are missing %q: %s", want, joined)
		}
	}
	if col.Files != 4 {
		t.Fatalf("scanned file count = %d", col.Files)
	}
	if summary := col.ReasonSummary(); summary == "" || !strings.Contains(summary, " (") {
		t.Fatalf("summary should count the grouped reasons, got %q", summary)
	}
}

func TestFilterAndDedup(t *testing.T) {
	dir := t.TempDir()
	high := `id: same
info: {name: High, severity: high, tags: rce}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`
	low := strings.Replace(strings.Replace(high, "severity: high", "severity: low", 1), "name: High", "name: Low", 1)
	if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(high), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.yaml"), []byte(low), 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := LoadPath(dir, LoadOptions{Severities: []string{"low"}})
	if err != nil {
		t.Fatal(err)
	}
	// b.yaml is skipped as a duplicate id; a.yaml is filtered out on severity
	if len(col.Pocs) != 0 {
		t.Fatalf("should be empty after filtering: %+v", col.Pocs)
	}

	col, err = LoadPath(dir, LoadOptions{Tags: []string{"rce"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Pocs) != 1 || col.Pocs[0].Info.Name != "High" {
		t.Fatalf("the first loaded file should win for a duplicate id: %+v", col.Pocs)
	}
}

func TestMethodAsPathFallback(t *testing.T) {
	src := `id: method-path
info:
  name: Method Path
  severity: high
rules:
  r0:
    request:
      method: /api/upload
      body: "x"
    expression: response.status == 200
expression: r0()
`
	p, err := Parse([]byte(src), "m.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := p.Rules[0].Request
	if r.Method != "GET" || r.Path != "/api/upload" {
		t.Fatalf("method-as-path normalization failed: method=%q path=%q", r.Method, r.Path)
	}
}

func TestNestedLegacyExtractor(t *testing.T) {
	src := `id: nested-ext
info:
  name: Nested
  severity: high
rules:
  r0:
    request:
      type: tcp
      data: "\n"
      read-size: 1024
    expression: response.raw.bcontains(b"SERVICE-BANNER")
    extractors:
      - type: regex
        extractor:
          ext1: '"ProviderVersion.+(?P<version>[0-9.]+)".bsubmatch(response.raw)'
          version: ext1["version"]
expression: r0()
`
	p, err := Parse([]byte(src), "n.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	exts := p.Rules[0].Extractors
	if len(exts) != 2 {
		t.Fatalf("the nested extractor should expand to 2 entries, got %+v", exts)
	}
	names := map[string]bool{}
	for _, e := range exts {
		names[e.Name] = true
		if e.Type != "cel" {
			t.Fatalf("legacy extractor type should be cel: %+v", e)
		}
	}
	if !names["ext1"] || !names["version"] {
		t.Fatalf("wrong extractor names: %+v", exts)
	}
}

func TestValidateProblems(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"no rules", "id: x\ninfo: {name: x, severity: high}\nexpression: r0()", "no rules at all"},
		{"no expression", "id: x\ninfo: {name: x, severity: high}\nrules:\n  r0:\n    request: {method: GET, path: /}\nexpression: r0()", "is missing expression"},
	}
	for _, c := range cases {
		p, err := Parse([]byte(c.src), "x.yaml")
		if err != nil {
			t.Fatalf("%s: parse failed: %v", c.name, err)
		}
		problems := strings.Join(p.Validate(), "; ")
		if !strings.Contains(problems, c.want) {
			t.Fatalf("%s: validation problems %q do not contain %q", c.name, problems, c.want)
		}
	}
}

// TestLoadAllowOOB checks the two states of an out-of-band template: skipped by
// default (with the reason naming the missing collector), and loaded with
// RequiresOOB set once OOB loading is enabled.
func TestLoadAllowOOB(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-demo
info: {name: OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?x={{oob.URL}}
    expression: oobCheck(oob.ProtocolHTTP, 3)
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "oob.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	col, err := LoadPath(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("OOB templates should be skipped by default, loaded %d", len(col.Pocs))
	}
	if len(col.Skipped) != 1 || !strings.Contains(col.Skipped[0].Reason, "OOB callback collector") {
		t.Fatalf("the skip reason should name the missing OOB collector: %+v", col.Skipped)
	}

	col, err = LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 1 || !col.Pocs[0].RequiresOOB {
		t.Fatalf("with AllowOOB enabled the template should load and be flagged: %+v", col.Pocs)
	}
}

// TestLoadDNSOnlyOOB: a template that only uses {{oob.DNS}} gets no callbacks
// back without a DNS suffix (a mock collector is HTTP-only), so it must be
// skipped at load time with a reason; with a suffix configured (AllowDNSOOB) it
// loads normally.
func TestLoadDNSOnlyOOB(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-dns-demo
info: {name: DNS OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?h=$(ping {{oob.DNS}})
    expression: response.status == 200
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "dns.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	col, err := LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("without a DNS suffix a DNS-only template should be skipped, loaded %d", len(col.Pocs))
	}
	if len(col.Skipped) != 1 || !strings.Contains(col.Skipped[0].Reason, "DNS callback suffix") {
		t.Fatalf("the skip reason should name the DNS callback suffix: %+v", col.Skipped)
	}

	col, err = LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 1 || !col.Pocs[0].RequiresOOB {
		t.Fatalf("with a DNS suffix configured it should load: %+v", col.Pocs)
	}
}

// A template using both the HTTP and DNS channels must not be killed by the DNS
// gate (the HTTP side is still verifiable).
func TestLoadMixedOOBNotSkipped(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-mixed
info: {name: mixed, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.HTTP}}&d={{oob.DNS}}
    expression: oobCheck(oob.ProtocolHTTP, 3)
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(col.Pocs) != 1 {
		t.Fatalf("a mixed-channel template must not be skipped: %+v", col.Skipped)
	}
}

// TestFilteredCount is a regression: the number of templates dropped by the
// severity/tag/keyword filters has to be visible. Earlier, a filter miss just
// continued, leaving no trace in the Collection, so the "no templates" error
// could not state the real cause (an empty message, or an unrelated OOB skip
// reason passed off as the answer).
func TestFilteredCount(t *testing.T) {
	dir := t.TempDir()
	src := `id: keep-me
info: {name: Keep, severity: low, tags: rce}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`
	for _, name := range []string{"a.yaml", "b.yaml", "c.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	col, err := LoadPath(dir, LoadOptions{Tags: []string{"nosuchtag"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("should be empty after filtering, got %d", len(col.Pocs))
	}
	// Three files share one id: the last two are skipped as duplicates before the
	// filter runs, so only the first one reaches filtering
	if col.Filtered+len(col.Skipped) != 3 {
		t.Fatalf("filtered + skipped should equal the 3 files, got filtered=%d skipped=%d", col.Filtered, len(col.Skipped))
	}
	if col.Filtered == 0 {
		t.Fatal("filter count is 0: an error could not say the filter excluded the templates")
	}
}
