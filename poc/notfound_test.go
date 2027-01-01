package poc

import (
	"context"
	"crypto/sha1"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/wire"
)

// gradingState is the smallest thing the 404 layer needs: a published exchange with a
// status and a body, and no network. It leaves the request wire out, which keeps the echo
// trace inert; tests of the trace build the exchange with gradingExchange instead.
func gradingState(status int, body string) *state {
	s := newState(exampleTarget)
	s.record(&SendRequest{URL: exampleTarget.BaseURL(), Method: "GET"}, &SendResult{
		Status:      status,
		Body:        []byte(body),
		ResponseRaw: []byte(body),
		FinalURL:    exampleTarget.BaseURL() + "/",
	})
	return s
}

func TestNames404(t *testing.T) {
	cases := []struct {
		src  string
		want bool
	}{
		{`response.status == 404`, true},
		{`status_code == 404`, true},
		{`404 == response.status`, true},
		{`response.status in [200, 404]`, true},
		{`response.status in [404]`, true},
		{`response.status != 404`, false},
		{`response.status in [200, 204]`, false},
		{`response.status >= 400`, false},
		{`response.status != 0`, false},
		// A body signature that happens to contain the text of a status test is not a
		// status test. This is the whole reason stripExprLiterals exists.
		{`response.body.bcontains(b"status == 404")`, false},
		{`response.body.bcontains('404 == response.status')`, false},
		{`response.body.bcontains(b"sig") && "in [404]" == x`, false},
		// Quoting must not swallow the operator that follows the literal.
		{`response.body.bcontains(b"sig") && response.status == 404`, true},
		{`response.body.bcontains(b"unterminated`, false},
	}
	for _, c := range cases {
		if got := names404(c.src); got != c.want {
			t.Errorf("names404(%q) = %v, want %v", c.src, got, c.want)
		}
	}
}

func TestStripExprLiterals(t *testing.T) {
	cases := []struct{ in, want string }{
		{`a.b(b"c")`, `a.b(b )`},
		{`a.b(b\"esc\"aped")`, `a.b(b\ )`},
		{`a + 'x' + b`, `a +   + b`},
		{`unterminated "tail`, `unterminated  `},
	}
	for _, c := range cases {
		if got := stripExprLiterals(c.in); got != c.want {
			t.Errorf("stripExprLiterals(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsConstTrueExpr(t *testing.T) {
	for _, src := range []string{"true", "  true ", "((TRUE))", "( true )"} {
		if !isConstTrueExpr(src) {
			t.Errorf("isConstTrueExpr(%q) = false, want true", src)
		}
	}
	for _, src := range []string{"r0()", "1 == 1", "status != 0", "true && x", ""} {
		if isConstTrueExpr(src) {
			t.Errorf("isConstTrueExpr(%q) = true, want false", src)
		}
	}
}

// The counterfactual is the engine of this whole layer: the only thing allowed to differ
// is the status code.
func TestEvalSourceWithStatusChangesOnlyStatus(t *testing.T) {
	s := gradingState(404, "Apache Tomcat/9.0.16")
	s.vars["custom"] = []byte("Apache Tomcat/9.0.16")

	bodyOnly := `response.body.bcontains(b"Apache Tomcat/9.0.16")`
	if !s.evalSourceWithStatus(bodyOnly, 200) {
		t.Fatal("a body signature must hold at 200; that is the point of the probe")
	}
	if !s.evalSourceWithStatus(bodyOnly, 404) {
		t.Fatal("and it must hold at the real status too")
	}

	statusOnly := `response.status == 404`
	if s.evalSourceWithStatus(statusOnly, 200) {
		t.Fatal("a status test must not survive having its status changed")
	}
	if !s.evalSourceWithStatus(statusOnly, 404) {
		t.Fatal("and must hold at its own answer")
	}

	// A variable the extractor set earlier is part of the namespace and must stay put.
	if !s.evalSourceWithStatus(`custom.bcontains(b"Tomcat")`, 200) {
		t.Fatal("replacing the status must not drop other namespace entries")
	}
	// The live namespace is not rewritten by the probe, or a later rule would read a
	// status the target never sent.
	if s.lastStatus() != 404 {
		t.Fatalf("lastStatus after probing = %d, want the real 404", s.lastStatus())
	}
}

func TestClassifyRuleHitShapes(t *testing.T) {
	cases := []struct {
		name   string
		status int
		rule   Rule
		want   hitKind
	}{
		{"non-404 is never graded", 200, Rule{Key: "r0", Expression: `response.body.bcontains(b"x")`}, hitTrusted},
		{"no answer at all is never graded", 0, Rule{Key: "r0", Expression: `response.body.bcontains(b"x")`}, hitTrusted},
		{"names 404", 404, Rule{Key: "r0", Expression: `response.status == 404`}, hitTrusted},
		{"discriminates on status", 404, Rule{Key: "r0", Expression: `response.status != 200`}, hitTrusted},
		{"accepts any answer", 404, Rule{Key: "r0", Expression: `response.status != 0`}, hitNone},
		{"body signature alone", 404, Rule{Key: "r0", Expression: `response.body.bcontains(b"x")`}, hitNone},
		{"const true gate", 404, Rule{Key: "r0", Expression: `true`}, hitNeutral},
		{"const true among others", 404, Rule{Key: "r0", Expressions: []string{`response.body.bcontains(b"x")`, `true`}}, hitNeutral},
		// The plural form is graded by whichever branch held, not by the first one.
		{"branch that discriminates held", 404, Rule{Key: "r0", Expressions: []string{`response.status == 404`, `response.body.bcontains(b"nothing-matches")`}}, hitTrusted},
		{"no branch discriminates", 404, Rule{Key: "r0", Expressions: []string{`response.body.bcontains(b"x")`, `response.status != 0`}}, hitNone},
		// An expression-less rule is the fingerprinting shape and is decided elsewhere.
		{"expression-less", 404, Rule{Key: "r0"}, hitNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := gradingState(c.status, "x")
			if got := s.classifyRuleHit(c.rule); got != c.want {
				t.Fatalf("classifyRuleHit = %d, want %d (errors %v)", got, c.want, s.errs)
			}
		})
	}
}

// Integration is where the layer earns its keep: the same template must answer hit at 200
// and a graded no-hit at 404, with the reason left behind instead of silently swallowed.
func TestSoft404SuppressionEndToEnd(t *testing.T) {
	cases := []struct {
		name           string
		poc            *Poc
		status         int
		wantVerdict    Verdict
		wantSuppressed bool
	}{
		{
			name:           "body signature at 404 is not a hit",
			poc:            probePoc("sig-404", `response.body.bcontains(b"Apache Tomcat/9.0.16")`),
			status:         404,
			wantVerdict:    VerdictNoHit,
			wantSuppressed: true,
		},
		{
			name:           "the same signature at 200 is a hit",
			poc:            probePoc("sig-200", `response.body.bcontains(b"Apache Tomcat/9.0.16")`),
			status:         200,
			wantVerdict:    VerdictHit,
			wantSuppressed: false,
		},
		{
			name:           "a check that names 404 survives",
			poc:            probePoc("named", `response.status == 404 && response.body.bcontains(b"Apache Tomcat/9.0.16")`),
			status:         404,
			wantVerdict:    VerdictHit,
			wantSuppressed: false,
		},
		{
			name:           "a check that excludes 200 survives",
			poc:            probePoc("excl", `response.status != 200 && response.body.bcontains(b"Apache Tomcat/9.0.16")`),
			status:         404,
			wantVerdict:    VerdictHit,
			wantSuppressed: false,
		},
		{
			name:           "a check that accepts any answer does not",
			poc:            probePoc("any", `response.status != 0 && response.body.bcontains(b"Apache Tomcat/9.0.16")`),
			status:         404,
			wantVerdict:    VerdictNoHit,
			wantSuppressed: true,
		},
		{
			name:        "a body literal quoting 404 is not a status test",
			poc:         probePoc("literal", `response.body.bcontains(b"status == 404")`),
			status:      404,
			wantVerdict: VerdictNoHit,
		},
		{
			name: "a constant true gate alone is not a finding",
			poc: &Poc{
				ID: "gate", File: "gate.yaml",
				Rules:      []Rule{{Key: "r0", Request: Request{Method: "GET", Path: "/"}, Expression: `true`}},
				Expression: `r0()`,
			},
			status:      404,
			wantVerdict: VerdictNoHit,
		},
		{
			name: "a constant true gate beside a discriminating rule still hits",
			poc: &Poc{
				ID: "chain", File: "chain.yaml",
				Rules: []Rule{
					{Key: "r0", Request: Request{Method: "GET", Path: "/"}, Expression: `true`},
					{Key: "r1", Request: Request{Method: "GET", Path: "/x"}, Expression: `response.status == 404`},
				},
				Expression: `r0() && r1()`,
			},
			status:      404,
			wantVerdict: VerdictHit,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := runPocAt(t, c.poc, c.status, "Apache Tomcat/9.0.16")
			if got.Verdict != c.wantVerdict {
				t.Fatalf("verdict = %q, want %q (errors %v, suppressed %v)", got.Verdict, c.wantVerdict, got.Errors, got.Suppressed)
			}
			if got.Suppressed != nil && c.wantVerdict == VerdictHit {
				t.Fatalf("a hit must not carry suppression detail: %v", got.Suppressed)
			}
			if c.wantSuppressed {
				if len(got.Suppressed) == 0 {
					t.Fatal("suppressed hit recorded no reason; a silent negative is what this layer exists to prevent")
				}
				for _, s := range got.Suppressed {
					if !strings.HasPrefix(s, ReasonSoft404+":") {
						t.Fatalf("suppression %q must be prefixed %q", s, ReasonSoft404)
					}
				}
			}
		})
	}
}

func runPocAt(t *testing.T, p *Poc, status int, body string) Result {
	t.Helper()
	res := &SendResult{
		Status:      status,
		Body:        []byte(body),
		ResponseRaw: []byte("HTTP/1.1 " + statusText(status) + "\r\n\r\n" + body),
		FinalURL:    exampleTarget.BaseURL() + "/",
	}
	// One entry per rule: stubSend falls back to a 200 answer once its list runs out,
	// which would hand a multi-rule template a different status on every step after the
	// first and quietly test the wrong thing.
	n := len(p.Rules)
	if n == 0 {
		n = 1
	}
	results := make([]*SendResult, n)
	for i := range results {
		results[i] = res
	}
	opt := Options{
		Send:     wireSend((&stubSend{results: results}).fn),
		Dial:     okDial,
		Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe}),
	}
	return RunOne(context.Background(), p, exampleTarget, opt)
}

// wireSend records the bytes that went out the way the real transport does. A fixture that
// leaves RequestRaw empty keeps the echo trace inert, so every end-to-end case here would
// silently be testing the version of grading that cannot rescue anything.
func wireSend(inner SendFunc) SendFunc {
	return func(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error) {
		res, err := inner(ctx, req, dial)
		if res == nil || len(res.RequestRaw) > 0 {
			return res, err
		}
		// Copied, not filled in place: runPocAt hands one result to every rule, and
		// writing the wire of rule one into it would publish that request to rule two.
		clone := *res
		clone.RequestRaw = requestWire(req)
		return &clone, err
	}
}

// requestWire is a plausible rendering of what a template sent: request line, headers, body.
func requestWire(req SendRequest) []byte {
	var b []byte
	b = append(b, req.Method+" "+req.URL+" HTTP/1.1\r\n"...)
	for _, h := range req.Headers {
		b = append(b, h.Key+": "+h.Value+"\r\n"...)
	}
	b = append(b, '\r', '\n')
	switch {
	case len(req.RawWire) > 0:
		b = append(b, req.RawWire...)
	case len(req.Body) > 0:
		b = append(b, req.Body...)
	case len(req.Data) > 0:
		b = append(b, req.Data...)
	}
	return b
}

func statusText(status int) string {
	switch status {
	case 200:
		return "200 OK"
	case 404:
		return "404 Not Found"
	}
	return "0"
}

// A graded-away match must leave nothing behind that a report could pick up. Evidence and
// extractor values are both produced from the fallback page, so both are the point.
func TestSuppressedMatchKeepsNoEvidenceOrValues(t *testing.T) {
	p := &Poc{
		ID:   "leak",
		File: "leak.yaml",
		Rules: []Rule{{
			Key:        "r0",
			Request:    Request{Method: "GET", Path: "/missing"},
			Expression: `response.body.bcontains(b"Apache Tomcat")`,
			Extractors: []Extractor{{Type: "regex", Part: "body", Regex: `(Apache Tomcat)/[\d.]+`, Group: "1", Name: "product"}},
		}},
	}
	got := runPocAt(t, p, 404, "Apache Tomcat/9.0.16 fallback page")
	if got.Verdict != VerdictNoHit {
		t.Fatalf("verdict = %q, want no-hit (errors %v)", got.Verdict, got.Errors)
	}
	if len(got.Evid) != 0 {
		t.Fatalf("evidence = %d, want none kept for a graded-away match", len(got.Evid))
	}
	if len(got.Results) != 0 {
		t.Fatalf("extracted values = %v, want none lifted out of a fallback page", got.Results)
	}
	if len(got.Suppressed) == 0 {
		t.Fatal("the suppression has to be visible somewhere or the reader cannot tell this from a clean negative")
	}

	// The same template on a real answer keeps both, which is the other half of the
	// contract: the layer grades, it does not silence.
	same := runPocAt(t, p, 200, "Apache Tomcat/9.0.16")
	if same.Verdict != VerdictHit {
		t.Fatalf("verdict at 200 = %q, want hit (errors %v)", same.Verdict, same.Errors)
	}
	if len(same.Results) != 1 || same.Results[0].Value != "Apache Tomcat" {
		t.Fatalf("extracted = %v, want the value a hit is supposed to report", same.Results)
	}
}

// A rule that is graded away still counts as an exchange that happened, because the chain
// uses the rule-key functions for control flow and a fallback page does prove the path was
// served. Only the evidential weight is removed.
func TestGradedRuleKeepsChainSemantics(t *testing.T) {
	gate := Rule{Key: "r0", Request: Request{Method: "GET", Path: "/"}, Expression: `response.body.bcontains(b"Apache Tomcat")`}
	stop := gate
	stop.StopIfMatch = true
	p := &Poc{ID: "stop", File: "stop.yaml", Rules: []Rule{stop}}
	got := runPocAt(t, p, 404, "Apache Tomcat/9.0.16")
	if got.Rule != "r0" {
		t.Fatalf("rule = %q, want the matching rule still named so the template can be fixed", got.Rule)
	}
	if got.Verdict != VerdictNoHit || len(got.Suppressed) == 0 {
		t.Fatalf("verdict = %q suppressed = %v, want a graded negative", got.Verdict, got.Suppressed)
	}
}

// The bound is the reason this is not a plain append: a template with a dozen
// body-signature rules would otherwise write a dozen lines per target.
func TestSuppressionDetailIsBounded(t *testing.T) {
	var rules []Rule
	var exprs []string
	for i := 0; i < maxSuppressed+4; i++ {
		rules = append(rules, Rule{
			Key:        "r" + string(rune('a'+i)),
			Request:    Request{Method: "GET", Path: "/"},
			Expression: `response.body.bcontains(b"Apache Tomcat")`,
		})
		exprs = append(exprs, "r"+string(rune('a'+i))+"()")
	}
	p := &Poc{ID: "many", File: "many.yaml", Rules: rules, Expression: strings.Join(exprs, " || ")}
	got := runPocAt(t, p, 404, "Apache Tomcat/9.0.16")
	if len(got.Suppressed) != maxSuppressed {
		t.Fatalf("suppressed detail = %d, want the cap %d", len(got.Suppressed), maxSuppressed)
	}
	if got.Verdict != VerdictNoHit {
		t.Fatalf("verdict = %q, want no-hit", got.Verdict)
	}
}

// A service probe has no status at all. Reading the absence of one as a fallback page
// would turn every non-HTTP template into a suppressed hit, which is the opposite of what
// this layer is for.
func TestGradingStaysOutOfNonHTTPAnswers(t *testing.T) {
	p := probePoc("rawsvc", `response.body.bcontains(b"Redis")`)
	got := runPocAt(t, p, 0, "Redis")
	if got.Verdict != VerdictHit {
		t.Fatalf("verdict = %q, want hit for a service answer with no status (errors %v)", got.Verdict, got.Errors)
	}
	if len(got.Suppressed) != 0 {
		t.Fatalf("suppressed = %v, want nothing graded when there was no status", got.Suppressed)
	}
}

// gradingExchange is gradingState plus the two things the echo trace reads: the bytes that
// went out and the variables the template chose.
func gradingExchange(status int, sent, answer string, vars map[string]string) *state {
	s := newState(exampleTarget)
	s.record(&SendRequest{URL: exampleTarget.BaseURL(), Method: "POST", Body: []byte(sent)}, &SendResult{
		Status:      status,
		Body:        []byte(answer),
		ResponseRaw: []byte(answer),
		RequestRaw:  []byte(sent),
		FinalURL:    exampleTarget.BaseURL() + "/",
	})
	for k, v := range vars {
		s.vars[k] = v
	}
	return s
}

func TestSentValueReflected(t *testing.T) {
	token := "2008341157"
	long := "artexprobe9f3c1d0e7b"
	cases := []struct {
		name   string
		sent   string
		answer string
		vars   map[string]string
		want   bool
	}{
		{"md5 of a chosen number", "echo md5(" + token + ")", "x " + md5hex(token) + " y", map[string]string{"rand": token}, true},
		{"truncated md5", "echo md5(" + token + ")", md5hex(token)[:16], map[string]string{"rand": token}, true},
		{"sha1 of a chosen number", "sha1(" + token + ")", sha1hex(token)[:20], map[string]string{"rand": token}, true},
		{"long token echoed as sent", "q=" + long, "index.php?q=" + long, map[string]string{"probe": long}, true},
		{"short token echoed raw is not enough", "q=abcdefghij", "page says abcdefghij twice", map[string]string{"probe": "abcdefghij"}, false},
		// The executor's own randoms are the exception: nothing on a fallback page can be
		// an eight-character string this run picked seconds ago.
		{"the same length under randstr", "q=abcdefghij", "page says abcdefghij twice", map[string]string{"randstr": "abcdefghij"}, true},
		{"a common word of the page", "x=admin", "admin login", map[string]string{"user": "admin"}, false},
		{"the page never saw our value", "q=" + long, "some other " + long + " text", map[string]string{"probe": "unrelated-1234567890"}, false},
		{"the address is not a value we chose", "GET /index.html", "404 /index.html not found at example.invalid", map[string]string{"host": "example.invalid"}, false},
		{"a captured body is page content, not a probe", "x", strings.Repeat("A", echoValueMaxBytes+1), map[string]string{"html": strings.Repeat("A", echoValueMaxBytes+1)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := gradingExchange(404, c.sent, c.answer, c.vars)
			if got := s.sentValueReflected(); got != c.want {
				t.Fatalf("sentValueReflected = %v, want %v", got, c.want)
			}
		})
	}
	if gradingState(404, md5hex(token)).sentValueReflected() {
		t.Fatal("with no request wire there is nothing to trace, and inventing one would grade the layer away")
	}
}

// The rescue has to hold past the classifier, through the template expression and the final
// guard, or it buys nothing. The second template is the bound: a short literal the target
// echoes is reflection, but it is also a string an error page could carry, so it stays
// graded away and the reader is told so.
func TestSoft404EchoRescueEndToEnd(t *testing.T) {
	token := "2008341157"
	hashProbe := &Poc{
		ID:   "cgi-hash-probe",
		File: "cgi-hash-probe.yaml",
		Set:  []SetVar{{Key: "rand", Value: token}},
		Rules: []Rule{{
			Key:        "r0",
			Request:    Request{Method: "POST", Path: "/cgi-bin/php", Body: `<?php system("echo md5({{rand}})"); ?>`},
			Expression: `response.body.bcontains(bytes(md5(string(rand))))`,
		}},
		Expression: `r0()`,
	}
	got := runPocAt(t, hashProbe, 404, "PHP Notice: undefined index "+md5hex(token))
	if got.Verdict != VerdictHit {
		t.Fatalf("verdict = %q, want hit: a fallback page carrying the digest of a value this run invented is the finding (errors %v, suppressed %v)", got.Verdict, got.Errors, got.Suppressed)
	}
	if len(got.Suppressed) != 0 {
		t.Fatalf("suppressed = %v, want no grading detail beside a rescued match", got.Suppressed)
	}

	shortEcho := &Poc{
		ID:   "short-echo",
		File: "short-echo.yaml",
		Set:  []SetVar{{Key: "marker", Value: "abcdefghij"}},
		Rules: []Rule{{
			Key:        "r0",
			Request:    Request{Method: "GET", Path: "/search?q={{marker}}"},
			Expression: `response.body.bcontains(bytes(marker))`,
		}},
		Expression: `r0()`,
	}
	quiet := runPocAt(t, shortEcho, 404, "no results for abcdefghij")
	if quiet.Verdict != VerdictNoHit || len(quiet.Suppressed) == 0 {
		t.Fatalf("verdict = %q suppressed = %v, want a graded negative for a ten-character echo", quiet.Verdict, quiet.Suppressed)
	}
}

func sha1hex(s string) string { return fmt.Sprintf("%x", sha1.Sum([]byte(s))) }
