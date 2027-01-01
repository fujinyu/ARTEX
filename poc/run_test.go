package poc

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/wire"
)

// stubSend is the executor's view of the network: it answers whatever a test needs and
// records what it was asked for, so the gate and the verdict logic can be tested without
// a listener and without any possibility of reaching a real host.
type stubSend struct {
	calls   int
	reqs    []SendRequest
	results []*SendResult
	errs    []error
}

func (st *stubSend) fn(_ context.Context, req SendRequest, _ wire.DialContext) (*SendResult, error) {
	st.calls++
	st.reqs = append(st.reqs, req)
	i := st.calls - 1
	if i < len(st.errs) && st.errs[i] != nil {
		return nil, st.errs[i]
	}
	if i < len(st.results) && st.results[i] != nil {
		return st.results[i], nil
	}
	return &SendResult{Status: 200, Body: []byte("ok"), ResponseRaw: []byte("HTTP/1.1 200 OK\r\n\r\nok")}, nil
}

// okDial never connects. The stub send ignores it; it only has to be non-nil, because
// Run refuses to start without a dialer at all.
func okDial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test dialer must not be used")
}

func manifestOf(t *testing.T, entries map[string]Class) *Manifest {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"version":1,"templates":{`)
	first := true
	for k, c := range entries {
		if !first {
			b.WriteString(",")
		}
		first = false
		b.WriteString(`"` + k + `":{"class":"` + string(c) + `"}`)
	}
	b.WriteString("}}")
	m, err := ParseManifest([]byte(b.String()))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	return m
}

// probePoc is a minimal template-level contract: one rule, one expression, no side
// effects. It is the shape most of the corpus reduces to.
func probePoc(id, expr string) *Poc {
	return &Poc{
		ID:   id,
		File: id + ".yaml",
		Rules: []Rule{{
			Key:        "r0",
			Request:    Request{Method: "GET", Path: "/"},
			Expression: expr,
		}},
	}
}

var exampleTarget = Target{Scheme: "http", Host: "example.invalid", Port: 8080}

func TestGateSkipsBeforeSending(t *testing.T) {
	cases := []struct {
		name        string
		class       Class
		needsOOB    bool
		allowWrite  bool
		wantVerdict Verdict
		wantReason  string
	}{
		{name: "probe runs", class: ClassProbe, wantVerdict: VerdictNoHit},
		{name: "brute never runs", class: ClassBrute, wantVerdict: VerdictSkipped, wantReason: ReasonBruteUnimplemented},
		// Unlocking the write class must not be read as unlocking everything gated.
		// There is no combination of options that puts a sweep on the wire.
		{name: "brute stays locked with write unlocked", class: ClassBrute, allowWrite: true, wantVerdict: VerdictSkipped, wantReason: ReasonBruteUnimplemented},
		{name: "write locked", class: ClassWrite, wantVerdict: VerdictSkipped, wantReason: ReasonWriteClass},
		{name: "write unlocked", class: ClassWrite, allowWrite: true, wantVerdict: VerdictNoHit},
		// An oob-classed template is skipped for its own reason, not as an unclassified
		// one, and not by the class switch: the OOB check runs first.
		{name: "oob locked", class: ClassOOB, needsOOB: true, wantVerdict: VerdictSkipped, wantReason: ReasonOOBRequired},
		// Six templates are classed write or brute by precedence yet still need a
		// callback. Unlocking their class must not put them on the wire.
		{name: "write needing oob stays locked", class: ClassWrite, needsOOB: true, allowWrite: true, wantVerdict: VerdictSkipped, wantReason: ReasonOOBRequired},
		{name: "brute needing oob stays locked", class: ClassBrute, needsOOB: true, wantVerdict: VerdictSkipped, wantReason: ReasonOOBRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := probePoc("t", "response.status == 999")
			stub := &stubSend{}
			opt := Options{
				Send:       stub.fn,
				Dial:       okDial,
				Manifest:   manifestOf(t, map[string]Class{p.File: c.class}),
				AllowWrite: c.allowWrite,
			}
			if c.needsOOB {
				// The manifest fact is the one the gate reads for a template whose
				// loader flag was not raised, which is how a write-shaped OOB dependency
				// is recorded.
				opt.Manifest = manifestWithOOB(t, p.File, c.class)
			}
			res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
			if res.Verdict != c.wantVerdict {
				t.Fatalf("verdict = %q, want %q (reason %q)", res.Verdict, c.wantVerdict, res.Reason)
			}
			if res.Reason != c.wantReason {
				t.Fatalf("reason = %q, want %q", res.Reason, c.wantReason)
			}
			if stub.calls != 0 && c.wantVerdict == VerdictSkipped {
				t.Fatalf("a skipped template sent %d requests", stub.calls)
			}
			if c.wantVerdict == VerdictNoHit && stub.calls == 0 {
				t.Fatal("an allowed template sent nothing")
			}
		})
	}
}

func manifestWithOOB(t *testing.T, key string, class Class) *Manifest {
	t.Helper()
	m, err := ParseManifest([]byte(`{"version":1,"templates":{"` + key + `":{"class":"` + string(class) + `","needs-oob":true}}}`))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	return m
}

// TestGateFailsClosedWithoutManifest is the reason the gate reads a recorded manifest
// instead of classifying on the fly: an unindexed template has no established class, and
// guessing probe would put unknown traffic on the default surface.
func TestGateFailsClosedWithoutManifest(t *testing.T) {
	p := probePoc("t", "response.status == 999")
	stub := &stubSend{}
	for name, m := range map[string]*Manifest{"nil": nil, "empty": manifestOf(t, map[string]Class{"other.yaml": ClassProbe})} {
		t.Run(name, func(t *testing.T) {
			opt := Options{Send: stub.fn, Dial: okDial, Manifest: m}
			res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
			if res.Verdict != VerdictSkipped || res.Reason != ReasonUnclassified {
				t.Fatalf("got %q/%q, want skipped/%s", res.Verdict, res.Reason, ReasonUnclassified)
			}
		})
	}
	if stub.calls != 0 {
		t.Fatalf("unclassified templates sent %d requests", stub.calls)
	}
}

// TestGateOOBQuadrants is the whole admission rule for a blind check: a template needs
// both a collector that can answer and a route whose exchange that collector can see.
// Either half missing leaves the same unreadable outcome, so both skip. The third case is
// the one a caller cannot fix by configuration: an HTTP-only collector has no hostname to
// hand a template that names the DNS channel, so admitting it would send a payload with a
// literal placeholder in it and report a negative for a check nobody performed.
func TestGateOOBQuadrants(t *testing.T) {
	cases := []struct {
		name       string
		path       string
		expr       string
		collector  bool
		recorded   bool
		wantRun    bool
		wantReason string
	}{
		{name: "no collector", path: "/?u={{oob.HTTP}}", expr: "oobCheck(oob.ProtocolHTTP, 3)", wantReason: ReasonOOBRequired},
		{name: "collector without a recorded route", path: "/?u={{oob.HTTP}}", expr: "oobCheck(oob.ProtocolHTTP, 3)", collector: true, wantReason: ReasonOOBRequired},
		{name: "route without a collector", path: "/?u={{oob.HTTP}}", expr: "oobCheck(oob.ProtocolHTTP, 3)", recorded: true, wantReason: ReasonOOBRequired},
		{name: "http channel fully wired", path: "/?u={{oob.HTTP}}", expr: "oobCheck(oob.ProtocolHTTP, 3)", collector: true, recorded: true, wantRun: true},
		// The DNS half reports a different code from the unwired ones: a reader who did
		// pass -oob has to be able to see that nothing is wrong with the command line.
		{name: "dns channel stays skipped when wired", path: "/?u={{oob.DNS}}", expr: "oobCheck(oob.ProtocolDNS, 5)", collector: true, recorded: true, wantReason: ReasonOOBDNSUnsupported},
		// A template that names both channels is refused with the DNS ones: the HTTP half
		// could close, but a verdict that can only ever be pending is not worth a request.
		{name: "both channels", path: "/?u={{oob.HTTP}}", expr: "oobCheck(oob.ProtocolHTTP, 3) || oobCheck(oob.ProtocolDNS, 5)", collector: true, recorded: true, wantReason: ReasonOOBDNSUnsupported},
		// Unwired wins the earlier branch: the DNS code would claim a collector exists.
		{name: "dns channel with no collector", path: "/?u={{oob.DNS}}", expr: "oobCheck(oob.ProtocolDNS, 5)", wantReason: ReasonOOBRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Poc{
				ID: "blind", File: "blind.yaml", RequiresOOB: true,
				Rules:      []Rule{{Key: "r0", Request: Request{Method: "GET", Path: c.path}, Expression: c.expr}},
				Expression: "r0()",
			}
			stub := &stubSend{}
			opt := Options{
				Send:     stub.fn,
				Dial:     okDial,
				Manifest: manifestOf(t, map[string]Class{p.File: ClassOOB}),
			}
			if c.collector {
				opt.OOBURL = "http://oob.invalid/c/0123456789abcdef"
			}
			if c.recorded {
				opt.DialRecorded = okDial
			}
			res := RunOne(context.Background(), p, exampleTarget, opt)
			if c.wantRun {
				if res.Verdict == VerdictSkipped {
					t.Fatalf("a fully wired blind template was skipped: %q", res.Reason)
				}
				if stub.calls == 0 {
					t.Fatal("an admitted blind template sent nothing")
				}
				return
			}
			if res.Verdict != VerdictSkipped || res.Reason != c.wantReason {
				t.Fatalf("got %q/%q, want skipped/%s", res.Verdict, res.Reason, c.wantReason)
			}
			if stub.calls != 0 {
				t.Fatalf("a skipped blind template sent %d requests", stub.calls)
			}
		})
	}
}

// TestDialForRoutesByShape pins which exchanges the recording promise covers. The leg
// exists because an HTTP-shaped exchange is what a recorder turns into an exchange a
// callback can be attributed to; sending a step script or a byte-for-byte raw request
// that way would claim a record the recorder cannot make.
func TestDialForRoutesByShape(t *testing.T) {
	target := dialTag("target")
	recorded := dialTag("recorded")
	cases := []struct {
		types  string
		want   wire.DialContext
		reqRaw bool
	}{
		{types: "http", want: recorded},
		{types: "https", want: recorded},
		{types: "raw", want: target},
		{types: "tcp", want: target},
		{types: "ssl", want: target},
		{types: "udp", want: target},
		{types: "http", want: target, reqRaw: true},
	}
	for _, c := range cases {
		name := c.types
		if c.reqRaw {
			name += " with raw bytes"
		}
		t.Run(name, func(t *testing.T) {
			opt := Options{Dial: target, DialRecorded: recorded}
			req := &SendRequest{Type: c.types}
			if c.reqRaw {
				req.RawWire = []byte("GET / HTTP/1.1\r\n\r\n")
			}
			got := opt.dialFor(req)
			_, err := got(context.Background(), "tcp", "example.invalid:80")
			wantErr := errOf(c.want)
			if err == nil || err.Error() != wantErr {
				t.Fatalf("route = %v, want the dialer tagged %q", err, wantErr)
			}
		})
	}
	// With no recorded route configured, everything goes out the way it always did.
	targetOnly := Options{Dial: target}
	if got := errOf(targetOnly.dialFor(&SendRequest{Type: "http"})); got != "target" {
		t.Fatalf("unset DialRecorded routed to %q, want the only dialer there is", got)
	}
}

func dialTag(tag string) wire.DialContext {
	return func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New(tag)
	}
}

func errOf(d wire.DialContext) string {
	_, err := d(context.Background(), "tcp", "x:1")
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestBlindCheckPendsInsteadOfNoHit is the reason oobCheck consults rather than answers.
// The callback may still be in flight while the expression runs, and the executor cannot
// wait for it across tool calls. A false from a question is not a negative about the
// target, so the template must report pending, and the request must actually carry the
// token the collector will look for.
func TestBlindCheckPendsInsteadOfNoHit(t *testing.T) {
	const callback = "http://oob.invalid/c/0123456789abcdef"
	blind := func(expr string) *Poc {
		return &Poc{
			ID: "blind", File: "blind.yaml", RequiresOOB: true,
			Rules: []Rule{{
				Key:        "r0",
				Request:    Request{Method: "GET", Path: "/?u={{oob.HTTP}}"},
				Expression: expr,
			}},
			Expression: "r0()",
		}
	}
	opt := Options{
		Dial: okDial, DialRecorded: okDial, OOBURL: callback,
		Manifest: manifestOf(t, map[string]Class{"blind.yaml": ClassOOB}),
	}
	stub := &stubSend{}
	opt.Send = stub.fn
	res := RunOne(context.Background(), blind("oobCheck(oob.ProtocolHTTP, 3)"), exampleTarget, opt)
	if res.Verdict != VerdictInconclusive || res.Reason != ReasonOOBPending {
		t.Fatalf("got %q/%q, want inconclusive/%s", res.Verdict, res.Reason, ReasonOOBPending)
	}
	if stub.calls != 1 {
		t.Fatalf("exchanges = %d, want the request to go out once", stub.calls)
	}
	if !strings.Contains(stub.reqs[0].URL, callback) {
		t.Fatalf("request URL = %q, want it to carry the callback so the collector can attribute it", stub.reqs[0].URL)
	}

	// A template answered without the callback keeps its answer. The pending rule applies
	// to "nothing said anything", not to "something said yes and the callback is late".
	hitStub := &stubSend{}
	hitOpt := opt
	hitOpt.Send = hitStub.fn
	if got := RunOne(context.Background(), blind("response.status == 200 || oobCheck(oob.ProtocolHTTP, 3)"), exampleTarget, hitOpt); got.Verdict != VerdictHit {
		t.Fatalf("verdict = %q (reason %q), want a body signature that held still hits", got.Verdict, got.Reason)
	}
	// Without the check, the same template still reports the negative it earned.
	plain := &stubSend{}
	plainOpt := opt
	plainOpt.Send = plain.fn
	if got := RunOne(context.Background(), blind("response.status == 999"), exampleTarget, plainOpt); got.Verdict != VerdictNoHit {
		t.Fatalf("verdict = %q, want a template that never asked to stay a negative", got.Verdict)
	}
}

// TestScopeRefusalIsInconclusive is the hard line of this layer: a refusal by the egress
// policy is not an answer about the target. Reporting it as no-hit turns a blocked scan
// into a clean one, which is the most damaging possible output.
func TestScopeRefusalIsInconclusive(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"scope denial", &ScopeError{Reason: "not in scope"}},
		{"request timeout", context.DeadlineExceeded},
		{"wrapped timeout", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stub := &stubSend{errs: []error{c.err}}
			p := probePoc("t", "response.status == 200")
			opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
			res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
			if res.Verdict != VerdictInconclusive {
				t.Fatalf("verdict = %q, want inconclusive", res.Verdict)
			}
			if len(res.Errors) == 0 {
				t.Fatal("an undecided rule reported no reason")
			}
		})
	}
}

// TestTargetRefusalIsNoHit draws the other half of that line: a connection the target
// itself refused reached the target, so the answer is about the target.
func TestTargetRefusalIsNoHit(t *testing.T) {
	stub := &stubSend{errs: []error{&net.OpError{Op: "dial", Err: errors.New("connection refused")}}}
	p := probePoc("t", "response.status == 200")
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
	if res.Verdict != VerdictNoHit {
		t.Fatalf("verdict = %q, want no-hit", res.Verdict)
	}
}

func TestUnsupportedTransportIsInconclusive(t *testing.T) {
	// A caller-supplied send function is what decides which transports exist, so the
	// executor must trust its answer rather than second-guess it: an unsupported
	// transport means nothing was asked of the target.
	p := probePoc("u", "response.status == 200")
	stub := &stubSend{errs: []error{ErrUnsupportedTransport}}
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q, want inconclusive", res.Verdict)
	}
	if res.Requests != 0 {
		t.Fatalf("requests = %d, want 0: nothing left the process", res.Requests)
	}
}

func TestUsesUDPBlocksBeforeSend(t *testing.T) {
	p := &Poc{ID: "u", File: "u.yaml", Rules: []Rule{{Key: "r0", Request: Request{Type: "udp"}}}}
	stub := &stubSend{}
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	res := RunOne(context.Background(), p, Target{Scheme: "http", Host: "example.invalid", Port: 80}, opt)
	if res.Verdict != VerdictSkipped || res.Reason != ReasonNoUDPEgress {
		t.Fatalf("got %q/%q, want skipped/%s", res.Verdict, res.Reason, ReasonNoUDPEgress)
	}
	if stub.calls != 0 {
		t.Fatalf("a udp template sent %d requests", stub.calls)
	}
}

func TestVerdictFromTemplateExpression(t *testing.T) {
	target := Target{Scheme: "http", Host: "example.invalid", Port: 8080}
	body := []byte("Apache Tomcat/9.0.16")
	res := &SendResult{Status: 200, Body: body, ResponseRaw: []byte("HTTP/1.1 200 OK\r\n\r\n"), FinalURL: target.BaseURL() + "/"}
	res.ResponseRaw = append(res.ResponseRaw, body...)

	p := &Poc{
		ID:         "tomcat",
		File:       "tomcat.yaml",
		Rules:      []Rule{{Key: "r0", Request: Request{Method: "GET", Path: "/"}, Expression: `response.body.bcontains(b"Apache Tomcat/9.0.16")`}},
		Expression: `r0() && response.status == 200`,
	}
	opt := Options{Send: (&stubSend{results: []*SendResult{res}}).fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	got := RunOne(context.Background(), p, target, opt)
	if got.Verdict != VerdictHit {
		t.Fatalf("verdict = %q, want hit (errors %v)", got.Verdict, got.Errors)
	}
	if got.Rule != "r0" {
		t.Fatalf("rule = %q, want r0", got.Rule)
	}
	if len(got.Evid) != 1 {
		t.Fatalf("evidence count = %d, want 1", len(got.Evid))
	}

	// The same template against a target answering differently must not hit, and the
	// evidence is dropped: only a hit keeps bytes on disk.
	other := *res
	other.Body = []byte("nginx")
	other.ResponseRaw = []byte("HTTP/1.1 200 OK\r\n\r\nnginx")
	stub := &stubSend{results: []*SendResult{&other}}
	got = RunOne(context.Background(), p, target, Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})})
	if got.Verdict != VerdictNoHit {
		t.Fatalf("verdict = %q, want no-hit", got.Verdict)
	}
	if len(got.Evid) != 0 {
		t.Fatal("a no-hit result kept evidence")
	}
}

// TestExpressionlessRuleNeedsStopIfMatch pins the fingerprinting shape: a rule with no
// expression counts only when the template also asked to stop on it, so an unwritten
// expression cannot report a hit for every live service.
func TestExpressionlessRuleNeedsStopIfMatch(t *testing.T) {
	target := Target{Scheme: "http", Host: "example.invalid", Port: 80}
	build := func(stop bool) *Poc {
		return &Poc{ID: "n", File: "n.yaml", Rules: []Rule{{Key: "r0", Request: Request{Method: "GET", Path: "/"}, StopIfMatch: stop}}}
	}
	for _, c := range []struct {
		stop bool
		want Verdict
	}{{false, VerdictNoHit}, {true, VerdictHit}} {
		opt := Options{Send: (&stubSend{}).fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{"n.yaml": ClassProbe})}
		if got := RunOne(context.Background(), build(c.stop), target, opt); got.Verdict != c.want {
			t.Fatalf("stop-if-match %v: verdict = %q, want %q", c.stop, got.Verdict, c.want)
		}
	}
}

// TestWriteClassDoesNotFollowRedirects covers the no-retry rule for side-effecting
// templates at the layer that decides it: a 30x answer must not send the same body again.
func TestWriteClassDoesNotFollowRedirects(t *testing.T) {
	for _, c := range []struct {
		class Class
		want  bool
	}{{ClassProbe, true}, {ClassWrite, false}} {
		t.Run(string(c.class), func(t *testing.T) {
			p := &Poc{
				ID: "x", File: "x.yaml",
				Rules: []Rule{{Key: "r0", Request: Request{Method: "POST", Path: "/up", Body: "a", FollowRedirects: true}, Expression: "response.status == 302"}},
			}
			stub := &stubSend{results: []*SendResult{{Status: 302, Headers: []Header{{Key: "Location", Value: "/done"}}, FinalURL: "http://example.invalid/up"}}}
			opt := Options{Send: stub.fn, Dial: okDial, AllowWrite: true, Manifest: manifestOf(t, map[string]Class{p.File: c.class})}
			RunOne(context.Background(), p, exampleTarget, opt)
			if len(stub.reqs) != 1 {
				t.Fatalf("exchanges = %d, want the request sent once", len(stub.reqs))
			}
			if stub.reqs[0].FollowRedirects != c.want {
				t.Fatalf("follow-redirects = %v, want %v for class %s", stub.reqs[0].FollowRedirects, c.want, c.class)
			}
		})
	}
}

func TestSetAndPayloadVariablesReachTheRequest(t *testing.T) {
	p := &Poc{
		ID: "v", File: "v.yaml",
		Set:      []SetVar{{Key: "token", Value: "abc123"}},
		Payloads: []SetVar{{Key: "path", Value: "/admin"}, {Key: "users", Value: []any{"a", "b"}}},
		Rules: []Rule{{Key: "r0", Request: Request{
			Method:  "GET",
			Path:    "{{path}}?t={{token}}&u={{users}}",
			Headers: []Header{{Key: "Cookie", Value: "sid={{token}}"}},
		}, Expression: "response.status == 200"}},
	}
	stub := &stubSend{}
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	RunOne(context.Background(), p, exampleTarget, opt)
	if len(stub.reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(stub.reqs))
	}
	got := stub.reqs[0]
	// A scalar payload renders. A list one stays as written: this build does not iterate
	// payloads, and "[a b]" inside a query would look like a rendered request.
	if want := "http://example.invalid:8080/admin?t=abc123&u={{users}}"; got.URL != want {
		t.Fatalf("url = %q, want %q", got.URL, want)
	}
	if len(got.Headers) != 1 || got.Headers[0].Value != "sid=abc123" {
		t.Fatalf("headers = %+v, want the token interpolated", got.Headers)
	}
	if got.Method != "GET" {
		t.Fatalf("method = %q, want GET", got.Method)
	}
}

// TestRenderLeavesUnknownPlaceholder is a deliberate divergence from the engine the
// corpus was written against, so it needs a test of its own: blanking {{broken}} would
// send a request that can match on an empty string.
func TestRenderLeavesUnknownPlaceholder(t *testing.T) {
	s := newState(Target{Scheme: "http", Host: "example.invalid", Port: 80})
	if got := s.render("/a/{{nope}}/b"); got != "/a/{{nope}}/b" {
		t.Fatalf("render = %q, want the placeholder left verbatim", got)
	}
	if got := s.render("/a/{{randstr}}"); !strings.HasPrefix(got, "/a/") || strings.Contains(got, "randstr") {
		t.Fatalf("render = %q, want the generated token", got)
	}
}

func TestRunHonoursTargetAndTemplateLimits(t *testing.T) {
	opt := Options{Send: (&stubSend{}).fn, Dial: okDial}
	targets := make([]Target, MaxTargets+1)
	for i := range targets {
		targets[i] = Target{Scheme: "http", Host: "example.invalid", Port: 80}
	}
	if _, err := Run(context.Background(), nil, targets, opt); err == nil || !strings.Contains(err.Error(), "targets") {
		t.Fatalf("Run with too many targets: %v", err)
	}
	pocs := make([]*Poc, MaxTemplates+1)
	for i := range pocs {
		pocs[i] = &Poc{ID: "t", File: "t.yaml"}
	}
	if _, err := Run(context.Background(), pocs, nil, opt); err == nil || !strings.Contains(err.Error(), "templates") {
		t.Fatalf("Run with too many templates: %v", err)
	}
	if _, err := Run(context.Background(), nil, nil, Options{Dial: okDial}); err == nil {
		t.Fatal("Run without a send function started")
	}
	if _, err := Run(context.Background(), nil, nil, Options{Send: (&stubSend{}).fn}); err == nil {
		t.Fatal("Run without a dialer started: there is no default route to fall back to")
	}
}

func TestExpiredBudgetReportsInsteadOfVanishing(t *testing.T) {
	p := probePoc("t", "response.status == 200")
	stub := &stubSend{}
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, err := Run(ctx, []*Poc{p}, []Target{exampleTarget}, opt)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the run to report it was cut short", err)
	}
	// The template must appear even though nothing ran: an absent row would read as
	// "not vulnerable" to whoever counts the file.
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].Verdict != VerdictInconclusive || results[0].Reason != ReasonBudget {
		t.Fatalf("got %q/%q, want inconclusive/%s", results[0].Verdict, results[0].Reason, ReasonBudget)
	}
	if !results[0].Truncated {
		t.Fatal("a run cut short did not mark its result truncated")
	}
	if stub.calls != 0 {
		t.Fatalf("an expired run sent %d requests", stub.calls)
	}
}

func TestRunFansOutOverTargetsAndTemplates(t *testing.T) {
	a := probePoc("a", "response.status == 999")
	b := probePoc("b", "response.status == 999")
	b.Rules[0].Request.Type = "udp"
	stub := &stubSend{}
	opt := Options{Send: stub.fn, Dial: okDial, Manifest: manifestOf(t, map[string]Class{a.File: ClassProbe, b.File: ClassProbe})}
	two := []Target{exampleTarget, {Scheme: "https", Host: "example.org", Port: 443}}
	results, err := Run(context.Background(), []*Poc{a, b}, two, opt)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("results = %d, want one per template per target", len(results))
	}
	ran := 0
	for _, r := range results {
		switch {
		case r.Poc.ID == "b":
			if r.Verdict != VerdictSkipped || r.Reason != ReasonNoUDPEgress {
				t.Fatalf("udp template reported %q/%q", r.Verdict, r.Reason)
			}
		case r.Verdict != VerdictNoHit:
			t.Fatalf("probe template reported %q/%q, want no-hit", r.Verdict, r.Reason)
		default:
			ran++
		}
	}
	if ran != 2 {
		t.Fatalf("probe executions = %d, want one per target", ran)
	}
	if stub.calls != 2 {
		t.Fatalf("exchanges = %d, want 2", stub.calls)
	}
	// Sorting is by target first, so the same template's rows for one target stay together.
	SortResults(results)
	if results[0].Target.Host != "example.invalid" || results[3].Target.Host != "example.org" {
		t.Fatalf("sorted order = %v, want targets grouped", []string{results[0].Target.Host, results[3].Target.Host})
	}
}

// TestVerdictStringsDistinct guards the reporting contract the three-state design exists
// for: the strings a reader sees must not collide.
func TestVerdictStringsDistinct(t *testing.T) {
	seen := map[Verdict]bool{}
	for _, v := range []Verdict{VerdictHit, VerdictNoHit, VerdictInconclusive, VerdictSkipped} {
		if seen[v] {
			t.Fatalf("duplicate verdict string %q", v)
		}
		seen[v] = true
	}
	if len(seen) != 4 {
		t.Fatalf("verdict count = %d, want 4", len(seen))
	}
	for _, code := range []string{ReasonBruteUnimplemented, ReasonWriteClass, ReasonOOBRequired, ReasonOOBPending, ReasonOOBDNSUnsupported, ReasonNoUDPEgress, ReasonBudget, ReasonUnclassified} {
		if code == "" {
			t.Fatal("empty reason code")
		}
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in    string
		want  Target
		badOk bool
	}{
		{in: "example.invalid", want: Target{Scheme: "http", Host: "example.invalid", Port: 80}},
		{in: "https://example.invalid", want: Target{Scheme: "https", Host: "example.invalid", Port: 443}},
		{in: "http://example.invalid:8080/", want: Target{Scheme: "http", Host: "example.invalid", Port: 8080}},
		{in: "  https://example.invalid:8443  ", want: Target{Scheme: "https", Host: "example.invalid", Port: 8443}},
		{in: "", badOk: true},
		{in: "http://example.invalid:99999", badOk: true},
		{in: "http://example.invalid:0", badOk: true},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.in)
		if c.badOk {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %+v, want an error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseTarget(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
	if got := (Target{Scheme: "http", Host: "::1", Port: 8080}).HostPort(); got != "[::1]:8080" {
		t.Fatalf("HostPort of an IPv6 literal = %q, want the bracketed form", got)
	}
	if got := (Target{}).BaseURL(); !strings.HasPrefix(got, "http://") {
		t.Fatalf("BaseURL of an empty target = %q, want a usable scheme", got)
	}
}

func TestBuildSendRequestShapes(t *testing.T) {
	target := Target{Scheme: "http", Host: "example.invalid", Port: 8080}
	s := newState(target)
	cases := []struct {
		name string
		in   Request
		want func(*testing.T, *SendRequest)
	}{
		{"bare path appends", Request{Method: "GET", Path: "login"}, func(t *testing.T, r *SendRequest) {
			if r.URL != "http://example.invalid:8080/login" {
				t.Fatalf("url = %q", r.URL)
			}
			if r.Type != "http" {
				t.Fatalf("type = %q, want http", r.Type)
			}
		}},
		{"caret replaces base path", Request{Method: "GET", Path: "^/admin"}, func(t *testing.T, r *SendRequest) {
			if r.URL != "http://example.invalid:8080/admin" {
				t.Fatalf("url = %q", r.URL)
			}
		}},
		{"type https forces scheme", Request{Type: "https", Method: "GET", Path: "/"}, func(t *testing.T, r *SendRequest) {
			if !strings.HasPrefix(r.URL, "https://") {
				t.Fatalf("url = %q, want an https target", r.URL)
			}
		}},
		// Zero corpus templates write this, and it is the one shape that could silently
		// aim at a host the operator never named, so it is pinned.
		{"absolute path passes through", Request{Method: "GET", Path: "http://other.invalid/x"}, func(t *testing.T, r *SendRequest) {
			if r.URL != "http://other.invalid/x" {
				t.Fatalf("url = %q", r.URL)
			}
		}},
		{"raw keeps its own request line", Request{Raw: "GET /x HTTP/1.1\r\nHost: vhost.invalid\r\n\r\n"}, func(t *testing.T, r *SendRequest) {
			if r.Type != "raw" || string(r.RawWire) == "" {
				t.Fatalf("shape = %+v", r)
			}
			if r.Method != "GET" || !strings.HasSuffix(r.URL, "/x") {
				t.Fatalf("derived url/method = %q %q", r.URL, r.Method)
			}
		}},
		{"tcp uses the peer address", Request{Type: "tcp", Host: "example.invalid", Port: 6379, Data: "PING\r\n", ReadSize: 64}, func(t *testing.T, r *SendRequest) {
			if r.Peer != "example.invalid:6379" {
				t.Fatalf("peer = %q", r.Peer)
			}
			if string(r.Data) != "PING\r\n" {
				t.Fatalf("data = %q", r.Data)
			}
		}},
		{"tcp without a port takes the target's", Request{Type: "tcp", Data: "x"}, func(t *testing.T, r *SendRequest) {
			if r.Peer != "example.invalid:8080" {
				t.Fatalf("peer = %q, want the target port", r.Peer)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := s.buildSendRequest(c.in, target)
			if err != nil {
				t.Fatalf("buildSendRequest: %v", err)
			}
			c.want(t, got)
		})
	}
}

func TestBuildStepsCarriesReadSpec(t *testing.T) {
	s := newState(Target{Scheme: "http", Host: "example.invalid", Port: 80})
	r := Request{Type: "tcp", Steps: []Step{
		{Write: &WriteStep{Data: "7f8b08", DataType: "hex"}},
		{Read: &ReadStep{ReadSize: 128, ReadUntil: "\r\n", ReadType: "string", SaveAs: "banner"}},
		{Read: &ReadStep{SaveAs: "rest"}},
	}}
	got := s.buildSteps(r)
	if len(got) != 3 {
		t.Fatalf("steps = %d, want 3", len(got))
	}
	if string(got[0].Write) != "\x7f\x8b\x08" {
		t.Fatalf("hex step = %q, want the decoded bytes", got[0].Write)
	}
	if got[1].Read == nil || got[1].Read.Size != 128 || got[1].Read.Until != "\r\n" {
		t.Fatalf("read spec = %+v", got[1].Read)
	}
	if !got[1].ReadAsString || got[1].SaveAs != "banner" {
		t.Fatalf("read step = %+v, want the string save-as honoured", got[1])
	}
	if got[2].Read.Timeout != PerRequestTimeout {
		t.Fatalf("default read timeout = %v, want the per-request budget", got[2].Read.Timeout)
	}
}

func TestFinishDropsEvidenceForNonHits(t *testing.T) {
	s := newState(Target{Scheme: "http", Host: "example.invalid", Port: 80})
	s.extracted = []Extracted{{Name: "v", Value: "1"}}
	s.errs = []string{"boom"}
	s.addErr("second")
	res := Result{Evid: []Evidence{{Rule: "r0"}}}
	got := finish(res, s, false)
	if len(got.Evid) != 0 {
		t.Fatal("a non-hit kept evidence")
	}
	if len(got.Errors) != 2 {
		t.Fatalf("errors = %v, want both kept", got.Errors)
	}
	// maxErrors bounds the wall of text a broken template could otherwise write per
	// target, and the bound must not be reached by accident at the low end.
	for i := 0; i < maxErrors+5; i++ {
		s.addErr("noise %d", i)
	}
	if len(s.errs) != maxErrors {
		t.Fatalf("errors = %d, want the cap %d", len(s.errs), maxErrors)
	}
}

func TestDeadlineOfMatchesContext(t *testing.T) {
	if !deadlineOf(context.Background()).IsZero() {
		t.Fatal("a context without a deadline reported one")
	}
	want := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), want)
	defer cancel()
	got := deadlineOf(ctx)
	if got.IsZero() || got.Before(want.Add(-time.Second)) || got.After(want.Add(time.Second)) {
		t.Fatalf("deadlineOf = %v, want %v", got, want)
	}
}
