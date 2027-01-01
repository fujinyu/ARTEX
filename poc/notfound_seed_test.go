package poc

import (
	"crypto/md5"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The seed cases pin the spellings this corpus actually writes, not invented ones. The
// grade each one receives decides whether a real template reports a hit or stays silent,
// so a regex edit that changes one of these is a behaviour change in the shipped corpus,
// not a refactor.
//
// classifyRuleHit is only ever called on a rule that already came out true, and the
// counterfactual it runs is meaningless otherwise: an expression that is false at both
// statuses looks like one that discriminates. So every case carries the body that makes it
// true, and that precondition is asserted before the grade is checked.
func TestClassifyRuleHitSeeds(t *testing.T) {
	echoToken := md5hex("seedrand")
	cases := []struct {
		src  string
		sent string
		body string
		want hitKind
		why  string
	}{
		{
			src:  `response.body.bcontains(b"Apache Tomcat/9.0.16")`,
			sent: "GET /server-status HTTP/1.1\r\n\r\n",
			body: "Welcome to Apache Tomcat/9.0.16",
			want: hitNone,
			why:  "a vendor banner on a 404 page is the reverse proxy identifying itself, not the service behind it",
		},
		{
			src:  `response.body.bcontains(bytes(md5(string(randstr))))`,
			sent: "POST /upload.cgi HTTP/1.1\r\n\r\n<?php echo md5(seedrand); ?>",
			body: "reflects " + echoToken + " back",
			want: hitTrusted,
			why:  "the digest is of a value this run chose, so the fallback page cannot have carried it: only an echoed or evaluated request produces it",
		},
		{
			// The same rule with nothing traceable on the request side. The rescue reads the
			// wire, so a fixture that sends no value keeps the conservative answer.
			src:  `response.body.bcontains(bytes(md5(string(randstr))))`,
			body: "reflects " + echoToken + " back",
			want: hitNone,
			why:  "an echo the request side cannot be traced to is still graded away; the trace only lifts a match, it never guesses one",
		},
		{
			src:  `response.body.bcontains(bytes(randstr))`,
			sent: "GET /?callback=seedrand HTTP/1.1\r\n\r\n",
			body: "callback=seedrand is not a valid handler",
			want: hitTrusted,
			why:  "eight executor-chosen characters cannot occur on a page by accident, so a raw echo of one is reflection rather than a banner",
		},
		{
			src:  `response.status == 404 && response.body.bcontains(b"ThinkPHP")`,
			sent: "GET /index.php?s=/config HTTP/1.1\r\n\r\n",
			body: "ThinkPHP V6.0 Debug",
			want: hitTrusted,
			why:  "a debug page reachable only through 404 is a real finding and must survive",
		},
		{
			src:  `response.status != 403 && response.body.bcontains(b"api_token")`,
			body: "api_token issued",
			want: hitNone,
			why:  "excluding 403 says nothing about 404: the same test holds at 200, so it was never about the status",
		},
		{
			src:  `response.status >= 200 && response.body.bcontains(b"db config")`,
			body: "db config leaked",
			want: hitNone,
			why:  "an acceptance floor is not a status constraint; it holds at 200 too",
		},
		{
			src:  `response.body.bcontains(b"status == 404")`,
			body: "the page says status == 404 somewhere",
			want: hitNone,
			why:  "the literal text of a status test inside a body signature must not be read as one",
		},
		{
			src:  `response.raw.bcontains(b"Set-Cookie: JSESSIONID")`,
			body: "Set-Cookie: JSESSIONID=abc",
			want: hitNone,
			why:  "a raw-response signature with no status constraint; an error page can still carry the application session cookie",
		},
		{
			src:  `true`,
			body: "anything",
			want: hitNeutral,
			why:  "the request-completion gate that leads a multi-step chain",
		},
	}
	for _, c := range cases {
		t.Run(c.why, func(t *testing.T) {
			s := gradingState(404, c.body)
			s.vars["randstr"] = "seedrand"
			if c.sent != "" {
				// The bytes the template chose to send. gradingState leaves the request wire
				// empty, which is the inert case several rows above depend on.
				s.request["raw"] = []byte(c.sent)
			}
			if !s.evalBool(c.src, "seed precondition") {
				t.Fatalf("seed is not self-checking: %q is false against its own body (errors %v)", c.src, s.errs)
			}
			if got := s.classifyRuleHit(Rule{Key: "r0", Expression: c.src}); got != c.want {
				t.Fatalf("classifyRuleHit(%q) = %d, want %d", c.src, got, c.want)
			}
		})
	}
}

// The dominant corpus shape is immune by construction rather than by grading, and that is
// worth pinning: if this ever stops being true, the layer is being asked to do work it was
// not designed for.
func TestStatusPinnedRulesNeverReachGrading(t *testing.T) {
	for _, src := range []string{
		`response.status == 200 && response.body.bcontains(b"Apache Tomcat/9.0.16")`,
		`response.status == 500 && response.body.bcontains(b"stack trace")`,
	} {
		s := gradingState(404, "Apache Tomcat/9.0.16 stack trace")
		if s.evalBool(src, "rule r0") {
			t.Errorf("%q held at 404; a rule naming another status cannot reach grading", src)
		}
	}
}

func md5hex(s string) string { return fmt.Sprintf("%x", md5.Sum([]byte(s))) }

// reRuntimeToken finds an expression value that only exists at run time.
var reRuntimeToken = regexp.MustCompile(`md5\(|sha1\(|\brand(str|om)?\b|randbody|substr\(`)

// reDigestArg finds the variable an expression hashes or stringifies, which is the handle
// the run-time trace needs: a name the template declared in set:, or one of the randoms the
// executor seeds itself.
var reDigestArg = regexp.MustCompile(`(?:md5|sha1|base64|str|bytes)\(\s*(?:string\(\s*)?([A-Za-z_]\w*)\s*\)?\s*\)`)

// tracesToASetVariable reports whether an expression asks for a value the run chose, by
// name. It reads only the expression text, so it is the conservative half of the corpus
// estimate: an expression that inlines its payload is not counted even when the request
// carries a value the trace could follow.
func tracesToASetVariable(src string, declared map[string]bool) bool {
	for _, m := range reDigestArg.FindAllStringSubmatch(src, -1) {
		if declared[m[1]] || executorRandoms[m[1]] {
			return true
		}
	}
	return false
}

// reReqExpression finds text the target was asked to interpret, in its literal and
// URL-encoded spellings. Anything here means the response can only answer the way the
// template wants if the target evaluated something the template chose.
var reReqExpression = regexp.MustCompile(`%\\?\{|\\?\$\{|#\{|\{\{|%24%7[Bb]|%257[Bb]|%25\{|md5\(|base64|eval\(|ognl|freemarker|getRuntime`)

// reStatusConstraint finds a status read outside string literals. It runs the expression
// through the same stripper the grading layer uses, so a body signature that merely
// mentions a status code cannot deflate the metric below.
var reStatusConstraint = regexp.MustCompile(`\b(?:status|status_code)\b`)

// reExprLiteral pulls the string literals out of an expression, which is where a
// bcontains needle lives. Escaped quotes are kept with the literal they belong to.
var reExprLiteral = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"`)

// needles lists every literal an expression compares against.
func needles(src string) []string {
	var out []string
	for _, m := range reExprLiteral.FindAllStringSubmatch(src, -1) {
		if s := m[1]; s != "" {
			out = append(out, s)
		} else if s := m[2]; s != "" {
			out = append(out, s)
		}
	}
	return out
}

// TestCorpusSoft404Exposure measures what this layer is actually defending, over the
// vendored corpus. It reports rather than gates, because the corpus is upstream content
// that moves on refresh and a count here is not a contract.
//
// The split that matters is whether the matched string is one the template caused to
// appear. A vendor banner on a 404 page is noise the proxy produced; an echoed marker is
// the vulnerability, reported on a page whose status happens to be 404. Both are
// status-blind and both are graded away, so the second number is the price of the first.
//
// That number is an estimate and the estimate is soft in both directions, which is the
// finding here. Literal containment fails because a marker comes back spelled differently
// than it was sent, and a URL-encoded payload hides the marker outright; a request-shape
// test then over-counts, because a POST that only fetches a page sends a body too. The
// corpus carries no field saying "this rule tests whether the target evaluates our input".
//
// So this is a floor for what the run-time trace can rescue, not the rescue itself. The
// executor decides per exchange, from the bytes that actually went out and the values it
// actually holds, which no corpus-side scan can see. The third count is the subset whose
// expression names a variable the template set, the shape the trace is built for; what is
// left graded away is the subset whose proof is a marker baked into an encoded payload.
func TestCorpusSoft404Exposure(t *testing.T) {
	dir := "../pocs"
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus %s is missing; it is vendored, so this measurement may not be skipped: %v", dir, err)
	}
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("failed to load the PoC corpus: %v", err)
	}

	var signature, statusAware, blind, echo, static, traceable int
	var echoSamples, staticSamples []string
	for _, p := range col.Pocs {
		declared := map[string]bool{}
		for _, sv := range p.Set {
			declared[sv.Key] = true
		}
		for _, r := range p.Rules {
			// The rule request is what the template chose to send, so a needle that
			// appears in it came back from the target rather than being looked for.
			sent := fmt.Sprintf("%+v", r.Request)
			// Literal containment is the weak half of that test. A marker the target
			// was told to emit comes back spelled differently than it was sent
			// (addHeader('X-Hacker','Bounty Plz Test' -> "X-Hacker: Bounty Plz Test")),
			// and an encoded payload hides the marker entirely. What is reliably
			// structural is whether the template put something to be interpreted into
			// the request, so a banner read off an untouched page stays on one side.
			outbound := strings.Join([]string{r.Request.Path, r.Request.Body, r.Request.Raw, r.Request.Data}, "\n")
			for _, h := range r.Request.Headers {
				outbound += "\n" + h.Key + ":" + h.Value
			}
			payload := !strings.EqualFold(r.Request.Method, "GET") || len(r.Request.Steps) > 0 ||
				reReqExpression.MatchString(outbound)
			for _, src := range ruleSources(r) {
				src = strings.TrimSpace(src)
				if src == "" || strings.Contains(src, "{{") {
					continue
				}
				if !strings.Contains(strings.ToLower(src), "bcontains") {
					continue
				}
				signature++
				if reStatusConstraint.MatchString(stripExprLiterals(src)) {
					statusAware++
					continue
				}
				blind++
				looksEcho := payload || reRuntimeToken.MatchString(src)
				for _, n := range needles(src) {
					if len(n) > 3 && strings.Contains(sent, n) {
						looksEcho = true
						break
					}
				}
				switch {
				case looksEcho:
					echo++
					label := "graded-away echo"
					if tracesToASetVariable(src, declared) {
						traceable++
						label = "rescued echo"
					}
					if len(echoSamples) < 6 {
						echoSamples = append(echoSamples, label+": "+p.ID+" "+clipExpr(src))
					}
				default:
					static++
					if len(staticSamples) < 4 {
						staticSamples = append(staticSamples, p.ID+": "+clipExpr(src))
					}
				}
			}
		}
	}
	t.Logf("%d templates: %d body-signature rules, %d constrain the status, %d are soft-404 exposed",
		len(col.Pocs), signature, statusAware, blind)
	t.Logf("of the exposed rules: %d echo a value this template sent (a reflection or injection proof), %d match something the target already had (a banner an error page can carry)",
		echo, static)
	t.Logf("of the %d echo rules, %d name a variable the template set, which is the shape the run-time trace rescues; the rest prove a marker baked into the payload and stay graded away",
		echo, traceable)
	for _, s := range echoSamples {
		t.Logf("%s", s)
	}
	for _, s := range staticSamples {
		t.Logf("correctly graded: %s", s)
	}
	if blind == 0 {
		t.Fatal("no status-blind body rule found in the corpus; either the layer above grades nothing or this metric is measuring the wrong shape")
	}
	// A soft bound in the one direction that means something: a refresh that makes most
	// of the corpus status-blind is either a different corpus or a broken test.
	if blind > signature/2 {
		t.Fatalf("%d of %d body rules are status-blind; either the corpus changed shape or the constraint test is wrong", blind, signature)
	}
}
