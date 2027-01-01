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
		body string
		want hitKind
		why  string
	}{
		{
			src:  `response.body.bcontains(b"Apache Tomcat/9.0.16")`,
			body: "Welcome to Apache Tomcat/9.0.16",
			want: hitNone,
			why:  "a vendor banner on a 404 page is the reverse proxy identifying itself, not the service behind it",
		},
		{
			src:  `response.body.bcontains(bytes(md5(string(randstr))))`,
			body: "reflects " + echoToken + " back",
			want: hitNone,
			why:  "an injected token echoed by a 404 page proves reflection, which is a separate question from being a signature match; the exposure metric counts this class on its own",
		},
		{
			src:  `response.status == 404 && response.body.bcontains(b"ThinkPHP")`,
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
// The split that decides anything is whether the matched string is one the template itself
// put in the request. A vendor banner on a 404 page is noise the proxy produced; an echoed
// injected header is the vulnerability, reported on a page whose status happens to be 404.
// Both are status-blind and both are graded away, so the second number is the cost of the
// first being worth it.
func TestCorpusSoft404Exposure(t *testing.T) {
	dir := "../pocs"
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus %s is missing; it is vendored, so this measurement may not be skipped: %v", dir, err)
	}
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("failed to load the PoC corpus: %v", err)
	}

	var signature, statusAware, blind, echo, static int
	var echoSamples, staticSamples []string
	// A token generated at run time never appears in the request text, so containment
	// alone misses the shapes that most need protecting.
	reRuntimeToken := regexp.MustCompile(`md5\(|sha1\(|\brand(str|om)?\b|randbody|substr\(`)
	for _, p := range col.Pocs {
		for _, r := range p.Rules {
			// The rule request is what the template chose to send, so a needle that
			// appears in it came back from the target rather than being looked for.
			sent := fmt.Sprintf("%+v", r.Request)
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
				looksEcho := reRuntimeToken.MatchString(src)
				for _, n := range needles(src) {
					if len(n) > 3 && strings.Contains(sent, n) {
						looksEcho = true
						break
					}
				}
				switch {
				case looksEcho:
					echo++
					if len(echoSamples) < 6 {
						echoSamples = append(echoSamples, p.ID+": "+clipExpr(src))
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
	for _, s := range echoSamples {
		t.Logf("graded-away echo: %s", s)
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
