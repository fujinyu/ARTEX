package poc

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/poc/expr"
)

// A soft 404 is the most common false witness in a sweep. A reverse proxy, an SPA
// fallback route or a shared error page answers every path with a page that still
// carries the home-page scripts, a stack trace, or the request echoed back. Most
// corpus rules describe only the body, with response.body.bcontains(...) and nothing
// about the status, so such a rule fires on that fallback page and reports an attack
// as proven.
//
// The standard applied here: a 404 answer is not evidence of a vulnerability unless the
// expression that decided it says something about the status on purpose (status == 404,
// status != 200, status >= 400). An expression that merely accepts any answer, such as
// status != 0 or status >= 200, has not chosen 404 and gets no credit for it.
//
// Treating every 404 as empty would be wrong in the other direction. Some corpus checks
// are only reachable through one: a debug page behind a 404, a filter-chain bypass, an
// unauthorized read answered with 404 on purpose. A rule that names 404 explicitly is
// kept, and it is kept without asking whether it also depends on the status.
const statusNotFound = 404

// ReasonSoft404 prefixes every suppression this layer records, so a reader can tell a
// graded-away match from a rule that never fired without re-reading the template.
const ReasonSoft404 = "soft-404"

// maxSuppressed bounds the suppression detail the way maxErrors bounds failure detail.
// A template whose every rule matches a fallback page would otherwise write one line per
// rule per target into the tool output.
const maxSuppressed = 4

// hitKind is what a rule that evaluated true is worth as evidence. The classification
// runs after the boolean, never instead of it: control flow keeps using the raw answer,
// because "the gate held" and "this proves the vulnerability" are different questions and
// a multi-step template needs the first while the reader needs the second.
type hitKind int

const (
	// hitNone is a match that cannot be reported: the answer was 404 and the rule said
	// nothing about the status, so the body signature it likes could have been written
	// against the fallback page itself.
	hitNone hitKind = iota
	// hitTrusted is evidence worth keeping: a non-404 answer, a rule that discriminates
	// on status, or a rule that names 404 as the thing being looked for.
	hitTrusted
	// hitNeutral is a constant true. In this corpus it is the "the request went out"
	// gate at the head of a chain, so it may hold up an && expression, but a hit built
	// only out of these gates is a hit built out of nothing.
	hitNeutral
)

// lastStatus is the status of the most recent exchange, or 0 when there was none. A
// non-HTTP transport answers 0 as well, which keeps the whole 404 layer out of service
// probes rather than letting an absent status read as a fallback page.
func (s *state) lastStatus() int {
	if !s.hasResponse {
		return 0
	}
	v, ok := s.responsePart("status")
	if !ok {
		return 0
	}
	if n, ok := v.(int64); ok {
		return int(n)
	}
	return 0
}

func ruleSources(rule Rule) []string {
	if len(rule.Expressions) > 0 {
		return rule.Expressions
	}
	return []string{rule.Expression}
}

var (
	// statusNamed404Re matches status == 404 and its mirrored and status_code spellings.
	statusNamed404Re = regexp.MustCompile(`(?:\bstatus|\bstatus_code)\s*==\s*404\b|\b404\s*==\s*(?:response\.)?(?:status|status_code)\b`)
	// statusIn404Re matches status in [200, 404], where the list is checked for 404.
	statusIn404Re = regexp.MustCompile(`(?:\bstatus|\bstatus_code)\s+in\s*\[([^\]]*)\]`)
)

// stripExprLiterals blanks out string literals so that a body signature containing the
// text "status == 404" is not read as a status constraint. The corpus does contain that
// shape: a rule looking for an error page that mentions the code, which says nothing
// about what the rule itself conditioned on.
func stripExprLiterals(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	var quote byte
	for i := 0; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// names404 reports whether the rule asks for 404 by name, positively. status == 404
// counts; the negative spellings do not, because a rule that excludes 404 has not
// accepted it.
func names404(src string) bool {
	code := stripExprLiterals(src)
	if statusNamed404Re.MatchString(code) {
		return true
	}
	for _, m := range statusIn404Re.FindAllStringSubmatch(code, -1) {
		for _, part := range strings.Split(m[1], ",") {
			if strings.TrimSpace(part) == "404" {
				return true
			}
		}
	}
	return false
}

func isConstTrueExpr(src string) bool {
	s := strings.TrimSpace(src)
	for len(s) > 1 && s[0] == '(' && s[len(s)-1] == ')' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return strings.EqualFold(s, "true")
}

func ruleIsConstTrue(rule Rule) bool {
	if len(rule.Expressions) > 0 {
		for _, src := range rule.Expressions {
			if isConstTrueExpr(src) {
				return true
			}
		}
		return false
	}
	return isConstTrueExpr(rule.Expression)
}

// evalSourceWithStatus re-runs one expression against the current namespace with only
// response.status replaced. That single-variable difference is what turns the rule text
// into a question: if the expression still holds at 200, it was never about the status,
// and its truth at 404 is a body signature matching a fallback page.
//
// The recomputation is local. No request is made, so this layer cannot widen what a run
// sends and is not part of the egress story.
func (s *state) evalSourceWithStatus(src string, status int) bool {
	src = strings.TrimSpace(src)
	if src == "" {
		return false
	}
	prog, err := expr.Compile(src)
	if err != nil {
		// Already reported by the evaluation that produced the hit. A second copy of
		// the same failure in the error list would read as a second problem.
		return false
	}
	env := make(map[string]any, len(s.vars)+1)
	for k, v := range s.vars {
		env[k] = v
	}
	probe := make(map[string]any, len(s.response)+1)
	for k, v := range s.response {
		probe[k] = v
	}
	probe["status"] = int64(status)
	env["response"] = probe
	v, err := prog.Eval(env)
	if err != nil {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

// ruleExprTrusts404 reports whether a rule that held at 404 discriminates on the status.
//
// Only the branches that actually held are considered, and a branch holding under both
// the real status and the counterfactual 200 counts against the rule, not for it.
func (s *state) ruleExprTrusts404(rule Rule) bool {
	if len(rule.Expressions) == 0 {
		src := strings.TrimSpace(rule.Expression)
		if src == "" {
			return false
		}
		return names404(src) || !s.evalSourceWithStatus(src, 200)
	}
	for _, src := range rule.Expressions {
		if strings.TrimSpace(src) == "" {
			continue
		}
		if !s.evalBool(src, "rule "+rule.Key+" (404 grading)") {
			continue
		}
		if names404(src) || !s.evalSourceWithStatus(src, 200) {
			return true
		}
	}
	return false
}

// A 404 is graded away because the fallback page may have carried the matched string
// before this run asked for it. That reasoning fails for a value the run invented: an error
// page cannot already contain the md5 of a number chosen seconds ago, so when one does, the
// target echoed or evaluated what we sent. The rule that matched was written to detect
// exactly that, and the status of the page it arrived on is beside the point. Grading it
// away would suppress the strongest evidence in the corpus in order to keep out the weakest.
//
// The trace reads only bytes the exchange already produced, so it sends nothing and touches
// no egress decision. It is one-directional: it can lift a graded-away match into a
// reportable one and cannot create a match, and every unclear case answers the conservative
// way. A marker baked into an encoded payload, with no variable to trace it back to, is
// still suppressed.
const (
	// echoValueMinBytes is the shortest value considered. Below it an ordinary word of
	// the page reads as a token this run chose.
	echoValueMinBytes = 8
	// echoValueMaxBytes bounds the scan the other way. A set: clause that captures a
	// response body holds page content rather than a probe value, and matching page
	// content against the page proves nothing while costing a substring search per rule.
	echoValueMaxBytes = 512
	// echoRawMinBytes is the floor for trusting a plain echo of a template's own literal,
	// which is often an English word. Executor-chosen randoms need no such floor, so the
	// names in executorRandoms are checked at echoValueMinBytes instead.
	echoRawMinBytes = 16
	// echoDigestProbe is how much of a digest is looked for. Templates truncate on purpose
	// (substr(md5(...),0,31)), and sixteen hex characters is past coincidence either way.
	echoDigestProbe = 16
)

// executorRandoms names the namespace entries whose bytes newState picked at run time, so an
// echo of them counts at the shorter length.
var executorRandoms = map[string]bool{
	"randstr": true, "randbody": true, "rboundary": true, "rboundary2": true, "rfilename": true,
}

// sentValueReflected reports whether the answer carries a value this run introduced, either
// as the bytes sent or as the digest a template asks the target to compute over them.
func (s *state) sentValueReflected() bool {
	sent := wireBytes(s.request)
	answer := wireBytes(s.response)
	if len(sent) == 0 || len(answer) == 0 || s.lastSend == nil {
		return false
	}
	// The address and path we asked for are in the namespace and on the page, which prints
	// the URL it could not find. They came from the target, not from this run.
	identity := strings.Join([]string{s.lastSend.URL, s.lastSend.HostOverride, s.lastSend.Peer}, "\x00")
	for name, v := range s.vars {
		t := strings.TrimSpace(stringifyVar(v))
		if len(t) < echoValueMinBytes || len(t) > echoValueMaxBytes {
			continue
		}
		if strings.Contains(identity, t) || !bytes.Contains(sent, []byte(t)) {
			continue
		}
		floor := echoRawMinBytes
		if executorRandoms[name] {
			floor = echoValueMinBytes
		}
		if len(t) >= floor && bytes.Contains(answer, []byte(t)) {
			return true
		}
		for _, d := range echoDigests(t) {
			if bytes.Contains(answer, d) {
				return true
			}
		}
	}
	return false
}

// wireBytes is the raw text of an exchange, the only form that carries a value spelled the
// way it went out. request.body leaves the headers out, and injected markers live there.
func wireBytes(exchange map[string]any) []byte {
	if exchange == nil {
		return nil
	}
	b, _ := exchange["raw"].([]byte)
	return b
}

// echoDigests returns the hex forms a template may ask the target to make of a value. Only
// the prefix is kept, which is both the truncated and the full spelling.
func echoDigests(v string) [][]byte {
	m := md5.Sum([]byte(v))
	h := sha1.Sum([]byte(v))
	return [][]byte{
		[]byte(hex.EncodeToString(m[:])[:echoDigestProbe]),
		[]byte(hex.EncodeToString(h[:])[:echoDigestProbe]),
	}
}

// classifyRuleHit grades a rule whose expression came out true.
//
// The out-of-band arm the upstream layer carries is deliberately absent. A rule citing an
// oobCheck callback is independent of the HTTP status and would be trusted even at 404,
// but nothing in this build can reach that point: runTemplate refuses a
// callback-requiring template before its rules are sent, so no oobCheck expression is ever
// evaluated here. It arrives with the callback backend, together with the DSL functions it
// needs, rather than as a branch that cannot be taken.
func (s *state) classifyRuleHit(rule Rule) hitKind {
	if s.lastStatus() != statusNotFound {
		return hitTrusted
	}
	if ruleIsConstTrue(rule) {
		return hitNeutral
	}
	if s.ruleExprTrusts404(rule) {
		return hitTrusted
	}
	if s.sentValueReflected() {
		return hitTrusted
	}
	return hitNone
}

// templateSurvivesWithoutNeutral asks whether the template expression still holds once
// every constant-true gate is forced to false. It is what separates a chain that used a
// gate honestly from one that used a gate as the finding.
func (s *state) templateSurvivesWithoutNeutral(templateExpr string) bool {
	src := strings.TrimSpace(templateExpr)
	if src == "" || len(s.neutralRules) == 0 {
		return false
	}
	prog, err := expr.Compile(src)
	if err != nil {
		return false
	}
	env := make(map[string]any, len(s.vars))
	for k, v := range s.vars {
		env[k] = v
	}
	for _, name := range s.neutralRules {
		env[name] = func() bool { return false }
	}
	v, err := prog.Eval(env)
	if err != nil {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

// guardFinalHit runs after the template-level expression has declared a hit. It is the
// last check before the verdict, because a hit assembled entirely from graded-away rules
// is not a hit that any single rule denied.
//
// The verdict becomes no-hit rather than gaining a fifth value: the exchange did happen,
// it did answer the way the template described, and what is missing is the right to call
// that proof. That is a negative about the template's claim, not an undecided question
// about the target, so it belongs beside the other negatives and carries its own detail.
func (s *state) guardFinalHit(res *Result, templateExpr string) {
	if s.trustedHits > 0 {
		return
	}
	if len(s.neutralRules) > 0 && !s.templateSurvivesWithoutNeutral(templateExpr) {
		s.suppressHit(res, "assembled only from request-completion gates")
		return
	}
	if s.lastStatus() != statusNotFound {
		return
	}
	src := strings.TrimSpace(templateExpr)
	if src == "" {
		s.suppressHit(res, "template has no expression and the answer was 404")
		return
	}
	if names404(src) || !s.evalSourceWithStatus(src, 200) {
		return
	}
	s.suppressHit(res, "template expression held on the body alone at 404")
}

// noteSuppressed records a match that was graded away, without touching the verdict. The
// rule loop uses it because one weak rule inside a chain is not yet a decision: the chain
// may still produce a trusted match, and only the template-level verdict is allowed to
// change its mind.
func (s *state) noteSuppressed(detail string) {
	if len(s.suppressed) >= maxSuppressed {
		return
	}
	s.suppressed = append(s.suppressed, ReasonSoft404+": "+detail)
}

// suppressHit is noteSuppressed plus the verdict change, for the one place the verdict is
// still open. Nothing else is taken back: the rule name stays in res.Rule, because which
// rule matched the fallback page is what a reader needs in order to decide whether the
// template is worth rewriting.
func (s *state) suppressHit(res *Result, detail string) {
	res.Verdict = VerdictNoHit
	res.Reason = ""
	s.noteSuppressed(detail)
}
