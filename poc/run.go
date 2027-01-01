package poc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/wire"
)

// The executor's budgets are constants rather than flags. Every one of them is a
// statement about how much damage one invocation can do, and a flag would let a
// caller raise the ceiling without anyone reading it. They are documented in the
// tool's help text and asserted by tests.
const (
	// MaxTargets bounds the targets one invocation may take.
	MaxTargets = 64
	// MaxTemplates bounds the templates one invocation may load. The corpus is
	// larger than this on purpose, so a caller has to select a subset explicitly.
	MaxTemplates = 400
	// InFlight bounds concurrent target executions. It matches the fingerprint
	// scanner, which is the only prior measurement of what the task proxy handles.
	InFlight = 8
	// PerRequestTimeout bounds one exchange, including redirect hops.
	PerRequestTimeout = 8 * time.Second
	// PerTemplateTimeout bounds one template's whole chain, which for a multi-step
	// tcp template is several exchanges.
	PerTemplateTimeout = 20 * time.Second
	// RunBudget bounds the whole invocation. On expiry the results already collected
	// are kept and the run reports itself truncated.
	RunBudget = 10 * time.Minute
	// MaxResponseBytes caps the payload handed to the matcher and the evidence
	// writer. It is below the transport layer's own hard ceiling, which exists to
	// keep a hostile peer from buffering without bound.
	MaxResponseBytes = 1 << 20
	// maxExtractedValues bounds how many extractor results one execution reports.
	maxExtractedValues = 32
	// MaxExtractedValueBytes bounds each reported value, because extracted results
	// are written into facts and a template can extract an entire page.
	MaxExtractedValueBytes = 256
)

// ErrOutOfBudget reports that the invocation stopped because a budget ran out. It is
// a completion, not a failure: results already produced stay valid.
var ErrOutOfBudget = errors.New("poc: run budget exhausted")

// Verdict is the outcome of one template against one target. The three answer states
// are not interchangeable: no-hit is evidence about the target, inconclusive is
// evidence about the run.
type Verdict string

const (
	// VerdictHit means a template's expression evaluated true against a real answer.
	VerdictHit Verdict = "hit"
	// VerdictNoHit means the template ran and its expression evaluated false.
	VerdictNoHit Verdict = "no-hit"
	// VerdictInconclusive means the template could not be decided. The target was
	// refused, unreachable, or the run ran out of budget. It must never be reported
	// as a negative result.
	VerdictInconclusive Verdict = "inconclusive"
	// VerdictSkipped means the template was never attempted, with a reason code.
	VerdictSkipped Verdict = "skipped"
)

// Skip reason codes. These appear in tool output, so they are part of what a reader
// sees when a template did not run.
const (
	ReasonBruteUnimplemented = "brute-unimplemented"
	ReasonWriteClass         = "class-write"
	ReasonOOBRequired        = "oob-required"
	ReasonNoUDPEgress        = "no-udp-egress"
	ReasonBudget             = "budget"
	ReasonUnclassified       = "unclassified"
	// ReasonOOBPending marks an inconclusive result whose verdict depends on a
	// callback that has not arrived yet. It is not a skip and not a negative: the
	// request went out, the token is in it, and the answer is waiting on another
	// system. Reading it as "not vulnerable" is the failure this code exists to
	// prevent.
	ReasonOOBPending = "oob-pending"
	// ReasonOOBDNSUnsupported is the other half of the out-of-band vocabulary. A reader
	// who passed -oob and still sees skips must be able to tell "the collector is not
	// wired" from "this callback can never arrive on a collector that speaks HTTP", or
	// the second reads as a mistake in the command line worth retrying.
	ReasonOOBDNSUnsupported = "oob-dns-unsupported"
)

// Target is one web or service endpoint a template is evaluated against.
type Target struct {
	Scheme string
	Host   string
	Port   int
}

// ParseTarget normalises user input. A bare host is treated as plain HTTP, which is
// what the corpus expects, and the scheme is kept as written otherwise so that a
// template's "type: https" can still override it.
func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, errors.New("poc: empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, fmt.Errorf("poc: bad target %q: %w", raw, err)
	}
	if u.Hostname() == "" {
		return Target{}, fmt.Errorf("poc: target %q has no host", raw)
	}
	port := 0
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return Target{}, fmt.Errorf("poc: target %q has a bad port", raw)
		}
	}
	if port == 0 {
		if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 80
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	return Target{Scheme: scheme, Host: u.Hostname(), Port: port}, nil
}

// TargetFromHostPort builds a target from a discovered endpoint. A zero port falls
// back to the scheme's default rather than producing an unusable address.
func TargetFromHostPort(host string, port int, scheme string) Target {
	if scheme == "" {
		scheme = "http"
	}
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return Target{Scheme: scheme, Host: host, Port: port}
}

// BaseURL is the address templates are resolved against. The port is written out
// whenever it is not the scheme default, because Host header validation compares the
// authority it sees with the authority it connected to.
func (t Target) BaseURL() string {
	scheme := t.Scheme
	if scheme == "" {
		scheme = "http"
	}
	return scheme + "://" + t.HostPort()
}

// HostPort is host[:port], with the IPv6 literal bracketed.
func (t Target) HostPort() string {
	if t.Port <= 0 {
		return t.Host
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// Evidence is one request/response pair that decided a result, kept so the operator
// can bind a lead to real traffic before promoting it.
type Evidence struct {
	Rule     string
	Request  []byte
	Response []byte
	Status   int
	Latency  time.Duration
}

// Result is one template against one target.
type Result struct {
	Verdict Verdict
	// Reason carries a skip code or, for an inconclusive verdict, why nothing could
	// be concluded.
	Reason  string
	Target  Target
	Poc     *Poc
	Class   Class
	Rule    string
	URL     string
	Results []Extracted
	Evid    []Evidence
	// Requests counts exchanges actually attempted, not templates loaded.
	Requests int
	// Transport is the transport token of the exchange that decided the result:
	// http, https, raw, tcp or ssl. It is reported because the meaning of a hit on a
	// raw service probe differs from a hit on an HTTP response.
	Transport string
	Errors    []string
	Duration  time.Duration
	// Truncated marks a result whose evidence was cut by a byte ceiling or by the run
	// budget expiring mid-template.
	Truncated bool
	// Suppressed names matches the template made but that were graded away as evidence,
	// each prefixed with the reason code. A non-empty list on a no-hit result is the
	// difference between "nothing matched" and "something matched and proved nothing",
	// which is the difference that decides whether a template is worth rewriting.
	Suppressed []string
}

// Skipped reports whether no traffic was sent for this result.
func (r Result) Skipped() bool { return r.Verdict == VerdictSkipped }

// Options configures an execution. The budgets are not here: they are the constants
// above.
type Options struct {
	// Send performs one exchange. Required.
	Send SendFunc
	// Dial is the only route out of the process. Required. Nothing in this package
	// opens a socket without it, which is what makes "no egress policy, no traffic"
	// checkable by reading the caller rather than the code.
	Dial wire.DialContext
	// DialRecorded is the route for HTTP-shaped exchanges when the caller can promise
	// the exchange will be recorded rather than merely delivered. It is optional, and
	// unset means every exchange goes out through Dial. A raw or step-script request
	// still uses Dial: see dialFor.
	//
	// The promise is the point. A callback is attributed to the outgoing exchange that
	// carried its token, and an exchange the recorder never saw has no identity to be
	// attributed to, so a template that depends on one would report a pending nothing
	// can ever close. A caller that cannot make the promise leaves this empty and the
	// templates stay skipped at the gate.
	DialRecorded wire.DialContext
	// OOBURL is the callback URL an out-of-band template may put in its request, token
	// included. Empty means there is no collector, and every template needing a
	// callback is skipped with oob-required.
	//
	// Setting it is the caller's statement that the exchange carrying it will be
	// recorded, so a caller that hands out a callback URL must also set DialRecorded or
	// the gate refuses the template anyway.
	OOBURL string
	// Manifest supplies each template's class. A nil Manifest fails closed: only
	// templates with an entry may run.
	Manifest *Manifest
	// AllowWrite unlocks side-effecting templates. Off by default. Credential
	// sweeps have no unlock: this executor does not iterate candidates, so a
	// brute-class template can only ever produce a false negative. See gate.
	AllowWrite bool
	// CorpusRoot is the directory templates were loaded from, used to name manifest
	// entries.
	CorpusRoot string
	// RunID ties reported results to one invocation, for the reader to correlate the
	// evidence directory with the hit file.
	RunID string
}

// dialFor picks the route of one rendered request. The recorded leg carries every
// exchange whose bytes are HTTP-shaped, because that is the only shape the recorder
// turns into an exchange, and a callback is attributed to an exchange rather than to a
// connection. The step-script shapes go out on Dial whatever else is configured: a
// tunnel for them is bytes the recorder cannot name, so promising a record there would
// be the same broken claim the gate refuses for a missing collector.
func (o *Options) dialFor(req *SendRequest) wire.DialContext {
	if o.DialRecorded == nil {
		return o.Dial
	}
	switch req.Type {
	case "raw", "tcp", "ssl", "udp":
		return o.Dial
	}
	if len(req.RawWire) > 0 {
		return o.Dial
	}
	return o.DialRecorded
}

// gate decides whether a template may send. It reports the recorded class the decision
// was made on, plus a skip reason that is empty when the template is allowed.
//
// The class comes from the manifest and nowhere else, so that the answer and the
// behaviour that follows from it are the same fact measured once. Reclassifying on the
// fly would let a corpus edited after the manifest was built be gated by one reading of
// itself and executed under another.
func (o *Options) gate(p *Poc) (Class, string) {
	rel := ManifestKey(o.CorpusRoot, p.File)
	var entry ManifestEntry
	if o.Manifest != nil {
		entry, _ = o.Manifest.Entry(rel)
	}
	if entry.Class == "" {
		// A template with no recorded class was not through the classifier that the
		// gate's meaning depends on. Guessing probe would open the default surface to
		// anything unindexed.
		return "", ReasonUnclassified
	}
	// needs-oob is read independently of the class. Six templates that carry an OOB
	// dependency are classed write or brute by precedence, and unlocking those with
	// -allow-exploit would pay a permanent side effect for a verification that can
	// never arrive.
	if entry.Facts.NeedsOOB || p.RequiresOOB {
		if o.OOBURL == "" || o.DialRecorded == nil {
			// Either half of the promise is missing: no collector to receive the
			// callback, or no route that leaves an exchange the collector could tie it
			// to. Both mean the same thing to a reader, which is why both skip.
			return entry.Class, ReasonOOBRequired
		}
		if _, useDNS := p.OOBRefs(); useDNS {
			// The collector answers HTTP. A template that names the DNS channel has no
			// hostname to be given, so its payload would go out carrying a literal
			// placeholder, and its verdict could never close. Skipping is the honest
			// answer; a DNS suffix would have to be configured for it to mean anything.
			return entry.Class, ReasonOOBDNSUnsupported
		}
	}
	switch entry.Class {
	case ClassBrute:
		// Refused with no override, unlike the write class. The reason is not that a
		// sweep is too dangerous to allow; it is that this executor never runs one.
		// The Brute block is parsed and classified, but nothing reads it, so an
		// unlocked brute template sends its base request once, does not iterate the
		// candidates, and reports no-hit. The target still absorbs the login attempt,
		// and the reader gets a clean result for a check that was never performed.
		// That trade only stops being a false negative when the sweep engine lands.
		return entry.Class, ReasonBruteUnimplemented
	case ClassWrite:
		if !o.AllowWrite {
			return entry.Class, ReasonWriteClass
		}
	}
	if usesUDP(p) {
		return entry.Class, ReasonNoUDPEgress
	}
	return entry.Class, ""
}

// usesUDP reports whether any rule of the template asks for the one transport the
// task proxy cannot carry.
func usesUDP(p *Poc) bool {
	for _, r := range p.Rules {
		if r.Request.Type == "udp" {
			return true
		}
	}
	return false
}

// Run evaluates the templates against the targets and returns every result, including
// the skipped ones. Skipping is reported rather than dropped: a reader who sees only
// hits and misses cannot tell "no vulnerability" from "this never ran".
//
// ctx bounds the whole invocation. When the budget runs out the results already
// produced are returned along with ErrOutOfBudget, and every template that had not
// finished is reported as inconclusive with the budget reason rather than vanishing: a
// reader must be able to tell an unfinished scan from a clean one.
func Run(ctx context.Context, pocs []*Poc, targets []Target, opt Options) ([]Result, error) {
	if opt.Send == nil || opt.Dial == nil {
		return nil, errors.New("poc: Run requires both a send function and a dialer")
	}
	if len(targets) > MaxTargets {
		return nil, fmt.Errorf("poc: %d targets exceeds the %d per-invocation limit", len(targets), MaxTargets)
	}
	if len(pocs) > MaxTemplates {
		return nil, fmt.Errorf("poc: %d templates exceeds the %d per-invocation limit", len(pocs), MaxTemplates)
	}
	ctx, cancel := context.WithTimeout(ctx, RunBudget)
	defer cancel()

	var (
		out       []Result
		outs      = make(chan Result, InFlight)
		collected = make(chan struct{})
	)
	// One goroutine owns out, so the workers never contend on it and the results of a
	// large run are not buffered in the channel.
	go func() {
		for r := range outs {
			out = append(out, r)
		}
		close(collected)
	}()

	sem := make(chan struct{}, InFlight)
	var running sync.WaitGroup
	for _, t := range targets {
		for _, p := range pocs {
			t, p := t, p
			running.Add(1)
			sem <- struct{}{}
			go func() {
				defer running.Done()
				defer func() { <-sem }()
				outs <- RunOne(ctx, p, t, opt)
			}()
		}
	}
	running.Wait()
	close(outs)
	<-collected
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out, ErrOutOfBudget
	}
	return out, ctx.Err()
}

// RunOne executes a single template against a single target and always returns a
// result. Any failure inside the chain stops that template only.
func RunOne(ctx context.Context, p *Poc, t Target, opt Options) Result {
	res := Result{Target: t, Poc: p}
	if p == nil {
		res.Verdict = VerdictSkipped
		res.Reason = ReasonUnclassified
		return res
	}
	class, why := opt.gate(p)
	res.Class = class
	if why != "" {
		res.Verdict = VerdictSkipped
		res.Reason = why
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, PerTemplateTimeout)
	defer cancel()
	start := time.Now()
	r := execute(ctx, p, t, res.Class, opt)
	r.Target = t
	r.Duration = time.Since(start)
	return r
}

// execute walks the rule chain. Each rule is one exchange; the template-level
// expression, when present, is the only thing that can declare a hit.
//
// class is the structural classification the gate already made. It is carried down
// because one behaviour depends on it and no expression can express it: a write-class
// request must not be repeated, and a redirect answer repeats the request.
func execute(ctx context.Context, p *Poc, t Target, class Class, opt Options) Result {
	st := newState(t)
	st.class = class
	// The callback namespace goes in before set and payloads, because the corpus puts
	// the token in either place. It is a no-op when there is no collector, which the
	// gate already turned into a skip for any template that needs one.
	st.applyOOB(opt.OOBURL)
	st.applyVars(p.Set)
	st.applyVars(p.Payloads)

	res := Result{Verdict: VerdictNoHit, Poc: p, Target: t, Class: class}
	for _, rule := range p.Rules {
		if ctx.Err() != nil {
			res.Verdict = VerdictInconclusive
			res.Reason = ReasonBudget
			res.Truncated = true
			break
		}
		if rule.BeforeSleep > 0 {
			if !sleepCtx(ctx, time.Duration(minInt(rule.BeforeSleep, 10))*time.Second) {
				res.Verdict = VerdictInconclusive
				res.Reason = ReasonBudget
				res.Truncated = true
				break
			}
		}
		matched, attempted, inconclusive := st.runRule(ctx, rule, t, opt, &res)
		if attempted {
			res.Requests++
		}
		// The rule key doubles as the expression function name, so r0() can be asked
		// whether rule zero matched. The closure captures the value, not the loop
		// variable, which is what makes a later template-level expression see the
		// right answer.
		hit := matched
		st.vars[rule.Key] = func() bool { return hit }
		if matched {
			res.Rule = rule.Key
		}
		if inconclusive {
			res.Verdict = VerdictInconclusive
			break
		}
		if rule.StopIfMismatch && !matched {
			res.Verdict = VerdictNoHit
			return finish(res, st, false)
		}
		if rule.StopIfMatch && matched {
			// Stopping here means "no further rules", not "vulnerable". The
			// template-level expression remains the only verdict, so a template that
			// gates on an existence check first still has to satisfy its own condition.
			break
		}
	}
	if res.Verdict == VerdictInconclusive {
		return finish(res, st, false)
	}
	st.reportExtractors(p.Extractors)
	src := strings.TrimSpace(p.Expression)
	if src == "" {
		// No template expression: any rule that matched is the verdict. This is the
		// fingerprinting shape, and it is why an expression-less rule is only trusted
		// when it asked to stop on match.
		if res.Rule != "" {
			res.Verdict = VerdictHit
			st.guardFinalHit(&res, "")
		}
		return finish(res, st, res.Verdict == VerdictHit)
	}
	if st.evalBool(src, "template expression") {
		res.Verdict = VerdictHit
		st.guardFinalHit(&res, src)
	}
	return finish(res, st, res.Verdict == VerdictHit)
}

func finish(res Result, st *state, keepEvidence bool) Result {
	// A template that asked whether a callback arrived has not answered anything yet.
	// oobCheck records the question and returns false because the executor cannot wait
	// across tool calls for an answer that belongs to another system, so the false is
	// not evidence of absence. Reporting no-hit here would file a clean result for a
	// blind check whose request is still in flight.
	if res.Verdict == VerdictNoHit && st.oobConsulted {
		res.Verdict = VerdictInconclusive
		res.Reason = ReasonOOBPending
	}
	res.Results = st.extracted
	res.Errors = st.errs
	res.Suppressed = st.suppressed
	if !keepEvidence {
		res.Evid = nil
	}
	return res
}

// runRule performs one rule's exchange and evaluates its expression. It reports whether
// anything reached the target and whether the transport left the rule undecided, which
// is the difference between a false answer and no answer.
func (s *state) runRule(ctx context.Context, rule Rule, t Target, opt Options, res *Result) (matched, attempted, inconclusive bool) {
	req, err := s.buildSendRequest(rule.Request, t)
	if err != nil {
		s.addErr("rule %s: %v", rule.Key, err)
		s.record(&SendRequest{URL: t.BaseURL(), Method: rule.Request.Method}, nil)
		return false, false, false
	}
	res.Transport = req.Type
	sctx, cancel := context.WithTimeout(ctx, PerRequestTimeout)
	dial := opt.dialFor(req)
	out, err := opt.Send(sctx, *req, dial)
	cancel()
	if err != nil {
		s.record(req, nil)
		s.addErr("rule %s: %v", rule.Key, err)
		switch {
		case errors.Is(err, ErrUnsupportedTransport):
			// The egress face has no path for this transport, so the target was never
			// asked. Nothing counts as sent, and the rule is undecided rather than false.
			return false, false, true
		case IsScopeError(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			// A refusal by the egress policy, or a timeout, says nothing about whether
			// the vulnerability is present. Reporting no-hit here would turn a blocked
			// scan into a clean result. The reason is recorded because the reader has to
			// be able to tell a denied target from a timed-out one.
			res.Reason = egressReason(err)
			return false, true, true
		default:
			return false, true, false
		}
	}
	s.record(req, out)
	if len(out.Saved) > 0 {
		for _, sv := range out.Saved {
			if sv.AsString {
				s.vars[sv.Key] = string(sv.Data)
			} else {
				s.vars[sv.Key] = sv.Data
			}
		}
	}
	if out.Truncated {
		res.Truncated = true
	}
	res.URL = out.FinalURL
	if !s.evalRule(rule) {
		return false, true, false
	}
	// The rule held, which keeps the chain going: StopIfMatch and the rule-key
	// functions answer whether the exchange did what the template asked, and a body
	// signature that fired on a fallback page still proves the request landed. What it
	// must not do is leave evidence behind. Extractors read the fallback page too, so a
	// graded-away match contributes nothing to the result, and no exchange is kept for
	// it: an evidence directory full of 404 pages is how a false positive survives into
	// a report.
	switch s.classifyRuleHit(rule) {
	case hitNone:
		s.noteSuppressed("rule " + rule.Key + " held on the body alone at 404")
		return true, true, false
	case hitNeutral:
		s.neutralRules = append(s.neutralRules, rule.Key)
	default:
		s.trustedHits++
	}
	s.applyExtractors(rule)
	if len(res.Evid) < maxEvidence {
		res.Evid = append(res.Evid, Evidence{
			Rule:     rule.Key,
			Request:  out.RequestRaw,
			Response: out.ResponseRaw,
			Status:   out.Status,
			Latency:  out.Latency,
		})
	}
	return true, true, false
}

// egressReason names why an exchange could not be delivered. A caller that routes
// through an egress policy supplies the policy's own answer as a scope reason; a
// timeout gets the budget code. Anything else is left unnamed rather than guessed at,
// because inventing a reason here would be reporting a fact the error does not carry.
func egressReason(err error) string {
	var scope *ScopeError
	if errors.As(err, &scope) && strings.TrimSpace(scope.Reason) != "" {
		return strings.TrimSpace(scope.Reason)
	}
	return ReasonBudget
}

// maxEvidence bounds how many exchanges one result keeps evidence for. A template with
// ten matching rules is decided by the first few, and retaining all of them multiplies
// the evidence directory without informing the reader.
const maxEvidence = 3

// buildSendRequest renders one rule's request against the current variable table and
// resolves it into an absolute, sendable shape. It never mutates the template, so a
// second target sees the original text rather than the first target's interpolated
// filenames.
func (s *state) buildSendRequest(r Request, t Target) (*SendRequest, error) {
	out := &SendRequest{
		Type:         r.Type,
		Method:       r.Method,
		HostOverride: s.render(r.Host),
		Timeout:      PerRequestTimeout,
		MaxBody:      MaxResponseBytes,
	}
	// A write-class request is never repeated. Following a Location would send the same
	// body again, and for this class the repeat is the part that needed approval, so the
	// redirect is reported as the answer rather than chased.
	out.FollowRedirects = r.FollowRedirects && s.class != ClassWrite
	for _, h := range r.Headers {
		out.Headers = append(out.Headers, Header{Key: h.Key, Value: s.render(h.Value)})
	}
	base, err := url.Parse(t.BaseURL())
	if err != nil {
		return nil, err
	}
	switch {
	case strings.TrimSpace(r.Raw) != "":
		raw := s.render(r.Raw)
		out.Type = "raw"
		out.RawWire = []byte(raw)
		out.URL, out.Method = rawRequestTarget(base, raw)
	case r.Type == "tcp" || r.Type == "ssl":
		// A step script without a host belongs to the target it was selected for, not
		// to an empty authority that would fail at the dialer with a confusing message.
		peer := strings.TrimSpace(s.render(r.Host))
		if peer == "" {
			peer = t.Host
		}
		out.Peer = net.JoinHostPort(peer, strconv.Itoa(outPort(r, t)))
		out.Steps = s.buildSteps(r)
		out.Data = DecodeData(s.render(r.Data), r.DataType)
		out.ReadSize = r.ReadSize
	default:
		path := s.render(r.Path)
		if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
			// An absolute path is a request for a different host. The proxy still
			// arbitrates it, and the manifest's audit entry will name it, so this is a
			// redirect of the request rather than an expansion of scope here.
			out.URL = path
		} else {
			if r.Type == "https" {
				base.Scheme = "https"
			} else if r.Type == "http" {
				base.Scheme = "http"
			}
			out.URL = buildURL(base, path)
		}
		out.Body = []byte(s.render(r.Body))
		if out.Type == "" {
			out.Type = "http"
		}
	}
	return out, nil
}

func outPort(r Request, t Target) int {
	if r.Port > 0 {
		return r.Port
	}
	return t.Port
}

// buildSteps renders a tcp step script. read-type only decides how the saved value is
// typed, which the caller applies after the exchange.
func (s *state) buildSteps(r Request) []SendStep {
	if len(r.Steps) == 0 {
		return nil
	}
	out := make([]SendStep, 0, len(r.Steps))
	for _, st := range r.Steps {
		step := SendStep{}
		if st.Write != nil {
			step.Write = DecodeData(s.render(st.Write.Data), st.Write.DataType)
		}
		if st.Read != nil {
			size := st.Read.ReadSize
			if size <= 0 {
				size = r.ReadSize
			}
			timeout := PerRequestTimeout
			if st.Read.ReadTimeout > 0 {
				timeout = time.Duration(st.Read.ReadTimeout) * time.Second
			}
			step.Read = &ReadSpec{Size: size, Until: st.Read.ReadUntil, Timeout: timeout}
			step.SaveAs = st.Read.SaveAs
			step.ReadAsString = strings.EqualFold(st.Read.ReadType, "string")
		}
		out = append(out, step)
	}
	return out
}

// rawRequestTarget derives the authorised URL from a raw request line. The connect
// address always comes from the target: a template that wrote a different host in its
// request line gets that name into the Host header, not into the socket.
func rawRequestTarget(base *url.URL, raw string) (requestURL, method string) {
	line, _, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return base.Scheme + "://" + base.Host, ""
	}
	method = fields[0]
	target := fields[1]
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if u, err := url.Parse(target); err == nil && u.Host == base.Host {
			return target, method
		}
		// An absolute request line naming another host is a virtual-host probe. The
		// peer stays the target; the name travels in the request line itself.
		if u, err := url.Parse(target); err == nil {
			u.Scheme = base.Scheme
			u.Host = base.Host
			return u.String(), method
		}
	}
	base2 := *base
	base2.Path = target
	base2.RawQuery = ""
	base2.Fragment = ""
	if i := strings.Index(target, "?"); i >= 0 {
		base2.Path = target[:i]
		base2.RawQuery = target[i+1:]
	}
	return base2.String(), method
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
