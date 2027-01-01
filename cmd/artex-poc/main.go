// Command artex-poc evaluates declarative PoC templates against authorised
// targets and writes hits as nuclei-compatible JSONL, so ingest_scan_output folds
// them into the asset graph without a second ingestion path. It is installed in
// the task worker image (Dockerfile.worker) as /usr/local/bin/artex-poc.
//
// The worker has no default route. Its only way out is the task egress proxy,
// which applies the task scope, the never-list and the audit log, and the
// environment names it twice: ALL_PROXY on its SOCKS5 leg, HTTP_PROXY on its HTTP
// leg. Every connection this command makes is a CONNECT through that proxy, so
// the proxy still decides every connection and nothing here widens the scope: a
// target the scope denies stays denied.
//
// An HTTP-shaped request goes out on the HTTP leg whenever the environment signs
// it, because only that leg is chained to the task's traffic recorder. That is the
// difference between a hit a reader can bind to a captured exchange and bytes in a
// directory, and an out-of-band callback needs it: the callback is attributed to
// the recorded request that carried its token. A raw or step-script request keeps
// the SOCKS5 leg, because its bytes are not an exchange the recorder could name.
//
// Reply codes carry the scope decision and are read the way artex-fingerprint
// reads them. 0x05 proves the target refused. 0x02 (not allowed by ruleset) proves
// nothing about the target and is reported as inconclusive, never as a negative
// result. That distinction is the whole point: a PoC that could not be delivered
// is not a PoC that failed. The HTTP leg cannot offer the first half of it: a
// proxy answers a target that refused and a host it could not route to with the
// same 502, so a failure seen through that leg is reported as inconclusive.
//
// Two things gate what actually gets sent. The corpus ships with a classification
// manifest recording, per template, whether it sweeps credentials or changes state
// on the target; a template with no entry is never sent. And of the classes that
// exist, only the read-only ones are on by default: state-changing templates need
// -allow-exploit, which unlocks this command only. It has no effect on the task
// scope, which the proxy still enforces per connection. Credential sweeps have no
// flag to ask for, because this executor cannot perform one: see ClassBrute in
// poc.Run.
//
// A match is a lead, not a finding. The hit file is ingested as an unverified
// scanner result, exactly like nuclei's own output, and promoting it takes the
// evidence this command leaves behind plus an independent reproduction.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/proxyconn"
	"github.com/Autumn-27/artex/internal/socksconn"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/wire"
)

const (
	// defaultPocDir is where the worker image puts the corpus. POCS_DIR overrides
	// it for a caller outside the image, and -poc overrides that.
	defaultPocDir = "/opt/pocs"
	// manifestName is the file the classifier wrote next to the corpus. Without it
	// nothing can be gated, so nothing is sent.
	manifestName = "CLASSES.json"
)

const supportedHelp = "Supported: -poc <dir|file>, -o <hits.jsonl>, -evidence <dir>, -oob <callback-url>, -allow-exploit, -v, and targets as URL or host:port."

const oobNote = "-oob takes the callback_url an earlier oob_probe allocated for this task. Without it an out-of-band template is skipped with oob-required: sending a payload whose callback nobody can attribute would report a negative for a check that was never made. A template that names the DNS channel is skipped with oob-dns-unsupported instead, and that one stays skipped whatever the command line says, because the collector this build can reach speaks HTTP."

const dangerNote = "Default surface is read-only probes. State-changing templates need -allow-exploit, which unlocks this command only, never the task scope. Credential-sweep templates are always skipped (brute-unimplemented): this build cannot iterate candidates, so running one would cost the target a login attempt and report a clean result for a check that never happened."

const leadNote = "A match is an unverified scanner lead. Ingest with ingest_scan_output format=nuclei-jsonl and reproduce from the evidence directory before treating it as a finding."

const bypassNote = "Do not point this at a proxy of your own choosing: ALL_PROXY and HTTP_PROXY are the two legs of the task's egress gate, and their denial is a scope decision, not a target result."

type options struct {
	corpusFlag string
	outPath    string
	evidDir    string
	oobURL     string
	allowWrite bool
	verbose    bool
	targets    []poc.Target
}

func main() {
	// The runner ends an over-budget call with SIGTERM and kills it five seconds
	// later. Stopping on the signal still reports what completed.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(stdout, "artex-poc (ARTEX task-proxy PoC template runner, nuclei-JSONL output)\nEvaluates PoC templates through the task egress proxy (ALL_PROXY, or its recorded HTTP leg when signed).\n%s\n%s\n%s\n%s\n%s\nBudgets: %d targets, %d templates, %d in flight, %s per request, %s per template, %s per run.\n",
			supportedHelp, oobNote, dangerNote, leadNote, bypassNote,
			poc.MaxTargets, poc.MaxTemplates, poc.InFlight,
			poc.PerRequestTimeout, poc.PerTemplateTimeout, poc.RunBudget)
		return 0
	}
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "artex-poc: %v\nNothing was sent.\n", err)
		return 1
	}
	root, err := resolveCorpus(opts.corpusFlag, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "artex-poc: %v\nNothing was sent.\n", err)
		return 1
	}
	manifest, err := loadManifest(root)
	if err != nil {
		fmt.Fprintf(stderr, "artex-poc: %v\nNothing was sent: a template whose class is unknown cannot be gated.\n", err)
		return 1
	}
	dialer, err := socksconn.FromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "artex-poc: %v\nNothing was sent: every connection must go through the task proxy.\n", err)
		return 1
	}
	// AllowDNSOOB here does not claim a DNS collector exists. It keeps a DNS-only
	// template in the loaded set so the run gate can refuse it by name, which puts it in
	// the summary as a skip. Dropping it at load would make "no blind JNDI finding" out of
	// a check that was never in the run.
	col, err := poc.LoadPath(root, poc.LoadOptions{AllowOOB: true, AllowDNSOOB: true, MaxPocs: 0})
	if err != nil {
		fmt.Fprintf(stderr, "artex-poc: %v\nNothing was sent.\n", err)
		return 1
	}
	if len(col.Pocs) == 0 {
		fmt.Fprintf(stderr, "artex-poc: no template loaded from %s (%s)\nNothing was sent.\n", root, orNone(col.ReasonSummary()))
		return 1
	}
	if len(col.Pocs) > poc.MaxTemplates || len(opts.targets) > poc.MaxTargets {
		fmt.Fprintf(stderr, "artex-poc: %d template(s) against %d target(s) exceeds the per-run limits (%d templates, %d targets). Narrow -poc to a subtree, or run the targets in parts.\nNothing was sent.\n",
			len(col.Pocs), len(opts.targets), poc.MaxTemplates, poc.MaxTargets)
		return 1
	}

	runID := "poc-" + time.Now().UTC().Format("20060102T150405") + "-" + poc.RandomString(6)
	opt := poc.Options{
		Send:       poc.DefaultSend,
		Dial:       scopeDialer(dialer),
		Manifest:   manifest,
		AllowWrite: opts.allowWrite,
		CorpusRoot: root,
		RunID:      runID,
	}
	// The recorded leg is taken whenever the environment signs it, not only when
	// -oob is passed: what it buys is an exchange in the task's traffic table, which
	// makes every hit bindable rather than only the blind ones.
	//
	// -oob is honoured only on top of it. A callback URL whose request is not recorded
	// cannot be attributed to an exchange, so the claim it supports could never close;
	// dropping the value puts those templates back on the skip path, which says so,
	// rather than sending a payload that reports a negative for a check nobody can do.
	var oobUnrecorded error
	if pd, err := proxyconn.FromEnv(getenv); err == nil {
		opt.DialRecorded = recordedDialer(pd)
		opt.OOBURL = opts.oobURL
	} else if opts.oobURL != "" {
		oobUnrecorded = err
	}
	results, err := poc.Run(ctx, col.Pocs, opts.targets, opt)
	truncated := errors.Is(err, poc.ErrOutOfBudget)
	if err != nil && !truncated {
		fmt.Fprintf(stderr, "artex-poc: %v\n", err)
		return 1
	}
	poc.SortResults(results)

	hits := 0
	if opts.outPath != "" {
		n, werr := writeHits(opts.outPath, results, runID)
		if werr != nil {
			fmt.Fprintf(stderr, "artex-poc: cannot write %s: %v\n", opts.outPath, werr)
			return 1
		}
		hits = n
	}
	evidence := map[string][]string{}
	if opts.evidDir != "" {
		for _, r := range results {
			if r.Verdict != poc.VerdictHit {
				continue
			}
			names, werr := poc.WriteEvidence(opts.evidDir, r)
			if werr != nil {
				fmt.Fprintf(stderr, "artex-poc: evidence for %s: %v\n", templateID(r), werr)
			}
			if len(names) > 0 {
				evidence[templateID(r)] = names
			}
		}
	}

	writeHitsTo(stdout, results, evidence, opts.verbose)
	fmt.Fprintf(stderr, "%s\n", summary(results, truncated))
	if oobUnrecorded != nil {
		fmt.Fprintf(stderr, "artex-poc: -oob was not honoured: %v. Out-of-band templates were skipped with %s, and no payload carrying that callback was sent, so the skip says nothing about the target.\n",
			oobUnrecorded, poc.ReasonOOBRequired)
	}
	if hits > 0 && opts.outPath != "" {
		fmt.Fprintf(stdout, "wrote %s (%d hit(s)). Ingest with ingest_scan_output format=nuclei-jsonl.\n", opts.outPath, hits)
	}
	if truncated {
		fmt.Fprintf(stderr, "artex-poc: run ended at the %s budget; templates not listed never ran, which is not evidence about them.\n", poc.RunBudget)
		return 2
	}
	return 0
}

// parseArgs reads the flags this tool has, and refuses any other. An option that
// silently did nothing would be worse than one that does not exist.
func parseArgs(args []string) (*options, error) {
	o := &options{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func(name string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			i++
			return args[i], nil
		}
		switch {
		case a == "-poc" || a == "-d":
			v, err := next(a)
			if err != nil {
				return nil, err
			}
			o.corpusFlag = v
		case strings.HasPrefix(a, "-poc="):
			o.corpusFlag = strings.TrimPrefix(a, "-poc=")
		case a == "-o":
			v, err := next(a)
			if err != nil {
				return nil, err
			}
			o.outPath = v
		case strings.HasPrefix(a, "-o="):
			o.outPath = strings.TrimPrefix(a, "-o=")
		case a == "-evidence":
			v, err := next(a)
			if err != nil {
				return nil, err
			}
			o.evidDir = v
		case strings.HasPrefix(a, "-evidence="):
			o.evidDir = strings.TrimPrefix(a, "-evidence=")
		case a == "-allow-exploit":
			o.allowWrite = true
		case a == "-oob":
			v, err := next(a)
			if err != nil {
				return nil, err
			}
			o.oobURL = v
		case strings.HasPrefix(a, "-oob="):
			o.oobURL = strings.TrimPrefix(a, "-oob=")
		case a == "-v" || a == "-vv":
			o.verbose = true
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("unsupported option %q. %s", a, supportedHelp)
		default:
			t, err := poc.ParseTarget(a)
			if err != nil {
				return nil, err
			}
			o.targets = append(o.targets, t)
		}
	}
	if len(o.targets) == 0 {
		return nil, errors.New("no target given. " + supportedHelp)
	}
	if o.oobURL != "" {
		if err := checkOOBURL(o.oobURL); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// checkOOBURL rejects a callback address no template could use. The value is
// interpolated verbatim into {{oob.HTTP}}, and the corpus appends a path to it
// ({{oob.HTTP}}/xxe_test), so a relative value, a scheme other than http(s), a
// credential or a query would put a malformed payload on the wire and then wait for
// a callback that was never addressable. This is not a scope decision:
// the egress proxy still arbitrates the callback host the way it arbitrates a target.
//
// The message is static and never quotes the value. A callback URL carries the token
// that identifies its mailbox, and tool output is retained, so url.Parse's own error
// text echoing the input would be the one leak in this path.
func checkOOBURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return errors.New("-oob value is not a URL. Pass the callback_url from oob_probe unchanged")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("-oob wants an http or https callback URL, not another scheme")
	}
	if u.Host == "" {
		return errors.New("-oob callback URL has no host")
	}
	if u.User != nil {
		return errors.New("-oob callback URL carries credentials; the token belongs in the path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("-oob callback URL has a query or fragment; a template appends a path to it")
	}
	return nil
}

// resolveCorpus applies -poc, then POCS_DIR, then the image default. POCS_DIR
// exists for the case the default cannot serve: running from a source checkout,
// where /opt/pocs is not there. It is not a way to widen what gets run, so the
// failure text says how to point at a corpus rather than only naming a missing
// directory.
func resolveCorpus(flagVal string, getenv func(string) string) (string, error) {
	cand, source := flagVal, "-poc"
	if cand == "" && getenv != nil {
		if v := strings.TrimSpace(getenv("POCS_DIR")); v != "" {
			cand, source = v, "POCS_DIR"
		}
	}
	if cand == "" {
		cand, source = defaultPocDir, "the default"
	}
	abs, err := filepath.Abs(cand)
	if err != nil {
		return "", fmt.Errorf("%s %s is unusable: %w", source, cand, err)
	}
	if st, err := os.Stat(abs); err != nil || (!st.IsDir() && filepath.Ext(abs) != ".yaml" && filepath.Ext(abs) != ".yml") {
		return "", fmt.Errorf("no corpus at %s (from %s). Point -poc at a template directory, or set POCS_DIR. In a source checkout that is -poc pocs/.", abs, source)
	}
	return abs, nil
}

// loadManifest reads the classifier's answer for the corpus. A missing manifest is a
// hard failure rather than a degraded run: without it every template would be
// unclassified, and an unclassified template is one this command must not send.
func loadManifest(root string) (*poc.Manifest, error) {
	dir := root
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		dir = filepath.Dir(root)
	}
	data, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", filepath.Join(dir, manifestName), err)
	}
	m, err := poc.ParseManifest(data)
	if err != nil {
		return nil, err
	}
	if m.Count() == 0 {
		return nil, errors.New("classification manifest is empty")
	}
	return m, nil
}

// scopeDialer is the one place that turns a proxy outcome into the executor's
// three-state vocabulary. Everything through here is the task proxy's answer, and
// only an active refusal by the target says anything about the target.
func scopeDialer(d *socksconn.Dialer) wire.DialContext {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := d.DialContext(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		if socksconn.Refused(err) {
			// The target refused. A probe that could not connect did not match.
			return nil, err
		}
		if reason := socksconn.Reason(err); reason != "" {
			// A denial or a fault on the way there. Nothing was learned about
			// whatever is behind it, so the executor must not answer "no".
			return nil, &poc.ScopeError{Reason: reason}
		}
		return nil, err
	}
}

// recordedDialer is the same three-state contract on the other leg of the same
// proxy. The difference is what a failure can prove: the HTTP proxy answers a target
// that refused and a host it could not route to with one status, so nothing coming
// back from here is a negative about the target and every failure is reported as a
// scope-side reason.
func recordedDialer(d *proxyconn.Dialer) wire.DialContext {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := d.DialContext(ctx, network, addr)
		if err == nil {
			return conn, nil
		}
		return nil, &poc.ScopeError{Reason: proxyconn.Reason(err)}
	}
}

func writeHits(path string, results []poc.Result, runID string) (int, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return poc.WriteHits(f, results, runID)
}

// writeHitsTo prints what matched. A hit with no evidence written is printed with a
// note saying so, because a lead nobody can bind to traffic gets re-run.
func writeHitsTo(w io.Writer, results []poc.Result, evidence map[string][]string, verbose bool) {
	for _, r := range results {
		if r.Verdict != poc.VerdictHit {
			continue
		}
		id := templateID(r)
		fmt.Fprintf(w, "HIT %s on %s (rule %s, severity %s)\n", id, location(r), r.Rule, r.Poc.SeverityOf())
		for _, e := range r.Results {
			fmt.Fprintf(w, "    %s=%s\n", e.Name, brief(e.Value))
		}
		names := evidence[id]
		switch {
		case len(names) > 0:
			if verbose {
				for _, n := range names {
					fmt.Fprintf(w, "    evidence %s\n", n)
				}
			}
		default:
			fmt.Fprintf(w, "    no evidence written; pass -evidence <dir> to keep the exchange\n")
		}
	}
	if verbose {
		for _, r := range results {
			if r.Verdict != poc.VerdictInconclusive {
				continue
			}
			// A pending callback has no error to print: the request went out and its answer
			// arrives in a later tool call. It still needs naming, or the count in the summary
			// has no template attached to it and nothing to correlate against a signal.
			switch {
			case len(r.Errors) > 0:
				fmt.Fprintf(w, "UNDECIDED %s on %s: %s\n", templateID(r), location(r), r.Errors[len(r.Errors)-1])
			case r.Reason == poc.ReasonOOBPending:
				fmt.Fprintf(w, "PENDING %s on %s: the callback is not correlated yet; check traffic_signals for OOB_INTERACTION_CONFIRMED\n", templateID(r), location(r))
			}
		}
		// Graded matches are printed with the verdict that hides them, so -vv answers
		// "why did a template that matched report nothing" without re-running the pass.
		for _, r := range results {
			for _, s := range r.Suppressed {
				fmt.Fprintf(w, "GRADED %s on %s: %s\n", templateID(r), location(r), s)
			}
		}
	}
}

// summary is the line that separates "no vulnerability" from "did not run". Skips and
// inconclusive results are counted by reason so a reader can see what was never
// attempted without reading the corpus.
func summary(results []poc.Result, truncated bool) string {
	var hit, noHit, undecided, skipped, graded int
	skipReasons := map[string]int{}
	undecidedReasons := map[string]int{}
	for _, r := range results {
		switch r.Verdict {
		case poc.VerdictHit:
			hit++
		case poc.VerdictNoHit:
			noHit++
			// Counted where the verdict is, not across all results: a chain can grade one
			// rule away and still hit on another, and that run gave the reader a hit, not
			// a suppressed negative.
			if len(r.Suppressed) > 0 {
				graded++
			}
		case poc.VerdictInconclusive:
			undecided++
			undecidedReasons[orNone(r.Reason)]++
		case poc.VerdictSkipped:
			skipped++
			skipReasons[orNone(r.Reason)]++
		}
	}
	out := fmt.Sprintf("artex-poc: %d evaluation(s): %d hit, %d no-hit, %d inconclusive, %d skipped",
		len(results), hit, noHit, undecided, skipped)
	// Counted apart from no-hit because the two answer different questions: a plain
	// no-hit means the signature was absent, this means it was present and proved
	// nothing. Dropping the line would make a fallback page look like a scanned target.
	if graded > 0 {
		out += fmt.Sprintf(" (%d no-hit came from a match graded away as %s)", graded, poc.ReasonSoft404)
	}
	if s := reasonList(skipReasons); s != "" {
		out += " (skipped: " + s + ")"
	}
	if s := reasonList(undecidedReasons); s != "" {
		out += " (inconclusive: " + s + ")"
	}
	if truncated {
		out += " [truncated by budget]"
	}
	return out
}

func reasonList(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
	}
	return strings.Join(parts, ", ")
}

func templateID(r poc.Result) string {
	if r.Poc == nil {
		return "?"
	}
	if r.Poc.ID != "" {
		return r.Poc.ID
	}
	return filepath.Base(r.Poc.File)
}

func location(r poc.Result) string {
	if r.URL != "" {
		return r.URL
	}
	return r.Target.HostPort()
}

// brief bounds a value printed to the terminal. The same bound holds in the hit file,
// where it is enforced by the writer rather than here.
func brief(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) > poc.MaxExtractedValueBytes {
		return s[:poc.MaxExtractedValueBytes] + "..."
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "unspecified"
	}
	return s
}
