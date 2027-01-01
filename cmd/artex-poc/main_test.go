package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/poc"
)

// These tests drive the command's own run function against a fake task proxy on
// loopback. The proxy is the point: this tool's safety argument is that every byte
// leaves through it, so the assertions are about what the proxy was asked for, not
// about what the templates say.
//
// Nothing here can reach outside the machine. Targets are RFC 5737 names, and the
// proxy answers without ever dialing them.

// fakeProxy records the CONNECT requests it is asked for and answers each with one
// reply code, which is how a scope denial or a target refusal is simulated.
type fakeProxy struct {
	t        *testing.T
	mu       sync.Mutex
	requests []string
	ln       net.Listener
	reply    byte
}

func startFakeProxy(t *testing.T, reply byte) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fp := &fakeProxy{t: t, ln: ln, reply: reply}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fp.handle(c)
		}
	}()
	return fp
}

func (fp *fakeProxy) addr() string { return fp.ln.Addr().String() }

func (fp *fakeProxy) seen() []string {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]string(nil), fp.requests...)
}

func (fp *fakeProxy) count() int {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return len(fp.requests)
}

func (fp *fakeProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	var hello [3]byte
	if _, err := io.ReadFull(br, hello[:]); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	host := readProxyAddress(fp.t, br, head[3])
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return
	}
	fp.mu.Lock()
	fp.requests = append(fp.requests, net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))))
	fp.mu.Unlock()
	var reply [10]byte
	reply[0] = 0x05
	reply[1] = fp.reply
	reply[3] = 0x01
	_, _ = c.Write(reply[:])
}

func readProxyAddress(t *testing.T, br *bufio.Reader, atyp byte) string {
	t.Helper()
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			t.Errorf("ipv4 address: %v", err)
		}
		return net.IP(b[:]).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			t.Errorf("address length: %v", err)
			return ""
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Errorf("domain address: %v", err)
		}
		return string(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			t.Errorf("ipv6 address: %v", err)
		}
		return net.IP(b[:]).String()
	default:
		t.Errorf("unknown address type 0x%02x", atyp)
		return ""
	}
}

// writeCorpus builds a corpus directory with one template per risk class and the
// manifest that classifies them. The manifest keys are corpus-relative, which is
// what the gate looks a template up by.
func writeCorpus(t *testing.T, classes map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	entries := make([]string, 0, len(classes))
	for name, class := range classes {
		// The body is the same for every class. The gate reads the manifest, never
		// the template, so what these fixtures are shaped like is beside the point;
		// what they are recorded as is the whole decision.
		body := "set:\n  r1: randomInt(10000, 99999)\ninfo:\n  name: synthetic fixture\n  severity: info\nrules:\n  r0:\n    stop_if_match: true\n    request:\n      method: GET\n      path: /probe-{{r1}}\n    expression: response.status == 42424\n"
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatalf("write template: %v", err)
		}
		entries = append(entries, `"`+name+`.yaml": {"class":"`+class+`","has-brute":false,"has-write-method":false,"has-upload-form":false,"has-multipart-upload":false,"needs-oob":false}`)
	}
	manifest := "{\"version\":1,\"templates\":{" + strings.Join(entries, ",") + "}}"
	if err := os.WriteFile(filepath.Join(dir, manifestName), []byte(manifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return dir
}

// withFixtureHeader gives a bare rule set the metadata the loader validates: a name,
// a severity and a rule that stops. Templates without them are refused at load time,
// and the tests below are about the gate, not about the schema.
func withFixtureHeader(rules string) string {
	return "info:\n  name: synthetic fixture\n  severity: info\n" + rules
}

func getenvFor(proxyAddr, pocsDir string) func(string) string {
	return func(k string) string {
		switch k {
		case "ALL_PROXY":
			if proxyAddr == "" {
				return ""
			}
			return "socks5h://" + proxyAddr
		case "POCS_DIR":
			return pocsDir
		}
		return ""
	}
}

// TestGatedClassesNeverReachTheProxy is the safety property in its strongest form: with
// the default flags, a corpus of state-changing and credential-sweeping templates
// produces no connection at all. The proxy is not asked, so it cannot be talked into
// carrying anything.
func TestGatedClassesNeverReachTheProxy(t *testing.T) {
	cases := map[string]string{"write": "class-write", "brute": "brute-unimplemented"}
	for class, reason := range cases {
		t.Run(class, func(t *testing.T) {
			dir := writeCorpus(t, map[string]string{class: class})
			fp := startFakeProxy(t, 0x02)
			var out, errOut strings.Builder
			code := run(context.Background(),
				[]string{"-poc", dir, "http://target.invalid:8080"},
				getenvFor(fp.addr(), ""), &out, &errOut)
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (%s)", code, errOut.String())
			}
			if fp.count() != 0 {
				t.Fatalf("proxy was asked for %v, want nothing sent for an unlocked class", fp.seen())
			}
			if !strings.Contains(errOut.String(), reason+" 1") {
				t.Fatalf("summary = %q, want the skip attributed to %s", errOut.String(), reason)
			}
			if !strings.Contains(errOut.String(), "0 no-hit") {
				t.Fatalf("summary = %q, a skipped template must not read as a miss", errOut.String())
			}
		})
	}
}

// Credential sweeps have no unlock, and the surface must not imply otherwise. The
// old flag is rejected rather than ignored, so a remembered invocation fails loudly
// instead of quietly doing something else, and the one danger switch that does exist
// cannot be read as opening both classes.
func TestBruteClassHasNoUnlock(t *testing.T) {
	if _, err := parseArgs([]string{"-poc=pocs", "-allow-brute", "http://target.invalid"}); err == nil {
		t.Fatal("-allow-brute was accepted; the flag must be gone, not ignored")
	}
	dir := writeCorpus(t, map[string]string{"brute": "brute"})
	fp := startFakeProxy(t, 0x02)
	var out, errOut strings.Builder
	if code := run(context.Background(), []string{"-poc", dir, "-allow-exploit", "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut); code != 0 {
		t.Fatalf("exit = %d (%s)", code, errOut.String())
	}
	if fp.count() != 0 {
		t.Fatalf("proxy was asked for %v, want a sweep never sent", fp.seen())
	}
	if !strings.Contains(errOut.String(), "brute-unimplemented 1") {
		t.Fatalf("summary = %q, want the skip attributed to brute-unimplemented", errOut.String())
	}
}

// TestUnlockFlagReachesTheProxy shows the gate is the only thing holding the previous
// test shut: with the flag given, the same corpus does ask the proxy. The proxy still
// answers, so the scope decision has not moved into this command.
func TestUnlockFlagReachesTheProxy(t *testing.T) {
	cases := []struct {
		class, flag string
	}{
		{"write", "-allow-exploit"},
	}
	for _, c := range cases {
		t.Run(c.class, func(t *testing.T) {
			dir := writeCorpus(t, map[string]string{c.class: c.class})
			fp := startFakeProxy(t, 0x02)
			var out, errOut strings.Builder
			run(context.Background(), []string{"-poc", dir, c.flag, "http://target.invalid:8080"},
				getenvFor(fp.addr(), ""), &out, &errOut)
			if fp.count() == 0 {
				t.Fatalf("nothing was sent with %s; the flag does not unlock the class\n%s", c.flag, errOut.String())
			}
			if got := fp.seen()[0]; got != "target.invalid:8080" {
				t.Fatalf("proxy request = %q, want the name handed to the proxy unresolved", got)
			}
		})
	}
}

// TestScopeDenialIsInconclusive is the false-negative line. A proxy that refuses on
// policy grounds never contacted the target, so reporting the template as a miss would
// tell the agent the vulnerability is absent on evidence of nothing.
func TestScopeDenialIsInconclusive(t *testing.T) {
	dir := writeCorpus(t, map[string]string{"probe": "probe"})
	fp := startFakeProxy(t, 0x02)
	var out, errOut strings.Builder
	run(context.Background(), []string{"-poc", dir, "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut)
	if !strings.Contains(errOut.String(), "1 inconclusive") {
		t.Fatalf("summary = %q, want an inconclusive evaluation", errOut.String())
	}
	if !strings.Contains(errOut.String(), "0 no-hit") {
		t.Fatalf("summary = %q, a denial is not a miss", errOut.String())
	}
	if !strings.Contains(errOut.String(), "proxy-denied") {
		t.Fatalf("summary = %q, want the reason the proxy gave", errOut.String())
	}
}

// TestTargetRefusalIsNoHit is the other half: an active refusal does say something
// about the target, and is reported as a miss rather than hedged.
func TestTargetRefusalIsNoHit(t *testing.T) {
	dir := writeCorpus(t, map[string]string{"probe": "probe"})
	fp := startFakeProxy(t, 0x05)
	var out, errOut strings.Builder
	run(context.Background(), []string{"-poc", dir, "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut)
	if !strings.Contains(errOut.String(), "1 no-hit") || !strings.Contains(errOut.String(), "0 inconclusive") {
		t.Fatalf("summary = %q, want a refusal reported as a miss", errOut.String())
	}
}

// TestMissingManifestSendsNothing covers the fail-closed half of the gate. A corpus
// without its classification file cannot be gated, so the run must end before the
// proxy is asked.
func TestMissingManifestSendsNothing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe.yaml"), []byte(withFixtureHeader("rules:\n  r0:\n    stop_if_match: true\n    request:\n      path: /\n    expression: response.status == 42424\n")), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	fp := startFakeProxy(t, 0x00)
	var out, errOut strings.Builder
	code := run(context.Background(), []string{"-poc", dir, "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want a configuration failure", code)
	}
	if fp.count() != 0 {
		t.Fatalf("proxy was asked for %v without a manifest", fp.seen())
	}
	if !strings.Contains(errOut.String(), manifestName) {
		t.Fatalf("error = %q, want it to name the file that is missing", errOut.String())
	}
}

// TestUnmanifestedTemplateIsSkipped keeps the per-template rule: a corpus whose
// manifest predates an added template must skip that template, not guess it is safe.
func TestUnmanifestedTemplateIsSkipped(t *testing.T) {
	dir := writeCorpus(t, map[string]string{"probe": "probe"})
	if err := os.WriteFile(filepath.Join(dir, "added-later.yaml"), []byte(withFixtureHeader("rules:\n  r0:\n    stop_if_match: true\n    request:\n      path: /\n    expression: response.status == 42424\n")), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	fp := startFakeProxy(t, 0x02)
	var out, errOut strings.Builder
	run(context.Background(), []string{"-poc", dir, "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut)
	if !strings.Contains(errOut.String(), poc.ReasonUnclassified+" 1") {
		t.Fatalf("summary = %q, want the new template skipped as unclassified", errOut.String())
	}
	if fp.count() != 1 {
		t.Fatalf("proxy saw %v, want only the classified template sent", fp.seen())
	}
}

// TestCorpusResolutionPrecedence pins the three levels and the failure text. The
// default points inside the worker image; outside it the message has to say how to
// point at a corpus rather than only naming a missing directory.
func TestCorpusResolutionPrecedence(t *testing.T) {
	flagged := t.TempDir()
	envDir := t.TempDir()
	if _, err := resolveCorpus(flagged, func(string) string { return envDir }); err != nil {
		t.Fatalf("flag: %v", err)
	}
	got, err := resolveCorpus("", func(k string) string {
		if k == "POCS_DIR" {
			return envDir
		}
		return ""
	})
	if err != nil || got != envDir {
		t.Fatalf("env = %q, %v, want %s", got, err, envDir)
	}
	missing, err := resolveCorpus("/nonexistent/pocs", func(string) string { return "" })
	if err == nil {
		t.Fatalf("resolved %s without a corpus there", missing)
	}
	for _, want := range []string{"-poc", "POCS_DIR", "pocs/"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %s", err, want)
		}
	}
}

func TestParseArgsShapes(t *testing.T) {
	if _, err := parseArgs([]string{"-nuclei", "http://target.invalid"}); err == nil {
		t.Fatal("an unknown option was accepted")
	}
	if _, err := parseArgs([]string{"-poc", "x"}); err == nil {
		t.Fatal("a run with no target proceeded")
	}
	if _, err := parseArgs([]string{"-o"}); err == nil {
		t.Fatal("a flag with no value was accepted")
	}
	o, err := parseArgs([]string{"-poc=pocs", "-o=hits.jsonl", "-evidence=ev", "-allow-exploit", "-v", "https://target.invalid", "svc.invalid:6379"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if o.corpusFlag != "pocs" || o.outPath != "hits.jsonl" || o.evidDir != "ev" || !o.allowWrite || !o.verbose {
		t.Fatalf("options = %+v", o)
	}
	if len(o.targets) != 2 || o.targets[0].Scheme != "https" || o.targets[0].Port != 443 || o.targets[1].Port != 6379 {
		t.Fatalf("targets = %+v", o.targets)
	}
}

// TestExpiredBudgetKeepsTheResultsAndSaysSo pins the exit code and the wording: a run
// cut short is a partial answer, and the reader has to be told which parts are missing.
func TestExpiredBudgetKeepsTheResultsAndSaysSo(t *testing.T) {
	dir := writeCorpus(t, map[string]string{"probe": "probe"})
	fp := startFakeProxy(t, 0x02)
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	var out, errOut strings.Builder
	code := run(ctx, []string{"-poc", dir, "-o", filepath.Join(t.TempDir(), "hits.jsonl"), "http://target.invalid:8080"},
		getenvFor(fp.addr(), ""), &out, &errOut)
	if code != 2 {
		t.Fatalf("exit = %d, want the truncated code (%s)", code, errOut.String())
	}
	for _, want := range []string{"truncated", "not evidence"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("summary = %q, want it to say %s", errOut.String(), want)
		}
	}
}

func TestNoProxyMeansNothingSent(t *testing.T) {
	dir := writeCorpus(t, map[string]string{"probe": "probe"})
	var out, errOut strings.Builder
	code := run(context.Background(), []string{"-poc", dir, "http://target.invalid:8080"},
		getenvFor("", ""), &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want a refusal to run without the task proxy", code)
	}
	if !strings.Contains(errOut.String(), "Nothing was sent") {
		t.Fatalf("error = %q, want it to state that nothing happened", errOut.String())
	}
}

// The worker image ships this tool under its own name, with the corpus that feeds it.
// Two things are locked here: the binary is not installed as a substitute for another
// program (unlike artex-nmap, which deliberately shadows nmap), and the default corpus
// path the command falls back to is the directory the image actually creates. If the
// image stops copying the templates, the tool is present and useless, which is the
// ghost-tool failure the nuclei-scan skill already has.
func TestWorkerImageInstallsPocTool(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile.worker"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(raw)
	for _, want := range []string{
		"COPY cmd/artex-poc/ ./cmd/artex-poc/",
		"-o /out/artex-poc ./cmd/artex-poc",
		"COPY --from=wrap-build /out/artex-poc /usr/local/bin/artex-poc",
		"chmod 0755 /usr/local/bin/artex-poc",
		"COPY pocs/ /opt/pocs/",
		"POCS_DIR=/opt/pocs",
	} {
		if !strings.Contains(df, want) {
			t.Fatalf("Dockerfile.worker lacks %q", want)
		}
	}
	for _, alias := range []string{"nmap", "nuclei", "httpx"} {
		if strings.Contains(df, "/out/artex-poc /usr/local/bin/"+alias) {
			t.Fatalf("artex-poc must not be installed as %s", alias)
		}
	}
	if defaultPocDir != "/opt/pocs" {
		t.Fatalf("defaultPocDir = %q, want the path the image writes the corpus to", defaultPocDir)
	}
}

func TestHelpStatesTheDefaultSurface(t *testing.T) {
	var out, errOut strings.Builder
	if code := run(context.Background(), []string{"-h"}, func(string) string { return "" }, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	for _, want := range []string{"-allow-exploit", "read-only", "brute-unimplemented", strconv.Itoa(poc.MaxTemplates), ingestHint} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help omits %q:\n%s", want, out.String())
		}
	}
}

// ingestHint is the sentence that tells the agent what to do with the file. A tool
// whose output nobody knows how to ingest is a tool whose findings never reach the graph.
const ingestHint = "ingest_scan_output"

// gradedResult is a 404 that matched a body signature and was graded away. The verdict is
// the same one a target that has nothing to do reports, so the only thing separating "not
// vulnerable" from "matched and proved nothing" is what these two functions print.
func gradedResult() poc.Result {
	return poc.Result{
		Verdict: poc.VerdictNoHit,
		Poc:     &poc.Poc{ID: "graded-demo", File: "graded-demo.yaml"},
		Target:  poc.Target{Scheme: "http", Host: "target.invalid", Port: 8080},
		URL:     "http://target.invalid:8080/missing",
		Suppressed: []string{
			poc.ReasonSoft404 + ": rule r0 held on the body alone at 404",
		},
	}
}

// cleanResult is the negative a graded match is easily mistaken for: nothing matched, and
// nothing was thrown away to reach that answer.
func cleanResult() poc.Result {
	return poc.Result{
		Verdict: poc.VerdictNoHit,
		Poc:     &poc.Poc{ID: "clean", File: "clean.yaml"},
		Target:  poc.Target{Scheme: "http", Host: "target.invalid", Port: 8080},
		URL:     "http://target.invalid:8080/",
	}
}

func hitResult() poc.Result {
	return poc.Result{
		Verdict: poc.VerdictHit,
		Poc:     &poc.Poc{ID: "real-hit", File: "real-hit.yaml"},
		Target:  poc.Target{Scheme: "http", Host: "target.invalid", Port: 8080},
		URL:     "http://target.invalid:8080/debug",
		Rule:    "r0",
	}
}

func TestGradedMatchIsCountedApartFromACleanNegative(t *testing.T) {
	results := []poc.Result{gradedResult(), cleanResult()}
	sum := summary(results, false)
	if !strings.Contains(sum, "2 no-hit") {
		t.Fatalf("summary = %q, want both still counted as negatives\n%s", sum, sum)
	}
	want := "1 no-hit came from a match graded away as " + poc.ReasonSoft404
	if !strings.Contains(sum, want) {
		t.Fatalf("summary = %q, want %q", sum, want)
	}

	// The clause belongs only to runs that graded something; a clean sweep must not
	// acquire vocabulary it did not earn.
	if s := summary([]poc.Result{cleanResult()}, false); strings.Contains(s, "graded") {
		t.Fatalf("summary of a clean negative mentions grading: %q", s)
	}

	// A chain can grade one rule away and still hit on another. That run answered the
	// reader's question, so it must not also be counted as a suppressed negative.
	mixed := hitResult()
	mixed.Suppressed = gradedResult().Suppressed
	if s := summary([]poc.Result{mixed}, false); strings.Contains(s, "graded") {
		t.Fatalf("summary of a hit whose chain graded one rule mentions grading: %q", s)
	}
}

func TestGradedMatchDetailNeedsVerbose(t *testing.T) {
	results := []poc.Result{gradedResult()}
	var quiet strings.Builder
	writeHitsTo(&quiet, results, nil, false)
	if quiet.Len() != 0 {
		t.Fatalf("quiet output = %q, want nothing: a graded match is not a hit", quiet.String())
	}

	var out strings.Builder
	writeHitsTo(&out, results, nil, true)
	text := out.String()
	if strings.Contains(text, "HIT ") {
		t.Fatalf("a graded match must never print as a hit:\n%s", text)
	}
	if !strings.Contains(text, "GRADED graded-demo on http://target.invalid:8080/missing") {
		t.Fatalf("verbose output omits the graded detail:\n%s", text)
	}
	if !strings.Contains(text, poc.ReasonSoft404) {
		t.Fatalf("verbose output omits the reason code:\n%s", text)
	}
}

func TestGradedMatchStaysOutOfEveryDeliverable(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "hits.jsonl")
	results := []poc.Result{gradedResult(), hitResult()}

	n, err := writeHits(out, results, "test-run")
	if err != nil {
		t.Fatalf("writeHits: %v", err)
	}
	if n != 1 {
		t.Fatalf("hits written = %d, want only the real hit", n)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read hits: %v", err)
	}
	if strings.Contains(string(data), "graded-demo") {
		t.Fatalf("the graded match reached the nuclei JSONL, where it would become a finding:\n%s", data)
	}
	if !strings.Contains(string(data), "real-hit") {
		t.Fatalf("the real hit is missing from the JSONL:\n%s", data)
	}
}
