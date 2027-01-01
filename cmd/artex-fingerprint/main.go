// Command artex-fingerprint identifies the service behind an open TCP port and
// reports it as nmap -oX XML, so ingest_scan_output folds the result into the
// asset graph without a second ingestion path. It is installed in the task
// worker image (Dockerfile.worker) as /usr/local/bin/artex-fingerprint.
//
// The worker has no default route. Its only way out is the task egress proxy
// named by ALL_PROXY, which applies the task scope, the never-list and the audit
// log. Every connection this command makes is one SOCKS5 CONNECT through that
// proxy, so the proxy still decides every connection and nothing here widens the
// scope: a target the scope denies stays denied.
//
// Reply codes are read the way artex-nmap reads them, because the distinction is
// the whole point. 0x00 proves the port accepted. 0x05 proves the target refused.
// Every other code, 0x02 (not allowed by ruleset: out of scope or denylisted)
// included, proves nothing about the port and is reported as inconclusive, never
// as closed or filtered.
//
// By default only passive evidence is collected: connect, read what the server
// says unprompted, attempt a TLS handshake, issue one HEAD. The nmap-style
// active command probes stay off unless -active is given, because they speak
// protocol drafts to a service that may not be ours to speak to, and several of
// them create state on the far side.
//
// This is not nmap -sV. It runs a fixed set of probes, not nmap's version corpus,
// so an empty product means this tool did not recognise the service, not that
// the service is unknown.
package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/fingerprint"
	"github.com/Autumn-27/artex/internal/socksconn"
)

const (
	// maxEndpoints bounds the target:port pairs one run fingerprints. Each can
	// open several connections, so this is the real cap on outbound work.
	maxEndpoints = 256
	inFlight     = 8
	// endpointTimeout backstops the prober's own per-port budget.
	endpointTimeout = 4 * time.Second
	// runBudget bounds the whole run; SIGTERM cuts it short earlier.
	runBudget = 4 * time.Minute

	maxPortsPerTarget = 1024

	stateOpen   = "open"
	stateClosed = "closed"
	// stateUnknown is emitted instead of nmap's "filtered": a port the proxy
	// would not carry is not evidence of a firewall.
	stateUnknown    = "inconclusive"
	reasonConnected = "proxy-connect"
	reasonRefused   = socksconn.ReasonRefused
)

const supportedHelp = "Supported: -oX <file>, -active, -v, and targets as host:ports where ports is a comma list of N or A-B. Ports are required: run nmap first to find open ones."

const bypassNote = "Do not run /usr/bin/nmap instead: the worker has no direct route, so its filtered or net-unreach results are inconclusive, not evidence."

const notNmapNote = "Product and version come from a fixed probe set, not nmap's version corpus: an empty product means not recognised here, not unknown."

type options struct {
	args    []string
	targets []target
	xmlPath string
	active  bool
	verbose bool
}

type target struct {
	host  string
	ports []int
}

// verdict is one port's outcome. connected and refused say what the proxy
// proved; res carries the fingerprint itself.
type verdict struct {
	host      string
	port      int
	connected bool
	refused   bool
	reason    string
	res       *fingerprint.Result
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
		fmt.Fprintf(stdout, "artex-fingerprint (ARTEX task-proxy service fingerprinting, nmap-XML output)\nFingerprints services on known-open TCP ports through the task egress proxy (ALL_PROXY).\n%s\n%s\n%s\n", supportedHelp, bypassNote, notNmapNote)
		return 0
	}
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "artex-fingerprint: %v\nNothing was probed.\n", err)
		return 1
	}
	proxy, err := socksconn.FromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "artex-fingerprint: %v\nNothing was probed: every connection must go through the task proxy.\n", err)
		return 1
	}
	proxy.Timeout = endpointTimeout
	results, cutOff := scan(ctx, proxy, opts)
	if opts.xmlPath != "" {
		if err := os.WriteFile(opts.xmlPath, renderXML(opts, results), 0o600); err != nil {
			fmt.Fprintf(stderr, "artex-fingerprint: cannot write %s: %v\n", opts.xmlPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s (%d port(s) probed). Ingest with ingest_scan_output format=nmap-xml.\n", opts.xmlPath, len(results))
	}
	if opts.xmlPath == "" || opts.verbose {
		writeHuman(stdout, results, cutOff)
	}
	if cutOff != "" {
		fmt.Fprintf(stderr, "artex-fingerprint: run ended early (%s); ports not listed were never probed, which is not evidence about them.\n", cutOff)
		return 2
	}
	return 0
}

func parseArgs(args []string) (*options, error) {
	o := &options{args: append([]string(nil), args...)}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-oX":
			if i+1 >= len(args) {
				return nil, errors.New("-oX needs a file")
			}
			i++
			o.xmlPath = args[i]
		case strings.HasPrefix(a, "-oX="):
			o.xmlPath = strings.TrimPrefix(a, "-oX=")
		case a == "-active":
			o.active = true
		case a == "-v" || a == "-vv":
			o.verbose = true
		case a == "-sV" || a == "-sT" || a == "-Pn" || a == "-n" || a == "--open":
			// Tolerated: these describe the transport this command already uses.
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("unsupported option %q. %s", a, supportedHelp)
		default:
			t, err := parseTarget(a)
			if err != nil {
				return nil, err
			}
			o.targets = append(o.targets, t)
		}
	}
	if len(o.targets) == 0 {
		return nil, errors.New("no target given. " + supportedHelp)
	}
	total := 0
	for _, t := range o.targets {
		total += len(t.ports)
	}
	if total > maxEndpoints {
		return nil, fmt.Errorf("%d ports given, at most %d per run; narrow the range or run it in parts", total, maxEndpoints)
	}
	return o, nil
}

// parseTarget splits host:ports. Ports are mandatory: this fingerprints a port
// someone already found, and inventing a default list would turn every call into
// an unasked-for sweep of the host.
func parseTarget(spec string) (target, error) {
	host, portSpec, err := splitHostPorts(spec)
	if err != nil {
		return target{}, err
	}
	if host == "" {
		return target{}, fmt.Errorf("target %q has no host", spec)
	}
	if portSpec == "" {
		return target{}, fmt.Errorf("target %q has no ports; give host:ports (run nmap to find open ones first)", spec)
	}
	if ip, perr := netip.ParseAddr(host); perr == nil && ip.Zone() != "" {
		return target{}, fmt.Errorf("target %q uses an IPv6 zone, which the task proxy cannot route", spec)
	}
	ports, err := parsePorts(portSpec)
	if err != nil {
		return target{}, fmt.Errorf("target %q: %w", spec, err)
	}
	return target{host: host, ports: ports}, nil
}

func splitHostPorts(spec string) (host, ports string, err error) {
	if strings.HasPrefix(spec, "[") {
		end := strings.IndexByte(spec, ']')
		if end < 0 {
			return "", "", fmt.Errorf("target %q has an unclosed bracket", spec)
		}
		rest := spec[end+1:]
		if rest == "" {
			return spec[1:end], "", nil
		}
		if rest[0] != ':' {
			return "", "", fmt.Errorf("target %q has junk after the bracketed address", spec)
		}
		return spec[1:end], rest[1:], nil
	}
	// One colon means host:ports here; a bare IPv6 address has none.
	if strings.Count(spec, ":") == 1 {
		i := strings.IndexByte(spec, ':')
		return spec[:i], spec[i+1:], nil
	}
	return spec, "", nil
}

func parsePorts(spec string) ([]int, error) {
	set := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if dash := strings.IndexByte(part, '-'); dash >= 0 {
			lo, hi = part[:dash], part[dash+1:]
		}
		l, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("bad port %q", part)
		}
		h := l
		if strings.TrimSpace(hi) != lo {
			if h, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
				return nil, fmt.Errorf("bad port range %q", part)
			}
		}
		if l < 1 || h > 65535 || h < l {
			return nil, fmt.Errorf("port range %q outside 1-65535", part)
		}
		if h-l+1 > maxPortsPerTarget {
			return nil, fmt.Errorf("range %q spans %d ports, at most %d per target", part, h-l+1, maxPortsPerTarget)
		}
		for p := l; p <= h; p++ {
			set[p] = true
		}
	}
	if len(set) == 0 {
		return nil, errors.New("no ports")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

type job struct {
	host string
	port int
}

func scan(parent context.Context, proxy *socksconn.Dialer, o *options) ([]verdict, string) {
	ctx, cancel := context.WithTimeout(parent, runBudget)
	defer cancel()
	var jobs []job
	for _, t := range o.targets {
		for _, p := range t.ports {
			jobs = append(jobs, job{t.host, p})
		}
	}
	out := make([]verdict, len(jobs))
	cutOff := ""
	sem := make(chan struct{}, inFlight)
	var wg sync.WaitGroup
	for i := range jobs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			cutOff = "budget or signal"
		}
		if cutOff != "" {
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = probeOne(ctx, proxy, jobs[i].host, jobs[i].port, o.active)
		}(i)
	}
	wg.Wait()
	if cutOff == "" && parent.Err() != nil {
		cutOff = "stopped"
	}
	// A verdict with no result was never run; it is not evidence of anything.
	done := out[:0]
	for _, v := range out {
		if v.res != nil {
			done = append(done, v)
		}
	}
	return done, cutOff
}

// probeOne fingerprints one port. Each port gets its own dialer and prober: the
// dialer records how the first connection ended, which is what decides the port
// state, and that record must not be shared across ports.
func probeOne(ctx context.Context, proxy *socksconn.Dialer, host string, port int, active bool) verdict {
	d := &endpointDialer{dial: proxy}
	pctx, cancel := context.WithTimeout(ctx, endpointTimeout)
	defer cancel()
	res := fingerprint.New(d, fingerprint.Options{DisableActive: !active}).Probe(pctx, host, port)
	v := verdict{host: host, port: port, res: res, connected: d.connected, refused: d.refused, reason: d.reason}
	if !v.connected && !v.refused && v.reason == "" {
		v.reason = socksconn.ReasonProxyUnreachable
	}
	return v
}

// ---------------------------------------------------------------------------
// SOCKS5 CONNECT through the task proxy
// ---------------------------------------------------------------------------

// endpointDialer wraps the shared task-proxy dialer and remembers how the first
// attempt ended. It is used from exactly one goroutine, so it needs no locking.
// A successful dial is never forgotten: once one connection landed, the port is
// open regardless of what a later probe attempt did.
type endpointDialer struct {
	dial      *socksconn.Dialer
	connected bool
	refused   bool
	reason    string
}

func (d *endpointDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.dial.DialContext(ctx, network, addr)
	d.note(err)
	return conn, err
}

// note folds a dial outcome into the record. What a proxy proved is never
// un-proved by a later attempt: a refusal the target actually sent stays, even if
// a subsequent connection is denied on policy grounds, because the first answer
// was real evidence about the port and the second says nothing about it.
func (d *endpointDialer) note(err error) {
	if err == nil {
		d.connected, d.refused, d.reason = true, false, ""
		return
	}
	if d.connected {
		return
	}
	var reply *socksconn.ReplyError
	if errors.As(err, &reply) {
		d.reason = socksconn.Reason(err)
		d.refused = d.refused || socksconn.Refused(err)
		return
	}
	if d.reason == "" {
		d.reason = socksconn.Reason(err)
	}
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

type xState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type xService struct {
	Name    string `xml:"name,attr,omitempty"`
	Product string `xml:"product,attr,omitempty"`
	Version string `xml:"version,attr,omitempty"`
	Tunnel  string `xml:"tunnel,attr,omitempty"`
	Method  string `xml:"method,attr"`
	Conf    int    `xml:"conf,attr"`
}

type xPort struct {
	Protocol string    `xml:"protocol,attr"`
	PortID   int       `xml:"portid,attr"`
	State    xState    `xml:"state"`
	Service  *xService `xml:"service,omitempty"`
}

type xAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type xHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type xHost struct {
	Status    xState      `xml:"status"`
	Address   *xAddr      `xml:"address,omitempty"`
	Hostnames []xHostname `xml:"hostnames>hostname"`
	Ports     []xPort     `xml:"ports>port"`
}

type xRun struct {
	XMLName  xml.Name `xml:"nmaprun"`
	Scanner  string   `xml:"scanner,attr"`
	Args     string   `xml:"args,attr"`
	Version  string   `xml:"version,attr"`
	ScanInfo struct {
		Type     string `xml:"type,attr"`
		Protocol string `xml:"protocol,attr"`
	} `xml:"scaninfo"`
	Hosts []xHost `xml:"host"`
}

// portState turns a verdict into the nmap state and reason. Only a connection the
// proxy actually established reads open, and only a refusal by the target reads
// closed; a ruleset denial and every other failure stay inconclusive, so a port
// outside the scope can never be recorded as closed.
func (v verdict) portState() (string, string) {
	switch {
	case v.connected:
		return stateOpen, reasonConnected
	case v.refused:
		return stateClosed, reasonRefused
	default:
		return stateUnknown, v.reason
	}
}

// nmapService maps the fingerprint onto nmap's service attributes. conf mirrors
// the verdict strength: nmap uses method table for a port-name guess and conf 10
// for a unique protocol signature, so the same scale carries over.
func nmapService(v verdict) xService {
	s := xService{Method: "probed", Conf: 0}
	if v.res == nil {
		s.Name = "unknown"
		return s
	}
	s.Name, s.Product, s.Version = printableToken(v.res.Service), printableToken(v.res.Product), printableToken(v.res.Version)
	if v.res.TLS && s.Name == "https" {
		// nmap writes TLS-wrapped HTTP as http over an ssl tunnel.
		s.Name, s.Tunnel = "http", "ssl"
	}
	switch v.res.Confidence {
	case fingerprint.ConfidenceCertain:
		s.Method, s.Conf = "probed", 10
	case fingerprint.ConfidenceProbable:
		s.Method, s.Conf = "probed", 6
	case fingerprint.ConfidencePortOnly:
		s.Method, s.Conf = "table", 3
	}
	if s.Name == "" {
		s.Name = "unknown"
	}
	return s
}

// reServiceToken is the character set an nmap service attribute carries. Product
// and version are regex captures over raw banner bytes, not over the sanitized
// banner, so an escape sequence could otherwise reach both the XML file and the
// terminal echoing it. A value outside the set is dropped rather than scrubbed:
// a partial identification is not the same claim as a clean one.
var reServiceToken = regexp.MustCompile(`^[\x20-\x7e]{1,128}$`)

func printableToken(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if !reServiceToken.MatchString(s) {
		return ""
	}
	return s
}

// renderXML emits nmap-XML for ingest_scan_output format=nmap-xml. A host is
// "up" when a port was reached or refused, since a refusal is an answer. A host
// whose ports were all denied carries status "unknown", so ingestion records no
// open-port claim for it.
func renderXML(o *options, results []verdict) []byte {
	run := xRun{
		Scanner: "artex-fingerprint",
		Args:    strings.Join(append([]string{"artex-fingerprint"}, o.args...), " "),
		Version: "task-proxy-probe",
	}
	run.ScanInfo.Type, run.ScanInfo.Protocol = "service-probe", "tcp"
	type hostAcc struct {
		ports   []xPort
		up      bool
		reached string
	}
	order := []string{}
	acc := map[string]*hostAcc{}
	for _, v := range results {
		a := acc[v.host]
		if a == nil {
			a = &hostAcc{}
			acc[v.host] = a
			order = append(order, v.host)
		}
		state, reason := v.portState()
		xp := xPort{Protocol: "tcp", PortID: v.port, State: xState{State: state, Reason: reason}}
		if state == stateOpen {
			// A service element claims an identification. Only a port the proxy
			// carried has one; the others carry their state and nothing more.
			svc := nmapService(v)
			xp.Service = &svc
		}
		a.ports = append(a.ports, xp)
		switch state {
		case stateOpen:
			a.up, a.reached = true, reasonConnected
		case stateClosed:
			if !a.up {
				a.up, a.reached = true, reasonRefused
			}
		}
	}
	for _, host := range order {
		a := acc[host]
		h := xHost{Status: xState{State: "unknown", Reason: "no-port-reached"}}
		if a.up {
			h.Status = xState{State: "up", Reason: a.reached}
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			typ := "ipv4"
			if ip.Is6() {
				typ = "ipv6"
			}
			h.Address = &xAddr{Addr: ip.String(), AddrType: typ}
		} else {
			h.Hostnames = []xHostname{{Name: host, Type: "user"}}
		}
		sort.Slice(a.ports, func(i, j int) bool { return a.ports[i].PortID < a.ports[j].PortID })
		h.Ports = a.ports
		run.Hosts = append(run.Hosts, h)
	}
	raw, _ := xml.MarshalIndent(run, "", " ")
	return append(append([]byte(xml.Header), raw...), '\n')
}

func writeHuman(w io.Writer, results []verdict, cutOff string) {
	fmt.Fprintf(w, "# artex-fingerprint: %d port(s) through the task egress proxy\n", len(results))
	fmt.Fprintf(w, "# %s\n", notNmapNote)
	for _, v := range results {
		state, reason := v.portState()
		s := nmapService(v)
		line := fmt.Sprintf("%s:%-5d tcp  %s", v.host, v.port, state)
		if ident := strings.Join(strings.Fields(s.Name+" "+s.Product+" "+s.Version), " "); ident != "unknown" {
			line += "  " + ident
		}
		if s.Tunnel == "ssl" {
			line += " [tls]"
		}
		if state != stateOpen {
			line += " (" + reason + ")"
		}
		fmt.Fprintln(w, line)
	}
	if cutOff != "" {
		fmt.Fprintf(w, "# run ended early (%s): unlisted ports were never probed\n", cutOff)
	}
}
