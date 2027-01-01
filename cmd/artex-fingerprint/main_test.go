package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/fingerprint"
	"github.com/Autumn-27/artex/internal/socksconn"
)

// ---------------------------------------------------------------------------
// Fake task egress proxy
// ---------------------------------------------------------------------------

// proxyTarget is what the fake proxy does for one requested destination: the
// RFC 1928 reply code, and the bytes it hands the tunnel after a granted
// CONNECT. Everything stays on loopback and every destination is synthetic.
type proxyTarget struct {
	reply  byte
	banner []byte
}

type fakeProxy struct {
	ln       net.Listener
	targets  map[string]proxyTarget
	fallback byte

	mu     sync.Mutex
	conns  map[string]int
	writes map[string]int
}

func startFakeProxy(t *testing.T, targets map[string]proxyTarget, fallback byte) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("loopback listen: %v", err)
	}
	p := &fakeProxy{
		ln:       ln,
		targets:  targets,
		fallback: fallback,
		conns:    map[string]int{},
		writes:   map[string]int{},
	}
	go p.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *fakeProxy) addr() string { return p.ln.Addr().String() }

// proxyDialerAt points a dialer at a fake task proxy with the timeout run()
// installs, so the probe tests exercise the shared SOCKS5 path itself.
func proxyDialerAt(addr string) *socksconn.Dialer {
	return &socksconn.Dialer{Proxy: addr, Timeout: endpointTimeout}
}

func (p *fakeProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *fakeProxy) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	var greeting [3]byte
	if _, err := io.ReadFull(br, greeting[:]); err != nil {
		return
	}
	if greeting[0] != 0x05 || greeting[2] != 0x00 {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	host, err := readProxyRequestAddr(br, head[3])
	if err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	dst := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:]))))
	target, ok := p.targets[dst]
	if !ok {
		target = proxyTarget{reply: p.fallback}
	}
	p.mu.Lock()
	p.conns[dst]++
	p.mu.Unlock()
	if _, err := c.Write([]byte{0x05, target.reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if target.reply != 0x00 {
		return
	}
	if len(target.banner) > 0 {
		if _, err := c.Write(target.banner); err != nil {
			return
		}
	}
	// Anything the scanner sends back through a granted tunnel is an active
	// probe payload; the passive default must produce none of these.
	for {
		var buf [512]byte
		n, err := c.Read(buf[:])
		p.mu.Lock()
		p.writes[dst] += n
		p.mu.Unlock()
		if err != nil || n == 0 {
			return
		}
	}
}

func (p *fakeProxy) count(m map[string]int, dst string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return m[dst]
}

func readProxyRequestAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	default:
		return "", fmt.Errorf("bad atyp %d", atyp)
	}
}

// ---------------------------------------------------------------------------
// Verdict classification: the security-relevant part
// ---------------------------------------------------------------------------

// A ruleset denial (0x02) is the proxy enforcing task scope. Reading it as
// closed would turn "we are not allowed to ask" into "nothing is listening",
// which is exactly the false negative a scanner must never produce.
// fpResult builds a verdict payload without restating every Result field.
func fpResult(service, product, version string, tls bool, confidence int) *fingerprint.Result {
	return &fingerprint.Result{Service: service, Product: product, Version: version, TLS: tls, Confidence: confidence}
}

func TestScopeDenialNeverReadsClosed(t *testing.T) {
	dst := "127.0.0.1:8080"
	for _, tc := range []struct {
		name       string
		code       byte
		wantState  string
		wantReason string
	}{
		{"denied by ruleset", 0x02, stateUnknown, "proxy-denied"},
		{"net unreachable", 0x03, stateUnknown, "net-unreach"},
		{"host unreachable", 0x04, stateUnknown, "host-unreach"},
		{"proxy timeout", 0x06, stateUnknown, "proxy-timeout"},
		{"general failure", 0x01, stateUnknown, "proxy-failure"},
		{"refused by target", 0x05, stateClosed, reasonRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startFakeProxy(t, map[string]proxyTarget{dst: {reply: tc.code}}, 0x01)
			v := probeOne(context.Background(), proxyDialerAt(p.addr()), "127.0.0.1", 8080, false)
			state, reason := v.portState()
			if state != tc.wantState || reason != tc.wantReason {
				t.Fatalf("reply 0x%02x -> %s/%s, want %s/%s", tc.code, state, reason, tc.wantState, tc.wantReason)
			}
			if tc.code != 0x05 && state == stateClosed {
				t.Fatalf("reply 0x%02x read as closed", tc.code)
			}
			if state == stateOpen {
				t.Fatalf("reply 0x%02x read as open", tc.code)
			}
		})
	}
}

func TestGrantedConnectIdentifiesService(t *testing.T) {
	dst := "127.0.0.1:8081"
	banner := []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
	p := startFakeProxy(t, map[string]proxyTarget{dst: {reply: 0x00, banner: banner}}, 0x01)
	v := probeOne(context.Background(), proxyDialerAt(p.addr()), "127.0.0.1", 8081, false)
	if state, reason := v.portState(); state != stateOpen || reason != reasonConnected {
		t.Fatalf("state %s/%s, want open/%s", state, reason, reasonConnected)
	}
	if v.res.Service != "ssh" {
		t.Fatalf("service %q, want ssh (result: %+v)", v.res.Service, v.res)
	}
	if v.res.Confidence != 3 {
		t.Errorf("confidence %d, want 3 for a protocol banner", v.res.Confidence)
	}
	svc := nmapService(v)
	if svc.Method != "probed" || svc.Conf != 10 {
		t.Errorf("service attrs %s/%d, want probed/10", svc.Method, svc.Conf)
	}
}

// The passive default must not send protocol payloads. An open port with nothing
// to say stays unread, and that is recorded as an inconclusive read of the port,
// not as a guess.
func TestPassiveDefaultSendsNoProbes(t *testing.T) {
	dst := "127.0.0.1:8082"
	p := startFakeProxy(t, map[string]proxyTarget{dst: {reply: 0x00}}, 0x01)
	v := probeOne(context.Background(), proxyDialerAt(p.addr()), "127.0.0.1", 8082, false)
	if state, _ := v.portState(); state != stateOpen {
		t.Fatalf("a granted tunnel must read open, got %s", state)
	}
	// The tunnel is closed by the caller before this is read, so any write the
	// proxy saw happened during the probe.
	if got := p.count(p.writes, dst); got != 0 {
		t.Fatalf("passive mode sent %d bytes of probe payload to a silent port", got)
	}
	for _, id := range v.res.Probes {
		if id != "banner" && id != "tls" && id != "http" {
			t.Errorf("passive mode ran probe %q", id)
		}
	}
}

func TestActiveFlagRunsCommandProbes(t *testing.T) {
	dst := "127.0.0.1:8083"
	p := startFakeProxy(t, map[string]proxyTarget{dst: {reply: 0x00}}, 0x01)
	v := probeOne(context.Background(), proxyDialerAt(p.addr()), "127.0.0.1", 8083, true)
	if v.res == nil {
		t.Fatal("no result recorded")
	}
	if got := p.count(p.writes, dst); got == 0 {
		t.Fatal("-active sent no probe payload; the flag does nothing")
	}
}

// A second, failed dial must not undo a connection that already landed.
func TestLaterDialFailureKeepsOpen(t *testing.T) {
	d := &endpointDialer{dial: proxyDialerAt("127.0.0.1:1")}
	d.note(nil)
	d.note(&socksconn.ReplyError{Code: 0x02})
	if !d.connected || d.refused || d.reason != "" {
		t.Fatalf("connected=%v refused=%v reason=%q, want the first success to hold", d.connected, d.refused, d.reason)
	}
}

// The shared reply-code table is the only thing that makes a policy denial
// distinguishable from a target answer, so it is now exercised from this command
// too. A 0x05 the target really sent must survive a later denial: the refusal was
// evidence about the port, the denial is evidence about nothing.
func TestRefusalSurvivesALaterDenial(t *testing.T) {
	d := &endpointDialer{dial: proxyDialerAt("127.0.0.1:1")}
	d.note(&socksconn.ReplyError{Code: 0x05})
	d.note(&socksconn.ReplyError{Code: 0x02})
	state, reason := verdict{refused: d.refused, reason: d.reason}.portState()
	if state != stateClosed || reason != reasonRefused {
		t.Fatalf("state=%q reason=%q, want %q/%q", state, reason, stateClosed, reasonRefused)
	}
}

// ---------------------------------------------------------------------------
// XML output and ingest compatibility
// ---------------------------------------------------------------------------

// nmapIngestHost mirrors the struct agent/scan_ingest.go decodes. If an
// attribute name here drifts from what that parser reads, the tool silently
// produces an empty graph, so the mirror is the contract test.
type nmapIngestHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    string `xml:"portid,attr"`
		State struct {
			State  string `xml:"state,attr"`
			Reason string `xml:"reason,attr"`
		} `xml:"state"`
		Svc struct {
			Name    string `xml:"name,attr"`
			Product string `xml:"product,attr"`
			Version string `xml:"version,attr"`
			Tunnel  string `xml:"tunnel,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

func decodeRendered(t *testing.T, out []byte) (bool, []nmapIngestHost) {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(out))
	root := false
	var hosts []nmapIngestHost
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("rendered output is not well-formed XML: %v", err)
		}
		se, ok := tok.(xml.StartElement)
		root = root || (ok && se.Name.Local == "nmaprun")
		if !ok || se.Name.Local != "host" {
			continue
		}
		var h nmapIngestHost
		if err := dec.DecodeElement(&h, &se); err != nil {
			t.Fatalf("host element does not decode: %v", err)
		}
		hosts = append(hosts, h)
	}
	if !root {
		t.Fatal("no nmaprun element: ingest_scan_output would reject the file")
	}
	return root, hosts
}

func TestRenderXMLRoundTripsThroughTheIngestParser(t *testing.T) {
	o := &options{args: []string{"-oX", "fp.xml", "127.0.0.1:8080"}}
	results := []verdict{
		{host: "127.0.0.1", port: 8080, connected: true, reason: reasonConnected,
			res: fpResult("http", "nginx", "1.18.0", false, 3)},
		{host: "127.0.0.1", port: 8443, connected: true, reason: reasonConnected,
			res: fpResult("https", "nginx", "1.18.0", true, 3)},
		{host: "127.0.0.1", port: 9999, reason: "proxy-denied"},
	}
	_, hosts := decodeRendered(t, renderXML(o, results))
	if len(hosts) != 1 {
		t.Fatalf("%d hosts, want one aggregated", len(hosts))
	}
	h := hosts[0]
	if h.Status.State != "up" {
		t.Errorf("host status %q, want up", h.Status.State)
	}
	if len(h.Addrs) != 1 || h.Addrs[0].Addr != "127.0.0.1" || h.Addrs[0].Type != "ipv4" {
		t.Fatalf("address element wrong: %+v", h.Addrs)
	}
	if len(h.Ports) != 3 {
		t.Fatalf("%d ports, want 3", len(h.Ports))
	}
	if h.Ports[0].ID != "8080" || h.Ports[0].Proto != "tcp" {
		t.Errorf("port attributes %+v", h.Ports[0])
	}
	if h.Ports[0].State.State != "open" || h.Ports[0].State.Reason != reasonConnected {
		t.Errorf("port state %+v", h.Ports[0].State)
	}
	if h.Ports[0].Svc.Name != "http" || h.Ports[0].Svc.Product != "nginx" || h.Ports[0].Svc.Version != "1.18.0" {
		t.Errorf("service attributes %+v", h.Ports[0].Svc)
	}
	// TLS-wrapped HTTP must land as nmap writes it, because that is the form
	// agent.nmapWebScheme turns into an https URL.
	if h.Ports[1].Svc.Name != "http" || h.Ports[1].Svc.Tunnel != "ssl" {
		t.Errorf("tls web service %+v, want name=http tunnel=ssl", h.Ports[1].Svc)
	}
	if h.Ports[2].State.State != stateUnknown || h.Ports[2].State.State == "filtered" {
		t.Errorf("denied port state %q, want inconclusive", h.Ports[2].State.State)
	}
	if h.Ports[2].State.State == stateClosed {
		t.Error("denied port recorded as closed")
	}
}

// A host the proxy refused to carry for every port must not look scanned.
func TestRenderXMLHostUnknownWhenNothingReached(t *testing.T) {
	o := &options{args: []string{"target.example:443"}}
	_, hosts := decodeRendered(t, renderXML(o, []verdict{{host: "target.example", port: 443, reason: "proxy-denied"}}))
	if len(hosts) != 1 {
		t.Fatalf("%d hosts", len(hosts))
	}
	if hosts[0].Status.State != "unknown" {
		t.Fatalf("status %q, want unknown so no open-port fact is ingested", hosts[0].Status.State)
	}
	if len(hosts[0].Names) != 1 || hosts[0].Names[0].Name != "target.example" || hosts[0].Names[0].Type != "user" {
		t.Errorf("hostname element %+v", hosts[0].Names)
	}
}

func TestRenderXMLLabelsItselfNotNmap(t *testing.T) {
	out := renderXML(&options{args: []string{"127.0.0.1:80"}}, nil)
	head := string(out[:min(len(out), 400)])
	if !strings.Contains(head, `scanner="artex-fingerprint"`) {
		t.Errorf("output must name its own scanner, not claim nmap: %s", head)
	}
}

// ---------------------------------------------------------------------------
// Argument handling and fail-closed startup
// ---------------------------------------------------------------------------

func TestParseTargetAcceptsScannableForms(t *testing.T) {
	cases := []struct {
		in    string
		host  string
		ports []int
	}{
		{"127.0.0.1:22", "127.0.0.1", []int{22}},
		{"target.example:80,443,8080", "target.example", []int{80, 443, 8080}},
		{"target.example:8080-8082", "target.example", []int{8080, 8081, 8082}},
		{"target.example:443,443,80", "target.example", []int{80, 443}},
		{"[::1]:8080", "::1", []int{8080}},
		{"[fe80::1]:80,443", "fe80::1", []int{80, 443}},
	}
	for _, c := range cases {
		got, err := parseTarget(c.in)
		if err != nil {
			t.Errorf("parseTarget(%q): %v", c.in, err)
			continue
		}
		if got.host != c.host || fmt.Sprint(got.ports) != fmt.Sprint(c.ports) {
			t.Errorf("parseTarget(%q) = %s %v, want %s %v", c.in, got.host, got.ports, c.host, c.ports)
		}
	}
}

func TestParseTargetRefusesUndecidableForms(t *testing.T) {
	for _, in := range []string{
		"127.0.0.1",           // no ports: this is not a port scanner
		"target.example",      // ditto
		"[::1]",               // ditto
		"[::1",                // unclosed bracket
		"127.0.0.1:notaport",  // bad port
		"127.0.0.1:0",         // port out of range
		"127.0.0.1:70000",     // port out of range
		"127.0.0.1:100-99",    // inverted range
		"127.0.0.1:2000-3100", // over the per-target span
		":80",                 // no host
	} {
		if got, err := parseTarget(in); err == nil {
			t.Errorf("parseTarget(%q) = %+v, want an error", in, got)
		}
	}
}

func TestParseArgsCapsWorkAndRefusesUnknownFlags(t *testing.T) {
	if _, err := parseArgs([]string{"127.0.0.1:80", "-oX"}); err == nil {
		t.Error("-oX without a file was accepted")
	}
	if _, err := parseArgs([]string{"127.0.0.1:80", "-sU"}); err == nil {
		t.Error("an unsupported option was accepted")
	}
	if _, err := parseArgs(nil); err == nil {
		t.Error("no target was accepted")
	}
	var many []string
	for i := 0; i < maxEndpoints+1; i++ {
		many = append(many, "127.0.0.1:"+strconv.Itoa(1024+i))
	}
	if _, err := parseArgs(many); err == nil {
		t.Fatalf("%d endpoints accepted, cap is %d", len(many), maxEndpoints)
	}
	// Options that describe the transport this command already uses are tolerated.
	o, err := parseArgs([]string{"-sV", "-Pn", "-n", "--open", "-oX", "fp.xml", "-active", "127.0.0.1:80,443"})
	if err != nil {
		t.Fatalf("tolerated flags were refused: %v", err)
	}
	if !o.active || o.xmlPath != "fp.xml" || len(o.targets) != 1 {
		t.Errorf("parsed %+v", o)
	}
}

// Without the task proxy there is no way to reach anything that is also within
// scope, so the command must refuse to run rather than dial directly.
func TestRunFailsClosedWithoutTaskProxy(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"127.0.0.1:80"}, func(string) string { return "" }, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "Nothing was probed") {
		t.Errorf("stderr %q, want an explicit statement that nothing was attempted", errOut.String())
	}
	if out.Len() != 0 {
		t.Errorf("stdout %q, want nothing", out.String())
	}
}

func TestHelpStatesItsLimits(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), []string{"-h"}, func(string) string { return "" }, &out, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"ALL_PROXY", "nmap", "inconclusive"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help omits %q: %s", want, out.String())
		}
	}
}

func TestWriteHumanMarksUnreachedPorts(t *testing.T) {
	var out bytes.Buffer
	writeHuman(&out, []verdict{
		{host: "127.0.0.1", port: 22, connected: true, reason: reasonConnected, res: fpResult("ssh", "OpenSSH", "8.9p1", false, 3)},
		{host: "127.0.0.1", port: 4444, reason: "proxy-denied"},
	}, "budget or signal")
	text := out.String()
	if !strings.Contains(text, "open") || !strings.Contains(text, "OpenSSH 8.9p1") {
		t.Errorf("text output lost the identification: %s", text)
	}
	if !strings.Contains(text, "inconclusive (proxy-denied)") {
		t.Errorf("text output must label a denied port, not omit it: %s", text)
	}
	if strings.Contains(text, "closed") || strings.Contains(text, "filtered") {
		t.Errorf("text output invented a state: %s", text)
	}
}

// The worker image ships this tool under its own name on the PATH. Unlike
// artex-nmap it must not masquerade as another program: `artex-fingerprint -h`
// and the scanner attribute it writes both name it, and the agent's tool
// catalog lists it by that name.
func TestWorkerImageInstallsFingerprintTool(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile.worker"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(raw)
	for _, want := range []string{
		"COPY cmd/artex-fingerprint/ ./cmd/artex-fingerprint/",
		"-o /out/artex-fingerprint ./cmd/artex-fingerprint",
		"COPY --from=wrap-build /out/artex-fingerprint /usr/local/bin/artex-fingerprint",
	} {
		if !strings.Contains(df, want) {
			t.Fatalf("Dockerfile.worker lacks %q", want)
		}
	}
	if strings.Contains(df, "/out/artex-fingerprint /usr/local/bin/nmap") {
		t.Fatal("artex-fingerprint must not shadow the artex-nmap shim")
	}
}
