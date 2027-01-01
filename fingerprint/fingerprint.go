// Derived from Lscan's internal/fingerprint/fingerprint.go (MIT License, Copyright (c) 2026 Lscan contributors).

// Package fingerprint normalizes an open TCP port into a protocol/service
// fingerprint.
//
// Probe order is fixed: passive banner -> TLS handshake -> HTTP response ->
// active short commands. Any hit returns immediately. When everything misses,
// a ConfidencePortOnly verdict is emitted only if portdb explicitly lists the
// port; otherwise Service stays empty — an unknown service must not be
// invented from the port number alone.
//
// Time budget: Options.Timeout caps a single probe (default 600ms) and
// ProbeService enforces a hard 2.2s total budget; no new probe starts once it
// is exhausted, bounding worst-case per-port cost to ~2.5s. Common protocols
// (SSH/HTTP/Redis...) usually hit within 10-50ms.
//
// SECURITY: every socket is opened through the caller-injected Dialer, so the
// prober is confined by whatever egress boundary the caller provides. No
// default dialer, no direct net.Dial/tls.Dial fallback may ever be added here.
package fingerprint

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/fingerprint/portdb"
)

// Dialer is the socket boundary: its signature matches net.Dialer so callers
// can inject a proxy, a rate limiter, or (in ARTEX) an egress-gated dialer.
// All probing must go through it.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Confidence levels for a fingerprint verdict.
const (
	ConfidenceUnknown  = 0
	ConfidencePortOnly = 1 // port commonality only
	ConfidenceProbable = 2 // corroborated by a banner/response
	ConfidenceCertain  = 3 // protocol handshake / unique signature
)

// Result is the fingerprint verdict for a single port.
type Result struct {
	Service    string   // normalized service name
	Product    string   // optional: nginx/OpenSSH/Apache-CouchDB...
	Version    string   // optional version
	Banner     string   // forensic excerpt, single-lined and capped at 200 bytes
	TLS        bool     // TLS handshake completed
	Confidence int      // verdict strength
	Probes     []string // probe identifiers actually run, for debugging
}

// Options tunes probing; the zero value means all defaults.
type Options struct {
	Timeout       time.Duration // per-probe timeout, default 600ms
	MaxBanner     int           // per-read cap, default 512
	DisableActive bool          // read passive banners only, send no active probes
}

// errNoBudget means the total per-port budget is exhausted.
var errNoBudget = errors.New("fingerprint: probe budget exhausted")

const (
	defaultTimeout   = 600 * time.Millisecond
	defaultMaxBanner = 512
	// resultBannerCap caps Result.Banner in bytes.
	resultBannerCap = 200
	// maxTotalBudget / minTotalBudget bound the per-port total budget.
	maxTotalBudget = 2200 * time.Millisecond
	minTotalBudget = 900 * time.Millisecond
	// quietBannerWait is how long to wait on protocols whose server stays
	// silent until spoken to.
	quietBannerWait = 200 * time.Millisecond
	// Per-stage caps; the effective wait is min(cap, Options.Timeout, remaining budget).
	tlsWait    = 300 * time.Millisecond
	httpWait   = 450 * time.Millisecond
	activeWait = 300 * time.Millisecond
	// readTailWait is the extra wait after the first bytes arrive, to collect
	// the rest without letting a slow peer consume the whole timeout.
	readTailWait = 40 * time.Millisecond
	// httpUserAgent: some WAFs/servers answer 400 to an empty UA.
	httpUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

// Prober runs fingerprints. It is safe for concurrent use (no mutable state).
type Prober struct {
	d   Dialer
	opt Options
}

// New builds a prober over the caller's dialer. Zero Options mean defaults.
func New(d Dialer, opt Options) *Prober {
	if opt.Timeout <= 0 {
		opt.Timeout = defaultTimeout
	}
	if opt.MaxBanner <= 0 {
		opt.MaxBanner = defaultMaxBanner
	}
	if opt.MaxBanner < 64 {
		opt.MaxBanner = 64
	}
	return &Prober{d: d, opt: opt}
}

// Probe uses the portdb default label as the hint. Never returns nil.
func (p *Prober) Probe(ctx context.Context, host string, port int) *Result {
	return p.ProbeService(ctx, host, port, portdb.PortDefaultProtocol(port))
}

// ProbeService probes with an explicit hint (a portdb label or a normalized
// name such as "ssh"/"https"/"redis"). Never returns nil.
func (p *Prober) ProbeService(ctx context.Context, host string, port int, hint string) *Result {
	res := &Result{}
	if p == nil || p.d == nil || host == "" || port <= 0 || port > 65535 {
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hintSvc := normalizeHint(hint)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	deadline := time.Now().Add(p.totalBudget())

	// ---- 1. Passive banner: listen for what the server says first ----
	wait := p.step(deadline, p.bannerWait(hintSvc))
	if wait <= 0 {
		return p.portFallback(res, hintSvc)
	}
	conn, err := p.dial(ctx, addr, wait)
	if err != nil {
		return res // unreachable: no verdict, avoid false positives
	}
	res.Probes = append(res.Probes, probeBanner)
	raw := readLoop(conn, p.opt.MaxBanner, wait)
	conn.Close()
	if len(raw) > 0 {
		res.Banner = sanitizeBanner(raw)
		if det := identifyPassive(raw); det != nil {
			applyDet(res, det)
			return finish(res)
		}
	}
	if p.opt.DisableActive {
		return finish(p.portFallback(res, hintSvc))
	}
	bannerEmpty := len(raw) == 0

	// A silent server on a non-standard port (custom protocol) skips TLS/HTTP
	// waiting entirely and goes straight to active probes.
	skipWeb := bannerEmpty && isOwnProtocolHint(hintSvc)

	// ---- 2. TLS: try when hint is https / well-known TLS port / banner empty ----
	var tlsConn *tls.Conn
	var certInfo string
	if !skipWeb && p.shouldTryTLS(hintSvc, port, bannerEmpty) {
		if w := p.step(deadline, tlsWait); w > 0 {
			res.Probes = append(res.Probes, probeTLS)
			if tc, info, err := p.tlsProbe(ctx, addr, host, w); err == nil {
				tlsConn, certInfo = tc, info
				res.TLS = true
			}
		}
	}

	// ---- 3. HTTP: send HEAD after TLS success / empty banner / web hint ----
	if !skipWeb && p.shouldTryHTTP(hintSvc, port, res.TLS, bannerEmpty) {
		if w := p.step(deadline, httpWait); w > 0 {
			res.Probes = append(res.Probes, probeHTTP)
			var info *httpInfo
			if tlsConn != nil {
				info = p.doHTTP(tlsConn, host, w)
				tlsConn.Close()
				tlsConn = nil
			} else if c, derr := p.dial(ctx, addr, w); derr == nil {
				info = p.doHTTP(c, host, w)
				c.Close()
			}
			if info != nil {
				scheme := "http"
				if res.TLS {
					scheme = "https"
				}
				res.Service = scheme
				res.Confidence = ConfidenceCertain
				res.Product, res.Version = info.product, info.version
				if info.banner != "" {
					res.Banner = info.banner
				}
				// elasticsearch / docker JSON signatures need a body; HEAD gives none.
				if extra, name := p.httpExtra(ctx, addr, host, res.TLS, hintSvc, port, deadline); extra != nil {
					res.Probes = append(res.Probes, name)
					applyDet(res, extra)
					if res.Banner == "" && extra.banner != "" {
						res.Banner = extra.banner
					}
				}
				return finish(res)
			}
		}
	}
	if tlsConn != nil {
		tlsConn.Close()
		tlsConn = nil
	}

	// TLS handshake succeeded but no HTTP response: give a Probable verdict from the hint.
	if res.TLS && res.Service == "" {
		res.Service = tlsServiceName(hintSvc)
		res.Confidence = ConfidenceProbable
		if res.Banner == "" && certInfo != "" {
			res.Banner = certInfo
		}
		return finish(res)
	}

	// ---- 4. Active short commands: fired concurrently, first hit wins ----
	if det := p.runActive(ctx, addr, hintSvc, deadline, res); det != nil {
		applyDet(res, det)
		if res.Banner == "" && det.banner != "" {
			res.Banner = det.banner
		}
		return finish(res)
	}

	// ---- 4.5 Secondary layer: nmap-style fallback ----
	// Reaching here means none of the four steps above concluded. For
	// "client-speaks-first" protocols (HTTP/DNS/RMI/SOCKS/MS-SQL) the server
	// never answers without a protocol-conformant request, so those steps are
	// guaranteed to come up empty. This layer runs only at this point, so a
	// port identified earlier emits not one extra byte.
	if !p.opt.DisableActive {
		if fb := p.probeVersionFallback(ctx, host, port); fb != nil {
			// The fallback conclusion is low-priority: it fills service/product/
			// version only and never overwrites an existing banner or TLS verdict.
			if res.Service == "" {
				res.Service = fb.Service
			}
			if res.Product == "" {
				res.Product = fb.Product
			}
			if res.Version == "" {
				res.Version = fb.Version
			}
			if res.Banner == "" && fb.Banner != "" {
				res.Banner = fb.Banner
			}
			if !res.TLS && fb.TLS {
				res.TLS = true
			}
			res.Confidence = fb.Confidence
			res.Probes = append(res.Probes, fb.Probes...)
			return finish(res)
		}
	}

	// ---- 5. Port-only fallback ----
	return finish(p.portFallback(res, hintSvc))
}

// IsWeb returns true only for http/https (proxy protocols such as socks5 are not web).
func IsWeb(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "http", "https":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Budget and dialing
// ---------------------------------------------------------------------------

func (p *Prober) totalBudget() time.Duration {
	b := 6 * p.opt.Timeout
	if b > maxTotalBudget {
		b = maxTotalBudget
	}
	if b < minTotalBudget {
		b = minTotalBudget
	}
	return b
}

// step returns the timeout usable for the next probe: at most want, at most
// Options.Timeout, at most the remaining total budget. Returns 0 (do not
// start a new probe) when less than 50ms remains.
func (p *Prober) step(deadline time.Time, want time.Duration) time.Duration {
	if want <= 0 {
		want = p.opt.Timeout
	}
	if want > p.opt.Timeout {
		want = p.opt.Timeout
	}
	rem := time.Until(deadline)
	if rem < 50*time.Millisecond {
		return 0
	}
	if want > rem {
		want = rem
	}
	return want
}

func (p *Prober) bannerWait(hintSvc string) time.Duration {
	// SSH/SMTP/FTP/POP3/IMAP/Telnet/MySQL/VNC/RTSP greet the client, so they
	// are worth a full Timeout; others are considered silent after 250ms.
	if isBannerfulHint(hintSvc) {
		return p.opt.Timeout
	}
	if quietBannerWait > p.opt.Timeout {
		return p.opt.Timeout
	}
	return quietBannerWait
}

// dial goes through the caller-supplied Dialer with an added context timeout.
func (p *Prober) dial(ctx context.Context, addr string, wait time.Duration) (net.Conn, error) {
	if wait <= 0 {
		return nil, errNoBudget
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return p.d.DialContext(dctx, "tcp", addr)
}

// ---------------------------------------------------------------------------
// Read primitives
// ---------------------------------------------------------------------------

// readLoop reads up to max bytes within wait. After the first data arrives it
// waits only readTailWait more, so a slow peer cannot eat the whole timeout.
func readLoop(conn net.Conn, max int, wait time.Duration) []byte {
	if conn == nil || max <= 0 || wait <= 0 {
		return nil
	}
	tail := readTailWait
	if tail > wait {
		tail = wait
	}
	buf := make([]byte, 0, max)
	tmp := make([]byte, 1024)
	deadline := time.Now().Add(wait)
	for len(buf) < max {
		if err := conn.SetReadDeadline(deadline); err != nil {
			break
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			if rem := max - len(buf); n > rem {
				n = rem
			}
			buf = append(buf, tmp[:n]...)
			deadline = time.Now().Add(tail)
		}
		if err != nil {
			break
		}
	}
	return buf
}

// writeRead sends a payload and reads the response (same conn, same timeout window).
func writeRead(conn net.Conn, payload []byte, max int, wait time.Duration) []byte {
	if conn == nil || wait <= 0 {
		return nil
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := conn.Write(payload); err != nil {
		return nil
	}
	return readLoop(conn, max, wait)
}

// ---------------------------------------------------------------------------
// TLS / HTTP
// ---------------------------------------------------------------------------

// tlsProbe dials through the injected Dialer, then wraps the returned conn
// with tls.Client. It must never use tls.Dial, which opens its own socket.
func (p *Prober) tlsProbe(ctx context.Context, addr, host string, wait time.Duration) (*tls.Conn, string, error) {
	conn, err := p.dial(ctx, addr, wait)
	if err != nil {
		return nil, "", err
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, // fingerprinting collects evidence, does not validate certs
		ServerName:         host, // Go omits SNI automatically for IP literals
		MinVersion:         tls.VersionTLS10,
	}
	tc := tls.Client(conn, cfg)
	_ = tc.SetDeadline(time.Now().Add(wait))
	hctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		conn.Close()
		return nil, "", err
	}
	_ = tc.SetDeadline(time.Time{})
	cert := ""
	if st := tc.ConnectionState(); len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		cert = "tls cert subject=" + strings.TrimSpace(c.Subject.String()) +
			" issuer=" + strings.TrimSpace(c.Issuer.String())
	}
	return tc, cert, nil
}

type httpInfo struct {
	product string
	version string
	banner  string
}

func (p *Prober) doHTTP(conn net.Conn, host string, wait time.Duration) *httpInfo {
	req := "HEAD / HTTP/1.0\r\nHost: " + hostHeader(host) + "\r\nUser-Agent: " + httpUserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	raw := writeRead(conn, []byte(req), 4096, wait)
	if len(raw) == 0 {
		return nil
	}
	text := string(raw)
	if !strings.HasPrefix(text, "HTTP/1.") && !strings.HasPrefix(text, "HTTP/2") {
		return nil
	}
	var server, powered string
	for _, line := range strings.Split(text, "\r\n")[1:] {
		key, val, ok := cutHeader(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "server":
			server = val
		case "x-powered-by":
			powered = val
		}
	}
	info := &httpInfo{}
	if server != "" {
		info.product, info.version = parseServerHeader(server)
	}
	if info.product == "" && powered != "" {
		info.product, info.version = parseServerHeader(powered)
	}
	var parts []string
	if server != "" {
		parts = append(parts, "Server: "+server)
	}
	if powered != "" {
		parts = append(parts, "X-Powered-By: "+powered)
	}
	info.banner = strings.Join(parts, " ")
	return info
}

// httpExtra follows up a successful HEAD with one GET for services whose
// signature lives in a JSON body (elasticsearch / docker). Sent only when the
// hint or port already matches, to avoid pointless traffic.
func (p *Prober) httpExtra(ctx context.Context, addr, host string, useTLS bool, hintSvc string, port int, deadline time.Time) (*detection, string) {
	var path string
	switch {
	case hintSvc == "elasticsearch" || port == 9200 || port == 9300:
		path = "/"
	case hintSvc == "docker" || port == 2375 || port == 2376:
		path = "/version"
	default:
		return nil, ""
	}
	wait := p.step(deadline, httpWait)
	if wait <= 0 {
		return nil, ""
	}
	var conn net.Conn
	if useTLS {
		c, _, err := p.tlsProbe(ctx, addr, host, wait)
		if err != nil {
			return nil, ""
		}
		conn = c
	} else {
		c, err := p.dial(ctx, addr, wait)
		if err != nil {
			return nil, ""
		}
		conn = c
	}
	defer conn.Close()

	req := "GET " + path + " HTTP/1.0\r\nHost: " + hostHeader(host) + "\r\nUser-Agent: " + httpUserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	raw := writeRead(conn, []byte(req), 8192, wait)
	if len(raw) == 0 {
		return nil, ""
	}
	text := string(raw)
	switch {
	case strings.Contains(text, `"cluster_name"`) && (strings.Contains(text, `"lucene_version"`) || strings.Contains(text, "you know, for search")):
		ver := jsonStringValue(text, "number")
		return &detection{service: "elasticsearch", product: "Elasticsearch", version: ver, confidence: ConfidenceCertain}, "http-body"
	case strings.Contains(text, `"ApiVersion"`):
		ver := jsonStringValue(text, "Version")
		return &detection{service: "docker", product: "Docker", version: ver, confidence: ConfidenceCertain}, "http-body"
	}
	return nil, ""
}

// ---------------------------------------------------------------------------
// Active probes (fired concurrently)
// ---------------------------------------------------------------------------

func (p *Prober) runActive(ctx context.Context, addr, hintSvc string, deadline time.Time, res *Result) *detection {
	wait := p.step(deadline, activeWait)
	if wait <= 0 {
		return nil
	}
	probes := activeProbes(hintSvc)
	for _, ap := range probes {
		res.Probes = append(res.Probes, ap.name)
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct{ det *detection }
	ch := make(chan outcome, len(probes))
	for _, ap := range probes {
		ap := ap
		go func() {
			conn, err := p.dial(actx, addr, wait)
			if err != nil {
				ch <- outcome{}
				return
			}
			defer conn.Close()
			raw := writeRead(conn, ap.payload, p.opt.MaxBanner, wait)
			if len(raw) == 0 {
				ch <- outcome{}
				return
			}
			det := ap.check(raw)
			if det != nil {
				det.banner = sanitizeBanner(raw)
			}
			ch <- outcome{det: det}
		}()
	}
	for i := 0; i < len(probes); i++ {
		o := <-ch
		if o.det != nil {
			cancel() // first hit wins; remaining conns close as the ctx cancels
			return o.det
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Finalization
// ---------------------------------------------------------------------------

// portFallback emits a port-only verdict only when the hint is known and normalizable.
func (p *Prober) portFallback(res *Result, hintSvc string) *Result {
	if res.Service != "" || hintSvc == "" {
		return res
	}
	res.Service = hintSvc
	res.Confidence = ConfidencePortOnly
	return res
}

func finish(res *Result) *Result {
	res.Banner = truncateBanner(res.Banner)
	if res.Service != "" && res.Confidence == ConfidenceUnknown {
		res.Confidence = ConfidenceProbable
	}
	return res
}

// applyDet merges a detection hit into the Result.
func applyDet(res *Result, d *detection) {
	if d == nil {
		return
	}
	if d.service != "" {
		res.Service = d.service
	}
	if d.product != "" {
		res.Product = d.product
	}
	if d.version != "" {
		res.Version = d.version
	}
	if d.confidence > res.Confidence {
		res.Confidence = d.confidence
	}
}

// sanitizeBanner single-lines raw bytes: CR/LF/TAB become a space, other
// non-printables become '.', consecutive whitespace collapses to one space.
func sanitizeBanner(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	buf := make([]byte, 0, len(raw))
	for _, c := range raw {
		switch {
		case c == '\r' || c == '\n' || c == '\t':
			c = ' '
		case c < 0x20 || c > 0x7e:
			c = '.'
		}
		buf = append(buf, c)
	}
	return strings.Join(strings.Fields(string(buf)), " ")
}

// truncateBanner caps the banner at 200 bytes (ASCII-safe after sanitizeBanner).
func truncateBanner(s string) string {
	if len(s) <= resultBannerCap {
		return s
	}
	return s[:resultBannerCap]
}

func hostHeader(host string) string {
	if host == "" {
		return "localhost"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func cutHeader(line string) (key, val string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}
