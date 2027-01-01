// Derived from Lscan's internal/fingerprint/fingerprint_test.go (MIT License, Copyright (c) 2026 Lscan contributors).

package fingerprint

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testDialer is injected into New like any production dialer; the tests only
// ever point it at 127.0.0.1 fake servers, never at real targets.
type testDialer struct{ d net.Dialer }

func (t *testDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.d.DialContext(ctx, network, addr)
}

func newTestProber() *Prober { return New(&testDialer{}, Options{}) }

// serve starts a fake service on a random 127.0.0.1 port; onConn handles each connection.
func serve(t *testing.T, onConn func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				onConn(c)
			}()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	return "127.0.0.1", addr.Port
}

// silent drains the peer without answering: an open port that never speaks.
func silent(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

func splitHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u := strings.TrimPrefix(strings.TrimPrefix(rawURL, "http://"), "https://")
	host, portStr, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatalf("split %q: %v", rawURL, err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	return host, port
}

func TestProbeSSHBanner(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"))
		silent(c)
	})

	start := time.Now()
	res := newTestProber().Probe(context.Background(), host, port)
	elapsed := time.Since(start)

	if res == nil {
		t.Fatal("Probe returned nil")
	}
	if res.Service != "ssh" {
		t.Fatalf("Service = %q, want ssh (banner=%q)", res.Service, res.Banner)
	}
	if res.Product != "OpenSSH" || res.Version != "8.9p1" {
		t.Fatalf("Product/Version = %q/%q, want OpenSSH/8.9p1", res.Product, res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
	if res.TLS {
		t.Fatal("TLS should be false")
	}
	if !contains(res.Probes, probeBanner) {
		t.Fatalf("Probes missing banner: %v", res.Probes)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("SSH probe took %v, over the 800ms budget", elapsed)
	}
	t.Logf("ssh hit in %v, Probes=%v", elapsed, res.Probes)
}

func TestProbeMySQLHandshake(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		_, _ = c.Write(mysqlGreeting())
		silent(c)
	})

	res := newTestProber().Probe(context.Background(), host, port)
	if res.Service != "mysql" {
		t.Fatalf("Service = %q, want mysql (banner=%q)", res.Service, res.Banner)
	}
	if res.Version != "8.0.32" {
		t.Fatalf("Version = %q, want 8.0.32", res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
}

func TestProbeHTTPProduct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().Probe(context.Background(), host, port)
	if res.Service != "http" {
		t.Fatalf("Service = %q, want http (banner=%q)", res.Service, res.Banner)
	}
	if res.Product != "nginx" || res.Version != "1.24.0" {
		t.Fatalf("Product/Version = %q/%q, want nginx/1.24.0", res.Product, res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
	if !strings.Contains(res.Banner, "PHP/8.1.2") {
		t.Fatalf("Banner missing X-Powered-By: %q", res.Banner)
	}
	if !contains(res.Probes, probeHTTP) {
		t.Fatalf("Probes missing http: %v", res.Probes)
	}
}

func TestProbeHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.52 (Ubuntu)")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().Probe(context.Background(), host, port)
	if !res.TLS {
		t.Fatal("TLS should be true")
	}
	if res.Service != "https" {
		t.Fatalf("Service = %q, want https", res.Service)
	}
	if res.Product != "Apache" || res.Version != "2.4.52" {
		t.Fatalf("Product/Version = %q/%q, want Apache/2.4.52", res.Product, res.Version)
	}
	if !contains(res.Probes, probeTLS) || !contains(res.Probes, probeHTTP) {
		t.Fatalf("Probes = %v, want tls+http", res.Probes)
	}
}

func TestProbeRedisPing(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "PING") {
			_, _ = c.Write([]byte("+PONG\r\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "redis")
	if res.Service != "redis" {
		t.Fatalf("Service = %q, want redis (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if res.Confidence < ConfidenceProbable {
		t.Fatalf("Confidence = %d, want >= %d", res.Confidence, ConfidenceProbable)
	}
	if !contains(res.Probes, "redis-ping") {
		t.Fatalf("Probes missing redis-ping: %v", res.Probes)
	}
}

func TestProbeMemcachedVersion(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "version") {
			_, _ = c.Write([]byte("VERSION 1.6.21\r\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "memcached")
	if res.Service != "memcached" || res.Version != "1.6.21" {
		t.Fatalf("got service=%q version=%q, want memcached/1.6.21", res.Service, res.Version)
	}
}

// Open but totally silent port: must return an empty verdict and must not block long.
func TestProbeUnknownSilentPort(t *testing.T) {
	host, port := serve(t, silent)

	start := time.Now()
	res := newTestProber().Probe(context.Background(), host, port)
	elapsed := time.Since(start)

	if res == nil {
		t.Fatal("Probe returned nil")
	}
	if res.Service != "" {
		t.Fatalf("unknown service must return empty Service, got %q (product=%q banner=%q)", res.Service, res.Product, res.Banner)
	}
	if res.Confidence != ConfidenceUnknown {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceUnknown)
	}
	if res.TLS {
		t.Fatal("TLS should be false")
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("unknown port took %v, over the 2.5s budget", elapsed)
	}
	t.Logf("silent unknown port took %v, Probes=%d", elapsed, len(res.Probes))
}

// portdb fallback: port 22 with no banner -> ssh + ConfidencePortOnly.
func TestProbePortOnlyFallback(t *testing.T) {
	host, port := serve(t, silent)

	res := newTestProber().ProbeService(context.Background(), host, port, "ssh")
	if res.Service != "ssh" {
		t.Fatalf("Service = %q, want ssh", res.Service)
	}
	if res.Confidence != ConfidencePortOnly {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidencePortOnly)
	}
	if res.Product != "" || res.Version != "" {
		t.Fatalf("port-only fallback must not carry Product/Version, got %q/%q", res.Product, res.Version)
	}
}

// An unreachable port must not produce a guessed service.
func TestProbeDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close() // closed, so the port now refuses

	res := newTestProber().ProbeService(context.Background(), "127.0.0.1", addr.Port, "ssh")
	if res.Service != "" || res.Confidence != ConfidenceUnknown {
		t.Fatalf("dial failure must give no verdict: service=%q confidence=%d", res.Service, res.Confidence)
	}
}

func TestDisableActive(t *testing.T) {
	host, port := serve(t, silent)
	p := New(&testDialer{}, Options{DisableActive: true})

	res := p.Probe(context.Background(), host, port)
	if res.Service != "" {
		t.Fatalf("banner-only mode must return empty for unknown services, got %q", res.Service)
	}
	if len(res.Probes) != 1 || res.Probes[0] != probeBanner {
		t.Fatalf("DisableActive should only run the banner probe, got %v", res.Probes)
	}
}

func TestIsWeb(t *testing.T) {
	for _, s := range []string{"http", "HTTPS", " https "} {
		if !IsWeb(s) {
			t.Fatalf("IsWeb(%q) should be true", s)
		}
	}
	for _, s := range []string{"", "socks5", "https-alt", "redis", "tls"} {
		if IsWeb(s) {
			t.Fatalf("IsWeb(%q) should be false", s)
		}
	}
}

func TestNormalizeHint(t *testing.T) {
	cases := map[string]string{
		"ssh": "ssh", "22": "", "unknown": "",
		"psql": "postgresql", "Memcached": "memcached", "vnc server": "vnc",
		"microsoft-sql-server": "mssql", "imap4": "imap", "http-alt": "http",
		"eforward": "", "WAP connectionless session service": "",
	}
	for in, want := range cases {
		if got := normalizeHint(in); got != want {
			t.Fatalf("normalizeHint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResultBannerTruncated(t *testing.T) {
	long := "SSH-2.0-OpenSSH_9.0 " + strings.Repeat("X", 400) + "\r\n"
	res := finish(&Result{Banner: sanitizeBanner([]byte(long))})
	if len(res.Banner) > resultBannerCap {
		t.Fatalf("Banner length %d exceeds %d", len(res.Banner), resultBannerCap)
	}
	if strings.ContainsAny(res.Banner, "\r\n") {
		t.Fatalf("Banner not single-lined: %q", res.Banner)
	}
}

func TestParseServerHeader(t *testing.T) {
	cases := []struct{ in, product, version string }{
		{"nginx/1.24.0", "nginx", "1.24.0"},
		{"Microsoft-IIS/10.0", "IIS", "10.0"},
		{"Apache-Coyote/1.1", "Tomcat", "1.1"},
		{"gunicorn/20.1.0", "gunicorn", "20.1.0"},
		{"CustomSrv", "CustomSrv", ""},
	}
	for _, c := range cases {
		gotP, gotV := parseServerHeader(c.in)
		if gotP != c.product || gotV != c.version {
			t.Fatalf("parseServerHeader(%q) = (%q,%q), want (%q,%q)", c.in, gotP, gotV, c.product, c.version)
		}
	}
}

// --- helpers ---

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// mysqlGreeting builds a MySQL protocol-version-10 initial handshake packet.
func mysqlGreeting() []byte {
	p := []byte{0x4a, 0x00, 0x00, 0x00, 0x0a} // payload length placeholder, seq=0, protocol 10
	p = append(p, []byte("8.0.32")...)
	p = append(p, 0x00)                          // end of server version string
	p = append(p, 0x01, 0x00, 0x00, 0x00)        // thread id
	p = append(p, []byte("abcdefgh")...)         // auth-plugin-data part 1
	p = append(p, 0x00)                          // filler
	p = append(p, 0xff, 0xf7)                    // capability flags (low 16 bits)
	p = append(p, 0x21)                          // charset
	p = append(p, 0x02, 0x00)                    // status flags
	p = append(p, 0x1f, 0x00)                    // capability flags (high 16 bits)
	p = append(p, 0x15)                          // auth plugin data length
	p = append(p, make([]byte, 10)...)           // reserved
	p = append(p, []byte("ijklmnopqrst\x00")...) // auth-plugin-data part 2
	p = append(p, []byte("mysql_native_password\x00")...)
	return p
}

// Docker's HTTP API: HEAD only reveals "http"; the /version GET follows on a
// matching hint or port.
func TestProbeDockerHTTPAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Platform":{"Name":"Docker Engine"},"Version":"20.10.7","ApiVersion":"1.41"}`)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().ProbeService(context.Background(), host, port, "docker")
	if res.Service != "docker" {
		t.Fatalf("Service = %q, want docker (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if res.Version != "20.10.7" {
		t.Fatalf("Version = %q, want 20.10.7", res.Version)
	}
	if !contains(res.Probes, "http-body") {
		t.Fatalf("Probes missing http-body: %v", res.Probes)
	}
}

// ZooKeeper's four-letter command "srvr" is only exercised in the active stage.
func TestProbeZookeeper(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "srvr") {
			_, _ = c.Write([]byte("Zookeeper version: 3.7.1-0, built on 08/23/2021 06:57 GMT\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "zookeeper")
	if res.Service != "zookeeper" {
		t.Fatalf("Service = %q, want zookeeper (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if !strings.HasPrefix(res.Version, "3.7.1") {
		t.Fatalf("Version = %q, want 3.7.1 prefix", res.Version)
	}
}
