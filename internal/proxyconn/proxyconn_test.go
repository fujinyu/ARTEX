package proxyconn

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// proxyRequest is what a fake task proxy saw on the wire, kept as plain strings so a
// test can assert on the authority and the credentials without holding a request that
// outlives the connection.
type proxyRequest struct {
	authority string
	auth      string
}

// fakeProxy is one task proxy on loopback. It answers every CONNECT with the status
// configured here and, on a 200, copies tunnel bytes back to the caller. It never
// dials a target, so no test in this file can reach outside the machine.
type fakeProxy struct {
	ln      net.Listener
	status  int    // CONNECT answer; 0 closes the connection without one
	extra   string // bytes written after a 200 answer, standing in for pipelined tunnel data
	body    string // body accompanying a non-200 answer, with its own Content-Length
	request chan proxyRequest
}

func startFakeProxy(t *testing.T, fp fakeProxy) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fp.ln = ln
	if fp.request == nil {
		fp.request = make(chan proxyRequest, 16)
	}
	go fp.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return &fp
}

func (fp *fakeProxy) addr() string { return fp.ln.Addr().String() }

// env is the signed proxy URL a worker would be handed for this listener.
func (fp *fakeProxy) env(user, token string) map[string]string {
	return map[string]string{"HTTP_PROXY": fmt.Sprintf("http://%s:%s@%s", user, token, fp.addr())}
}

func (fp *fakeProxy) serve() {
	for {
		c, err := fp.ln.Accept()
		if err != nil {
			return
		}
		go fp.handle(c)
	}
}

func (fp *fakeProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	select {
	case fp.request <- proxyRequest{authority: req.Host, auth: req.Header.Get("Proxy-Authorization")}:
	default:
	}
	if fp.status == 0 {
		return
	}
	head := "HTTP/1.1 " + strconv.Itoa(fp.status) + " " + http.StatusText(fp.status) + "\r\n"
	switch fp.status {
	case http.StatusOK:
		// Byte for byte what sandbox.EgressProxy writes on an allowed CONNECT: no
		// Content-Length, no framing at all, the tunnel follows the blank line. A
		// client that reads a body here waits for a hang-up that never comes.
		head += "\r\n" + fp.extra
	default:
		// http.Error framing, and the connection stays open afterwards.
		head += "Content-Length: " + strconv.Itoa(len(fp.body)) + "\r\n\r\n" + fp.body
	}
	// One write, so a pipelined answer and its extra bytes reach the client together
	// rather than as a race the test happens to win.
	if _, err := io.WriteString(c, head); err != nil {
		return
	}
	if fp.status != http.StatusOK || fp.extra != "" {
		return
	}
	_, _ = io.Copy(c, br)
}

func getenvOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// TestFromEnv is the gate that decides whether this leg is taken at all. The one case
// that matters most is the unsigned proxy: the worker always has an HTTP_PROXY, and
// only the call token says the recording proxy is behind it.
func TestFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		want    string
		wantErr string
	}{
		{name: "signed", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:3128"}, want: "127.0.0.1:3128"},
		{name: "lowercase", env: map[string]string{"http_proxy": "http://artex-call:0f0f@127.0.0.1:3129"}, want: "127.0.0.1:3129"},
		{name: "https variable", env: map[string]string{"HTTPS_PROXY": "http://artex-call:0f0f@127.0.0.1:3130"}, want: "127.0.0.1:3130"},
		{name: "default port", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@proxy.invalid"}, want: "proxy.invalid:" + DefaultPort},
		{name: "https to the proxy", env: map[string]string{"HTTPS_PROXY": "https://artex-call:0f0f@proxy.invalid:3128"}, want: "proxy.invalid:3128"},
		{name: "surrounding space", env: map[string]string{"HTTP_PROXY": "  http://artex-call:0f0f@127.0.0.1:3131  "}, want: "127.0.0.1:3131"},
		{name: "trailing slash", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:3132/"}, want: "127.0.0.1:3132"},
		{name: "none set", env: nil, wantErr: "not set"},
		// An unsigned HTTP_PROXY is the worker's default environment with capture off.
		// Traffic sent this way would not be recorded, so the SOCKS leg is better.
		{name: "unsigned", env: map[string]string{"HTTP_PROXY": "http://artex-proxy:3128"}, wantErr: "no call token"},
		{name: "user without password", env: map[string]string{"HTTP_PROXY": "http://artex-call@127.0.0.1:3128"}, wantErr: "no call token"},
		{name: "empty password", env: map[string]string{"HTTP_PROXY": "http://artex-call:@127.0.0.1:3128"}, wantErr: "no call token"},
		// The socks form is the other leg of the same proxy. Reading it here would
		// quietly send traffic the recorder never sees.
		{name: "socks scheme", env: map[string]string{"HTTP_PROXY": "socks5h://artex-call:0f0f@127.0.0.1:1080"}, wantErr: "not an http(s) proxy"},
		{name: "no scheme", env: map[string]string{"HTTP_PROXY": "127.0.0.1:3128"}, wantErr: "not an http(s) proxy"},
		{name: "path", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:3128/upstream"}, wantErr: "path, query or fragment"},
		{name: "query", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:3128?x=1"}, wantErr: "path, query or fragment"},
		{name: "out of range port", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:99999"}, wantErr: "bad port"},
		{name: "zero port", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@127.0.0.1:0"}, wantErr: "bad port"},
		{name: "no host", env: map[string]string{"HTTP_PROXY": "http://artex-call:0f0f@"}, wantErr: "not an http(s) proxy"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := FromEnv(getenvOf(c.env))
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want it to mention %q", err, c.wantErr)
				}
				if d != nil {
					t.Fatalf("a rejected proxy still returned a dialer: %+v", d)
				}
				return
			}
			if err != nil {
				t.Fatalf("FromEnv: %v", err)
			}
			if d.Proxy != c.want {
				t.Fatalf("Proxy = %q, want %q", d.Proxy, c.want)
			}
			if d.Timeout != 0 {
				t.Errorf("Timeout = %v, want the zero value so DefaultTimeout applies", d.Timeout)
			}
		})
	}
	// HTTPS_PROXY is read first, matching the order curl takes the variables.
	both := map[string]string{
		"HTTPS_PROXY": "http://artex-call:0f0f@127.0.0.1:3140",
		"HTTP_PROXY":  "http://artex-call:0f0f@127.0.0.1:3141",
	}
	if d, err := FromEnv(getenvOf(both)); err != nil || d.Proxy != "127.0.0.1:3140" {
		t.Errorf("both variables = %v, %v; want the HTTPS_PROXY value", d, err)
	}
	if _, err := FromEnv(nil); err == nil {
		t.Error("FromEnv(nil) returned a dialer; it must require an explicit environment")
	}
}

// TestTunnelCarriesBytes is the reason the leg exists: an accepted CONNECT has to
// come back as a usable connection, and the bytes that follow the answer have to be
// the target's, not the tail of the handshake. The context deadline is the assertion
// that no body is being drained — a CONNECT 200 has no framing, so reading one would
// sit here until the deadline and return proxy-failure for a tunnel that worked.
func TestTunnelCarriesBytes(t *testing.T) {
	fp := startFakeProxy(t, fakeProxy{status: http.StatusOK})
	d, err := FromEnv(getenvOf(fp.env("artex-call", "0123456789abcdef")))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:80")
	if err != nil {
		t.Fatalf("dial through an accepting proxy: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read tunnel: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tunnel bytes = %q, want the bytes written", buf)
	}
}

// TestAuthorityGoesToTheProxyUnresolved pins the same property socksconn tests for
// the SOCKS leg: the proxy is what names the target in the scope decision, the DNS
// pinning and the audit entry, so a locally resolved literal would mean the tool
// picked a route the gate never saw.
func TestAuthorityGoesToTheProxyUnresolved(t *testing.T) {
	fp := startFakeProxy(t, fakeProxy{status: http.StatusOK})
	d, err := FromEnv(getenvOf(fp.env("artex-call", "0123456789abcdef")))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "example.invalid:8443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	select {
	case seen := <-fp.request:
		if seen.authority != "example.invalid:8443" {
			t.Fatalf("proxy saw CONNECT to %q, want the name it was asked for", seen.authority)
		}
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("artex-call:0123456789abcdef"))
		if seen.auth != want {
			t.Fatalf("proxy saw Proxy-Authorization %q, want the call token the environment carried", seen.auth)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy never received a CONNECT request")
	}
}

// TestAnswerStatuses is the classification contract: which proxy answer entitles a
// caller to which conclusion. Every non-200 is a failure about the proxy or the
// policy, and none of them is an answer about the target.
func TestAnswerStatuses(t *testing.T) {
	cases := []struct {
		status     int
		wantReason string
		why        string
	}{
		{http.StatusForbidden, ReasonDenied, "403 is the scope decision, the equivalent of SOCKS reply 0x02"},
		{http.StatusProxyAuthRequired, ReasonDenied, "407 means the proxy did not accept the call token"},
		{http.StatusUnauthorized, ReasonDenied, "401 is the other way a proxy rejects credentials"},
		{http.StatusBadGateway, ReasonProxyFailure, "502 covers a refused target and an unroutable host alike"},
		{http.StatusServiceUnavailable, ReasonProxyFailure, "503 is the tunnel cap, a load answer rather than a result"},
		{http.StatusMethodNotAllowed, ReasonProxyFailure, "405 is the proxy rejecting the request shape"},
		{http.StatusInternalServerError, ReasonProxyFailure, "500 says nothing about the target"},
		{0, ReasonProxyFailure, "an answerless hang-up never becomes a direct dial"},
	}
	for _, c := range cases {
		t.Run(strconv.Itoa(c.status), func(t *testing.T) {
			fp := startFakeProxy(t, fakeProxy{status: c.status, body: `{"error":"egress denied"}`})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := (&Dialer{Proxy: fp.addr()}).DialContext(ctx, "tcp", "127.0.0.1:80")
			if err == nil {
				_ = conn.Close()
				t.Fatalf("a %d answer returned a tunnel", c.status)
			}
			if got := Reason(err); got != c.wantReason {
				t.Fatalf("Reason = %q, want %q; %s (err %v)", got, c.wantReason, c.why, err)
			}
			// The distinction the whole package exists for: no proxy answer on this leg
			// may be read as "the port is closed".
			if Refused(err) {
				t.Fatalf("Refused = true for %d; %s", c.status, c.why)
			}
		})
	}
}

// TestPipelinedBytesAreNotATunnel refuses a proxy that sends payload alongside its
// 200. Handing that back would strand the bytes: the caller would write a request and
// wait for an answer that had already arrived.
func TestPipelinedBytesAreNotATunnel(t *testing.T) {
	fp := startFakeProxy(t, fakeProxy{status: http.StatusOK, extra: "HTTP/1.1 200 OK\r\n\r\nearly"})
	conn, err := (&Dialer{Proxy: fp.addr(), Timeout: 3 * time.Second}).DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("a proxy that pipelined data into its answer was accepted as a tunnel")
	}
	if !strings.Contains(err.Error(), "unread bytes") {
		t.Fatalf("err = %v, want it to name the unread bytes", err)
	}
	if Reason(err) != ReasonProxyFailure {
		t.Fatalf("Reason = %q, want %q", Reason(err), ReasonProxyFailure)
	}
}

func TestDialRejectsWhatItCannotTunnel(t *testing.T) {
	fp := startFakeProxy(t, fakeProxy{status: http.StatusOK})
	d := &Dialer{Proxy: fp.addr(), Timeout: 3 * time.Second}
	for _, c := range []struct{ network, addr, want string }{
		{"udp", "127.0.0.1:53", "TCP only"},
		{"tcp", "127.0.0.1", "not host:port"},
		{"tcp", "127.0.0.1:0", "bad port"},
		{"tcp", "127.0.0.1:99999", "bad port"},
		{"tcp", ":80", "no host"},
		{"tcp", "[fe80::1%eth0]:80", "address zone"},
	} {
		if _, err := d.DialContext(context.Background(), c.network, c.addr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("DialContext(%q, %q) err = %v, want it to mention %q", c.network, c.addr, err, c.want)
		}
	}
	// An unconfigured Dialer must not silently become a direct dialer.
	if _, err := (&Dialer{}).DialContext(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Fatal("an unconfigured Dialer connected; it has no proxy to ask")
	}
	// Nothing was tunneled to, so no answer was parsed: the failure is the proxy's.
	if _, err := (&Dialer{Proxy: "127.0.0.1:1"}).DialContext(context.Background(), "tcp", "127.0.0.1:80"); Reason(err) != ReasonProxyUnreachable {
		t.Errorf("Reason = %q, want %q", Reason(err), ReasonProxyUnreachable)
	}
	// A cancelled context must not turn into a target verdict either.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DialContext(ctx, "tcp", "127.0.0.1:80"); Reason(err) != ReasonProxyUnreachable {
		t.Errorf("Reason after a cancelled context = %q, want %q", Reason(err), ReasonProxyUnreachable)
	}
}

// TestIPv6Target keeps the CONNECT authority grammatical: brackets around the
// literal, and the port outside them.
func TestIPv6Target(t *testing.T) {
	fp := startFakeProxy(t, fakeProxy{status: http.StatusOK})
	d, err := FromEnv(getenvOf(fp.env("artex-call", "0123456789abcdef")))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "[::1]:6379")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	select {
	case seen := <-fp.request:
		if seen.authority != "[::1]:6379" {
			t.Fatalf("proxy saw CONNECT to %q, want %q", seen.authority, "[::1]:6379")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy never received a CONNECT request")
	}
}

// TestCallTokenStaysOutOfSight: the token is a per-exec credential and the strings
// this package returns end up in tool output.
func TestCallTokenStaysOutOfSight(t *testing.T) {
	const token = "deadbeefcafebabe0123456789abcdef"
	fp := startFakeProxy(t, fakeProxy{status: http.StatusForbidden})
	d, err := FromEnv(getenvOf(fp.env("artex-call", token)))
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	out := []string{fmt.Sprintf("%v", d), fmt.Sprintf("%+v", d), fmt.Sprintf("%#v", d), d.String()}
	conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("a 403 answer returned a tunnel")
	}
	out = append(out, fmt.Sprint(err), Reason(err), fmt.Errorf("wrapped: %w", err).Error())
	for _, s := range out {
		if strings.Contains(s, token) {
			t.Errorf("call token leaked into %q", s)
		}
	}
	// A malformed URL must be reported without echoing the value that carried it.
	for _, raw := range []string{
		"http://artex-call:" + token + "@proxy.invalid/x",
		"http://artex-call:" + token + "@proxy.invalid:99999",
		"socks5h://artex-call:" + token + "@proxy.invalid:1080",
	} {
		_, err := FromEnv(getenvOf(map[string]string{"HTTP_PROXY": raw}))
		if err == nil {
			t.Fatalf("FromEnv(%q) accepted a proxy it should reject", raw)
		}
		if strings.Contains(err.Error(), token) {
			t.Errorf("FromEnv leaked the token in %q", err)
		}
	}
}

func TestReasonOfNil(t *testing.T) {
	if Reason(nil) != "" {
		t.Fatal("Reason(nil) must be empty; a successful dial has no reason code")
	}
	if Refused(nil) {
		t.Fatal("Refused(nil) must be false")
	}
	// An error that is neither a proxy answer nor an unreachable proxy is still a
	// proxy-side failure rather than a guess about the target.
	if Reason(fmt.Errorf("something else")) != ReasonProxyFailure {
		t.Errorf("Reason of an unrelated error = %q, want %q", Reason(fmt.Errorf("x")), ReasonProxyFailure)
	}
}
