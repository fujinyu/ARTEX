package poc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/wire"
)

// These tests drive DefaultSend against a listener in this process. They exist because
// the send layer is not a thin wrapper: it adds body decoding, redirect chasing and a
// byte ceiling on top of the raw transport, and each of those is a place where a template
// silently stops matching if the bytes handed to it are not what it expects.
//
// Everything here talks to 127.0.0.1. No test in this file can reach a host outside the
// machine, and none needs to.

// loopServer answers a scripted response on each connection it accepts and records the
// request bytes it saw.
type loopServer struct {
	t       *testing.T
	addr    string
	mu      sync.Mutex
	conns   int
	request []string
	// script returns the bytes to write for the n-th connection, or "" to close it
	// without answering.
	script func(n int, req string) []byte
}

func serveLoop(t *testing.T, script func(n int, req string) []byte) *loopServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &loopServer{t: t, script: script}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	s.addr = ln.Addr().String()
	return s
}

func (s *loopServer) handle(c net.Conn) {
	defer c.Close()
	req := readOneRequest(c)
	s.mu.Lock()
	n := s.conns
	s.conns++
	s.request = append(s.request, req)
	s.mu.Unlock()
	out := s.script(n, req)
	if len(out) > 0 {
		_, _ = c.Write(out)
	}
}

func (s *loopServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *loopServer) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.request) == 0 {
		return ""
	}
	return s.request[len(s.request)-1]
}

// readOneRequest consumes one HTTP request, including a body named by Content-Length, so
// the next connection starts clean and the recorded text is the whole request.
func readOneRequest(c net.Conn) string {
	br := bufio.NewReader(c)
	var (
		head strings.Builder
		clen int
	)
	for {
		line, err := br.ReadString('\n')
		head.WriteString(line)
		if err != nil {
			return head.String()
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			clen, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	if clen > 0 {
		body := make([]byte, clen)
		if _, err := io.ReadFull(br, body); err == nil {
			head.Write(body)
		}
	}
	return head.String()
}

// directDialer is the route a test uses in place of the task proxy. Nothing here reaches
// beyond loopback, so the dialer has no policy to enforce; the executor's contract is that
// the caller supplies it at all, which the production path checks on its own.
var directDialer wire.DialContext = (&net.Dialer{Timeout: 3 * time.Second}).DialContext

func TestSendHTTPPlainAndChunked(t *testing.T) {
	cases := []struct {
		name string
		res  string
		// wantBody is what response.body must hold after decoding.
		wantBody string
		// wantRawIn marks bytes that must appear in the wire-shaped capture.
		wantRawIn string
	}{
		{
			name:      "content-length",
			res:       "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nApache-Tomcat",
			wantBody:  "Apache-Tomcat",
			wantRawIn: "HTTP/1.1 200 OK",
		},
		// A chunked body arrives with its size prefixes. Decoding is the difference
		// between a match and a miss for the thousands of templates that read
		// response.body, and the raw form must keep the prefixes because other
		// templates match on those.
		{
			name:      "chunked",
			res:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nApach\r\n6\r\ne-Toms\r\n0\r\n\r\n",
			wantBody:  "Apache-Toms",
			wantRawIn: "5\r\nApach",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := serveLoop(t, func(int, string) []byte { return []byte(c.res) })
			res, err := DefaultSend(context.Background(), SendRequest{
				Type:    "http",
				URL:     "http://" + srv.addr + "/",
				Method:  "GET",
				Timeout: 3 * time.Second,
				MaxBody: MaxResponseBytes,
			}, directDialer)
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			if res.Status != 200 {
				t.Fatalf("status = %d, want 200", res.Status)
			}
			if string(res.Body) != c.wantBody {
				t.Fatalf("body = %q, want %q", res.Body, c.wantBody)
			}
			if !strings.Contains(string(res.ResponseRaw), c.wantRawIn) {
				t.Fatalf("raw = %q, want it to contain %q", res.ResponseRaw, c.wantRawIn)
			}
			if res.Proto != "HTTP/1.1" {
				t.Fatalf("proto = %q", res.Proto)
			}
			if res.Truncated {
				t.Fatal("a small answer reported itself truncated")
			}
		})
	}
}

func TestSendHTTPTruncatesToTheCeiling(t *testing.T) {
	body := strings.Repeat("A", 4096)
	res := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	srv := serveLoop(t, func(int, string) []byte { return []byte(res) })
	got, err := DefaultSend(context.Background(), SendRequest{
		Type: "http", URL: "http://" + srv.addr + "/", Method: "GET",
		Timeout: 3 * time.Second, MaxBody: 100,
	}, directDialer)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if !got.Truncated {
		t.Fatal("a capped capture did not report truncation")
	}
	if len(got.Body) != 100 || len(got.ResponseRaw) != 100 {
		t.Fatalf("caps = %d/%d, want both at 100", len(got.Body), len(got.ResponseRaw))
	}
}

func TestSendHTTPFollowsRedirectsOnlyWhenAsked(t *testing.T) {
	redir := "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"
	final := "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
	cases := []struct {
		follow bool
		want   int
		urlEnd string
	}{
		{false, 1, "/middle"},
		{true, 2, "/final"},
	}
	for _, c := range cases {
		t.Run(strconv.FormatBool(c.follow), func(t *testing.T) {
			n := 0
			srv := serveLoop(t, func(int, string) []byte {
				n++
				if n == 1 {
					return []byte(redir)
				}
				return []byte(final)
			})
			got, err := DefaultSend(context.Background(), SendRequest{
				Type: "http", URL: "http://" + srv.addr + "/middle", Method: "GET",
				FollowRedirects: c.follow, Timeout: 3 * time.Second, MaxBody: MaxResponseBytes,
			}, directDialer)
			if err != nil {
				t.Fatalf("send: %v", err)
			}
			if srv.count() != c.want {
				t.Fatalf("connections = %d, want %d", srv.count(), c.want)
			}
			if !strings.HasSuffix(got.FinalURL, c.urlEnd) {
				t.Fatalf("final url = %q, want it to end in %q", got.FinalURL, c.urlEnd)
			}
		})
	}
}

// TestSendHTTPStopsOnARedirectLoop bounds the one way a single template request can cost
// unbounded connections.
func TestSendHTTPStopsOnARedirectLoop(t *testing.T) {
	srv := serveLoop(t, func(int, string) []byte {
		return []byte("HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n")
	})
	got, err := DefaultSend(context.Background(), SendRequest{
		Type: "http", URL: "http://" + srv.addr + "/loop", Method: "GET",
		FollowRedirects: true, Timeout: 3 * time.Second, MaxBody: MaxResponseBytes,
	}, directDialer)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if want := MaxRedirectHops + 1; srv.count() != want {
		t.Fatalf("connections = %d, want the bound %d", srv.count(), want)
	}
	if got.Status != 302 {
		t.Fatalf("status = %d, want the last answer kept", got.Status)
	}
}

// TestSend303DropsTheBody pins the one redirect case where repeating the request would
// mean repeating a submission.
func TestSend303DropsTheBody(t *testing.T) {
	n := 0
	srv := serveLoop(t, func(int, string) []byte {
		n++
		if n == 1 {
			return []byte("HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n")
		}
		return []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	_, err := DefaultSend(context.Background(), SendRequest{
		Type: "http", URL: "http://" + srv.addr + "/post", Method: "POST", Body: []byte("x=1"),
		FollowRedirects: true, Timeout: 3 * time.Second, MaxBody: MaxResponseBytes,
	}, directDialer)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if srv.count() != 2 {
		t.Fatalf("connections = %d, want 2", srv.count())
	}
	if !strings.HasPrefix(srv.last(), "GET ") {
		t.Fatalf("second request line = %q, want a GET", firstLineOf(srv.last()))
	}
	if strings.Contains(srv.last(), "x=1") {
		t.Fatal("the 303 follow-up resent the original body")
	}
}

func TestSendRawPutsTheTemplateBytesOnTheWire(t *testing.T) {
	srv := serveLoop(t, func(int, string) []byte {
		return []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	// A header name carrying a trailing space is the framing a desync probe needs and
	// the strict writer refuses. Byte-for-byte means refusing it here, not normalising it.
	raw := "GET /x HTTP/1.1\r\nHost: vhost.invalid\r\nX-Test : 1\r\n\r\n"
	got, err := DefaultSend(context.Background(), SendRequest{
		Type: "raw", RawWire: []byte(raw), URL: "http://" + srv.addr + "/x",
		Timeout: 3 * time.Second, MaxBody: MaxResponseBytes,
	}, directDialer)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if got.Status != 200 {
		t.Fatalf("status = %d", got.Status)
	}
	if srv.last() != raw {
		t.Fatalf("server saw %q, want the template bytes unchanged", srv.last())
	}
	if string(got.RequestRaw) != raw {
		t.Fatalf("evidence request = %q, want the same bytes", got.RequestRaw)
	}
}

func TestSendNetStepsAndSaveAs(t *testing.T) {
	// A service probe has no request to frame, so this listener answers bytes rather than
	// an HTTP request.
	addr := serveRaw(t, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err == nil && string(buf[:n]) == "PING\r\n" {
			_, _ = c.Write([]byte("+PONG\r\n"))
		}
	})
	res, err := DefaultSend(context.Background(), SendRequest{
		Type: "tcp", Peer: addr,
		Steps: []SendStep{
			{Write: []byte("PING\r\n")},
			{Read: &ReadSpec{Size: 64, Until: "\r\n", Timeout: 2 * time.Second}, SaveAs: "banner", ReadAsString: true},
		},
		Timeout: 3 * time.Second, MaxBody: MaxResponseBytes,
	}, directDialer)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(res.Saved) != 1 || string(res.Saved[0].Data) != "+PONG\r\n" {
		t.Fatalf("saved = %+v, want the banner", res.Saved)
	}
	if !res.Saved[0].AsString || res.Saved[0].Key != "banner" {
		t.Fatalf("saved entry = %+v, want a named string", res.Saved[0])
	}
	if string(res.Body) != "+PONG\r\n" {
		t.Fatalf("read surface = %q", res.Body)
	}
	// A raw protocol exchange has no status. Zero is what the templates read.
	if res.Status != 0 {
		t.Fatalf("status = %d, want 0 for a service probe", res.Status)
	}
	if !strings.HasPrefix(string(res.RequestRaw), "CONNECT ") {
		t.Fatalf("evidence = %q, want the peer named first", res.RequestRaw)
	}
}

func TestSendSSLWrapsTheConnection(t *testing.T) {
	cert := selfSignedForTest(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			return
		}
		buf := make([]byte, 64)
		n, _ := tc.Read(buf)
		_, _ = tc.Write(append([]byte("TLS:"), buf[:n]...))
	}()
	res, err := DefaultSend(context.Background(), SendRequest{
		Type: "ssl", Peer: ln.Addr().String(),
		Data: []byte("hi"), ReadSize: 64, Timeout: 5 * time.Second, MaxBody: MaxResponseBytes,
	}, directDialer)
	if err != nil {
		t.Fatalf("send over tls: %v", err)
	}
	if string(res.Body) != "TLS:hi" {
		t.Fatalf("read back %q, want the payload echoed through the handshake", res.Body)
	}
}

func TestSendRefusesWhatItCannotRoute(t *testing.T) {
	if _, err := DefaultSend(context.Background(), SendRequest{Type: "http", URL: "http://example.invalid/"}, nil); err == nil {
		t.Fatal("a send with no dialer proceeded")
	}
	if _, err := DefaultSend(context.Background(), SendRequest{Type: "udp", Peer: "127.0.0.1:53"}, directDialer); !strings.Contains(err.Error(), "udp") {
		t.Fatalf("udp error = %v, want it named", err)
	}
	// A dial failure must reach the caller as an error, because that is what the executor
	// distinguishes an inconclusive result by.
	if _, err := DefaultSend(context.Background(), SendRequest{
		Type: "tcp", Peer: "127.0.0.1:1", Data: []byte("x"), ReadSize: 8, Timeout: 2 * time.Second,
	}, directDialer); err == nil {
		t.Fatal("a refused connection returned a result")
	}
}

// TestScopeErrorReachesTheExecutorUnchanged documents the contract the runner depends on:
// whoever supplies the dialer decides what a scope decision is, by returning this type.
func TestScopeErrorReachesTheExecutorUnchanged(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("proxy: %w", &ScopeError{Reason: "outside the authorised scope"})
	}
	_, err := DefaultSend(context.Background(), SendRequest{
		Type: "http", URL: "http://example.invalid/", Method: "GET", Timeout: 2 * time.Second,
	}, dial)
	if !IsScopeError(err) {
		t.Fatalf("IsScopeError(%v) = false, want a wrapped scope decision to still read as one", err)
	}
	if !IsScopeError(&ScopeError{}) {
		t.Fatal("a bare scope decision was not recognised")
	}
	if IsScopeError(nil) || IsScopeError(io.EOF) {
		t.Fatal("an ordinary error read as a scope decision")
	}
}

// serveRaw accepts and hands each connection to a handler, for the transports where there
// is no request to parse.
func serveRaw(t *testing.T, h func(net.Conn)) string {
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
			go h(c)
		}
	}()
	return ln.Addr().String()
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func selfSignedForTest(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestRunOneAgainstLoopback is the chain end to end: a template renders, crosses a socket,
// the answer is decoded, the expression is evaluated and the evidence kept. Everything
// above this test covers one link; a link can pass on its own and still hand the next one
// the wrong shape.
func TestRunOneAgainstLoopback(t *testing.T) {
	// The marker travels through the request rather than the expression. Rule
	// expressions are compiled from the template text as written, both here and
	// upstream, and no template in the corpus puts a placeholder inside one; a set
	// variable reaches the target through the rendered request fields, which is what
	// this test puts on the wire.
	srv := serveLoop(t, func(int, string) []byte {
		return []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 25\r\n\r\n<ttl>artex-loopback</ttl>")
	})
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	pn, _ := strconv.Atoi(port)
	p := &Poc{
		ID:   "loopback",
		File: "loopback.yaml",
		Set:  []SetVar{{Key: "marker", Value: "artex-loopback"}},
		Rules: []Rule{{
			Key:        "r0",
			Request:    Request{Method: "GET", Path: "/{{marker}}", Headers: []Header{{Key: "Accept", Value: "*/*"}}},
			Expression: `response.status == 200 && response.body.bcontains(b"artex-loopback")`,
		}},
		Extractors: []Extractor{{Name: "ttl", Type: "regex", Part: "body", Regex: "<ttl>([^<]+)</ttl>", Group: "1"}},
	}
	opt := Options{
		Send:     DefaultSend,
		Dial:     directDialer,
		Manifest: manifestOf(t, map[string]Class{p.File: ClassProbe}),
	}
	res := RunOne(context.Background(), p, Target{Scheme: "http", Host: host, Port: pn}, opt)
	if res.Verdict != VerdictHit {
		t.Fatalf("verdict = %q, want hit (errors %v, requests %d)", res.Verdict, res.Errors, res.Requests)
	}
	if got := firstLineOf(srv.last()); got != "GET /artex-loopback HTTP/1.1" {
		t.Fatalf("request line = %q, want the set variable rendered into the path", got)
	}
	if !strings.Contains(srv.last(), "Accept: */*") {
		t.Fatalf("template header missing from the request:\n%s", srv.last())
	}
	if len(res.Results) != 1 || res.Results[0].Name != "ttl" || res.Results[0].Value != "artex-loopback" {
		t.Fatalf("extracted = %+v, want the marker pulled out of the body", res.Results)
	}
	if len(res.Evid) != 1 || !bytes.Contains(res.Evid[0].Response, []byte("artex-loopback")) {
		t.Fatalf("evidence = %+v, want the deciding response kept", res.Evid)
	}
	if res.Transport != "http" {
		t.Fatalf("transport = %q", res.Transport)
	}
}
