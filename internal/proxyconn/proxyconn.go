// Package proxyconn dials a target through the task proxy's HTTP CONNECT leg and
// keeps the proxy's answer distinguishable from a target failure.
//
// It is the sibling of socksconn: one egress proxy, the other half of its face. A
// worker is given both (ALL_PROXY names the SOCKS5 port, HTTP_PROXY and HTTPS_PROXY
// name the HTTP port), and only the HTTP leg is chained to the traffic recorder.
// The chain does not weaken the gate: sandbox.EgressProxy runs the same
// EgressPolicy.Check first and hands the recording proxy only a target it already
// allowed. Choosing this leg therefore changes nothing about scope and one thing
// about evidence: whether the exchange exists in the traffic table at all. That is
// the difference between a hit a reader can bind to a captured request and one that
// survives only as bytes in an evidence directory, and it is the difference a
// blind out-of-band check needs, because a callback is attributed to the exchange
// that carried its token (oob.Store.IndexOutgoing) and a tunnel the recorder never
// saw has no exchange to name.
//
// The leg is taken only when the environment names a proxy with credentials. That
// is not decoration: sandbox.captureExecEnv signs HTTP_PROXY with the exec's call
// token exactly when capture is on and chained, and the egress proxy reads that
// token back to attribute the exchange. An unsigned HTTP_PROXY therefore means the
// traffic would not be recorded even if it were sent this way, and the caller is
// better off on the SOCKS leg it classifies more precisely.
//
// Classification is deliberately narrower than SOCKS's. RFC 1928 answers a CONNECT
// with a distinct code per failure mode, so a target that refused (0x05) separates
// from a host the proxy could not route to (0x04). The HTTP leg answers 403 for a
// policy refusal and 502 for everything else, including both of those. Reading the
// difference out of the error text would be manufacturing a target verdict from a
// proxy string, so an unclassifiable answer reports proxy-failure and the caller
// treats the dial as undecidable. This package never reports conn-refused: a closed
// port seen through this leg is not evidence about the port.
package proxyconn

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultPort is the HTTP leg's port when the proxy URL names none. It restates
// sandbox.DefaultProxyPort because internal leaf packages do not depend on the
// sandbox; TestDefaultPortMatchesSandbox pins the two together so a change on that
// side cannot silently break the fallback.
const DefaultPort = "3128"

// Reason codes for a failed dial. The spellings are the ones socksconn defines and
// the task's tool output already carries, so a reader sees one vocabulary no matter
// which leg a connection went out on. TestReasonCodesMatchSocksconn enforces it.
const (
	// ReasonDenied is the proxy refusing on policy grounds: 403 from the scope
	// decision, 407 from the credentials it was presented with. The target was
	// never contacted and nothing can be concluded about it.
	ReasonDenied = "proxy-denied"
	// ReasonProxyUnreachable means the proxy itself could not be reached, so no
	// authorization decision was made either way.
	ReasonProxyUnreachable = "proxy-unreachable"
	// ReasonProxyFailure covers every other answer. On this leg that includes a
	// target that refused and a name that did not resolve, because the proxy
	// reports both as 502; the caller must not read either as a negative result.
	ReasonProxyFailure = "proxy-failure"
)

// DefaultTimeout bounds a proxy exchange when the caller's context has no deadline
// of its own.
const DefaultTimeout = 10 * time.Second

// AnswerError is a CONNECT the proxy refused with an HTTP status rather than a
// tunnel. The status is carried as a value because it is the only thing that says
// whether the refusal was about scope or about the proxy's own failure.
type AnswerError struct {
	Status int
}

func (e *AnswerError) Error() string {
	return fmt.Sprintf("task proxy answered CONNECT with HTTP %d", e.Status)
}

// ProxyError means the task proxy itself could not be reached, so no scope decision
// was made and nothing at all is known about the target.
type ProxyError struct {
	Proxy string
	Err   error
}

func (e *ProxyError) Error() string {
	return fmt.Sprintf("task proxy %s unreachable: %v", e.Proxy, e.Err)
}

func (e *ProxyError) Unwrap() error { return e.Err }

// Dialer opens tunnels through one HTTP proxy. It is safe for concurrent use.
type Dialer struct {
	// Proxy is the proxy's host:port, resolved from HTTPS_PROXY or HTTP_PROXY.
	Proxy string
	// Timeout bounds the connection to the proxy and the CONNECT exchange. A zero
	// value falls back to DefaultTimeout.
	Timeout time.Duration
	// auth is the Proxy-Authorization value. It holds the exec's call token, so it
	// is unexported and String keeps it out of a formatted Dialer.
	auth string
}

// String is safe to log. The default formatting of the struct would print the
// proxy credentials alongside the address.
func (d *Dialer) String() string {
	return fmt.Sprintf("proxyconn.Dialer{Proxy: %q}", d.Proxy)
}

// FromEnv builds a Dialer from the task proxy environment, taking the leg only if
// the environment signs it. It reads rather than receives the environment so the
// caller decides which one counts and a test never has to mutate a process.
func FromEnv(getenv func(string) string) (*Dialer, error) {
	if getenv == nil {
		return nil, errors.New("proxyconn: FromEnv requires a getenv function")
	}
	raw := ""
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			raw = v
			break
		}
	}
	if raw == "" {
		return nil, errors.New("HTTP_PROXY is not set; the worker has no signed proxy leg")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("proxy leg %s is not an http(s) proxy URL", hostHint(raw))
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("proxy leg %s carries a path, query or fragment", hostHint(raw))
	}
	user := u.User.Username()
	pass, ok := u.User.Password()
	if !ok || user == "" || pass == "" {
		// Unsigned means capture is off for this task, so nothing dialed this way
		// would be recorded. The SOCKS leg classifies a failure better.
		return nil, fmt.Errorf("proxy leg %s has no call token; traffic sent this way would not be recorded", net.JoinHostPort(u.Hostname(), portOr(u, DefaultPort)))
	}
	port := u.Port()
	if port == "" {
		port = DefaultPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("proxy leg %s has a bad port", hostHint(raw))
	}
	return &Dialer{
		Proxy: net.JoinHostPort(u.Hostname(), port),
		auth:  "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}, nil
}

// hostHint names a proxy URL without repeating its credentials. The worker's
// HTTP_PROXY carries the exec's call token in the password position and these
// messages reach tool output, so the raw value is never echoed back.
func hostHint(raw string) string {
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// portOr reports the URL's port, or the fallback when it names none, so an error
// about a proxy without one still says which port will be tried.
func portOr(u *url.URL, fallback string) string {
	if p := u.Port(); p != "" {
		return p
	}
	return fallback
}

// DialContext tunnels to addr through the proxy. The signature matches
// wire.DialContext, so it can be handed to the request layer unchanged.
//
// Only TCP is offered. The HTTP leg tunnels CONNECT, so a UDP request has no
// answer that would mean "denied" rather than "lost".
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if n := strings.ToLower(network); n != "tcp" && n != "tcp4" && n != "tcp6" && n != "" {
		return nil, fmt.Errorf("task proxy tunnels TCP only, not %q", network)
	}
	if d.Proxy == "" {
		return nil, errors.New("proxyconn: Dialer.Proxy is empty")
	}
	target, err := connectTarget(addr)
	if err != nil {
		return nil, err
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", d.Proxy)
	if err != nil {
		return nil, &ProxyError{Proxy: d.Proxy, Err: err}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if err := d.exchange(conn, target); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// connectTarget normalises the CONNECT authority. Names go out unresolved: the
// proxy is what names targets in the scope decision, the DNS pinning and the audit
// log, and resolving here would pick an answer the gate never saw.
func connectTarget(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("target %q is not host:port: %w", addr, err)
	}
	if host == "" {
		return "", fmt.Errorf("target %q has no host", addr)
	}
	// A zone identifies a link-local interface this process cannot name, and the
	// CONNECT authority has no grammar for it.
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return "", fmt.Errorf("target %q has an address zone the proxy cannot route", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("target %q has a bad port", addr)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// exchange sends CONNECT and consumes the answer. A CONNECT response has no framing
// of its own — net/http's fixLength settles it as "until EOF" — so the body must not
// be read: on a tunnel that stays open, draining it waits for a hang-up that will
// never come, and on a refusal the status is the whole answer. The buffered reader
// must also not outlive the call, and a proxy that sends payload bytes alongside its
// 200 is refused rather than returned as a tunnel: those bytes are the start of a
// response the caller would then wait to receive.
func (d *Dialer) exchange(conn net.Conn, target string) error {
	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Opaque: target},
		Host:       target,
		Header:     make(http.Header),
		ProtoMajor: 1,
		ProtoMinor: 1,
	}
	if d.auth != "" {
		req.Header.Set("Proxy-Authorization", d.auth)
	}
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("task proxy connect: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fmt.Errorf("task proxy CONNECT answer: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &AnswerError{Status: resp.StatusCode}
	}
	if br.Buffered() > 0 {
		return fmt.Errorf("task proxy sent %d unread bytes with its CONNECT answer", br.Buffered())
	}
	return nil
}

// Reason maps a dial failure to one of the reason constants above. Anything that is
// not a typed proxy answer is reported as a proxy failure rather than guessed at:
// an unrecognised failure still says nothing about the target, which is the only
// distinction that matters downstream.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	var ae *AnswerError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusForbidden, http.StatusProxyAuthRequired, http.StatusUnauthorized:
			return ReasonDenied
		}
		return ReasonProxyFailure
	}
	var pe *ProxyError
	if errors.As(err, &pe) {
		return ReasonProxyUnreachable
	}
	return ReasonProxyFailure
}

// Refused reports whether the target actively refused the connection. It is false
// for every error this package returns: the proxy answers a target that refused and
// a host it could not route to with the same 502, so nothing seen through this leg
// entitles a caller to a negative result about a port. It exists as the counterpart
// of socksconn.Refused so one branch can classify a failure from either leg, and a
// test pins it to false rather than to a case it cannot see.
func Refused(error) bool { return false }
