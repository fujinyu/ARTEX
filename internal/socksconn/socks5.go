// Package socksconn dials a target through the task's SOCKS5 proxy and keeps the
// proxy's reply code distinguishable from a target failure.
//
// It exists because a worker container has no default route. Every outbound
// connection is a CONNECT request to the task proxy, and the proxy is the
// component that decides scope. A rejection carrying RFC 1928 reply code 0x02 is
// an authorization decision about the caller, not an observation about the
// target, and must never be reported as "the target is not there". Ordinary
// net.Dial errors flatten both cases into one string, so this package returns a
// ReplyError that callers can classify.
//
// Three worker-side tools dial through here: cmd/artex-fingerprint,
// cmd/artex-poc and cmd/artex-nmap. The reply-code table above is the reason it is
// shared rather than restated. It is the only thing that keeps a proxy scope denial
// from being reported as a closed port, and a second copy of it drifts silently:
// nothing fails, a scanner just starts answering a different question.
package socksconn

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultPort is the SOCKS5 port the task proxy listens on when ALL_PROXY names
// no port.
const DefaultPort = "1080"

// Reason codes reported for a failed dial. They are stable, machine-readable and
// appear in tool output, so they are part of the observable contract.
const (
	// ReasonDenied is reply code 0x02: the proxy refused on policy grounds. The
	// target was never contacted and nothing can be concluded about it.
	ReasonDenied = "proxy-denied"
	// ReasonNetUnreach is reply code 0x03.
	ReasonNetUnreach = "net-unreach"
	// ReasonHostUnreach is reply code 0x04. The proxy could not route to the
	// host; that is not evidence that a port is closed.
	ReasonHostUnreach = "host-unreach"
	// ReasonRefused is reply code 0x05: the target actively refused. This is the
	// one failure that says something about the target.
	ReasonRefused = "conn-refused"
	// ReasonProxyTimeout is reply code 0x06.
	ReasonProxyTimeout = "proxy-timeout"
	// ReasonProxyFailure covers any other reply code.
	ReasonProxyFailure = "proxy-failure"
	// ReasonProxyUnreachable means the proxy itself could not be reached, so no
	// authorization decision was made either way.
	ReasonProxyUnreachable = "proxy-unreachable"
	// ReasonBadAddress means the caller asked for something that is not a
	// proxy-routable target.
	ReasonBadAddress = "bad-address"
)

// ReplyError is a SOCKS5 CONNECT that the proxy answered with a non-zero reply
// code. The code is the reason a caller needs, so it is carried as a value rather
// than flattened into the message.
type ReplyError struct {
	Code byte
}

func (e *ReplyError) Error() string {
	return fmt.Sprintf("task proxy returned SOCKS5 reply 0x%02x", e.Code)
}

// Dialer opens connections to targets through one SOCKS5 proxy. It is safe for
// concurrent use.
type Dialer struct {
	// Proxy is the proxy's host:port, resolved from ALL_PROXY by FromEnv.
	Proxy string
	// Timeout bounds the connection to the proxy and the CONNECT exchange. A
	// zero value falls back to DefaultTimeout. Per-request deadlines still come
	// from the caller's context, which is the tighter bound in practice.
	Timeout time.Duration
}

// DefaultTimeout bounds a proxy exchange when the caller's context has no
// deadline of its own.
const DefaultTimeout = 10 * time.Second

// FromEnv builds a Dialer from the task proxy environment. It takes getenv rather
// than reading the process environment so the caller decides which environment
// counts, and so a test never has to mutate one.
func FromEnv(getenv func(string) string) (*Dialer, error) {
	if getenv == nil {
		return nil, errors.New("socksconn: FromEnv requires a getenv function")
	}
	addr, err := proxyAddr(getenv)
	if err != nil {
		return nil, err
	}
	return &Dialer{Proxy: addr}, nil
}

// proxyAddr reads ALL_PROXY / all_proxy and normalises it to host:port. Only the
// socks5h forms are accepted: a client that resolved names locally would bypass
// the proxy's scope decision and let a rebinding answer through.
func proxyAddr(getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(getenv("ALL_PROXY"))
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set; the worker has no direct route to any target")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = DefaultPort
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// ProxyError means the task proxy itself could not be reached, so no scope
// decision was made and nothing at all is known about the target.
type ProxyError struct {
	Proxy string
	Err   error
}

func (e *ProxyError) Error() string {
	return fmt.Sprintf("task proxy %s unreachable: %v", e.Proxy, e.Err)
}

func (e *ProxyError) Unwrap() error { return e.Err }

// DialContext connects to addr through the proxy. The signature matches
// wire.DialContext, so it can be handed to the request layer unchanged.
//
// Only TCP is offered. The task proxy tunnels CONNECT only, so a UDP request
// cannot be answered honestly: there is no datagram path and no reply code that
// would mean "denied" rather than "lost".
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if n := strings.ToLower(network); n != "tcp" && n != "tcp4" && n != "tcp6" && n != "" {
		return nil, fmt.Errorf("task proxy tunnels TCP only, not %q", network)
	}
	if d.Proxy == "" {
		return nil, errors.New("socksconn: Dialer.Proxy is empty")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("target %q is not host:port: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("target %q has a bad port", addr)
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
	// A cancelled context carries no deadline for the socket to inherit, so a
	// proxy that stalls rather than answers would keep the caller waiting out the
	// whole exchange. The arm is released before the connection is handed back: an
	// established tunnel belongs to the caller, and a context cancelled after the
	// CONNECT must not cut it from under them.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := d.exchange(conn, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// exchange performs greeting, CONNECT and reply consumption on an open proxy
// connection. The buffered reader is created here and must not outlive the call:
// any byte it took but did not consume belongs to the tunnel.
func (d *Dialer) exchange(conn net.Conn, host string, port int) error {
	br := bufio.NewReader(conn)
	if err := handshake(br, conn); err != nil {
		return err
	}
	req, err := connectRequest(host, port)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("task proxy connect: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return fmt.Errorf("task proxy connect: %w", err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("task proxy sent an invalid reply (version %d)", head[0])
	}
	if err := skipAddress(br, head[3]); err != nil {
		return fmt.Errorf("task proxy connect: %w", err)
	}
	if head[1] != 0x00 {
		return &ReplyError{Code: head[1]}
	}
	return nil
}

// handshake offers the no-auth method only. A proxy that demands credentials is
// not the task proxy this tool is built for, and negotiating past it would mean
// handling a secret in a worker whose environment is deliberately stripped.
func handshake(br *bufio.Reader, conn net.Conn) error {
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("task proxy greeting: %w", err)
	}
	var hello [2]byte
	if _, err := io.ReadFull(br, hello[:]); err != nil {
		return fmt.Errorf("task proxy greeting: %w", err)
	}
	if hello[0] != 0x05 || hello[1] != 0x00 {
		return fmt.Errorf("task proxy rejected the no-auth handshake (version %d, method %d)", hello[0], hello[1])
	}
	return nil
}

// connectRequest sends the host to the proxy rather than resolving it here,
// because the proxy is what names targets in the scope decision and the audit
// log. The port is validated before this point, so the uint16 conversion cannot
// truncate silently.
func connectRequest(host string, port int) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		var atyp byte
		switch {
		case ip.Is4():
			atyp = 0x01
		case ip.Is6():
			atyp = 0x04
		default:
			return nil, fmt.Errorf("address %s has no proxy-routable form", host)
		}
		out := []byte{0x05, 0x01, 0x00, atyp}
		out = append(out, ip.AsSlice()...)
		return binary.BigEndian.AppendUint16(out, uint16(port)), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("host name %q is too long for the proxy protocol", host)
	}
	out := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	out = append(out, host...)
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

// skipAddress consumes the bound address so the next read on the connection is
// tunnel data rather than the tail of the reply.
func skipAddress(br *bufio.Reader, atyp byte) error {
	switch atyp {
	case 0x01:
		_, err := br.Discard(4 + 2)
		return err
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return err
		}
		_, err = br.Discard(int(l) + 2)
		return err
	case 0x04:
		_, err := br.Discard(16 + 2)
		return err
	default:
		return fmt.Errorf("unknown address type %d", atyp)
	}
}

// Reason maps a dial failure to one of the reason constants above. Anything that
// is not a typed proxy answer is reported as a proxy failure rather than guessed
// at from the message text: an unrecognised failure still says nothing about the
// target, which is the only distinction that matters downstream. A caller that
// bounds each attempt itself can relabel a failure it knows its own bound caused;
// from here a stalled proxy and a broken one look the same, and reply code 0x06 is
// the only timeout the proxy reports.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	var re *ReplyError
	if errors.As(err, &re) {
		switch re.Code {
		case 0x02:
			return ReasonDenied
		case 0x03:
			return ReasonNetUnreach
		case 0x04:
			return ReasonHostUnreach
		case 0x05:
			return ReasonRefused
		case 0x06:
			return ReasonProxyTimeout
		default:
			return ReasonProxyFailure
		}
	}
	var pe *ProxyError
	if errors.As(err, &pe) {
		return ReasonProxyUnreachable
	}
	return ReasonProxyFailure
}

// Refused reports whether the target actively refused the connection. It is the
// only failure that is evidence about the target, and therefore the only one a
// caller may read as a negative answer.
func Refused(err error) bool {
	return Reason(err) == ReasonRefused
}
