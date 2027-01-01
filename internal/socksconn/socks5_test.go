package socksconn

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// proxyTarget is one fake task proxy: the reply code it answers CONNECT with, and
// optionally a banner it writes after accepting, which proves the tunnel carries
// bytes rather than the tail of the reply.
type proxyTarget struct {
	reply  byte
	banner string
}

// fakeProxy listens on loopback, serves count CONNECT requests and reports the
// host:port it last saw a request for. It never talks to a real target, so no test
// in this file can reach outside the machine.
type fakeProxy struct {
	ln      net.Listener
	request chan string
}

func startFakeProxy(t *testing.T, tp proxyTarget) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fp := &fakeProxy{ln: ln, request: make(chan string, 16)}
	go fp.serve(tp)
	t.Cleanup(func() {
		_ = ln.Close()
	})
	return fp
}

func (fp *fakeProxy) addr() string { return fp.ln.Addr().String() }

func (fp *fakeProxy) serve(tp proxyTarget) {
	for {
		c, err := fp.ln.Accept()
		if err != nil {
			return
		}
		go fp.handle(c, tp)
	}
}

func (fp *fakeProxy) handle(c net.Conn, tp proxyTarget) {
	defer c.Close()
	br := bufio.NewReader(c)
	var hello [3]byte
	if _, err := io.ReadFull(br, hello[:]); err != nil {
		return
	}
	if hello[0] != 0x05 || hello[2] != 0x00 {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// CONNECT: VER CMD RSV ATYP, then the address and port. Four bytes, not five:
	// the fifth is the start of the address itself.
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	host, err := readAddress(br, head[3])
	if err != nil {
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return
	}
	select {
	case fp.request <- net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))):
	default:
	}
	// VER REP RSV ATYP + 4 address bytes + 2 port bytes. A short reply here makes
	// the client fail inside its address skip rather than on the reply code, which
	// is exactly the distinction these cases are about.
	var reply [10]byte
	reply[0] = 0x05
	reply[1] = tp.reply
	reply[3] = 0x01 // bound IPv4 0.0.0.0:0
	if _, err := c.Write(reply[:]); err != nil {
		return
	}
	if tp.reply != 0x00 {
		return
	}
	if tp.banner != "" {
		if _, err := io.WriteString(c, tp.banner); err != nil {
			return
		}
	}
	// Echo tunnel bytes back so a caller can tell a live tunnel from a closed one.
	_, _ = io.Copy(c, br)
}

func readAddress(br *bufio.Reader, atyp byte) (string, error) {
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
		return "", errors.New("unknown atyp")
	}
}

func getenvOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		want    string
		wantErr string
	}{
		{name: "named port", env: map[string]string{"ALL_PROXY": "socks5h://127.0.0.1:1080"}, want: "127.0.0.1:1080"},
		{name: "default port", env: map[string]string{"ALL_PROXY": "socks5h://proxy.invalid"}, want: "proxy.invalid:1080"},
		{name: "socks5 scheme accepted", env: map[string]string{"ALL_PROXY": "socks5://127.0.0.1:1081"}, want: "127.0.0.1:1081"},
		{name: "lowercase variable", env: map[string]string{"all_proxy": "socks5h://127.0.0.1:1082"}, want: "127.0.0.1:1082"},
		{name: "surrounding space", env: map[string]string{"ALL_PROXY": "  socks5h://127.0.0.1:1083  "}, want: "127.0.0.1:1083"},
		{name: "uppercase scheme", env: map[string]string{"ALL_PROXY": "SOCKS5H://127.0.0.1:1084"}, want: "127.0.0.1:1084"},
		{name: "unset", env: nil, wantErr: "ALL_PROXY is not set"},
		{name: "blank", env: map[string]string{"ALL_PROXY": "   "}, wantErr: "ALL_PROXY is not set"},
		// An http proxy cannot answer a SOCKS5 CONNECT, and silently treating one
		// as the task proxy would report target outcomes that never happened.
		{name: "http scheme rejected", env: map[string]string{"ALL_PROXY": "http://127.0.0.1:3128"}, wantErr: "not socks5h"},
		{name: "socks4 rejected", env: map[string]string{"ALL_PROXY": "socks4://127.0.0.1:1080"}, wantErr: "not socks5h"},
		{name: "no scheme", env: map[string]string{"ALL_PROXY": "127.0.0.1:1080"}, wantErr: "not a socks5h"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := proxyAddr(getenvOf(c.env))
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want it to mention %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Fatalf("addr = %q, want %q", got, c.want)
			}
		})
	}
	if _, err := FromEnv(nil); err == nil {
		t.Error("FromEnv(nil) returned a dialer; it must require an explicit environment")
	}
	d, err := FromEnv(getenvOf(map[string]string{"ALL_PROXY": "socks5h://127.0.0.1:1"}))
	if err != nil || d.Proxy != "127.0.0.1:1" {
		t.Fatalf("FromEnv = %v, %v", d, err)
	}
	if d.Timeout != 0 {
		t.Errorf("Timeout = %v, want the zero value so DefaultTimeout applies", d.Timeout)
	}
}

// TestDialCarriesReplyCode is the reason this package exists: the proxy's
// authorization decision must survive into the error, because "outside the scope"
// and "the target refused" lead to different conclusions.
func TestDialCarriesReplyCode(t *testing.T) {
	cases := []struct {
		reply       byte
		wantReason  string
		wantRefused bool
	}{
		{0x00, "", false},
		{0x02, ReasonDenied, false},
		{0x03, ReasonNetUnreach, false},
		{0x04, ReasonHostUnreach, false},
		{0x05, ReasonRefused, true},
		{0x06, ReasonProxyTimeout, false},
		{0x09, ReasonProxyFailure, false},
	}
	for _, c := range cases {
		t.Run(strconv.Itoa(int(c.reply)), func(t *testing.T) {
			fp := startFakeProxy(t, proxyTarget{reply: c.reply, banner: "pong"})
			d := &Dialer{Proxy: fp.addr(), Timeout: 3 * time.Second}
			conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:80")
			if c.reply == 0x00 {
				if err != nil {
					t.Fatalf("accepted CONNECT failed: %v", err)
				}
				defer conn.Close()
				// The banner must arrive as tunnel data, not be swallowed by reply
				// parsing, and the leftover bytes must still be readable.
				buf := make([]byte, 4)
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := io.ReadFull(conn, buf); err != nil {
					t.Fatalf("read banner: %v", err)
				}
				if string(buf) != "pong" {
					t.Fatalf("tunnel bytes = %q, want %q", buf, "pong")
				}
				return
			}
			if err == nil {
				_ = conn.Close()
				t.Fatal("a refused CONNECT returned a connection")
			}
			if got := Reason(err); got != c.wantReason {
				t.Fatalf("Reason = %q, want %q (err %v)", got, c.wantReason, err)
			}
			if got := Refused(err); got != c.wantRefused {
				t.Fatalf("Refused = %v, want %v", got, c.wantRefused)
			}
			// A scope denial must never be reportable as an answer about the target.
			if c.reply == 0x02 && Refused(err) {
				t.Fatal("a policy denial reads as a target refusal")
			}
		})
	}
}

// A caller that cancels rather than setting a deadline gets its connection back
// promptly. The worker tools are stopped this way: the runner sends SIGTERM at the
// call timeout, and a probe waiting on a proxy that accepted the connection and
// then went quiet would otherwise sit out its whole bound, past the point where the
// process is killed, so its report is lost rather than late.
func TestCancelStopsTheExchangePromptly(t *testing.T) {
	for _, quiet := range []string{"greeting", "connect"} {
		t.Run(quiet, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						if quiet == "connect" {
							g := make([]byte, 3)
							if _, err := io.ReadFull(c, g); err != nil {
								return
							}
							_, _ = c.Write([]byte{0x05, 0x00})
						}
						_, _ = io.Copy(io.Discard, c)
					}()
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// No deadline on the context: Timeout is the loose bound the
			// cancellation has to beat.
			d := &Dialer{Proxy: ln.Addr().String(), Timeout: time.Minute}
			go func() {
				time.Sleep(100 * time.Millisecond)
				cancel()
			}()
			start := time.Now()
			_, err = d.DialContext(ctx, "tcp", "203.0.113.9:80")
			if err == nil {
				t.Fatal("a proxy that never answered returned a connection")
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("cancel during %s: took %v to give up, want the cancellation not the minute", quiet, took)
			}
			if got := Reason(err); got != ReasonProxyFailure {
				t.Errorf("cancel during %s: Reason = %q, want %q", quiet, got, ReasonProxyFailure)
			}
		})
	}
}

// TestTargetNamesGoToTheProxy pins the socks5h property: the proxy must see the
// hostname, because it is what arbitrates scope and writes the audit entry. A
// locally resolved IP here would mean the tool decided routing for itself.
func TestTargetNamesGoToTheProxy(t *testing.T) {
	fp := startFakeProxy(t, proxyTarget{reply: 0x00})
	d := &Dialer{Proxy: fp.addr(), Timeout: 3 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp", "example.invalid:8443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	select {
	case seen := <-fp.request:
		if seen != "example.invalid:8443" {
			t.Fatalf("proxy saw %q, want the name it was asked for", seen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy never received a CONNECT request")
	}
}

func TestDialRejectsWhatItCannotTunnel(t *testing.T) {
	fp := startFakeProxy(t, proxyTarget{reply: 0x00})
	d := &Dialer{Proxy: fp.addr(), Timeout: 3 * time.Second}
	for _, c := range []struct{ network, addr, want string }{
		{"udp", "127.0.0.1:53", "TCP only"},
		{"tcp", "127.0.0.1", "not host:port"},
		{"tcp", "127.0.0.1:0", "bad port"},
		{"tcp", "127.0.0.1:99999", "bad port"},
	} {
		if _, err := d.DialContext(context.Background(), c.network, c.addr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("DialContext(%q, %q) err = %v, want it to mention %q", c.network, c.addr, err, c.want)
		}
	}
	// A zero-value Dialer must not become a direct dialer by accident.
	if _, err := (&Dialer{}).DialContext(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Fatal("an unconfigured Dialer connected; it has no proxy to ask")
	}
	// Nothing was tunneled to, so no reply was parsed: the failure is the proxy's.
	if _, err := (&Dialer{Proxy: "127.0.0.1:1"}).DialContext(context.Background(), "tcp", "127.0.0.1:80"); Reason(err) != ReasonProxyUnreachable {
		t.Errorf("Reason = %q, want %q", Reason(err), ReasonProxyUnreachable)
	}
}

func TestConnectRequestEncoding(t *testing.T) {
	cases := []struct {
		name string
		host string
		port int
		atyp byte
	}{
		{"ipv4", "127.0.0.1", 80, 0x01},
		{"ipv6", "::1", 80, 0x04},
		{"domain", "example.invalid", 8080, 0x03},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := connectRequest(c.host, c.port)
			if err != nil {
				t.Fatalf("connectRequest: %v", err)
			}
			if b[0] != 0x05 || b[1] != 0x01 || b[2] != 0x00 {
				t.Fatalf("header = %v, want VER 5 CMD 1 RSV 0", b[:3])
			}
			if b[3] != c.atyp {
				t.Fatalf("atyp = %d, want %d", b[3], c.atyp)
			}
			// The port is the last two bytes, whatever address form preceded it.
			if got := binary.BigEndian.Uint16(b[len(b)-2:]); int(got) != c.port {
				t.Fatalf("port = %d, want %d", got, c.port)
			}
		})
	}
	// The length prefix is one byte, so a longer name cannot be encoded at all.
	if _, err := connectRequest(strings.Repeat("a", 250)+".invalid", 80); err == nil {
		t.Fatal("a 263-character host was accepted; the domain form caps at 255")
	}
	if _, err := connectRequest("255.255.255.255.255", 80); err != nil {
		t.Logf("an unparsable literal took the domain path, which is allowed: %v", err)
	}
}
