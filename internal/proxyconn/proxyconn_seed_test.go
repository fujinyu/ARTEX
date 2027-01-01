package proxyconn

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/socksconn"
	"github.com/Autumn-27/artex/sandbox"
)

// These cases lock the parts of the package that are an agreement rather than an
// implementation. Nothing here tests the handshake; proxyconn_test.go does that.

// TestReasonCodesMatchSocksconn pins the shared vocabulary. A worker tool reports a
// dial failure with one of these strings and a reader — the agent, then a human —
// decides what may be concluded about the target. Two legs spelling the same
// judgement differently is how "proxy-failure" stops meaning "nothing was learned",
// and a second copy of a table drifts silently because nothing fails.
//
// socksconn is imported here and nowhere in the production file: the constants are
// restated so the packages stay independent, and this test is what keeps the restated
// copy honest.
func TestReasonCodesMatchSocksconn(t *testing.T) {
	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"denied", ReasonDenied, socksconn.ReasonDenied},
		{"proxy unreachable", ReasonProxyUnreachable, socksconn.ReasonProxyUnreachable},
		{"proxy failure", ReasonProxyFailure, socksconn.ReasonProxyFailure},
	} {
		if c.got != c.want {
			t.Errorf("%s: proxyconn reports %q, socksconn reports %q", c.name, c.got, c.want)
		}
	}
	// The refusal code deliberately has no counterpart here, so the spelling it would
	// reuse cannot drift into a reason this package is allowed to report.
	for _, err := range []error{
		&AnswerError{Status: 403},
		&AnswerError{Status: 502},
		&AnswerError{Status: 503},
		&ProxyError{Proxy: "127.0.0.1:3128", Err: errors.New("connection refused")},
		errors.New("target refused: connection refused"),
	} {
		if Reason(err) == socksconn.ReasonRefused {
			t.Errorf("Reason(%v) reports a target refusal; the CONNECT leg cannot see one", err)
		}
		if Refused(err) {
			t.Errorf("Refused(%v) = true", err)
		}
	}
}

// TestDefaultPortMatchesSandbox pins the restated port. The value is a literal here
// because internal leaf packages do not depend on the sandbox; if the proxy ever
// listens somewhere else, an unsigned fallback would dial a closed port and every
// tunnel would read as proxy-unreachable.
func TestDefaultPortMatchesSandbox(t *testing.T) {
	if DefaultPort != strconv.Itoa(sandbox.DefaultProxyPort) {
		t.Fatalf("DefaultPort = %q, sandbox.DefaultProxyPort = %d", DefaultPort, sandbox.DefaultProxyPort)
	}
	// The port is only a fallback, so an explicit one in the environment must win.
	d, err := FromEnv(func(k string) string {
		if k == "HTTP_PROXY" {
			return "http://artex-call:0f0f@artex-proxy"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if want := "artex-proxy:" + DefaultPort; d.Proxy != want {
		t.Fatalf("Proxy = %q, want %q", d.Proxy, want)
	}
}

// TestAnswerStatusToReason is the status table the sandbox proxy actually produces.
// The statuses are taken from sandbox/proxy.go rather than invented: 403 from the
// scope decision, 407 from a bad call token, 502 from a target the proxy could not
// reach, 503 from the tunnel cap, 405 from the echo route, 400 from a request that is
// not a proxy request. Which of these may be read as a negative result about the
// target is the whole question, so each row is asserted separately.
func TestAnswerStatusToReason(t *testing.T) {
	for _, c := range []struct {
		status int
		want   string
	}{
		{400, ReasonProxyFailure},
		{401, ReasonDenied},
		{403, ReasonDenied},
		{405, ReasonProxyFailure},
		{407, ReasonDenied},
		{500, ReasonProxyFailure},
		{502, ReasonProxyFailure},
		{503, ReasonProxyFailure},
		{101, ReasonProxyFailure},
	} {
		if got := Reason(&AnswerError{Status: c.status}); got != c.want {
			t.Errorf("Reason(HTTP %d) = %q, want %q", c.status, got, c.want)
		}
	}
	// A wrapped answer keeps its classification; callers wrap these errors.
	wrapped := &ProxyError{Proxy: "h:1", Err: &AnswerError{Status: 403}}
	if Reason(wrapped) != ReasonDenied {
		t.Errorf("Reason of a wrapped 403 = %q, want %q", Reason(wrapped), ReasonDenied)
	}
	if Reason(&ProxyError{Proxy: "h:1", Err: errors.New("i/o timeout")}) != ReasonProxyUnreachable {
		t.Error("an unreachable proxy must not be reported as a policy denial")
	}
}

// TestHostHintDropsCredentials covers the helper the proxy-URL errors use. It is
// spelled out separately from the leak test because the shapes a broken environment
// can contain are not limited to the ones a proxy URL should have.
func TestHostHintDropsCredentials(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"http://artex-call:TOKEN@127.0.0.1:3128", "127.0.0.1:3128"},
		{"http://artex-call:TOKEN@127.0.0.1:3128/path?q=1#f", "127.0.0.1:3128"},
		{"artex-call:TOKEN@127.0.0.1:3128", "127.0.0.1:3128"},
		{"127.0.0.1:3128", "127.0.0.1:3128"},
		{"http://artex-call:TOKEN@h:71234/x", "h:71234"},
	} {
		if got := hostHint(c.in); got != c.want {
			t.Errorf("hostHint(%q) = %q, want %q", c.in, got, c.want)
		}
		if strings.Contains(hostHint(c.in), "TOKEN") {
			t.Errorf("hostHint(%q) kept the credential", c.in)
		}
	}
}
