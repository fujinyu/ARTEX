package agent

import (
	"strings"
	"testing"
)

func TestSandboxLocalTargetRewrite(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://localhost:8080/admin", "http://host.docker.internal:8080/admin"},
		{"https://127.0.0.1/login", "https://host.docker.internal/login"},
		{"http://127.10.20.30:9000/x", "http://host.docker.internal:9000/x"},
		{"http://[::1]:80/", "http://host.docker.internal:80/"},
		{"probe http://localhost and https://app.example.test", "probe http://host.docker.internal and https://app.example.test"},
		{"https://app.example.test/localhost", "https://app.example.test/localhost"}, // 无 scheme 前缀不改
		{"ssh://localhost:22", "ssh://localhost:22"},                                 // 仅 http/https
		{"no urls here", "no urls here"},
	}
	for _, c := range cases {
		if got := sandboxLocalTargetRewrite(c.in); got != c.want {
			t.Errorf("rewrite(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDeceptionBlockGating(t *testing.T) {
	if got := deceptionBlockFor(false); got != "" {
		t.Errorf("non-anti-pot task must get no deception block, got %d bytes", len(got))
	}
	got := deceptionBlockFor(true)
	if !strings.Contains(got, "report_suspected_pot") || !strings.Contains(got, "host.docker.internal") {
		t.Error("anti-pot block must name the intel tool and the sandbox addressing")
	}
	if !strings.Contains(got, "识破诱饵 ≠ 撤退") {
		t.Error("anti-pot block must carry the core rule")
	}
}

func TestPotSignalsEnum(t *testing.T) {
	want := []string{"too-easy-loot", "exec-on-process", "hidden-chars", "time-sink",
		"induce-giveup", "induce-halt", "canary", "other"}
	if len(potSignals) != len(want) {
		t.Fatalf("potSignals has %d entries, want %d", len(potSignals), len(want))
	}
	for _, s := range want {
		if !potSignals[s] {
			t.Errorf("missing pot signal %q", s)
		}
	}
}
