package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// host.docker.internal is the sandbox-local alias of the operator's machine.
// The proxy rewrites the connection target to loopback; the scope check still
// decides — a task whose scope covers 127.0.0.1 passes, any other is denied.
func TestEgressRewritesHostDockerInternal(t *testing.T) {
	inScope, err := NewEgressPolicy("task-pot-in", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := inScope.Check(context.Background(), "host.docker.internal", 8080, "http")
	if err != nil || addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("scoped task: addr=%v err=%v, want 127.0.0.1 nil", addr, err)
	}

	outScope, err := NewEgressPolicy("task-pot-out", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outScope.Check(context.Background(), "host.docker.internal", 8080, "http"); err == nil {
		t.Fatal("a scope that does not cover loopback must still deny host.docker.internal")
	}
}
