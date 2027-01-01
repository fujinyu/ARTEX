package traffic

import (
	"strconv"
	"testing"
	"time"
)

func TestStagnationThrottleDelay(t *testing.T) {
	tr := &Traffic{}
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("unmarked key must not throttle, got %v", d)
	}
	tr.MarkStagnationThrottle("h", "GET", "/t", time.Minute)
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("first pass after mark must be immediate, got %v", d)
	}
	if d := tr.throttleDelay("h", "GET", "/t"); d <= 0 || d > stagnationThrottleInterval {
		t.Fatalf("second pass must wait up to interval, got %v", d)
	}
	tr.clearStagnationThrottle("h", "GET", "/t")
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("cleared key must not throttle, got %v", d)
	}
}

func TestStagnationThrottleExpiry(t *testing.T) {
	tr := &Traffic{}
	tr.MarkStagnationThrottle("h", "GET", "/t", time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("expired entry must not throttle, got %v", d)
	}
}

func TestStagnationThrottleEviction(t *testing.T) {
	tr := &Traffic{}
	for i := 0; i < stagnationThrottleMaxKeys+10; i++ {
		tr.MarkStagnationThrottle("h", "GET", strconv.Itoa(i), stagnationThrottleTTL)
	}
	tr.throttleMu.Lock()
	n := len(tr.throttles)
	tr.throttleMu.Unlock()
	if n > stagnationThrottleMaxKeys {
		t.Fatalf("registry must cap at %d keys, got %d", stagnationThrottleMaxKeys, n)
	}
}
