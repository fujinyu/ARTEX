package server

import (
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

func TestHandleStagnationMarksThrottle(t *testing.T) {
	// 直接验证判定条件纯函数：第二档（3R）起登记，第一档（R）不登记。
	base := traffic.StagnationRepeat()
	if !shouldThrottleStagnation(traffic.StagnationEvent{Warn: true, Tier: 3 * base}) {
		t.Fatal("tier 3R must throttle")
	}
	if shouldThrottleStagnation(traffic.StagnationEvent{Warn: true, Tier: base}) {
		t.Fatal("first tier must not throttle")
	}
	if shouldThrottleStagnation(traffic.StagnationEvent{Warn: false, Tier: 3 * base}) {
		t.Fatal("non-warn event must not throttle")
	}
}
