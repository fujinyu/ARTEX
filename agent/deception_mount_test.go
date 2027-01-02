package agent

import (
	"strings"
	"testing"
)

// The deception-aware tail mounts exactly when the task opted into anti-pot
// mode; ordinary workers carry none of it.
func TestWorkerAntiPotTailMount(t *testing.T) {
	w := NewWorker(nil, "fixture", t.TempDir(), nil, 100000, 2)
	if got := w.deceptionTail(); got != "" {
		t.Errorf("default worker must carry no deception block, got %q", got)
	}
	w.SetAntiPot(true)
	got := w.deceptionTail()
	if !strings.Contains(got, "反欺骗模式") {
		t.Errorf("anti-pot worker must mount the deception block, got %q", got)
	}
}

func TestPlannerAntiPotTailMount(t *testing.T) {
	p := NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 2)
	if got := p.deceptionTail(); got != "" {
		t.Errorf("default planner must carry no deception block, got %q", got)
	}
	p.SetAntiPot(true)
	got := p.deceptionTail()
	if !strings.Contains(got, "反欺骗模式") {
		t.Errorf("anti-pot planner must mount the deception block, got %q", got)
	}
}
