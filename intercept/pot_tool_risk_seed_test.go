package intercept

import (
	"encoding/json"
	"testing"
)

// Locked behavior for report_suspected_pot. The tool records honeypot intel in
// the task's own exploration graph: it executes nothing and sends nothing to
// any target, so it must stay a no-target tool and score low. If it ever grows
// a probe or a connection, these assertions must fail.
func TestReportSuspectedPotGovernanceIsLocked(t *testing.T) {
	t.Parallel()

	if !noTargetTools["report_suspected_pot"] {
		t.Error("report_suspected_pot must stay in noTargetTools: its input names a decoy location, it never connects")
	}

	in, _ := json.Marshal(map[string]any{
		"signal": "canary", "target": "http://decoy.example.test/no_hackers", "evidence": "bait link",
	})
	got := ScoreRisk("report_suspected_pot", in)
	if got.Level != "low" {
		t.Errorf("risk level = %s, want low", got.Level)
	}
	if got.Score != 0 {
		t.Errorf("risk score = %d, want 0 (no execution, no egress)", got.Score)
	}
}
