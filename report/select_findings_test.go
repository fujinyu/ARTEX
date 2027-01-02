package report

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// selectFindings is the single triage gate both renderers share: excluded rows
// are counted but never listed, and the survivor order is severity-stable.
func TestSelectFindingsTriageAndOrder(t *testing.T) {
	fp := &db.Node{ID: 7, Kind: db.KindFinding,
		Payload: []byte(`{"name":"triaged away","severity":"high","status":"` + db.FindingFalsePositive + `"}`)}
	overridden := &db.Node{ID: 8, Kind: db.KindFinding,
		Payload: []byte(`{"name":"row says duplicate","severity":"low","status":"confirmed"}`)}
	in := Input{
		Findings: []*db.Node{reportNode(1, "low", "kept low"), reportNode(2, "critical", "kept critical"), fp, overridden},
		Quality: map[int64]db.FindingQuality{
			8: {FindingMeta: db.FindingMeta{ID: 8, Status: db.FindingDuplicate}},
		},
	}
	sel := selectFindings(in)
	if len(sel.views) != 2 {
		t.Fatalf("views=%d want 2: %+v", len(sel.views), sel.views)
	}
	if sel.excluded != 2 {
		t.Fatalf("excluded=%d want 2", sel.excluded)
	}
	if sel.views[0].Name != "kept critical" || sel.views[1].Name != "kept low" {
		t.Fatalf("order: %q %q", sel.views[0].Name, sel.views[1].Name)
	}
	if got := sel.counts.severity[severityRank(db.SeverityLow)]; got != 1 {
		t.Fatalf("low count=%d want 1", got)
	}
}

// The row status overrides the node snapshot only when non-blank; blank keeps
// the node status, exactly as the Markdown path has always done.
func TestSelectFindingsRowStatusOverride(t *testing.T) {
	node := &db.Node{ID: 1, Kind: db.KindFinding, Payload: []byte(`{"name":"n","severity":"low","status":"confirmed"}`)}
	sel := selectFindings(Input{Findings: []*db.Node{node}, Quality: map[int64]db.FindingQuality{1: {FindingMeta: db.FindingMeta{ID: 1, Status: "  "}}}})
	if len(sel.views) != 1 || sel.views[0].Status != "confirmed" {
		t.Fatalf("blank row status must not override: %+v", sel.views)
	}
}
