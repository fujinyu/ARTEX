package db

import (
	"fmt"
	"testing"
	"time"
)

// TestMapByIDsDedupes locks the id walk the panel's findings export and the
// agent-side export now share: a repeated id reaches the store once, a
// non-positive id cannot match a row, an empty selection is an empty map rather
// than nil, and MapForFindings reads AssetIDs across every finding.
func TestMapByIDsDedupes(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	// 198.18.0.0/15 is the benchmarking range; the second octet keeps the two
	// addresses apart without depending on the stamp.
	first, err := assets.UpsertIP(UpsertIPReq{IP: fmt.Sprintf("198.18.%d.%d", (stamp>>8)%254+1, stamp%254+1)})
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertIP(UpsertIPReq{IP: fmt.Sprintf("198.19.%d.%d", (stamp>>8)%254+1, stamp%254+1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deleteAsset(d, first)
		deleteAsset(d, second)
	})

	got, err := assets.MapByIDs([]int64{second, first, second, 0, -3})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("MapByIDs returned %d rows, want 2 (duplicates and non-positive ids must not add any): %v", len(got), got)
	}
	if got[first] == nil || got[second] == nil {
		t.Fatalf("MapByIDs keyed the wrong ids: %v", got)
	}

	if empty, err := assets.MapByIDs(nil); err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("MapByIDs(nil) = (%v, %v), want an empty non-nil map and no error", empty, err)
	}

	byFinding, err := assets.MapForFindings([]*DBFinding{
		{AssetIDs: []int64{first, first}},
		{AssetIDs: []int64{second, 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(byFinding) != 2 || byFinding[first] == nil || byFinding[second] == nil {
		t.Fatalf("MapForFindings = %v, want both findings' assets", byFinding)
	}
}
