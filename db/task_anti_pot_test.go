package db

import "testing"

// The anti_pot flag round-trips through create, read and patch: creation
// defaults to off, an explicit true survives GetTask, and TaskPatch.AntiPot
// keeps the value when nil and flips it both ways when set.
func TestTaskAntiPotRoundTrip(t *testing.T) {
	d := openTargetDB(t)

	on, err := d.CreateTaskWithOptions("anti-pot task", "goal", TaskCreateOptions{AntiPot: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, on.ID) })
	if !on.AntiPot {
		t.Fatal("created task must carry anti_pot=true")
	}
	got, err := d.GetTask(on.ID)
	if err != nil || !got.AntiPot {
		t.Fatalf("GetTask anti_pot = %v, %v", got, err)
	}

	plain, err := d.CreateTaskWithOptions("plain task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, plain.ID) })
	if plain.AntiPot {
		t.Fatal("default must be false")
	}

	// a patch without the field keeps the stored value
	if _, err := d.UpdateTask(plain.ID, TaskPatch{}); err != nil {
		t.Fatal(err)
	}
	kept, err := d.GetTask(plain.ID)
	if err != nil || kept.AntiPot {
		t.Fatalf("empty patch must keep anti_pot=false: %v %v", kept, err)
	}

	yes := true
	updated, err := d.UpdateTask(plain.ID, TaskPatch{AntiPot: &yes})
	if err != nil || updated == nil || !updated.AntiPot {
		t.Fatalf("patch anti_pot=true failed: %v %v", updated, err)
	}
	no := false
	updated, err = d.UpdateTask(plain.ID, TaskPatch{AntiPot: &no})
	if err != nil || updated == nil || updated.AntiPot {
		t.Fatalf("patch anti_pot=false failed: %v %v", updated, err)
	}
}
