package db

import "testing"

// Pot intel lives on fact nodes tagged with pot_signal: the per-task read
// surface sees only those, newest first; the dedup lookup matches
// signal+target inside the same exploration; ordinary facts and the two
// dimensions stay invisible to each other.
func TestPotAlertsAndDedup(t *testing.T) {
	d := openTargetDB(t)
	task, err := d.CreateTaskWithOptions("pot store test", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	s := d.Exploration(task.ExplorationID)

	id1, err := s.AddNode(KindFact, map[string]any{
		"summary": "decoy credentials page", "pot_signal": "too-easy-loot",
		"target": "http://decoy.example.test/admin", "evidence": "admin:admin banner",
		"confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.FindPotFactID("too-easy-loot", "http://decoy.example.test/admin")
	if err != nil || got != id1 {
		t.Fatalf("FindPotFactID = %d, %v; want %d", got, err, id1)
	}
	if got, _ := s.FindPotFactID("canary", "http://decoy.example.test/admin"); got != 0 {
		t.Fatalf("different signal must not dedup-hit, got %d", got)
	}
	if got, _ := s.FindPotFactID("too-easy-loot", "http://other.example.test/admin"); got != 0 {
		t.Fatalf("different target must not dedup-hit, got %d", got)
	}

	// an ordinary fact (no pot_signal) is invisible to the alert surface
	id2, err := s.AddNode(KindFact, map[string]any{"summary": "nginx 1.25"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	id3, err := s.AddNode(KindFact, map[string]any{
		"summary": "bait link", "pot_signal": "canary",
		"target": "http://decoy.example.test/no_hackers", "evidence": "GET -> 200 we see you",
		"confidence": "observed",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	alerts, err := d.PotAlerts(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 2 || alerts[0].ID != id3 || alerts[1].ID != id1 {
		t.Fatalf("alerts must be the two pot facts, newest first: %+v", alerts)
	}
	if alerts[0].Signal != "canary" || alerts[0].Target != "http://decoy.example.test/no_hackers" ||
		alerts[0].Summary != "bait link" || alerts[0].Evidence != "GET -> 200 we see you" || alerts[0].CreatedAtUnix == 0 {
		t.Fatalf("alert fields = %+v", alerts[0])
	}
	_ = id2
}
