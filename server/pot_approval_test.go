package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

var potTestInput = []byte(`{"signal":"canary","target":"http://decoy.example.test/no_hackers","evidence":"GET -> 200 we see you"}`)

// The abandon card is human-only with a 30-minute timeout that denies: neither
// Turbo nor a stalled operator may auto-accept abandoning the target.
func TestPotAskDecisionShape(t *testing.T) {
	dec := potAskDecision("card")
	if dec.Action != "ask" || !dec.TimeoutEnabled || dec.TimeoutSeconds != 1800 ||
		dec.TimeoutAction != "deny" || !dec.HumanOnly {
		t.Fatalf("card shape = %+v", dec)
	}
}

// waitPotCard polls until the HandleAsk pending row surfaces and returns its id.
func waitPotCard(t *testing.T, d *db.DB, taskID string) int64 {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := d.ListTaskIntercepts(taskID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.ToolName == "report_suspected_pot" && r.Status == "pending" {
				return r.ID
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no pending report_suspected_pot card appeared")
	return 0
}

func countPotCards(t *testing.T, d *db.DB, taskID string) int {
	t.Helper()
	rows, err := d.ListTaskIntercepts(taskID)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.ToolName == "report_suspected_pot" {
			n++
		}
	}
	return n
}

func TestApprovePotDecisionPaths(t *testing.T) {
	g := newGateServer(t)

	// 1. non anti-pot task: pass through, no card at all.
	plain := g.newTask(t, db.TaskCreateOptions{})
	ctxPlain := intercept.WithTaskContext(context.Background(), plain.ID, "worker", nil)
	if !g.s.approvePotDecision(ctxPlain, mustTaskID(t, plain.ID), potTestInput) {
		t.Fatal("non-anti-pot task must pass through")
	}
	if n := countPotCards(t, g.m.pg, plain.ID); n != 0 {
		t.Fatalf("plain task must not raise a card, got %d", n)
	}

	// 2. anti-pot + operator continues: one card, then claim-once silence.
	on := g.newTask(t, db.TaskCreateOptions{AntiPot: true})
	if !on.AntiPot {
		t.Fatal("live task must carry anti_pot after creation")
	}
	ctx := intercept.WithTaskContext(context.Background(), on.ID, "worker", nil)
	done := make(chan bool, 1)
	go func() { done <- g.s.approvePotDecision(ctx, mustTaskID(t, on.ID), potTestInput) }()
	card := waitPotCard(t, g.m.pg, on.ID)
	if err := g.m.interceptor.Decide(card, true, "ARTEX", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	select {
	case cont := <-done:
		if !cont {
			t.Fatal("continue verdict must return true")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("approvePotDecision did not return after the decision")
	}
	if !g.s.approvePotDecision(ctx, mustTaskID(t, on.ID), potTestInput) {
		t.Fatal("decided-continue task must pass later pots without a new card")
	}
	if n := countPotCards(t, g.m.pg, on.ID); n != 1 {
		t.Fatalf("decided-continue must not card again, got %d", n)
	}

	// 3. abandon verdict: false + the task pauses.
	on2 := g.newTask(t, db.TaskCreateOptions{AntiPot: true})
	ctx2 := intercept.WithTaskContext(context.Background(), on2.ID, "worker", nil)
	done2 := make(chan bool, 1)
	go func() { done2 <- g.s.approvePotDecision(ctx2, mustTaskID(t, on2.ID), potTestInput) }()
	card2 := waitPotCard(t, g.m.pg, on2.ID)
	if err := g.m.interceptor.Decide(card2, false, "ARTEX", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	select {
	case cont := <-done2:
		if cont {
			t.Fatal("abandon verdict must return false")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("approvePotDecision did not return after the abandon decision")
	}
	task2, ok := g.m.Task(on2.ID)
	if !ok || !task2.Paused {
		t.Fatalf("abandon must pause the task, got paused=%v ok=%v", task2 != nil && task2.Paused, ok)
	}
	if !g.s.engine.IsPaused(on2.ID) {
		t.Fatal("engine must hold the abandoned task paused")
	}

	// 4. concurrent workers on a fresh anti-pot task: exactly one card, the
	// loser passes through immediately.
	on3 := g.newTask(t, db.TaskCreateOptions{AntiPot: true})
	ctx3 := intercept.WithTaskContext(context.Background(), on3.ID, "worker", nil)
	res := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		go func() { res <- g.s.approvePotDecision(ctx3, mustTaskID(t, on3.ID), potTestInput) }()
	}
	card3 := waitPotCard(t, g.m.pg, on3.ID)
	if err := g.m.interceptor.Decide(card3, true, "ARTEX", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-res:
			if !got {
				t.Fatal("continue verdict: both callers must proceed")
			}
		case <-time.After(15 * time.Second):
			t.Fatal("concurrent approvePotDecision callers did not all return")
		}
	}
	if n := countPotCards(t, g.m.pg, on3.ID); n != 1 {
		t.Fatalf("concurrent callers must raise exactly one card, got %d", n)
	}
}
