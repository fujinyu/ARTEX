package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// An anti-pot task promises the agent isolated execution (the deception block
// says so), so it must never start on a host without the required sandbox.
// Ordinary tasks keep running in every mode.

// No PostgreSQL needed: a bare engine in off mode refuses the anti-pot task
// at the gate, before any loop is registered.
func TestEngineAntiPotRefusedWithoutRequiredSandbox(t *testing.T) {
	e := &Engine{sandboxMode: sandbox.ModeOff}
	task := &Task{ID: "999999901", AntiPot: true}
	if e.Run(context.Background(), task) {
		t.Fatal("anti-pot task must not start while the sandbox is not required")
	}
	if e.Started(task.ID) {
		t.Fatal("refused task must not be marked started")
	}
}

// Needs PostgreSQL: on the same off-mode engine an ordinary task still starts,
// so the refusal is specific to anti-pot tasks.
func TestEngineAntiPotGateOnlyBlocksPotTasks(t *testing.T) {
	skipWithoutDSN(t)
	m, task, e := planningLoopFixture(t)
	_ = m
	e.sandboxMode = sandbox.ModeOff

	task.AntiPot = false
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if !e.Run(ctx, task) {
		t.Fatal("ordinary task must start in off mode")
	}
	if !e.Started(task.ID) {
		t.Fatal("ordinary task must be marked started")
	}
	e.StopTask(task.ID)

	pot := &Task{ID: "999999902", AntiPot: true, WorkerMemoryProfile: db.WorkerMemoryProfileStandard}
	if e.Run(ctx, pot) {
		t.Fatal("anti-pot task must not start in off mode")
	}
	if e.Started(pot.ID) {
		t.Fatal("refused anti-pot task must not be marked started")
	}
}
