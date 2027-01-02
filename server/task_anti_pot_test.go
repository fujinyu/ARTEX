package server

import (
	"testing"
)

// The anti_pot flag is accepted at creation, exposed in the task view and in
// the live manager object, and flips mid-run through the metadata PATCH like
// the other task switches.
func TestTaskAntiPotCreateAndPatch(t *testing.T) {
	g := newGateServer(t)

	// omitted = off
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"anti-pot default","goal":"`+gateTestGoal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("default create: %d %v", code, body)
	}
	defer g.cleanupTask(t, id)
	if body["anti_pot"] != false {
		t.Fatalf("default create anti_pot = %v, want false", body["anti_pot"])
	}

	// explicit true: view + live object + stored row all agree
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"anti-pot on","goal":"`+gateTestGoal+`","anti_pot":true}`)
	idOn, _ := body["id"].(string)
	if code != 201 || idOn == "" {
		t.Fatalf("anti_pot create: %d %v", code, body)
	}
	defer g.cleanupTask(t, idOn)
	if body["anti_pot"] != true {
		t.Fatalf("create view anti_pot = %v, want true", body["anti_pot"])
	}
	task, ok := g.m.Task(idOn)
	if !ok || task == nil || !task.AntiPot {
		t.Fatalf("live task anti_pot: task=%v ok=%v", task, ok)
	}
	var stored bool
	if err := g.m.pg.QueryRow(`SELECT anti_pot FROM tasks WHERE id=$1`, mustTaskID(t, idOn)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !stored {
		t.Fatal("stored row must carry anti_pot=true")
	}
	// PATCH on, then back off: both the view and the live object follow
	if code, body = g.do(t, "PATCH", "/api/tasks/"+id, `{"anti_pot":true}`); code != 200 || body["anti_pot"] != true {
		t.Fatalf("patch on: %d %v", code, body)
	}
	if task, _ = g.m.Task(id); task == nil || !task.AntiPot {
		t.Fatalf("live object after patch on: %v", task)
	}
	if code, body = g.do(t, "PATCH", "/api/tasks/"+id, `{"anti_pot":false}`); code != 200 || body["anti_pot"] != false {
		t.Fatalf("patch off: %d %v", code, body)
	}
	if task, _ = g.m.Task(id); task == nil || task.AntiPot {
		t.Fatalf("live object after patch off: %v", task)
	}
}
