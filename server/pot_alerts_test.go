package server

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// GET /api/tasks/{id}/pot-alerts returns the task's pot-intel facts newest
// first, never ordinary facts, and an empty list (not null) when there are
// none. Unknown or unlive tasks 404.
func TestTaskPotAlertsEndpoint(t *testing.T) {
	g := newGateServer(t)
	d := g.m.pg

	// unknown task id
	if code, body := g.do(t, "GET", "/api/tasks/99999999/pot-alerts", ""); code != http.StatusNotFound || body["error"] == nil {
		t.Fatalf("unknown task: %d %v", code, body)
	}

	// anti-pot task with two pot facts and one ordinary fact
	task := g.newTask(t, db.TaskCreateOptions{AntiPot: true})
	s := d.Exploration(task.ExpID)
	add := func(payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(db.KindFact, payload, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id1 := add(map[string]any{"summary": "decoy creds", "pot_signal": "too-easy-loot",
		"target": "http://decoy.example.test/admin", "evidence": "admin:admin banner"})
	add(map[string]any{"summary": "nginx 1.25"})
	id2 := add(map[string]any{"summary": "bait link", "pot_signal": "canary",
		"target": "http://decoy.example.test/no_hackers", "evidence": "GET -> 200 we see you"})

	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/pot-alerts", "")
	if code != http.StatusOK {
		t.Fatalf("list: %d %v", code, body)
	}
	alerts, _ := body["alerts"].([]any)
	if len(alerts) != 2 {
		t.Fatalf("alerts must hide the ordinary fact: %v", body["alerts"])
	}
	first, _ := alerts[0].(map[string]any)
	second, _ := alerts[1].(map[string]any)
	if first["id"] != float64(id2) || second["id"] != float64(id1) {
		t.Fatalf("alerts must be newest first: %v %v", first, second)
	}
	if first["signal"] != "canary" || first["target"] != "http://decoy.example.test/no_hackers" ||
		first["summary"] != "bait link" || first["evidence"] != "GET -> 200 we see you" {
		t.Fatalf("alert fields = %v", first)
	}
	if ts, _ := first["created_at"].(float64); ts <= 0 {
		t.Fatalf("created_at must be unix seconds, got %v", first["created_at"])
	}

	// a task without pot intel gets an empty array
	bare := g.newTask(t, db.TaskCreateOptions{})
	if code, body = g.do(t, "GET", "/api/tasks/"+bare.ID+"/pot-alerts", ""); code != http.StatusOK {
		t.Fatalf("bare task: %d %v", code, body)
	} else if alerts, ok := body["alerts"].([]any); !ok || len(alerts) != 0 {
		t.Fatalf("bare task must return an empty array, got %#v", body["alerts"])
	}
}
