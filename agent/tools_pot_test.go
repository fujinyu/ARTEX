package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// needExploration guard: without a task graph the tool refuses cleanly.
func TestReportSuspectedPotNoStore(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tool := ts.reportSuspectedPot()
	in, _ := json.Marshal(map[string]any{"signal": "canary", "target": "http://decoy.example.test/no_hackers", "evidence": "bait link"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("want a clean refusal without an exploration graph, got %+v", res)
	}
}

func TestReportSuspectedPotValidation(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tool := ts.reportSuspectedPot()
	// schema-level check only; behaviour validation needs a store and is
	// covered by TestReportSuspectedPotStorePath.
	raw, _ := json.Marshal(tool.InputSchema())
	for _, want := range []string{"signal", "target", "evidence"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("input schema must mention %q", want)
		}
	}
	if tool.Name() != "report_suspected_pot" {
		t.Errorf("tool name = %q", tool.Name())
	}
}

func TestPotHostOf(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://app.example.test:8080/admin", "app.example.test"},
		{"https://127.0.0.1/login", "127.0.0.1"},
		{"app.example.test/data/x", "app.example.test"},
		{"host.example.test:9000/p", "host.example.test"},
		{"/etc/passwd", ""},
		{"README.md", ""},
	}
	for _, c := range cases {
		if got := potHostOf(c.in); got != c.want {
			t.Errorf("potHostOf(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

var potFactRe = regexp.MustCompile(`fact (\d+)`)

func potCall(t *testing.T, ts *ToolSet, in map[string]any) (string, int64) {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := ts.reportSuspectedPot().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	text := res.Flatten()
	var id int64
	if m := potFactRe.FindStringSubmatch(text); m != nil {
		id, _ = strconv.ParseInt(m[1], 10, 64)
	}
	return text, id
}

func potPayload(t *testing.T, d *db.DB, id int64) map[string]any {
	t.Helper()
	var raw []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReportSuspectedPotStorePath(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("pot tool test", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// default wiring: nil approver records and continues, nil corroborator adds
	// no passive_corroboration field.
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)

	if text, _ := potCall(t, ts, map[string]any{"signal": "not-a-signal", "target": "t.test", "evidence": "e"}); !strings.Contains(text, "枚举") {
		t.Fatalf("out-of-enum signal must be refused, got %s", text)
	}

	first := map[string]any{"signal": "too-easy-loot", "target": "http://decoy.example.test/admin", "evidence": "admin:admin banner"}
	text, id1 := potCall(t, ts, first)
	if id1 <= 0 || !strings.Contains(text, "继续挖") {
		t.Fatalf("first report must record a fact and keep digging: %s", text)
	}
	p1 := potPayload(t, d, id1)
	if p1["pot_signal"] != "too-easy-loot" || p1["target"] != "http://decoy.example.test/admin" ||
		p1["confidence"] != "observed" || p1["evidence"] != "admin:admin banner" {
		t.Fatalf("fact payload = %v", p1)
	}
	if _, ok := p1["passive_corroboration"]; ok {
		t.Fatalf("nil corroborator must not add the field: %v", p1)
	}

	// idempotent: the same signal+target reuses the recorded fact.
	text2, id1b := potCall(t, ts, first)
	if id1b != id1 || !strings.Contains(text2, "幂等复用") {
		t.Fatalf("re-report must reuse fact %d, got %d: %s", id1, id1b, text2)
	}

	// wired host: corroborator hits on the decoy host, approver abstains.
	ts2 := NewToolSet(d.Exploration(task.ExplorationID), "worker-2")
	ts2.SetTaskID(task.ID)
	var sawHost string
	var sawTask int64
	ts2.SetPotCorroborator(func(_ context.Context, host string, tid int64) bool {
		sawHost, sawTask = host, tid
		return host == "decoy.example.test"
	})
	ts2.SetPotApprover(func(_ context.Context, _ int64, _ []byte) bool { return false })
	text3, id3 := potCall(t, ts2, map[string]any{"signal": "canary", "target": "http://decoy.example.test/no_hackers", "evidence": "GET -> 200 we see you"})
	if id3 <= 0 || !strings.Contains(text3, "放弃") {
		t.Fatalf("false approver must surface the abandon wording: %s", text3)
	}
	if sawHost != "decoy.example.test" || sawTask != task.ID {
		t.Fatalf("corroborator saw host=%q task=%d", sawHost, sawTask)
	}
	if p3 := potPayload(t, d, id3); p3["passive_corroboration"] != true {
		t.Fatalf("corroborator hit must set passive_corroboration: %v", p3)
	}

	// oversized multibyte evidence is truncated on a rune boundary.
	big := strings.Repeat("诱", potEvidenceLimit)
	_, id4 := potCall(t, ts, map[string]any{"signal": "other", "target": "http://big.example.test/bait", "evidence": big})
	ev, _ := potPayload(t, d, id4)["evidence"].(string)
	if !utf8.ValidString(ev) || !strings.HasSuffix(ev, "（已截断）") || len(ev) > potEvidenceLimit+16 {
		t.Fatalf("evidence truncation broken: len=%d valid=%v", len(ev), utf8.ValidString(ev))
	}

	// exactly the three pot facts landed, newest first via the task read surface.
	alerts, err := d.PotAlerts(task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 3 || alerts[0].ID != id4 || alerts[1].ID != id3 || alerts[2].ID != id1 {
		t.Fatalf("pot alerts = %+v", alerts)
	}
}

// the tool must seed for planner+worker through the builtin catalog.
func TestReportSuspectedPotInCatalogSeeds(t *testing.T) {
	found := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "report_suspected_pot" {
			for _, a := range seed.Agents {
				found[a] = true
			}
		}
	}
	if !found["planner"] || !found["worker"] {
		t.Fatalf("report_suspected_pot must seed for planner+worker, got %v", found)
	}
}
