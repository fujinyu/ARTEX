package agent

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeFindingsExporter stands in for the host's evidence store. The findings it
// returns carry no AssetIDs, so the handler's asset read stays inside the
// empty-selection shortcut and never needs a database.
type fakeFindingsExporter struct {
	asks []int64
	fs   []*db.DBFinding
}

func (f *fakeFindingsExporter) FindingsForTask(taskID int64) ([]*db.DBFinding, error) {
	f.asks = append(f.asks, taskID)
	return f.fs, nil
}

func exportToolFixture(t *testing.T, exporter TaskFindingsExporter) (*ToolSet, string, string) {
	t.Helper()
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i3")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-1")
	tsx.SetAssetStore(&db.AssetStore{}, nil)
	tsx.SetTaskID(7)
	tsx.SetWorkBase(base)
	if exporter != nil {
		tsx.SetFindingsExporter(exporter)
	}
	return tsx, base, runDir
}

func callExport(t *testing.T, tsx *ToolSet, tc *actool.ToolContext, in map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tsx.exportFindingsSARIF().Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("export_findings_sarif(%v): %v", in, err)
	}
	return res
}

// The tool is opt-in through the host: a run whose recorder is not the evidence
// store, a run without an asset store, and a run outside a task each get an
// explanation rather than an empty file or a panic.
func TestExportFindingsSARIFReportsWhatIsMissing(t *testing.T) {
	t.Parallel()
	tsx, _, runDir := exportToolFixture(t, nil)
	tc := &actool.ToolContext{WorkingDir: runDir}
	if res := callExport(t, tsx, tc, map[string]any{"path": "f.sarif"}); !res.IsError || !strings.Contains(res.Flatten(), "findings export") {
		t.Errorf("without the host export read: %q", res.Flatten())
	}

	noAssets := NewToolSet(&db.ExplorationStore{}, "worker-1")
	noAssets.SetTaskID(7)
	noAssets.SetFindingsExporter(&fakeFindingsExporter{})
	if res := callExport(t, noAssets, tc, map[string]any{"path": "f.sarif"}); !res.IsError || !strings.Contains(res.Flatten(), "AssetStore") {
		t.Errorf("without an asset store: %q", res.Flatten())
	}

	taskless := NewToolSet(nil, "worker-1")
	taskless.SetAssetStore(&db.AssetStore{}, nil)
	taskless.SetFindingsExporter(&fakeFindingsExporter{})
	if res := callExport(t, taskless, tc, map[string]any{"path": "f.sarif"}); !res.IsError || !strings.Contains(res.Flatten(), "task context") {
		t.Errorf("outside a task: %q", res.Flatten())
	}
}

// The written path is confined the way the file tools confine it: inside the run
// directory, never through a link that leaves it, and never the directory itself.
func TestExportFindingsSARIFPathConfined(t *testing.T) {
	t.Parallel()
	tsx, base, runDir := exportToolFixture(t, &fakeFindingsExporter{})
	tc := &actool.ToolContext{WorkingDir: runDir}
	keys := filepath.Join(base, "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(keys, "jwt.key")
	if err := os.WriteFile(secret, []byte("TOPSECRET-export\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		"",
		"  ",
		".",
		"..",
		"../outside.sarif",
		"../tasks/7/i2/inside-other-run.sarif",
		secret,
		filepath.Join(base, "outside.sarif"),
	} {
		res := callExport(t, tsx, tc, map[string]any{"path": path})
		if !res.IsError {
			t.Errorf("path %q was accepted: %s", path, res.Flatten())
			continue
		}
		if strings.Contains(res.Flatten(), "TOPSECRET-export") {
			t.Errorf("path %q leaked the key file: %q", path, res.Flatten())
		}
	}
	if _, err := os.Stat(filepath.Join(base, "outside.sarif")); err == nil {
		t.Error("a path above the run directory wrote a file")
	}
	if entries, err := os.ReadDir(runDir); err != nil || len(entries) != 0 {
		t.Errorf("a refused call left %d entries in the run directory (err %v)", len(entries), err)
	}

	if runtime.GOOS != "windows" {
		// The lock is on the outcome, not on the error text: os.Root resolves a link
		// inside the root, so a call that goes through at all has to land inside the
		// run directory. Anything written to the key file, above the run directory,
		// or through the link means the confinement broke.
		for name, target := range map[string]string{"lnkey": secret, "lndir": keys} {
			if err := os.Symlink(target, filepath.Join(runDir, name)); err != nil {
				t.Fatalf("symlink %s: %v", name, err)
			}
		}
		for _, path := range []string{"lnkey", "lndir/outside.sarif", filepath.Join(runDir, "lnkey")} {
			callExport(t, tsx, tc, map[string]any{"path": path})
		}
		if keep, err := os.ReadFile(secret); err != nil || string(keep) != "TOPSECRET-export\n" {
			t.Errorf("the key file changed: %q (%v)", keep, err)
		}
		for _, name := range []string{"lnkey", "lndir"} {
			fi, err := os.Lstat(filepath.Join(runDir, name))
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("%s is no longer a symlink; something was written through it", name)
			}
		}
		if err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || p == secret {
				return nil
			}
			if r, rerr := filepath.Rel(runDir, p); rerr != nil || strings.HasPrefix(r, "..") {
				t.Errorf("a file was written outside the run directory: %s", p)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// A run whose ToolSet has no base roots on the working directory itself, the same
// fallback ingest_scan_output uses, and still refuses an escaping path.
func TestExportFindingsSARIFWithoutWorkBase(t *testing.T) {
	t.Parallel()
	tsx, base, runDir := exportToolFixture(t, &fakeFindingsExporter{})
	tsx.SetWorkBase("")
	tc := &actool.ToolContext{WorkingDir: runDir}
	if res := callExport(t, tsx, tc, map[string]any{"path": "findings.sarif"}); res.IsError {
		t.Fatalf("without a base: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(runDir, "findings.sarif")); err != nil {
		t.Errorf("the file is not in the run directory: %v", err)
	}
	if res := callExport(t, tsx, tc, map[string]any{"path": filepath.Join(base, "above.sarif")}); !res.IsError {
		t.Errorf("a path above the run directory was accepted: %s", res.Flatten())
	}
}

// The summary the model sees is counts only: which findings went in, which ids did
// not belong to the task, and how many bytes landed on disk. Nothing from a
// finding body is returned into the conversation.
func TestExportFindingsSARIFSummary(t *testing.T) {
	t.Parallel()
	exp := &fakeFindingsExporter{fs: []*db.DBFinding{
		{ID: 11, Severity: "critical"},
		{ID: 12, Severity: "High"},
		{ID: 13, Severity: "moderate"},
		{ID: 14, Severity: ""},
	}}
	tsx, _, runDir := exportToolFixture(t, exp)
	tc := &actool.ToolContext{WorkingDir: runDir}
	res := callExport(t, tsx, tc, map[string]any{"path": "out/findings.sarif", "ids": []int64{11, 12, 99, 99}})
	if res.IsError {
		t.Fatalf("export: %s", res.Flatten())
	}
	var out struct {
		Path       string         `json:"path"`
		Bytes      int            `json:"bytes"`
		Findings   int            `json:"findings"`
		SkippedIDs int            `json:"skipped_ids"`
		Severities map[string]int `json:"severities"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result %q: %v", res.Flatten(), err)
	}
	if out.Path != "out/findings.sarif" || out.Findings != 2 || out.SkippedIDs != 1 || out.Bytes <= 0 {
		t.Errorf("summary = %+v, want 2 findings, 1 skipped id, a positive byte count", out)
	}
	if out.Severities["critical"] != 1 || out.Severities["high"] != 1 || out.Severities["medium"] != 0 {
		t.Errorf("severities = %v, want one critical and one high", out.Severities)
	}
	if len(exp.asks) != 1 || exp.asks[0] != 7 {
		t.Errorf("the store was asked for tasks %v, want [7]", exp.asks)
	}
	body, err := os.ReadFile(filepath.Join(runDir, "out", "findings.sarif"))
	if err != nil {
		t.Fatalf("the file was not written under the run directory: %v", err)
	}
	if len(body) != out.Bytes {
		t.Errorf("bytes = %d, file is %d", out.Bytes, len(body))
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("the file is not JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("document = %+v, want one run with the two selected results", doc)
	}
	if doc.Runs[0].Tool.Driver.Name != "ARTEX" || doc.Runs[0].Tool.Driver.Version != "" {
		t.Errorf("driver = %+v, want ARTEX with no build version", doc.Runs[0].Tool.Driver)
	}
	for _, r := range doc.Runs[0].Results {
		if r.Level != "error" {
			t.Errorf("result %+v: critical and high both map to error", r)
		}
	}
}

// An id selection that matches nothing still writes a valid, empty document: the
// caller learns the ids were not this task's instead of getting an error.
func TestExportFindingsSARIFEmptySelection(t *testing.T) {
	t.Parallel()
	tsx, _, runDir := exportToolFixture(t, &fakeFindingsExporter{fs: []*db.DBFinding{{ID: 5, Severity: "low"}}})
	tc := &actool.ToolContext{WorkingDir: runDir}
	res := callExport(t, tsx, tc, map[string]any{"path": "none.sarif", "ids": []int64{6}})
	if res.IsError {
		t.Fatalf("export: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"findings":0`) || !strings.Contains(res.Flatten(), `"skipped_ids":1`) {
		t.Errorf("summary = %s", res.Flatten())
	}
	body, err := os.ReadFile(filepath.Join(runDir, "none.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("the empty export is not JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 {
		t.Errorf("empty export = %+v, want a valid SARIF run with no results", doc)
	}
}

// A run whose host read fails is reported; nothing is written.
func TestExportFindingsSARIFExporterError(t *testing.T) {
	t.Parallel()
	tsx, _, runDir := exportToolFixture(t, failingExporter{})
	tc := &actool.ToolContext{WorkingDir: runDir}
	res := callExport(t, tsx, tc, map[string]any{"path": "f.sarif"})
	if !res.IsError || !strings.Contains(res.Flatten(), "findings table is offline") {
		t.Errorf("res = %q, want the store error", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(runDir, "f.sarif")); err == nil {
		t.Error("a failed export wrote a file")
	}
}

type failingExporter struct{}

func (failingExporter) FindingsForTask(int64) ([]*db.DBFinding, error) {
	return nil, errExportOffline
}

var errExportOffline = errExporter("findings table is offline")

type errExporter string

func (e errExporter) Error() string { return string(e) }
