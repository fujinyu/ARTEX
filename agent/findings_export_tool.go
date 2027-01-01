package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// findingsSARIFMaxBytes caps the document written into the run directory. A finding
// carries its evidence and report body, so a task with thousands of them can render
// a file far bigger than any agent should place on disk in one call. The panel's own
// download has no such cap because it streams; this one allocates.
const findingsSARIFMaxBytes = 16 << 20

// exportFindingsSARIF writes the task's findings as SARIF 2.1.0 into the run's
// working directory. It is the agent-side half of the findings page's SARIF
// download: the same read (db.DB.ListFindingsForExport), the same asset attribution
// (AssetStore.MapForFindings) and the same renderer (report.FindingsSARIF), so a
// pipeline fed by an agent-written file sees what an operator downloads.
func (t *ToolSet) exportFindingsSARIF() actool.CoreTool {
	const name = "export_findings_sarif"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "Write this task's findings to a SARIF 2.1.0 file in your working directory, for a scanner-compatible pipeline (CodeQL, GitLab, Semgrep, Dependency-Track). It is the document the findings page downloads, except that its driver carries no build version: one result per finding, with severity mapped to error/warning/note, the vuln class and CWE, the anchored asset as location, and the report body when there is one.\n" +
			"path is relative to your working directory; a path outside it, a symlink leading outside included, is refused. Nothing is returned into this conversation: do not Read the file back, report the summary the call returns.\n" +
			"Only findings recorded for THIS task are in it. Findings list_findings marks inherited=true come from another task and are never exported. ids selects standalone finding_id values (list_findings returns them); an id of another task or of a finding this task does not have is left out and counted in skipped_ids. Without ids every finding of the task is exported with no filter: pending, unverified, false_positive and ignored findings are in the file too, so pass ids when the pipeline should see only part of them.\n" +
			"Returns: {path, bytes, findings, skipped_ids, severities:{critical,high,medium,low}}",
		Schema: obj(map[string]any{
			"path": str("file to write, relative to your working directory (for example findings.sarif)"),
			"ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "integer"},
				"description": "standalone finding ids to export; omit for every finding of this task",
			},
		}, "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(context.Context, json.RawMessage) (actool.Result, error) {
				return t.runExportFindingsSARIF(in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runExportFindingsSARIF(in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.exportFindings == nil {
		return actool.Errorf("export_findings_sarif is not enabled: the host does not expose the findings export"), nil
	}
	if t.as == nil {
		return actool.Errorf("export_findings_sarif is not enabled: AssetStore is not initialized"), nil
	}
	var a struct {
		Path string  `json:"path"`
		IDs  []int64 `json:"ids"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID, _ = t.ts.TaskID()
	}
	if taskID <= 0 {
		return actool.Errorf("export_findings_sarif needs a task: this run is not bound to one"), nil
	}
	fs, err := t.exportFindings(taskID)
	if err != nil {
		return actool.Errorf("findings: " + err.Error()), nil
	}
	skipped := 0
	if len(a.IDs) > 0 {
		want := make(map[int64]bool, len(a.IDs))
		for _, id := range a.IDs {
			want[id] = true
		}
		keep := make([]*db.DBFinding, 0, len(want))
		for _, f := range fs {
			if want[f.ID] {
				keep = append(keep, f)
			}
		}
		// Selection is the caller's, the task filter is not: an id outside this
		// task's findings is reported as skipped rather than read.
		skipped = len(want) - len(keep)
		fs = keep
	}
	assets, err := t.as.MapForFindings(fs)
	out := map[string]any{"findings": len(fs), "skipped_ids": skipped}
	if err != nil {
		// A partial attribution map still renders a usable document; the panel's
		// own export degrades the same way.
		out["asset_error"] = err.Error()
	}
	severities := map[string]int{}
	for _, f := range fs {
		severities[db.NormalizeSeverity(f.Severity)]++
	}
	out["severities"] = severities
	doc := report.FindingsSARIF(fs, assets, "")
	if len(doc) > findingsSARIFMaxBytes {
		return actool.Errorf(fmt.Sprintf("the document is %d bytes, over the %d byte cap; narrow the export with ids", len(doc), findingsSARIFMaxBytes)), nil
	}
	dir := ""
	if tc != nil {
		dir = tc.WorkingDir
	}
	if err := writeFindingsExport(t.workBase, dir, a.Path, doc); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	out["path"] = a.Path
	out["bytes"] = len(doc)
	return jsonResult(out)
}

// writeFindingsExport places data at path inside the run's working directory, with
// the confinement and the process identity the Write tool uses: opened through an
// os.Root on workBase when the server set one (a worker), on the working directory
// itself otherwise, and as the executor while the privilege drop is active
// (filetools_identity.go). It reuses workRoot.writeFile rather than a second writer
// so the two cannot drift.
func writeFindingsExport(base, dir, path string, data []byte) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("no working directory for this run: the export has nowhere to go")
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("path is required")
	}
	if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return errors.New("path must not contain ..")
	}
	if base == "" {
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
		realDir, err := filepath.EvalSymlinks(absDir)
		if err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
		r, err := os.OpenRoot(realDir)
		if err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
		defer r.Close()
		return writeInWorkRoot(&workRoot{Root: r, dir: absDir}, path, data)
	}
	var err error
	// The open runs as the executor when the privilege drop is active; the file is
	// then group-writable in the shared workspace tree, as with the Write tool.
	idErr := RunAsFileToolIdentity(func() {
		w, oerr := openWorkRoot(base, dir)
		if oerr != nil {
			err = oerr
			return
		}
		defer w.Close()
		err = writeInWorkRoot(w, path, data)
	})
	if idErr != nil {
		return idErr
	}
	return err
}

func writeInWorkRoot(w *workRoot, path string, data []byte) error {
	rel, err := w.rel(path)
	if err != nil {
		return errOutsideWorkDir
	}
	if rel == "." {
		return errors.New("path must name a file inside the working directory")
	}
	if dir := filepath.Dir(rel); dir != "." {
		// 0775: the executor group shares the workspace tree (server/execpriv.go).
		if err := w.MkdirAll(dir, 0o775); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
	}
	if err := w.writeFile(rel, data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
