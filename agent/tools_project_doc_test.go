package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeProjectDocReader struct {
	doc *db.TaskProjectDoc
	err error
}

func (f fakeProjectDocReader) GetTaskProjectDoc(id int64) (*db.TaskProjectDoc, error) {
	return f.doc, f.err
}

// actoolText is the plain-text payload of a tool result; actoolErrorText returns
// it only when the result is an error, so a success never satisfies an error
// assertion.
func actoolText(res actool.Result) string { return res.Flatten() }

func actoolErrorText(res actool.Result) string {
	if !res.IsError {
		return ""
	}
	return res.Flatten()
}

func TestReadProjectDocNotEnabled(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetTaskID(7)
	res, err := ts.runReadProjectDoc(context.Background(), json.RawMessage(`{"doc_id":1}`))
	if err != nil || !strings.Contains(actoolText(res), "未启用") {
		t.Fatalf("unwired reader must degrade to disabled text, got %v %q", err, actoolText(res))
	}
}

func TestReadProjectDocReturnsSanitizedText(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetTaskID(7)
	ts.SetProjectDocReader(fakeProjectDocReader{doc: &db.TaskProjectDoc{
		ID: 1, TaskID: 7, Name: "授权书.md", ContentText: "范围: lab only",
	}})
	res, err := ts.runReadProjectDoc(context.Background(), json.RawMessage(`{"doc_id":1}`))
	if err != nil {
		t.Fatal(err)
	}
	got := actoolText(res)
	if !strings.Contains(got, "授权书.md") || !strings.Contains(got, "范围: lab only") {
		t.Fatalf("result missing doc body: %q", got)
	}
}

func TestReadProjectDocCrossTaskRejected(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetTaskID(7)
	ts.SetProjectDocReader(fakeProjectDocReader{doc: &db.TaskProjectDoc{
		ID: 1, TaskID: 999, Name: "other.md", ContentText: "secret",
	}})
	res, err := ts.runReadProjectDoc(context.Background(), json.RawMessage(`{"doc_id":1}`))
	if err != nil || !strings.Contains(actoolErrorText(res), "不属于当前任务") {
		t.Fatalf("cross-task doc must be rejected, got %v %q", err, actoolErrorText(res))
	}
}
