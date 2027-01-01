package db

import (
	"strings"
	"testing"
)

func projectDocsDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	task, err := d.CreateTask("project-docs-test", "test goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID) // db/tasks.go:1106，级联清理关联行
		d.Close()
	})
	return d, task.ID
}

func TestProjectDocsCRUDAndBlock(t *testing.T) {
	d, taskID := projectDocsDB(t)
	id, err := d.AddTaskProjectDoc(taskID, "授权书.md", ".md", "范围: *.example.com", true)
	if err != nil || id == 0 {
		t.Fatalf("add: %v id=%d", err, id)
	}
	docs, err := d.ListTaskProjectDocs(taskID)
	if err != nil || len(docs) != 1 || docs[0].Name != "授权书.md" || docs[0].ContentText != "" {
		t.Fatalf("list: %v docs=%+v", err, docs)
	}
	got, err := d.GetTaskProjectDoc(id)
	if err != nil || got == nil || got.ContentText != "范围: *.example.com" {
		t.Fatalf("get: %v got=%+v", err, got)
	}
	block, err := d.ProjectDocsContextBlock(taskID, ProjectDocsContextLimit)
	if err != nil || block == "" {
		t.Fatalf("block: %v %q", err, block)
	}
	if err := d.DeleteTaskProjectDoc(taskID, id); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := d.DeleteTaskProjectDoc(taskID, id); err != ErrProjectDocNotFound {
		t.Fatalf("second delete must sentinel, got %v", err)
	}
}

func TestProjectDocsContextBlockTruncates(t *testing.T) {
	d, taskID := projectDocsDB(t)
	long := strings.Repeat("a", 3000)
	if _, err := d.AddTaskProjectDoc(taskID, "big.md", ".md", long, true); err != nil {
		t.Fatal(err)
	}
	block, err := d.ProjectDocsContextBlock(taskID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(block) > 1000+len(truncationMarker) || !strings.Contains(block, "read_project_doc") {
		t.Fatalf("block must truncate near limit and point at the tool, got %d bytes", len(block))
	}
}
