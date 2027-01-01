package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ProjectDocReader is the host-side capability behind read_project_doc.
type ProjectDocReader interface {
	GetTaskProjectDoc(id int64) (*db.TaskProjectDoc, error)
}

func (t *ToolSet) SetProjectDocReader(r ProjectDocReader) { t.projectDocs = r }

const projectDocReadLimit = 100 << 10

func (t *ToolSet) readProjectDocTool() actool.CoreTool {
	return readTool("read_project_doc",
		"读取本项目任务的一份操作者项目文档全文（授权书/测试范围/评分规则等）。入参 doc_id 来自系统提示项目资料块或文档列表。",
		obj(map[string]any{"doc_id": intp("文档 id")}, "doc_id"),
		t.runReadProjectDoc)
}

func (t *ToolSet) runReadProjectDoc(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		DocID int64 `json:"doc_id"`
	}
	_ = json.Unmarshal(in, &a)
	if a.DocID <= 0 {
		return actool.Errorf("read_project_doc 需要 doc_id"), nil
	}
	if t.projectDocs == nil {
		return actool.Text("项目文档能力未启用。"), nil
	}
	doc, err := t.projectDocs.GetTaskProjectDoc(a.DocID)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("读取失败: %v", err)), nil
	}
	if doc == nil {
		return actool.Errorf(fmt.Sprintf("文档不存在: %d", a.DocID)), nil
	}
	// Task isolation: the reader is global, so the owning task is checked here.
	if t.taskID != 0 && doc.TaskID != t.taskID {
		return actool.Errorf("文档不属于当前任务"), nil
	}
	text := doc.ContentText
	if len(text) > projectDocReadLimit {
		n := projectDocReadLimit
		for n > 0 && !utf8.RuneStart(text[n]) {
			n-- // never cut a multi-byte rune in half
		}
		text = text[:n] + "\n（已截断）"
	}
	return actool.Text("【" + doc.Name + "】\n" + text), nil
}
