package server

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dataenvelope"
)

const (
	maxProjectDocUpload = 16 << 20
	maxTaskProjectDocs  = 20
	// multipart 封装（boundary、header）相对正文的余量，先例见 server/chatupload.go
	projectDocMultipartOverhead = 64 << 10
)

// TaskProjectDocDTO is the API view of an operator project document. The
// extracted text never leaves the db struct over HTTP; the agent reaches it
// through the read_project_doc tool.
type TaskProjectDocDTO struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Ext       string    `json:"ext"`
	ToContext bool      `json:"to_context"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

func taskProjectDocDTO(doc *db.TaskProjectDoc) TaskProjectDocDTO {
	return TaskProjectDocDTO{
		ID:        doc.ID,
		Name:      doc.Name,
		Ext:       doc.Ext,
		ToContext: doc.ToContext,
		SizeBytes: doc.SizeBytes,
		CreatedAt: doc.CreatedAt,
	}
}

func (s *Server) uploadProjectDoc(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if task == nil {
		writeErr(w, 404, "task not found") // GetTask 不存在时返回 (nil, nil)，见 db/tasks.go:851
		return
	}
	existing, err := s.m.pg.ListTaskProjectDocs(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(existing) >= maxTaskProjectDocs {
		writeErr(w, 400, "project document limit reached")
		return
	}
	// 流式上限：进 handler 即约束 body，防止超大上传溢写临时盘（先例 server/chatupload.go:142）
	r.Body = http.MaxBytesReader(w, r.Body, maxProjectDocUpload+projectDocMultipartOverhead)
	if err := r.ParseMultipartForm(maxProjectDocUpload); err != nil {
		writeErr(w, 400, "invalid multipart upload")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing file field")
		return
	}
	defer file.Close()
	// 文件名与正文同级净化：未净化即进系统提示与工具输出（先例 docextract.go:44）
	base := filepath.Base(hdr.Filename)
	ext := strings.ToLower(filepath.Ext(base))
	if !projectDocExts[ext] {
		writeErr(w, 400, "unsupported document type")
		return
	}
	name := dataenvelope.SanitizeUntrustedText(base)
	if name == "" {
		name = "document" + ext
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxProjectDocUpload+1))
	if err != nil {
		writeErr(w, 400, "read failed")
		return
	}
	if len(raw) > maxProjectDocUpload {
		writeErr(w, 400, "file exceeds 16 MiB")
		return
	}
	text, err := extractProjectDoc(ext, raw)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	id, err := s.m.pg.AddTaskProjectDoc(taskID, name, ext, text, true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	doc, err := s.m.pg.GetTaskProjectDoc(id)
	if err != nil || doc == nil {
		writeErr(w, 500, "project doc unreadable after insert")
		return
	}
	writeJSON(w, 200, taskProjectDocDTO(doc))
}

func (s *Server) listProjectDocs(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	docs, err := s.m.pg.ListTaskProjectDocs(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]TaskProjectDocDTO, 0, len(docs))
	for i := range docs {
		items = append(items, taskProjectDocDTO(&docs[i]))
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) deleteProjectDoc(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	docID, err := strconv.ParseInt(r.PathValue("docId"), 10, 64)
	if err != nil || docID <= 0 {
		writeErr(w, 400, "invalid doc id")
		return
	}
	if err := s.m.pg.DeleteTaskProjectDoc(taskID, docID); err != nil {
		if errors.Is(err, db.ErrProjectDocNotFound) {
			writeErr(w, 404, "project doc not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
