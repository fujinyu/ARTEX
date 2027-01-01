package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func projectDocsTestSrv(t *testing.T) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	task, err := d.CreateTask("project-docs-http", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_ = d.Close()
	})
	return &Server{m: &Manager{pg: d}}, task.ID
}

func uploadProjectDocReq(t *testing.T, taskID int64, filename string, body []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+strconv.FormatInt(taskID, 10)+"/project-docs", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.SetPathValue("id", strconv.FormatInt(taskID, 10))
	return req
}

func TestUploadProjectDocGates(t *testing.T) {
	s, taskID := projectDocsTestSrv(t)

	rec := httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, "evil.exe", []byte("MZ")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad ext status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, 999999999, "ok.md", []byte("# hi")))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing task status=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, "授权书.md", []byte("# 授权\n范围 *.example.com")))
	if rec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto TaskProjectDocDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode dto: %v", err)
	}
	if dto.Name != "授权书.md" {
		t.Fatalf("benign name must survive sanitization, got %q", dto.Name)
	}
}

// F1：body 必须在流层被 MaxBytesReader 截断。单个 24 MiB file part 超过
// 16 MiB + 64 KiB 的流限，ParseMultipartForm 因流被截断报 "invalid multipart upload"；
// 若删掉 project_docs.go:71 的 MaxBytesReader，24 MiB 会溢写临时盘正常解析，
// 只能命中读后长度检查的 "file exceeds 16 MiB"，本用例即失败。
func TestUploadProjectDocBodyLimit(t *testing.T) {
	s, taskID := projectDocsTestSrv(t)
	const oversized = 24 << 20 // 单个 file part，远超 maxProjectDocUpload+projectDocMultipartOverhead
	rec := httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, "big.md", bytes.Repeat([]byte("a"), oversized)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body status=%d body=%s", rec.Code, rec.Body.String())
	}
	var errBody struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("error contract: %v body=%s", err, rec.Body.String())
	}
	if errBody.Error != "invalid multipart upload" {
		t.Fatalf("MaxBytesReader stream limit not enforced: got error %q, want %q", errBody.Error, "invalid multipart upload")
	}
}

func TestListAndDeleteProjectDoc(t *testing.T) {
	s, taskID := projectDocsTestSrv(t)
	rec := httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, "scope.md", []byte("scope: lab")))
	if rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	var dto struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil || dto.ID == 0 {
		t.Fatalf("upload dto: %v", err)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/tasks/x/project-docs", nil)
	listReq.SetPathValue("id", strconv.FormatInt(taskID, 10))
	listRec := httptest.NewRecorder()
	s.listProjectDocs(listRec, listReq)
	if listRec.Code != http.StatusOK || !bytes.Contains(listRec.Body.Bytes(), []byte("scope.md")) {
		t.Fatalf("list status=%d body=%s", listRec.Code, listRec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/api/tasks/x/project-docs/y", nil)
	delReq.SetPathValue("id", strconv.FormatInt(taskID, 10))
	delReq.SetPathValue("docId", strconv.FormatInt(dto.ID, 10))
	delRec := httptest.NewRecorder()
	s.deleteProjectDoc(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d", delRec.Code)
	}
	delRec = httptest.NewRecorder()
	s.deleteProjectDoc(delRec, delReq)
	if delRec.Code != http.StatusNotFound {
		t.Fatalf("second delete must 404, got %d", delRec.Code)
	}
}

func TestUploadProjectDocCountLimit(t *testing.T) {
	s, taskID := projectDocsTestSrv(t)
	for i := 0; i < maxTaskProjectDocs; i++ {
		rec := httptest.NewRecorder()
		name := fmt.Sprintf("doc-%02d.md", i)
		s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, name, []byte("# "+name)))
		if rec.Code != http.StatusOK {
			t.Fatalf("upload %d: status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	s.uploadProjectDoc(rec, uploadProjectDocReq(t, taskID, "doc-20.md", []byte("# overflow")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("21st upload must be rejected, status=%d body=%s", rec.Code, rec.Body.String())
	}
}
