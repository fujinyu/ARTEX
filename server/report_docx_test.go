package server

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	pgdb "github.com/Autumn-27/artex/db"
)

// A docx request packages the same deliverable; an unknown format must fail
// before any of the report reads run, and the default surface stays byte-exact.
func TestReportDocxFormat(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("docx report", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		_ = m.pg.DeleteTask(id)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := get("&format=docx")
	if rec.Code != http.StatusOK {
		t.Fatalf("docx status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.openxmlformats-officedocument.wordprocessingml.document" {
		t.Errorf("content-type=%q", ct)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="report-`) || !strings.HasSuffix(cd, ".docx\"") {
		t.Errorf("content-disposition=%q", cd)
	}
	body := rec.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("PK")) {
		t.Fatalf("body is not a zip package (first bytes %q)", body[:min(16, len(body))])
	}
	if _, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("docx does not unpack: %v", err)
	}

	rec = get("&format=binary")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad format") {
		t.Fatalf("unknown format status=%d body=%s", rec.Code, rec.Body.String())
	}
	// The reject runs before task resolution: an unknown format on a
	// nonexistent task is a format error (400), not a missing task (404).
	{
		req := httptest.NewRequest(http.MethodGet, "/api/report?task=999999999999&format=binary", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad format must reject before task resolution: status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	rec = get("")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "# Penetration Test Report") {
		t.Fatalf("default surface changed: status=%d body[:40]=%q", rec.Code, rec.Body.String()[:min(40, len(rec.Body.String()))])
	}
}

// filenameToken is the header-injection guard for the docx download name: the
// task id reaches it through user-controlled resolution, so quotes and
// control bytes must never survive into Content-Disposition.
func TestFilenameToken(t *testing.T) {
	if got := filenameToken(`a"b` + "\r\n" + `c`); got != "a_b__c" {
		t.Errorf("quote/CRLF flatten: got %q", got)
	}
	if got := filenameToken("合法任务 id/x"); got != "_____id_x" {
		t.Errorf("space and slash flatten: got %q", got)
	}
	long := strings.Repeat("啊", 45) // runes, not bytes: truncation must be rune-safe
	tok := filenameToken(long)
	if n := len([]rune(tok)); n != 40 {
		t.Errorf("truncation: got %d runes", n)
	}
	if !utf8.ValidString(tok) {
		t.Errorf("truncated token is not valid UTF-8: %q", tok)
	}
	for _, r := range tok {
		if r != '_' {
			t.Errorf("non-token rune survived: %q in %q", r, tok)
			break
		}
	}
	const legal = "Az0.-_"
	if got := filenameToken(legal); got != legal {
		t.Errorf("legal alphabet changed: got %q", got)
	}
}
