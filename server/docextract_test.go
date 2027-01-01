package server

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func testDocx(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`<?xml version="1.0"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
		`<w:body><w:p><w:r><w:t>` + body + `</w:t></w:r></w:p></w:body></w:document>`)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractProjectDocPlainText(t *testing.T) {
	got, err := extractProjectDoc(".md", []byte("\ufeff# 授权书\n范围 *.example.com"))
	if err != nil || !strings.Contains(got, "# 授权书") || strings.Contains(got, "\ufeff") {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestExtractProjectDocDocx(t *testing.T) {
	got, err := extractProjectDoc(".docx", testDocx(t, "scope: lab only"))
	if err != nil || strings.TrimSpace(got) != "scope: lab only" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := extractProjectDoc(".docx", []byte("not a zip")); err == nil {
		t.Fatal("non-zip docx must fail")
	}
}

func TestExtractProjectDocUnsupported(t *testing.T) {
	if _, err := extractProjectDoc(".exe", []byte("x")); err == nil {
		t.Fatal("unsupported ext must fail")
	}
}

func TestExtractProjectDocBrokenPDF(t *testing.T) {
	if _, err := extractProjectDoc(".pdf", []byte("%PDF-1.4 broken")); err == nil {
		t.Fatal("broken pdf must fail")
	}
}
