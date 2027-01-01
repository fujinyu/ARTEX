package server

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/Autumn-27/artex/internal/dataenvelope"
	"github.com/ledongthuc/pdf"
)

var projectDocExts = map[string]bool{
	".md": true, ".txt": true, ".csv": true, ".json": true,
	".yaml": true, ".yml": true, ".docx": true, ".pdf": true,
}

// extractProjectDoc turns an uploaded file into sanitized plain text.
func extractProjectDoc(ext string, raw []byte) (string, error) {
	var (
		text string
		err  error
	)
	switch ext {
	case ".md", ".txt", ".csv", ".json", ".yaml", ".yml":
		text = string(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
	case ".docx":
		text, err = extractDocx(raw)
	case ".pdf":
		text, err = extractPDF(raw)
	default:
		return "", fmt.Errorf("unsupported document type %q", ext)
	}
	if err != nil {
		return "", err
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return "", fmt.Errorf("document has no extractable text")
	}
	return dataenvelope.SanitizeUntrustedText(text), nil
}

func extractDocx(raw []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", fmt.Errorf("docx is not a valid zip: %w", err)
	}
	var doc *zip.File
	for _, f := range zr.File {
		if path.Clean(f.Name) == "word/document.xml" {
			doc = f
			break
		}
	}
	if doc == nil {
		return "", fmt.Errorf("docx has no word/document.xml")
	}
	rc, err := doc.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	dec := xml.NewDecoder(rc)
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("docx xml: %w", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if el.Name.Local == "t" { // match by local name: Word and WPS use different prefixes
				var s string
				if err := dec.DecodeElement(&s, &el); err == nil {
					b.WriteString(s)
				}
			}
		case xml.EndElement:
			if el.Name.Local == "p" {
				b.WriteByte('\n')
			}
		}
	}
	return b.String(), nil
}

func extractPDF(raw []byte) (string, error) {
	r, err := pdf.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", fmt.Errorf("pdf: %w", err)
	}
	var b strings.Builder
	fonts := make(map[string]*pdf.Font)
	for i, pages := 1, pdfPageCount(r); i <= pages; i++ {
		text, err := pdfPageText(r, i, fonts)
		if err != nil {
			continue // a broken page must not fail the whole document
		}
		b.WriteString(text)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// pdfPageCount reports the declared page count. The library resolves PDF
// objects lazily and panics on a malformed trailer, so the count is read inside
// a recover and a hostile document degrades to zero pages.
func pdfPageCount(r *pdf.Reader) (n int) {
	defer func() {
		if recover() != nil {
			n = 0
		}
	}()
	return r.NumPage()
}

// pdfPageText extracts one page's text, converting the library's panics on
// malformed page objects into an ordinary error.
func pdfPageText(r *pdf.Reader, num int, fonts map[string]*pdf.Font) (text string, err error) {
	defer func() {
		if e := recover(); e != nil {
			text, err = "", fmt.Errorf("pdf page %d: %v", num, e)
		}
	}()
	return r.Page(num).GetPlainText(fonts)
}
