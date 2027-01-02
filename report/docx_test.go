package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// docxRun is one w:r of word/document.xml decoded back for assertions —
// stdlib only, so the renderer proves itself without a second docx library.
type docxRun struct {
	Text   string
	Bold   bool
	Italic bool
	Color  string // w:color val, "" when unset
	Font   string // w:rFonts w:ascii, "" when unset
	Size   string // w:sz val (half-points)
}

type docxPara struct{ Runs []docxRun }

func docxDecode(t *testing.T, data []byte) []docxPara {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("docx is not a zip: %v", err)
	}
	names := map[string]bool{}
	var doc []byte
	for _, f := range zr.File {
		names[f.Name] = true
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open document.xml: %v", err)
			}
			doc, err = io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatalf("read document.xml: %v", err)
			}
		}
	}
	for _, want := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml"} {
		if !names[want] {
			t.Fatalf("package skeleton missing %q", want)
		}
	}
	var paras []docxPara
	var cur []docxRun
	var run *docxRun
	inText := false
	attr := func(se xml.StartElement, name string) string {
		for _, a := range se.Attr {
			if a.Name.Local == name {
				return a.Value
			}
		}
		return ""
	}
	bol := func(se xml.StartElement) bool {
		v := attr(se, "val")
		return v != "0" && v != "false" && v != "off"
	}
	dec := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode document.xml: %v", err)
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			switch tk.Name.Local {
			case "p":
				cur = nil
			case "r":
				run = &docxRun{}
			case "b":
				if run != nil && bol(tk) {
					run.Bold = true
				}
			case "i":
				if run != nil && bol(tk) {
					run.Italic = true
				}
			case "color":
				if run != nil {
					run.Color = attr(tk, "val")
				}
			case "sz":
				if run != nil {
					run.Size = attr(tk, "val")
				}
			case "rFonts":
				if run != nil {
					run.Font = attr(tk, "ascii")
				}
			case "t":
				inText = true
			}
		case xml.CharData:
			if inText && run != nil {
				run.Text += string(tk)
			}
		case xml.EndElement:
			switch tk.Name.Local {
			case "t":
				inText = false
			case "br":
				if run != nil {
					run.Text += "\n"
				}
			case "r":
				if run != nil {
					cur = append(cur, *run)
					run = nil
				}
			case "p":
				paras = append(paras, docxPara{Runs: cur})
				cur = nil
			}
		}
	}
	return paras
}

func docxAllText(paras []docxPara) string {
	var b strings.Builder
	for _, p := range paras {
		for _, r := range p.Runs {
			b.WriteString(r.Text)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// docxFixture is one report that exercises every chapter of the mirror.
func docxFixture() Input {
	node := &db.Node{ID: 1, Kind: db.KindFinding,
		Payload: []byte(`{"name":"Reflected XSS","severity":"high","summary":"Stored via query","status":"confirmed"}`)}
	return Input{
		Title:       "synthetic engagement",
		Goal:        "prove XSS on demo.example.test",
		GeneratedAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		AssetCounts: map[string]int{"domain": 2, "ip": 1},
		Findings:    []*db.Node{node},
		Quality: map[int64]db.FindingQuality{1: {
			FindingMeta:        db.FindingMeta{ID: 1, TrafficCount: 2},
			PoeLevel:           3,
			VerificationStatus: db.VerificationVerified,
			Report:             "## Overview\nbody",
		}},
	}
}

func TestDocxCoverAndSummary(t *testing.T) {
	data, err := Docx(docxFixture(), "9.9.9-test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	for _, want := range []string{
		"Penetration Test Report — synthetic engagement",
		"Task goal: prove XSS on demo.example.test",
		"Generated at: 2027-01-02",
		"Version: 9.9.9-test",
		"Summary",
		"Confirmed findings: 1",
		"Assets: domain 2, ip 1",
		"Severity", "High", "Count",
		"Verification: Verified 1",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("docx text missing %q\ngot:\n%s", want, all)
		}
	}
}
