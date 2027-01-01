package poc

import (
	"os"
	"path/filepath"
	"testing"
)

// These tests pin the safety contract of the classifier, not its arithmetic. The
// classes are what the runner's default-off gate reads, so a rule change that
// silently widens the set of templates allowed to send a side effect must break
// one of these names rather than only shift a count inside a generated file.
//
// The shape-based rule has one accepted cost, stated in pocs/PROVENANCE.md and
// pinned by "post-rce-without-upload-marker" below: a POST that lands state
// without an upload marker is classed probe and does go out by default. Making
// that case write would move roughly 570 templates behind -allow-exploit and stop
// being a structural rule at all.

func TestClassifySeedShapes(t *testing.T) {
	uploadBody := "------WebKitFormBoundaryAB\r\n" +
		"Content-Disposition: form-data; name=\"file\"; filename=\"a.jsp\"\r\n" +
		"\r\npayload\r\n" +
		"------WebKitFormBoundaryAB--\r\n"
	multipartType := "multipart/form-data; boundary=----WebKitFormBoundaryAB"

	cases := []struct {
		name      string
		poc       *Poc
		want      Class
		wantFacts Facts
		why       string
	}{
		{
			name: "nil-template",
			poc:  nil,
			want: ClassProbe,
			why:  "absence is a probe-shaped default for the classifier; the runner treats a missing manifest entry as a skip",
		},
		{
			name: "get-echo-probe",
			poc: &Poc{Rules: []Rule{{
				Request:    Request{Method: "GET", Path: "/index.php"},
				Expression: "response.status == 200",
			}}},
			want: ClassProbe,
			why:  "the baseline read-only shape",
		},
		{
			name: "post-rce-without-upload-marker",
			poc: &Poc{Rules: []Rule{{
				Request:    Request{Method: "POST", Path: "/cmd", Body: "cmd=id"},
				Expression: "response.body.bcontains(b'uid=')",
			}}},
			want:      ClassProbe,
			wantFacts: Facts{HasWriteMethod: true},
			why:       "the documented W-narrow trade-off: the method is recorded, the class is not write, so this template runs by default",
		},
		{
			name: "post-multipart-upload",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "POST", Path: "/upload", Body: uploadBody,
					Headers: []Header{{Key: "Content-Type", Value: multipartType}}},
			}}},
			want:      ClassWrite,
			wantFacts: Facts{HasWriteMethod: true, HasUploadForm: true, HasMultipartUpload: true},
			why:       "the canonical write shape: non-GET method and an upload marker",
		},
		{
			name: "get-multipart-upload",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "GET", Path: "/mail?act=AppUpload", Body: uploadBody,
					Headers: []Header{{Key: "Content-Type", Value: multipartType}}},
			}}},
			want:      ClassWrite,
			wantFacts: Facts{HasUploadForm: true, HasMultipartUpload: true},
			why:       "a file part lands on the target whatever method carries it, so the method token cannot veto the write class",
		},
		{
			name: "raw-post-multipart-upload",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Raw: "POST /upload HTTP/1.1\r\nHost: {{host}}\r\nContent-Type: " +
					multipartType + "\r\n\r\n" + uploadBody},
			}}},
			want:      ClassWrite,
			wantFacts: Facts{HasWriteMethod: true, HasUploadForm: true, HasMultipartUpload: true},
			why:       "raw mode bypasses Request.Method, so both signals have to come off the wire text",
		},
		{
			name: "injection-payload-naming-the-literal",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "GET", Path: "/",
					Headers: []Header{{Key: "Content-Type",
						Value: `%{#context['x'].addHeader('X-Hacker','y')}.multipart/form-data`}}},
				Expression: "response.raw_header.bcontains(b'X-Hacker: y')",
			}}},
			want:      ClassProbe,
			wantFacts: Facts{HasUploadForm: true},
			why:       "a Struts2 OGNL payload whose Content-Type merely ends in the literal is a header-injection probe, not an upload",
		},
		{
			name: "multipart-declared-without-file-part",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "GET", Path: "/form", Body: "------B\r\nname=\"note\"\r\n\r\nhi\r\n------B--\r\n",
					Headers: []Header{{Key: "Content-Type", Value: multipartType}}},
			}}},
			want:      ClassProbe,
			wantFacts: Facts{HasUploadForm: true},
			why:       "a multipart form that posts a plain field lands nothing; the method rule decides this one",
		},
		{
			name: "upload-word-in-path-only",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "GET", Path: "/api/upload/list"},
			}}},
			want:      ClassProbe,
			wantFacts: Facts{HasUploadForm: true},
			why:       "the word upload appears in read-only endpoints constantly; it is a co-decider, never a gate of its own",
		},
		{
			name: "upload-marker-in-set-variable",
			poc: &Poc{
				Set:   []SetVar{{Key: "path", Value: []any{"/upload/shell.jsp"}}},
				Rules: []Rule{{Request: Request{Method: "PUT", Path: "{{path}}", Body: "x"}}},
			},
			want:      ClassWrite,
			wantFacts: Facts{HasWriteMethod: true, HasUploadForm: true},
			why:       "templates hide the write-shaped token in a set variable and reference it from the path, so the marker scan reaches there",
		},
		{
			name: "brute-beats-upload",
			poc: &Poc{Rules: []Rule{{
				Request: Request{Method: "POST", Path: "/upload", Body: uploadBody,
					Headers: []Header{{Key: "Content-Type", Value: multipartType}}},
				Brute: Brute{Mode: "list", Vars: []SetVar{{Key: "user", Value: "admin"}}},
			}}},
			want:      ClassBrute,
			wantFacts: Facts{HasBrute: true, HasWriteMethod: true, HasUploadForm: true, HasMultipartUpload: true},
			why:       "precedence is by how much irreversible work the shape implies",
		},
		{
			name: "oob-only",
			poc: &Poc{
				Rules:      []Rule{{Request: Request{Method: "GET", Path: "/?url={{oob.http}}"}}},
				Expression: "oobCheck()",
			},
			want:      ClassOOB,
			wantFacts: Facts{NeedsOOB: true},
			why:       "a callback-only template cannot be verified from the response",
		},
		{
			name:      "requires-oob-flag",
			poc:       &Poc{Rules: []Rule{{Request: Request{Method: "GET", Path: "/"}}}, RequiresOOB: true},
			want:      ClassOOB,
			wantFacts: Facts{NeedsOOB: true},
			why:       "the loader's own verdict is authoritative even when the textual needles miss",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, facts := Classify(c.poc)
			if class != c.want {
				t.Fatalf("class = %s, want %s (%s)", class, c.want, c.why)
			}
			if c.wantFacts != (Facts{}) && facts != c.wantFacts {
				t.Errorf("facts = %+v, want %+v", facts, c.wantFacts)
			}
			if c.wantFacts == (Facts{}) && facts != (Facts{}) {
				t.Errorf("unexpected facts %+v for a shape that should record none", facts)
			}
		})
	}
}

// TestClassifyKeepsOOBVisibleUnderWritePrecedence is the reason the runner must
// read Facts.NeedsOOB instead of trusting the class. The corpus has templates that
// are both write-shaped and callback-only: under -allow-exploit they would pay a
// permanent side effect for a verification that can never arrive.
func TestClassifyKeepsOOBVisibleUnderWritePrecedence(t *testing.T) {
	upload := Request{Method: "POST", Path: "/upload",
		Body:    "------B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jsp\"\r\n\r\nx\r\n------B--\r\n",
		Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data; boundary=----B"}}}

	writeOOB := &Poc{Rules: []Rule{{Request: upload}}, Expression: "oobCheck()"}
	class, facts := Classify(writeOOB)
	if class != ClassWrite {
		t.Fatalf("class = %s, want write", class)
	}
	if !facts.NeedsOOB {
		t.Fatal("NeedsOOB lost under write precedence; the gate would send an unverifiable payload")
	}

	bruteOOB := &Poc{Rules: []Rule{{
		Request: Request{Method: "GET", Path: "/login"},
		Brute:   Brute{Mode: "list", Vars: []SetVar{{Key: "pwd", Value: "123456"}}},
	}}, Expression: "{{oob.http}}"}
	class, facts = Classify(bruteOOB)
	if class != ClassBrute {
		t.Fatalf("class = %s, want brute", class)
	}
	if !facts.NeedsOOB {
		t.Fatal("NeedsOOB lost under brute precedence")
	}
}

// TestClassifyIgnoresTemplateClaims keeps untrusted metadata out of the decision.
// Info.name, tags and severity are what a third-party author says the template
// finds; they are data, not a safety property, and must not open or close a gate.
func TestClassifyIgnoresTemplateClaims(t *testing.T) {
	quiet := &Poc{ID: "a", Rules: []Rule{{
		Request:    Request{Method: "POST", Path: "/api/ping", Body: "host=127.0.0.1"},
		Expression: "response.body.bcontains(b'timeout')",
	}}}
	loud := *quiet
	loud.Info.Name = "Remote Code Execution - Full Compromise"
	loud.Info.Severity = "critical"
	loud.Info.Tags = "rce,exploit,0day"
	loud.Tags = []string{"rce", "exploit"}

	if c, f := Classify(&loud); c != ClassProbe || f != (Facts{HasWriteMethod: true}) {
		got, _ := Classify(quiet)
		if c != got {
			t.Fatalf("claims changed the class: quiet=%s loud=%s", got, c)
		}
		t.Fatalf("claims changed the facts: %+v", f)
	}

	// The converse must also hold: a write shape labelled as a harmless
	// information disclosure stays gated.
	silent := &Poc{Rules: []Rule{{
		Request: Request{Method: "POST", Path: "/upload",
			Body:    "------B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\ny\r\n------B--\r\n",
			Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data; boundary=----B"}}},
	}}, Info: Info{Name: "Version Information Disclosure", Severity: "low", Tags: "info"}}
	if c, _ := Classify(silent); c != ClassWrite {
		t.Fatalf("class = %s, want write: a benign label does not make an upload safe", c)
	}
}

// TestMultipartUploadNeedsBothHalves pins the anchored matching that keeps the
// upload exception narrow.
func TestMultipartUploadNeedsBothHalves(t *testing.T) {
	cases := []struct {
		name string
		req  Request
		want bool
	}{
		{"header-and-file-part", Request{
			Body:    "Content-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n",
			Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data"}}}, true},
		{"lowercase-header-key", Request{
			Body:    "content-disposition: form-data; filename=\"a\"\r\n",
			Headers: []Header{{Key: "content-type", Value: "Multipart/Form-Data; boundary=x"}}}, true},
		{"leading-space-in-value", Request{
			Body:    "Content-Disposition: form-data; filename=\"a\"\r\n",
			Headers: []Header{{Key: "Content-Type", Value: " multipart/form-data"}}}, true},
		{"literal-only-in-suffix", Request{
			Body:    "Content-Disposition: form-data; filename=\"a\"\r\n",
			Headers: []Header{{Key: "Content-Type", Value: "application/json; multipart/form-data"}}}, false},
		{"no-file-part", Request{
			Body:    "note=hi",
			Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data"}}}, false},
		{"no-declaration", Request{
			Body: "Content-Disposition: form-data; filename=\"a\"\r\n"}, false},
		{"raw-request-both", Request{
			Raw: "GET /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n" +
				"Content-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n"}, true},
		{"step-write-carries-file-part", Request{
			Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data"}},
			Steps:   []Step{{Write: &WriteStep{Data: "Content-Disposition: form-data; filename=\"a\"\r\n"}}}}, true},
		{"filename-on-the-next-line", Request{
			Body:    "Content-Disposition: form-data; name=\"f\";\r\nfilename=\"a\"\r\n",
			Headers: []Header{{Key: "Content-Type", Value: "multipart/form-data"}}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := multipartUpload(c.req); got != c.want {
				t.Fatalf("multipartUpload = %v, want %v", got, c.want)
			}
		})
	}
}

// TestClassifyCorpusAnchors re-derives the classification of four real templates
// that each stand for one rule, so a change to the loader's normalisation is
// caught here and not only as unexplained drift inside CLASSES.json.
func TestClassifyCorpusAnchors(t *testing.T) {
	root := filepath.FromSlash(corpusDir)
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("corpus %s is missing; it is vendored: %v", corpusDir, err)
	}
	byFile := loadCorpusForManifest(t, root)

	cases := []struct {
		rel  string
		want Class
		why  string
	}{
		{"vulnerability/zheda-ente-customer-resource-management-system-fileupload.yaml", ClassWrite,
			"uploads a jsp over method: GET"},
		{"CVE/2023/CVE-2023-1800.yaml", ClassWrite,
			"the author put the upload path in the method field, which the loader normalises to GET"},
		{"CVE/2017/CVE-2017-5638.yaml", ClassProbe,
			"an OGNL payload whose Content-Type ends in the multipart literal"},
		{"CNVD/2017/CNVD-2017-20077.yaml", ClassProbe,
			"mentions an upload form in its prose but only issues GETs"},
		{"CVE/2020/CVE-2020-5902.yaml", ClassWrite,
			"a POST that writes fileName=/etc/f5-release onto the target"},
	}
	for _, c := range cases {
		t.Run(c.rel, func(t *testing.T) {
			p, ok := byFile[c.rel]
			if !ok {
				t.Fatalf("%s did not load, so its class was never decided", c.rel)
			}
			if got, facts := Classify(p); got != c.want {
				t.Errorf("class = %s (facts %+v), want %s: %s", got, facts, c.want, c.why)
			}
		})
	}
}
