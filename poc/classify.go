package poc

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Class is the risk class of a template, decided only from its structure.
type Class string

const (
	// ClassProbe is a template that only asks the target to read something back.
	ClassProbe Class = "probe"
	// ClassBrute is a template carrying a brute block, i.e. a credential sweep.
	ClassBrute Class = "brute"
	// ClassWrite is a template that can land state on the target.
	ClassWrite Class = "write"
	// ClassOOB is a template that can only be verified out of band.
	ClassOOB Class = "oob"
)

// Facts are the structural observations Classify is built from. They are
// recorded in the manifest alongside the class so that changing the class
// rule later is a visible diff over the same measurements, not a re-parse.
type Facts struct {
	HasBrute       bool `json:"has-brute"`
	HasWriteMethod bool `json:"has-write-method"`
	HasUploadForm  bool `json:"has-upload-form"`
	// HasMultipartUpload is the method-independent upload signal: the request
	// declares a multipart body and carries a file part inside it.
	HasMultipartUpload bool `json:"has-multipart-upload"`
	NeedsOOB           bool `json:"needs-oob"`
}

// writeMethodExempt are methods that do not, by themselves, ask the target to
// change anything. Everything else counts as a write method.
var writeMethodExempt = map[string]bool{"": true, "GET": true, "HEAD": true, "OPTIONS": true}

// uploadFormRE marks a request that carries something for the target to land:
// an uploaded part, a declared file name, or an upload-shaped path. It is
// matched against the whole rendered surface of the template, not just the
// path, because community templates routinely name the file in a set variable
// and reference it from the body.
var uploadFormRE = regexp.MustCompile(`(?i)multipart/form-data|filename=|file\[\]|upload`)

// multipartTypeValueRE anchors on a Content-Type whose value *is* multipart. It
// must not merely contain the literal: CVE-2017-5638 sends a Struts2 OGNL payload
// whose value ends in ".multipart/form-data", which is a header-injection probe
// with no body at all.
var multipartTypeValueRE = regexp.MustCompile(`(?i)^\s*multipart/form-data`)

// multipartRawHeaderRE is the same anchor for raw-request mode, where the header
// only exists as wire text.
var multipartRawHeaderRE = regexp.MustCompile(`(?im)^\s*content-type:\s*multipart/form-data`)

// filePartRE matches a body that carries something for the target to land.
// Declaring multipart is only half the signal: a multipart form without a file
// part posts a field, which the method rule already covers.
var filePartRE = regexp.MustCompile(`(?i)content-disposition:\s*form-data;[^\r\n]*filename=`)

// Classify decides a template's class from structure alone. It never reads
// tags, severity, author or the display name: those describe what the template
// claims to find, not what it does to the target, and a claim written by a
// third party is not a safety property.
//
// Precedence is brute > write > oob > probe, matching how much irreversible
// work each shape implies. Note that the runtime gate checks NeedsOOB
// separately from the class: an OOB template has no enabling flag this round,
// so one that also carries a write shape must stay skipped even under
// -allow-exploit rather than pay a side effect for a check that can never be
// verified.
//
// The write class is deliberately narrow: it needs both a non-GET method and
// an upload-shaped marker. A POST that only asks the target to echo or compute
// something stays on the default surface. The cost is stated in
// pocs/PROVENANCE.md and pinned by classify_seed_test.go: a POST-based RCE
// template with no upload marker is classed probe and does go out by default.
//
// One marker is decisive on its own: a request that declares a multipart
// Content-Type and carries a file part is an upload whatever method transports
// it, so the method token cannot veto it. The corpus really does contain GET
// uploads, which is why the exception exists rather than a stricter AND. It costs
// 2 of 1698 templates leaving the default surface, and it is anchored on purpose:
// a Content-Type that merely ends in the literal, as a Struts2 OGNL payload does,
// is a header-injection probe, and a multipart form with no file part is a field
// post the method rule already covers.
func Classify(p *Poc) (Class, Facts) {
	var f Facts
	if p == nil {
		return ClassProbe, f
	}
	surface := make([]string, 0, 32)
	for _, r := range p.Rules {
		if len(r.Brute.Vars) > 0 || strings.TrimSpace(r.Brute.Mode) != "" {
			f.HasBrute = true
		}
		if isWriteMethod(r.Request.Method) || rawWriteMethod(r.Request.Raw) {
			f.HasWriteMethod = true
		}
		if multipartUpload(r.Request) {
			f.HasMultipartUpload = true
		}
		surface = append(surface, requestSurface(r.Request)...)
		surface = append(surface, r.Expression)
		surface = append(surface, r.Expressions...)
		surface = append(surface, extractorSurface(r.Output)...)
		surface = append(surface, extractorSurface(r.Extractors)...)
	}
	surface = append(surface, p.Expression)
	surface = append(surface, setSurface(p.Set)...)
	surface = append(surface, setSurface(p.Payloads)...)
	surface = append(surface, extractorSurface(p.Extractors)...)

	for _, s := range surface {
		if uploadFormRE.MatchString(s) {
			f.HasUploadForm = true
			break
		}
	}
	f.NeedsOOB = p.NeedsOOB() || p.RequiresOOB

	switch {
	case f.HasBrute:
		return ClassBrute, f
	case f.HasMultipartUpload || (f.HasWriteMethod && f.HasUploadForm):
		return ClassWrite, f
	case f.NeedsOOB:
		return ClassOOB, f
	default:
		return ClassProbe, f
	}
}

func isWriteMethod(m string) bool { return !writeMethodExempt[strings.ToUpper(strings.TrimSpace(m))] }

// multipartUpload reports whether a single request carries a file for the target
// to land. That is a side effect whatever method transports it, and the corpus
// has upload templates sent with method: GET, including one where the author put
// the path in the method field and the loader normalised it to GET.
func multipartUpload(r Request) bool {
	declared := false
	for _, h := range r.Headers {
		if strings.EqualFold(strings.TrimSpace(h.Key), "Content-Type") && multipartTypeValueRE.MatchString(h.Value) {
			declared = true
			break
		}
	}
	if !declared && multipartRawHeaderRE.MatchString(r.Raw) {
		declared = true
	}
	if !declared {
		return false
	}
	bodies := []string{r.Body, r.Data, r.Raw}
	for _, s := range r.Steps {
		if s.Write != nil {
			bodies = append(bodies, s.Write.Data)
		}
	}
	for _, b := range bodies {
		if filePartRE.MatchString(b) {
			return true
		}
	}
	return false
}

// rawWriteMethod reads the method off a raw request line. A template using raw
// mode bypasses Request.Method entirely, so the wire text is the only place the
// method exists.
func rawWriteMethod(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		return isWriteMethod(fields[0])
	}
	return false
}

func requestSurface(r Request) []string {
	out := []string{r.Type, r.Host, r.Data, r.DataType, r.Raw, r.Method, r.Path, r.Body}
	for _, h := range r.Headers {
		out = append(out, h.Key, h.Value)
	}
	for _, s := range r.Steps {
		if s.Write != nil {
			out = append(out, s.Write.Data, s.Write.DataType)
		}
		if s.Read != nil {
			out = append(out, s.Read.ReadUntil, s.Read.ReadType, s.Read.SaveAs)
		}
	}
	return out
}

func extractorSurface(exts []Extractor) []string {
	out := make([]string, 0, len(exts)*4)
	for _, e := range exts {
		out = append(out, e.Regex, e.Path, e.Key, e.Value, e.Part, e.Name)
	}
	return out
}

func setSurface(vars []SetVar) []string {
	out := make([]string, 0, len(vars))
	for _, v := range vars {
		out = append(out, v.Key, toSurfaceString(v.Value))
	}
	return out
}

// toSurfaceString flattens a set/payload value for marker matching. A list
// value contributes its elements, which is where an upload template hides its
// file names.
func toSurfaceString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		var b strings.Builder
		for _, e := range x {
			b.WriteString(toSurfaceString(e))
			b.WriteByte('\n')
		}
		return b.String()
	default:
		return fmt.Sprint(x)
	}
}

// ManifestEntry is one template's recorded classification.
type ManifestEntry struct {
	Class Class `json:"class"`
	Facts
}

// Manifest is the recorded classification of every template in the corpus.
// Absence of an entry is not permission: callers must skip the template.
type Manifest struct {
	Version   int
	templates map[string]ManifestEntry
}

const manifestVersion = 1

type manifestFile struct {
	Version   int                      `json:"version"`
	Templates map[string]ManifestEntry `json:"templates"`
}

// ParseManifest decodes pocs/CLASSES.json.
func ParseManifest(data []byte) (*Manifest, error) {
	var mf manifestFile
	if err := json.Unmarshal(data, &mf); err != nil {
		return nil, fmt.Errorf("parse PoC class manifest: %w", err)
	}
	if mf.Version != manifestVersion {
		return nil, fmt.Errorf("PoC class manifest version %d, want %d", mf.Version, manifestVersion)
	}
	if len(mf.Templates) == 0 {
		return nil, fmt.Errorf("PoC class manifest has no entries")
	}
	for key, e := range mf.Templates {
		switch e.Class {
		case ClassProbe, ClassBrute, ClassWrite, ClassOOB:
		default:
			return nil, fmt.Errorf("manifest entry %q has unknown class %q", key, e.Class)
		}
	}
	return &Manifest{Version: mf.Version, templates: mf.Templates}, nil
}

// Entry returns the recorded classification for a corpus-relative path.
func (m *Manifest) Entry(rel string) (ManifestEntry, bool) {
	if m == nil {
		return ManifestEntry{}, false
	}
	e, ok := m.templates[rel]
	return e, ok
}

// Count reports how many templates the manifest covers.
func (m *Manifest) Count() int {
	if m == nil {
		return 0
	}
	return len(m.templates)
}

// Encode renders the manifest in the stable form the repository stores: sorted
// keys, so a rule change shows up as a semantic diff rather than a shuffle.
func (m *Manifest) Encode() ([]byte, error) {
	keys := make([]string, 0, len(m.templates))
	for k := range m.templates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("{\n  \"version\": ")
	fmt.Fprintf(&b, "%d", m.Version)
	b.WriteString(",\n  \"templates\": {")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(",")
		}
		keyJSON, err := json.Marshal(k)
		if err != nil {
			return nil, fmt.Errorf("encode manifest key %q: %w", k, err)
		}
		valJSON, err := json.Marshal(m.templates[k])
		if err != nil {
			return nil, fmt.Errorf("encode manifest entry %q: %w", k, err)
		}
		fmt.Fprintf(&b, "\n    %s: %s", keyJSON, valJSON)
	}
	b.WriteString("\n  }\n}\n")
	return []byte(b.String()), nil
}

// ManifestKey turns a path reported by the loader into the corpus-relative,
// forward-slashed key the manifest uses, so a manifest built on one platform
// still resolves on another.
func ManifestKey(root, file string) string {
	rel := strings.ReplaceAll(file, "\\", "/")
	for strings.HasPrefix(rel, "./") {
		rel = strings.TrimPrefix(rel, "./")
	}
	root = strings.TrimSuffix(strings.ReplaceAll(root, "\\", "/"), "/")
	if root != "" {
		rel = strings.TrimPrefix(rel, root+"/")
	}
	return rel
}
