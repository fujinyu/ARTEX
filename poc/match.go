package poc

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/poc/expr"
)

// maxErrors bounds how much of a template's failure detail is kept. A template
// whose every rule errors would otherwise write one line per rule per target, which
// turns a broken template into a wall of text in the tool output.
const maxErrors = 8

// addErr records a non-fatal problem with the current execution. Errors never stop
// the chain: a rule that cannot be evaluated answers false, and the collected
// reasons are reported with the verdict so a reader can tell "not vulnerable" from
// "this template did not run correctly".
func (s *state) addErr(format string, args ...any) {
	if len(s.errs) >= maxErrors {
		return
	}
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
}

// evalBool evaluates one expression against the current namespace. A result that is
// not a bool is an error, not a truthiness question: the corpus writes "response.body"
// where it meant "response.body.bcontains(...)", and reading that as false would hide
// the mistake.
func (s *state) evalBool(src, where string) bool {
	src = strings.TrimSpace(src)
	if src == "" {
		return false
	}
	prog, err := expr.Compile(src)
	if err != nil {
		s.addErr("%s: expression %q did not compile: %v", where, clipExpr(src), err)
		return false
	}
	v, err := prog.Eval(s.vars)
	if err != nil {
		s.addErr("%s: expression %q failed: %v", where, clipExpr(src), err)
		return false
	}
	b, ok := v.(bool)
	if !ok {
		s.addErr("%s: expression %q returned %s, want bool", where, clipExpr(src), expr.TypeName(v))
		return false
	}
	return b
}

func clipExpr(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// evalRule answers one rule. expressions, when present, are OR-ed: the corpus uses
// the plural form for "any of these witnesses the vulnerability".
//
// A rule with no expression at all is the fingerprinting shape, where the request
// succeeding is the finding. It only counts when the template also asked to stop on
// it, because otherwise a template with an unwritten expression would report a hit
// for every live service.
func (s *state) evalRule(rule Rule) bool {
	where := "rule " + rule.Key
	if len(rule.Expressions) > 0 {
		for _, src := range rule.Expressions {
			if strings.TrimSpace(src) == "" {
				continue
			}
			if s.evalBool(src, where) {
				return true
			}
		}
		return false
	}
	if strings.TrimSpace(rule.Expression) == "" {
		return rule.StopIfMatch && s.response != nil && s.hasResponse
	}
	return s.evalBool(rule.Expression, where)
}

// partSource resolves the extractor part name to the bytes or map it reads. The
// aliases follow the corpus: raw and response_raw name the whole response, the
// header spellings name the parsed header map, and text is the body as the reader
// sees it.
func (s *state) partSource(part string) (any, bool) {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "", "body":
		return s.responsePart("body")
	case "raw", "response_raw":
		return s.responsePart("raw")
	case "header", "headers", "raw_header", "response_header":
		return s.responsePart("headers")
	case "text", "response_text":
		return s.responsePart("body")
	case "status", "code":
		return s.responsePart("status")
	case "request", "request_raw":
		return s.requestPart("raw")
	case "request_body":
		return s.requestPart("body")
	case "request_header":
		return s.requestPart("headers")
	default:
		// An unrecognised part reads the body, which is what the engine this corpus
		// was written against does. Silently returning nothing would turn a typo into
		// a permanent non-match.
		return s.responsePart("body")
	}
}

func (s *state) responsePart(key string) (any, bool) {
	if !s.hasResponse || s.response == nil {
		return nil, false
	}
	return s.response[key], true
}

func (s *state) requestPart(key string) (any, bool) {
	if s.request == nil {
		return nil, false
	}
	return s.request[key], true
}

// partText flattens a part source to text for the pattern matchers.
func partText(src any) string {
	switch v := src.(type) {
	case []byte:
		return string(v)
	case string:
		return v
	default:
		return expr.ToString(v)
	}
}

// extractOne runs one extractor. An unknown type is treated as a regex, which is the
// engine's default rather than an error: templates carry type spellings this build
// has not seen, and a misspelling should degrade to the most common behaviour.
func (s *state) extractOne(e Extractor) (any, bool) {
	typ := strings.ToLower(strings.TrimSpace(e.Type))
	if typ == "" {
		typ = "regex"
	}
	switch typ {
	case "regex", "re":
		return s.extractRegex(e)
	case "kval", "kv":
		return s.extractKV(e)
	case "json":
		return s.extractJSON(e)
	case "literal", "word":
		return s.render(e.Value), true
	case "cel":
		prog, err := expr.Compile(s.render(e.Value))
		if err != nil {
			s.addErr("extractor %s: %v", e.Name, err)
			return nil, false
		}
		v, err := prog.Eval(s.vars)
		if err != nil {
			s.addErr("extractor %s: %v", e.Name, err)
			return nil, false
		}
		return v, true
	default:
		return s.extractRegex(e)
	}
}

func (s *state) extractRegex(e Extractor) (any, bool) {
	src, ok := s.partSource(e.Part)
	if !ok {
		return nil, false
	}
	re, err := regexp.Compile(e.Regex)
	if err != nil {
		s.addErr("extractor %s: regex %q did not compile: %v", e.Name, clipExpr(e.Regex), err)
		return nil, false
	}
	text := partText(src)
	// pick applies the group field, which is either an index or a capture name.
	pick := func(m []string) (any, bool) {
		if m == nil {
			return nil, false
		}
		group := strings.TrimSpace(e.Group)
		if group == "" {
			return m[0], true
		}
		if idx, err := strconv.Atoi(group); err == nil {
			if idx >= 0 && idx < len(m) {
				return m[idx], true
			}
			return nil, false
		}
		for i, name := range re.SubexpNames() {
			if name == group && i < len(m) {
				return m[i], true
			}
		}
		return nil, false
	}
	if e.All {
		var out []any
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if v, ok := pick(m); ok {
				out = append(out, v)
			}
		}
		return out, len(out) > 0
	}
	return pick(re.FindStringSubmatch(text))
}

// extractKV reads one key out of a header map or out of key: value / key=value text,
// which is how the corpus pulls a cookie or a token out of a raw response.
func (s *state) extractKV(e Extractor) (any, bool) {
	src, ok := s.partSource(e.Part)
	if !ok {
		return nil, false
	}
	key := strings.TrimSpace(e.Key)
	if key == "" {
		return nil, false
	}
	if m, isMap := src.(map[string]string); isMap {
		for k, v := range m {
			if strings.EqualFold(k, key) {
				return v, true
			}
		}
		return nil, false
	}
	switch src.(type) {
	case []byte, string:
	default:
		return nil, false
	}
	for _, line := range strings.Split(strings.ReplaceAll(partText(src), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var k, v string
		if idx := strings.Index(line, ":"); idx > 0 {
			k, v = strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
		} else if idx := strings.Index(line, "="); idx > 0 {
			k, v = strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
		} else {
			continue
		}
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func (s *state) extractJSON(e Extractor) (any, bool) {
	src, ok := s.partSource(e.Part)
	if !ok {
		return nil, false
	}
	var data []byte
	switch v := src.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		return nil, false
	}
	return jsonLookup(data, e.Path)
}

// jsonLookup is the reduced JSONPath the corpus uses: $.a.b[0].c, a.b, or [0].
// Object keys are matched case-insensitively because templates were written against
// services that differ in casing.
func jsonLookup(data []byte, path string) (any, bool) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, false
	}
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return root, true
	}
	segs := jsonSegments(path)
	if segs == nil {
		return nil, false
	}
	cur := root
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]") {
			idx, err := strconv.Atoi(strings.Trim(seg, "[]"))
			if err != nil {
				return nil, false
			}
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := m[seg]
		if ok {
			cur = v
			continue
		}
		found := false
		for k, val := range m {
			if strings.EqualFold(k, seg) {
				cur, found = val, true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return cur, true
}

// jsonSegments splits a reduced path into name and index segments. An unclosed
// bracket returns nil, which the caller reads as "no match".
func jsonSegments(path string) []string {
	var segs []string
	var cur strings.Builder
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '.':
			if cur.Len() > 0 {
				segs = append(segs, cur.String())
				cur.Reset()
			}
		case '[':
			if cur.Len() > 0 {
				segs = append(segs, cur.String())
				cur.Reset()
			}
			j := strings.IndexByte(path[i:], ']')
			if j < 0 {
				return nil
			}
			segs = append(segs, path[i:i+j+1])
			i += j
		default:
			cur.WriteByte(path[i])
		}
	}
	if cur.Len() > 0 {
		segs = append(segs, cur.String())
	}
	return segs
}

// applyExtractors runs a rule's output and extractor clauses. output is the legacy
// spelling and only feeds the variable table; extractors additionally land in the
// reported values, which is the distinction the corpus depends on for a hit's
// extracted-results field.
func (s *state) applyExtractors(rule Rule) {
	for _, e := range rule.Output {
		if e.Name == "" {
			continue
		}
		if v, ok := s.extractOne(e); ok {
			s.vars[e.Name] = v
		}
	}
	s.reportExtractors(rule.Extractors)
}

func (s *state) reportExtractors(list []Extractor) {
	for _, e := range list {
		if e.Name == "" {
			continue
		}
		v, ok := s.extractOne(e)
		if !ok {
			continue
		}
		s.vars[e.Name] = v
		if len(s.extracted) >= maxExtractedValues {
			continue
		}
		s.extracted = append(s.extracted, Extracted{Name: e.Name, Value: stringifyExtract(v)})
	}
}

// Extracted is one reported extractor result, bounded by maxExtractedValues and
// MaxExtractedValueBytes.
type Extracted struct {
	Name  string
	Value string
}

// stringifyExtract renders an extracted value for the report. Lists join with a
// comma because the corpus's multi-match extractors produce the values a reader
// wants to see side by side.
func stringifyExtract(v any) string {
	switch x := v.(type) {
	case []any:
		parts := make([]string, 0, len(x))
		for _, it := range x {
			parts = append(parts, expr.ToString(it))
		}
		return strings.Join(parts, ",")
	case map[string]any:
		var b strings.Builder
		for k, val := range x {
			if b.Len() > 0 {
				b.WriteString(",")
			}
			b.WriteString(k)
			b.WriteString("=")
			b.WriteString(expr.ToString(val))
		}
		return b.String()
	default:
		return expr.ToString(v)
	}
}
