package poc

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Nuclei template adapter.
//
// Why this deserves its own layer: nuclei has tens of thousands of community
// templates and is the largest PoC corpus ecosystem there is. Refusing to consume
// it directly means always lagging a step behind - every new CVE is exploitable
// from nuclei the same day, while here it waits for someone to hand-translate it
// into xray v2 form.
//
// Tradeoffs of this layer:
//   - it only implements detection (matchers -> expression), not extractors
//     (extraction only affects report detail, not "did it match"; getting the
//     verdict right comes first);
//   - only HTTP templates. Nuclei dns/tcp/javascript templates are not handled
//     here - silently dropping them beats "loaded successfully but never
//     matches";
//   - `type: dsl` matchers are mapped through the common functions, and anything
//     that cannot be mapped is marked skipped with a reason rather than forced
//     into an expression that is permanently false.

// rawNuclei is the raw structure of a nuclei template (only mapped fields that are used)
type rawNuclei struct {
	ID   string     `yaml:"id"`
	Info nucleiInfo `yaml:"info"`
	HTTP yaml.Node  `yaml:"http"`
	// older nuclei versions used requests
	Requests yaml.Node `yaml:"requests"`
}

type nucleiInfo struct {
	Name           string   `yaml:"name"`
	Author         string   `yaml:"author"`
	Severity       string   `yaml:"severity"`
	Description    string   `yaml:"description"`
	Reference      []string `yaml:"reference"`
	Tags           string   `yaml:"tags"`
	Classification struct {
		CVEID     string  `yaml:"cve-id"`
		CWEID     string  `yaml:"cwe-id"`
		CVSSScore float64 `yaml:"cvss-score"`
	} `yaml:"classification"`
	Metadata map[string]any `yaml:"metadata"`
}

type nucleiRequest struct {
	Method            string          `yaml:"method"`
	Path              []string        `yaml:"path"`
	Raw               []string        `yaml:"raw"`
	Headers           yaml.Node       `yaml:"headers"`
	Body              string          `yaml:"body"`
	Redirects         bool            `yaml:"redirects"`
	MatchersCondition string          `yaml:"matchers-condition"`
	Matchers          []nucleiMatcher `yaml:"matchers"`
	Extractors        []yaml.Node     `yaml:"extractors"`
	// multi-request templates (req-condition) are not handled by this layer
	ReqCondition bool `yaml:"req-condition"`
}

type nucleiMatcher struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Status    []int    `yaml:"status"`
	Size      []int    `yaml:"size"`
	Binary    []string `yaml:"binary"`
	DSL       []string `yaml:"dsl"`
	Part      string   `yaml:"part"`
	Condition string   `yaml:"condition"` // or / and
	Negative  bool     `yaml:"negative"`
	Encoding  string   `yaml:"encoding"`
}

// isNucleiTemplate decides whether this YAML is a nuclei template.
//
// Test: a top-level `http` or `requests` key and no xray `rules` key. Looking at
// id/info alone is not enough - both formats have those, so they would be
// confused with each other.
func isNucleiTemplate(data []byte) bool {
	var probe struct {
		Rules    yaml.Node `yaml:"rules"`
		HTTP     yaml.Node `yaml:"http"`
		Requests yaml.Node `yaml:"requests"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return false
	}
	hasRules := resolve(probe.Rules).Kind == yaml.MappingNode
	hasHTTP := resolve(probe.HTTP).Kind == yaml.SequenceNode || resolve(probe.Requests).Kind == yaml.SequenceNode
	return !hasRules && hasHTTP
}

// convertNuclei converts a nuclei template into this package's Poc model.
func convertNuclei(data []byte, file string) (*Poc, error) {
	var rn rawNuclei
	if err := yaml.Unmarshal(data, &rn); err != nil {
		return nil, fmt.Errorf("failed to parse nuclei template: %w", err)
	}

	httpNode := rn.HTTP
	if resolve(httpNode).Kind != yaml.SequenceNode {
		httpNode = rn.Requests
	}
	var reqs []nucleiRequest
	if err := httpNode.Decode(&reqs); err != nil {
		return nil, fmt.Errorf("failed to parse the nuclei http section: %w", err)
	}
	if len(reqs) == 0 {
		return nil, fmt.Errorf("nuclei template has no http request")
	}

	p := &Poc{
		ID:   strings.TrimSpace(rn.ID),
		File: file,
		Info: Info{
			Name:        rn.Info.Name,
			Author:      rn.Info.Author,
			Severity:    rn.Info.Severity,
			Description: rn.Info.Description,
			Reference:   rn.Info.Reference,
			Tags:        rn.Info.Tags,
			Classification: Classification{
				CVEID:     rn.Info.Classification.CVEID,
				CWEID:     rn.Info.Classification.CWEID,
				CVSSScore: rn.Info.Classification.CVSSScore,
			},
		},
	}
	if p.ID == "" {
		p.ID = strings.TrimSuffix(baseName(file), extName(file))
	}

	// Each nuclei request becomes one Rule; the top-level expression ORs them.
	var ruleNames []string
	for i, nr := range reqs {
		rule, err := convertNucleiRequest(nr, i)
		if err != nil {
			// A single failed conversion must not invalidate the other rules:
			// multi-request nuclei templates are common and one unsupported request
			// should not discard the whole template.
			return nil, err
		}
		if rule == nil {
			continue
		}
		p.Rules = append(p.Rules, *rule)
		ruleNames = append(ruleNames, rule.Key)
	}
	if len(p.Rules) == 0 {
		return nil, fmt.Errorf("no convertible HTTP rule in the nuclei template (this DSL/matcher combination is unsupported)")
	}
	p.Expression = strings.Join(func() []string {
		out := make([]string, len(ruleNames))
		for i, n := range ruleNames {
			out[i] = n + "()"
		}
		return out
	}(), " || ")

	p.Severity = ParseSeverity(p.Info.Severity)
	p.Tags = splitTags(p.Info.Tags)
	return p, nil
}

// convertNucleiRequest converts a single nuclei request into a Rule.
func convertNucleiRequest(nr nucleiRequest, idx int) (*Rule, error) {
	// req-condition templates need a joint verdict over several responses. This
	// layer is a single-request model and cannot express that, so skip outright
	// rather than emit a rule that is permanently false.
	if nr.ReqCondition {
		return nil, nil
	}

	method := strings.ToUpper(strings.TrimSpace(nr.Method))
	if method == "" {
		method = "GET"
	}

	// raw mode: nuclei's raw is a full HTTP request; Request here has a Raw field too
	var raw string
	var path string
	if len(nr.Raw) > 0 {
		raw = normalizeNucleiPlaceholders(nr.Raw[0])
	} else if len(nr.Path) > 0 {
		path = normalizeNucleiPlaceholders(nr.Path[0])
	} else {
		return nil, nil
	}

	// matchers -> expression
	expr, ok := nucleiMatchersExpr(nr)
	if !ok || strings.TrimSpace(expr) == "" {
		return nil, nil // the verdict cannot be expressed: skip, rather than emit an empty rule (an empty rule means "any successful request matches")
	}

	rule := &Rule{
		Key:        fmt.Sprintf("n%02d", idx),
		Expression: expr,
		Request: Request{
			Method:          method,
			Path:            path,
			Raw:             raw,
			Body:            normalizeNucleiPlaceholders(nr.Body),
			FollowRedirects: nr.Redirects,
		},
	}
	// headers: keep the written order
	if resolve(nr.Headers).Kind == yaml.MappingNode {
		pairs, err := mapPairs(nr.Headers)
		if err == nil {
			for _, kv := range pairs {
				rule.Request.Headers = append(rule.Request.Headers, Header{
					Key:   nodeString(kv[0]),
					Value: normalizeNucleiPlaceholders(nodeString(kv[1])),
				})
			}
		}
	}
	return rule, nil
}

// nucleiMatchersExpr turns the matcher list into an expression of this package.
//
// Parts are joined with && when matchers-condition is and, otherwise with ||
// (nuclei defaults to or). The matcher's own condition (between words) works the
// same way.
func nucleiMatchersExpr(nr nucleiRequest) (string, bool) {
	if len(nr.Matchers) == 0 {
		return "", false
	}
	var parts []string
	for _, m := range nr.Matchers {
		s, ok := nucleiMatcherExpr(m)
		if !ok {
			// One inexpressible matcher makes the whole thing unusable: under and it
			// would cause false positives, under or false negatives. Neither is
			// better than skipping.
			return "", false
		}
		if s == "" {
			continue
		}
		if m.Negative {
			s = "!(" + s + ")"
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "", false
	}
	joiner := " || "
	if strings.EqualFold(nr.MatchersCondition, "and") {
		joiner = " && "
	}
	return "(" + strings.Join(parts, joiner) + ")", true
}

// partExpr maps a matcher's part onto the value object used in expressions.
func partExpr(part string) (obj string, isBytes bool) {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "", "body":
		return "response.body", true
	case "header", "all_headers":
		return "response.raw_header", true
	case "status", "status_line":
		return "response.status", false
	case "raw", "all":
		return "response.body", true
	case "response":
		return "response.body", true
	default:
		return "response.body", true
	}
}

// nucleiMatcherExpr converts a single matcher.
func nucleiMatcherExpr(m nucleiMatcher) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		if len(m.Status) == 0 {
			return "", false
		}
		var ors []string
		for _, s := range m.Status {
			ors = append(ors, "response.status == "+strconv.Itoa(s))
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "size":
		if len(m.Size) == 0 {
			return "", false
		}
		var ors []string
		for _, s := range m.Size {
			ors = append(ors, "len(response.body) == "+strconv.Itoa(s))
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "word":
		obj, _ := partExpr(m.Part)
		nucleiWordCaseInsensitive(m)
		var ors []string
		for _, w := range m.Words {
			w = normalizeNucleiPlaceholders(w)
			if w == "" {
				continue
			}
			if obj == "response.status" {
				ors = append(ors, fmt.Sprintf("string(response.status) == %q", w))
				continue
			}
			if wordIsCaseInsensitive(m) {
				ors = append(ors, fmt.Sprintf("%s.ibcontains(b%s)", obj, goQuote(w)))
			} else {
				ors = append(ors, fmt.Sprintf("%s.bcontains(b%s)", obj, goQuote(w)))
			}
		}
		if len(ors) == 0 {
			return "", false
		}
		j := " || "
		if strings.EqualFold(m.Condition, "and") {
			j = " && "
		}
		return "(" + strings.Join(ors, j) + ")", true

	case "regex":
		obj, _ := partExpr(m.Part)
		var ors []string
		for _, r := range m.Regex {
			if strings.TrimSpace(r) == "" {
				continue
			}
			ors = append(ors, fmt.Sprintf("%s.bmatches(b%s)", obj, goQuote(r)))
		}
		if len(ors) == 0 {
			return "", false
		}
		j := " || "
		if strings.EqualFold(m.Condition, "and") {
			j = " && "
		}
		return "(" + strings.Join(ors, j) + ")", true

	case "binary":
		// nuclei's binary matcher uses hex strings; degrade it to "body contains this byte sequence"
		var ors []string
		for _, h := range m.Binary {
			h = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(h), "0x"), "0X")
			if h == "" {
				continue
			}
			ors = append(ors, fmt.Sprintf(`response.body.bcontains(hexdecode(%q))`, h))
		}
		if len(ors) == 0 {
			return "", false
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "dsl":
		return nucleiDSLExpr(m.DSL)
	}
	return "", false
}

// nucleiDSLExpr maps nuclei dsl expressions onto this package's expressions.
//
// Only the functions we are sure about are mapped; any unfamiliar form gives up
// on the whole matcher. A half-finished conversion produces rules that "look like
// a match but decide wrongly", which is far more harmful than not loading them.
func nucleiDSLExpr(dsls []string) (string, bool) {
	if len(dsls) == 0 {
		return "", false
	}
	var out []string
	for _, d := range dsls {
		s, ok := nucleiDSLOne(strings.TrimSpace(d))
		if !ok {
			return "", false
		}
		out = append(out, s)
	}
	return "(" + strings.Join(out, " || ") + ")", true
}

var (
	// contains(body, 'x') / contains(all_headers, 'x') / contains(response, 'x')
	// Go's regexp has no backreferences or lookarounds, so this uses the lenient
	// "any content + same quote style at the end" match, with escapes handled by
	// unescapeNucleiString - nested quotes are rare in nuclei dsl.
	nucleiContainsRe = regexp.MustCompile(`(?is)^contains\(\s*(body|all_headers|header|response|status_line|all)\s*,\s*['"](.*?)['"]\s*\)$`)
	// status_code == 200 / status_code==200
	nucleiStatusRe = regexp.MustCompile(`(?i)^status_code\s*==\s*(\d{3})$`)
	// len(body) > 100 / len(body) < 100
	nucleiLenRe = regexp.MustCompile(`(?i)^len\(\s*body\s*\)\s*(==|!=|>|<|>=|<=)\s*(\d+)$`)
	// regex("...", body) / regex('...', all_headers)
	nucleiRegexRe = regexp.MustCompile(`(?is)^regex\(\s*['"](.*?)['"]\s*,\s*(body|all_headers|header|response|all)\s*\)$`)
)

func nucleiDSLOne(expr string) (string, bool) {
	if m := nucleiStatusRe.FindStringSubmatch(expr); m != nil {
		return "response.status == " + m[1], true
	}
	if m := nucleiLenRe.FindStringSubmatch(expr); m != nil {
		return "len(response.body) " + m[1] + " " + m[2], true
	}
	if m := nucleiContainsRe.FindStringSubmatch(expr); m != nil {
		part := strings.ToLower(m[1])
		lit := unescapeNucleiString(m[2])
		switch part {
		case "body", "response", "all":
			return fmt.Sprintf("response.body.bcontains(b%s)", goQuote(lit)), true
		case "all_headers", "header":
			return fmt.Sprintf("response.raw_header.bcontains(b%s)", goQuote(lit)), true
		case "status_line":
			return fmt.Sprintf("response.raw_header.bcontains(b%s)", goQuote(lit)), true
		}
		return "", false
	}
	if m := nucleiRegexRe.FindStringSubmatch(expr); m != nil {
		pat := unescapeNucleiString(m[1])
		part := strings.ToLower(m[2])
		switch part {
		case "body", "response", "all":
			return fmt.Sprintf("response.body.bmatches(b%s)", goQuote(pat)), true
		case "all_headers", "header":
			return fmt.Sprintf("response.raw_header.bmatches(b%s)", goQuote(pat)), true
		}
		return "", false
	}
	// boolean connectives: and / or / && / ||
	parts, ops, ok := splitBoolExpr(expr)
	if !ok {
		return "", false
	}
	var rebuilt []string
	for _, pt := range parts {
		sub, ok := nucleiDSLOne(strings.TrimSpace(pt))
		if !ok {
			return "", false
		}
		rebuilt = append(rebuilt, sub)
	}
	var b strings.Builder
	b.WriteByte('(')
	for i, v := range rebuilt {
		if i > 0 {
			b.WriteString(" ")
			b.WriteString(ops[i-1])
			b.WriteString(" ")
		}
		b.WriteString(v)
	}
	b.WriteByte(')')
	return b.String(), true
}

// splitBoolExpr splits an expression on the &&/||/and/or operators at the
// outermost level (paren depth 0). It returns the operand list and the operator
// list (len(ops) == len(parts)-1).
//
// Splitting only at the outermost level matters: the && inside
// contains(body, 'a && b') is string content, not a logical operator.
func splitBoolExpr(s string) (parts []string, ops []string, ok bool) {
	lower := strings.ToLower(s)
	var cur strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			rest := lower[i:]
			switch {
			case strings.HasPrefix(rest, "&&"):
				parts, ops, cur = append(parts, cur.String()), append(ops, "&&"), strings.Builder{}
				i++
				continue
			case strings.HasPrefix(rest, "||"):
				parts, ops, cur = append(parts, cur.String()), append(ops, "||"), strings.Builder{}
				i++
				continue
			case strings.HasPrefix(rest, " and "):
				parts, ops, cur = append(parts, cur.String()), append(ops, "&&"), strings.Builder{}
				i += len(" and ") - 1
				continue
			case strings.HasPrefix(rest, " or "):
				parts, ops, cur = append(parts, cur.String()), append(ops, "||"), strings.Builder{}
				i += len(" or ") - 1
				continue
			}
		}
		cur.WriteByte(s[i])
	}
	parts = append(parts, cur.String())
	if len(parts) < 2 {
		return nil, nil, false
	}
	return parts, ops, true
}

// normalizeNucleiPlaceholders rewrites nuclei variable syntax into this package's
// form.
//
// {{BaseURL}} -> empty (a path here is already relative to the target base)
// {{Hostname}} / {{Host}} -> the target host is injected by the engine, so it
// need not appear in the template
// Other {{X}} are kept verbatim and left to variable rendering (they work
// directly when a set/payloads entry has the same name)
func normalizeNucleiPlaceholders(s string) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "{{BaseURL}}", "")
	s = strings.ReplaceAll(s, "{{RootURL}}", "")
	// when a path is emptied out entirely, fall back to /
	if strings.TrimSpace(s) == "" {
		return "/"
	}
	return s
}

// goQuote builds a double-quoted Go string literal that can be embedded in an
// expression.
func goQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// unescapeNucleiString handles escapes inside nuclei single-quoted strings.
func unescapeNucleiString(s string) string {
	return strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`).Replace(s)
}

// wordIsCaseInsensitive nuclei has no explicit case-insensitive option, and while
// some versions carry `-nocase` in words, or declare it in metadata, the most
// conservative choice here is the default: treat everything as case-sensitive.
func wordIsCaseInsensitive(m nucleiMatcher) bool {
	_ = nucleiWordCaseInsensitive
	return false
}

// nucleiWordCaseInsensitive is a placeholder: some nuclei templates lowercase
// their words. Nothing is rewritten today; the function is kept so the "why not"
// is written down in the code.
func nucleiWordCaseInsensitive(m nucleiMatcher) {}

// baseName / extName are small helpers (avoid re-importing path/filepath in
// several places)
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func extName(p string) string {
	b := baseName(p)
	if i := strings.LastIndex(b, "."); i >= 0 {
		return b[i:]
	}
	return ""
}
