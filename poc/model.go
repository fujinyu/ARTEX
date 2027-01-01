// Package poc defines this package's PoC template model (a subset of xray v2)
// plus its loader.
//
// A template looks like this:
//
//	id: demo-rce
//	info:
//	  name: Demo RCE
//	  author: example
//	  severity: high
//	  tags: rce,http
//	set:
//	  rand: randomLowercase(8)
//	rules:
//	  r0:
//	    request:
//	      method: GET
//	      path: /?x={{rand}}
//	    expression: response.status == 200 && response.body.bcontains(b"root:")
//	expression: r0()
//
// Design tradeoffs:
//   - This layer only holds data and validates it; it never touches the network.
//     Execution lives in the sibling poc executor files.
//   - YAML field order is preserved (rules / headers / set / brute / output):
//     rule order is execution order and brute variable order is the cartesian
//     product order, so reordering keys would make the request sequence of the
//     same PoC unreproducible. That is why mappings are carried as yaml.Node
//     rather than decoded into maps.
//   - Unsupported capabilities (javascript/gopoc) and "out-of-band callback
//     without a configured collector" are marked Skip at load time instead of
//     failing silently at run time. With a collector configured, OOB templates
//     load normally.
package poc

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Classification carries the CVE/CVSS/CWE metadata block.
type Classification struct {
	CVEID      string  `yaml:"cve-id"`
	CWEID      string  `yaml:"cwe-id"`
	CVSSScore  float64 `yaml:"cvss-score"`
	CVSSMetric string  `yaml:"cvss-metrics"`
}

// Info holds template metadata.
type Info struct {
	Name           string         `yaml:"name"`
	Author         string         `yaml:"author"`
	Severity       string         `yaml:"severity"`
	Description    string         `yaml:"description"`
	Reference      []string       `yaml:"reference"`
	Tags           string         `yaml:"tags"`
	Verified       bool           `yaml:"verified"`
	Created        string         `yaml:"created"`
	Affected       string         `yaml:"affected"`
	Solutions      string         `yaml:"solutions"`
	Classification Classification `yaml:"classification"`

	// Requires lists tech-stack preconditions (for example spring, jquery<3.5).
	// It gates a template against fingerprint results: a definite mismatch skips
	// it, an unknown stack lets it run.
	Requires []string `yaml:"requires"`
	// RequiresMode strict (default) / opportunistic (run even on a mismatch).
	RequiresMode string `yaml:"requires-mode"`
}

// UnmarshalYAML accepts both spellings of requires: a comma-separated string or
// a list of strings.
func (i *Info) UnmarshalYAML(value *yaml.Node) error {
	var aux struct {
		Name           string         `yaml:"name"`
		Author         string         `yaml:"author"`
		Severity       string         `yaml:"severity"`
		Description    string         `yaml:"description"`
		Reference      []string       `yaml:"reference"`
		Tags           string         `yaml:"tags"`
		Verified       bool           `yaml:"verified"`
		Created        string         `yaml:"created"`
		Affected       string         `yaml:"affected"`
		Solutions      string         `yaml:"solutions"`
		Classification Classification `yaml:"classification"`
		RequiresRaw    yaml.Node      `yaml:"requires"`
		ModeRaw        string         `yaml:"requires-mode"`
		ModeRawAlias   string         `yaml:"requires_mode"`
	}
	if err := value.Decode(&aux); err != nil {
		return err
	}
	*i = Info{
		Name:           aux.Name,
		Author:         aux.Author,
		Severity:       aux.Severity,
		Description:    aux.Description,
		Reference:      aux.Reference,
		Tags:           aux.Tags,
		Verified:       aux.Verified,
		Created:        aux.Created,
		Affected:       aux.Affected,
		Solutions:      aux.Solutions,
		Classification: aux.Classification,
		RequiresMode:   aux.ModeRaw,
	}
	if i.RequiresMode == "" {
		i.RequiresMode = aux.ModeRawAlias
	}
	reqs, err := parseRequires(aux.RequiresRaw)
	if err != nil {
		return err
	}
	i.Requires = reqs
	return nil
}

// parseRequires normalizes requires into a list of lowercase tokens.
func parseRequires(n yaml.Node) ([]string, error) {
	if n.Kind == 0 {
		return nil, nil
	}
	var tokens []string
	appendToken := func(s string) {
		for _, part := range strings.Split(s, ",") {
			if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
				tokens = append(tokens, part)
			}
		}
	}
	switch n.Kind {
	case yaml.ScalarNode:
		appendToken(n.Value)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				appendToken(c.Value)
			}
		}
	default:
		return nil, fmt.Errorf("requires must be a string or a list of strings")
	}
	return tokens, nil
}

// SetVar is a global variable definition (value may be an expression string,
// number, bool or list).
type SetVar struct {
	Key   string
	Value any
}

// Request is the request of a single rule.
type Request struct {
	// Type transport: empty/http/https/tcp/udp/raw
	Type string
	// Host overrides the Host header (http) or the peer address (tcp/udp)
	Host string
	// Port for tcp/udp
	Port int
	// Data payload sent over tcp/udp
	Data string
	// DataType "" or hex
	DataType string
	// ReadSize bytes to read on tcp/udp
	ReadSize int
	// ReadTimeout read timeout in seconds for tcp/udp
	ReadTimeout int
	// Steps multi-step tcp/udp interaction
	Steps []Step
	// Raw raw HTTP request text (takes precedence over method/path)
	Raw string
	// Method HTTP method
	Method string
	// Path request path
	Path string
	// Headers request headers
	Headers []Header
	// Body request body
	Body string
	// FollowRedirects whether to follow redirects
	FollowRedirects bool
}

// Header is an ordered request header, keeping the order written in the template.
type Header struct {
	Key   string
	Value string
}

// Get looks up a request header case-insensitively.
func (r *Request) Get(name string) (string, bool) {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Key, name) {
			return h.Value, true
		}
	}
	return "", false
}

// Step is one tcp/udp interaction step.
type Step struct {
	Write *WriteStep
	Read  *ReadStep
}

// WriteStep writes data.
type WriteStep struct {
	Data     string
	DataType string
}

// ReadStep reads data.
type ReadStep struct {
	ReadSize    int
	ReadTimeout int
	ReadUntil   string
	ReadType    string
	SaveAs      string
}

// Extractor extracts a value into a variable.
//
// New style:
//
//	extractors:
//	  - name: version
//	    type: regex
//	    part: body
//	    regex: 'version":"([\d.]+)'
//	    group: 1
//
// Legacy style (output / extractor):
//
//	output:
//	  token: '"token":"(?P<t>[^"]+)".bsubmatch(response.body)["t"]'
type Extractor struct {
	// Name output variable name
	Name string
	// Type regex|kval|json|literal|cel|word
	Type string
	// Part source of the value: body/raw/header/request/request_body/status/text
	Part string
	// Regex regular expression
	Regex string
	// Group group name or group index
	Group string
	// All whether to extract every match
	All bool
	// Path json path ($.a.b[0].c)
	Path string
	// Key key for the kval type
	Key string
	// Value expression or literal for literal/cel
	Value string
}

// Brute is the brute-force configuration.
type Brute struct {
	Mode     string
	Commit   string
	Continue bool
	// Vars variable name -> candidate values expression/literal
	Vars []SetVar
}

// Rule is one rule (a key under YAML rules; the key doubles as the expression
// function name r0/r1).
type Rule struct {
	Key            string
	Request        Request
	Expression     string
	Expressions    []string
	Output         []Extractor
	Extractors     []Extractor
	Brute          Brute
	StopIfMatch    bool
	StopIfMismatch bool
	BeforeSleep    int
	// Search regex used to pull variables out of the response (xray compatible
	// field; ignored while unimplemented)
	Search string
}

// Poc is one vulnerability template.
type Poc struct {
	ID         string
	Transport  string
	Set        []SetVar
	Payloads   []SetVar
	Rules      []Rule
	Expression string
	Info       Info
	Extractors []Extractor

	// File template source file (for troubleshooting)
	File string
	// Severity normalized level
	Severity Severity
	// Tags normalized tags
	Tags []string
	// RequiresOOB marks templates that use out-of-band capabilities
	// ({{oob.*}} / oobCheck). They are only loaded when LoadOptions.AllowOOB is
	// set, and the flag stays true so the scan phase can report how many
	// templates really depend on a callback platform.
	RequiresOOB bool
}

// Name returns the display name (info.name, falling back to id).
func (p *Poc) Name() string {
	if p == nil {
		return ""
	}
	if strings.TrimSpace(p.Info.Name) != "" {
		return p.Info.Name
	}
	return p.ID
}

// HasTag reports whether a tag is present (case-insensitive).
func (p *Poc) HasTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	for _, t := range p.Tags {
		if strings.ToLower(t) == tag {
			return true
		}
	}
	return false
}

// SeverityOf returns the normalized severity.
func (p *Poc) SeverityOf() Severity {
	if p == nil {
		return SeverityInfo
	}
	if p.Severity.Valid() {
		return p.Severity
	}
	return ParseSeverity(p.Info.Severity)
}

// RuleByKey finds a rule by its key.
func (p *Poc) RuleByKey(key string) (Rule, bool) {
	for _, r := range p.Rules {
		if r.Key == key {
			return r, true
		}
	}
	return Rule{}, false
}

// NeedsOOB reports whether the template depends on a callback platform;
// LoadOptions.AllowOOB decides between loading it and skipping it.
func (p *Poc) NeedsOOB() bool {
	if p == nil {
		return false
	}
	needles := []string{"{{oob", "oobCheck(", "oobCheckToken(", "oobEvidence("}
	check := func(s string) bool {
		low := strings.ToLower(s)
		for _, n := range needles {
			if strings.Contains(low, strings.ToLower(n)) {
				return true
			}
		}
		return false
	}
	if check(p.Expression) {
		return true
	}
	for _, r := range p.Rules {
		if check(r.Expression) {
			return true
		}
		for _, e := range r.Expressions {
			if check(e) {
				return true
			}
		}
		req := r.Request
		for _, s := range []string{req.Path, req.Body, req.Raw, req.Data, req.Host} {
			if check(s) {
				return true
			}
		}
		for _, h := range req.Headers {
			if check(h.Value) {
				return true
			}
		}
	}
	return false
}

// OOBRefs reports which callback channels the template references (http / dns).
//
// Why this matters: a local mock collector only has HTTP, so DNS-style callbacks
// (JNDI, ping, nslookup) never come back. A template that only references the
// DNS channel is "sendable but never verifiable" without a configured DNS
// suffix, so it should be skipped at load time instead of burning scan time.
func (p *Poc) OOBRefs() (useHTTP, useDNS bool) {
	if p == nil {
		return false, false
	}
	scan := func(s string) {
		low := strings.ToLower(s)
		// Two spellings of the same channel. `{{oob.DNS}}` names it in a payload, and
		// `oobCheck(oob.ProtocolDNS, 5)` names it as the DSL argument the corpus
		// actually writes; neither contains the other.
		if strings.Contains(low, "oob.dns") || strings.Contains(low, "oob.protocoldns") {
			useDNS = true
		}
		if strings.Contains(low, "oob.http") || strings.Contains(low, "oob.url") || strings.Contains(low, "oob.host") ||
			strings.Contains(low, "oob.protocolhttp") {
			useHTTP = true
		}
	}
	for _, sv := range append(append([]SetVar{}, p.Set...), p.Payloads...) {
		if str, ok := sv.Value.(string); ok {
			scan(str)
		}
	}
	scan(p.Expression)
	for _, r := range p.Rules {
		scan(r.Expression)
		for _, e := range r.Expressions {
			scan(e)
		}
		req := r.Request
		for _, s := range []string{req.Path, req.Body, req.Raw, req.Data, req.Host} {
			scan(s)
		}
		for _, h := range req.Headers {
			scan(h.Value)
		}
		for _, st := range req.Steps {
			if st.Write != nil {
				scan(st.Write.Data)
			}
		}
		for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
			scan(e.Value)
		}
	}
	return useHTTP, useDNS
}

// NeedsJS reports whether the template depends on a javascript rule.
func (p *Poc) NeedsJS() bool {
	for _, r := range p.Rules {
		if strings.EqualFold(r.Request.Type, "javascript") {
			return true
		}
	}
	return false
}

// NeedsGo reports whether the template depends on a built-in go script (gopoc).
func (p *Poc) NeedsGo() bool {
	if strings.EqualFold(p.Transport, "go") {
		return true
	}
	for _, r := range p.Rules {
		if strings.EqualFold(r.Request.Type, "go") {
			return true
		}
	}
	return false
}

// UsesUnsupportedFunc reports the first expression function this package's
// expression engine does not implement.
// In xray v2 those functions depend on deserialization payload libraries or a JS
// runtime; this scanner does not ship them, so such templates are skipped at
// load time with a reason instead of "running" forever without ever matching.
func (p *Poc) UsesUnsupportedFunc() string {
	unsupported := []string{"ysoserial(", "aesCBC(", "aesECB(", "aesECBNoPad(", "pkcs7Pad(", "jspDelete(", "phpDelete(", "aspxDelete(", "aspDelete("}
	scan := func(s string) string {
		for _, u := range unsupported {
			if strings.Contains(s, u) {
				return strings.TrimSuffix(u, "(")
			}
		}
		return ""
	}
	if f := scan(p.Expression); f != "" {
		return f
	}
	for _, r := range p.Rules {
		if f := scan(r.Expression); f != "" {
			return f
		}
		for _, e := range r.Expressions {
			if f := scan(e); f != "" {
				return f
			}
		}
		for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
			if f := scan(e.Value); f != "" {
				return f
			}
		}
	}
	return ""
}

// Validate checks the template and returns the list of problems (empty means usable).
func (p *Poc) Validate() []string {
	var problems []string
	if p == nil {
		return []string{"empty template"}
	}
	if strings.TrimSpace(p.ID) == "" {
		problems = append(problems, "missing id")
	}
	if strings.TrimSpace(p.Info.Name) == "" {
		problems = append(problems, "missing info.name")
	}
	if !p.SeverityOf().Valid() {
		problems = append(problems, fmt.Sprintf("unknown severity %q", p.Info.Severity))
	}
	if len(p.Rules) == 0 {
		problems = append(problems, "no rules at all")
	}
	hasStop := false
	for _, r := range p.Rules {
		if strings.TrimSpace(r.Key) == "" {
			problems = append(problems, "unnamed rule")
			continue
		}
		if r.StopIfMatch || r.StopIfMismatch {
			hasStop = true
		}
		req := r.Request
		switch strings.ToLower(req.Type) {
		case "", "http", "https":
			// path/method may both be absent: they then mean GET on the target
			// root path (existing templates rely on this)
		case "tcp", "udp", "ssl":
			// Note: no TrimSpace here. data: "\n" is a legitimate request
			// (banner-reading templates use it constantly).
			if req.Data == "" && len(req.Steps) == 0 {
				problems = append(problems, fmt.Sprintf("rule %s tcp/udp request has neither data nor steps", r.Key))
			}
		case "raw":
			if strings.TrimSpace(req.Raw) == "" {
				problems = append(problems, fmt.Sprintf("rule %s is missing request.raw", r.Key))
			}
		default:
			problems = append(problems, fmt.Sprintf("rule %s has unsupported request.type=%q", r.Key, req.Type))
		}
		if len(r.Expressions) == 0 && strings.TrimSpace(r.Expression) == "" && !r.StopIfMatch {
			problems = append(problems, fmt.Sprintf("rule %s is missing expression", r.Key))
		}
	}
	if strings.TrimSpace(p.Expression) == "" && len(p.Extractors) == 0 && !hasStop {
		problems = append(problems, "missing template-level expression (and no stop_if_match rule)")
	}
	return problems
}
