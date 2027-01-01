package poc

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Raw YAML shapes: this layer only mirrors the "form" of a template; the actual
// normalization happens in convert. Mappings are captured as yaml.Node
// specifically to keep key order (rule order, header order, brute order).

type rawPoc struct {
	ID         string    `yaml:"id"`
	Transport  string    `yaml:"transport"`
	Set        yaml.Node `yaml:"set"`
	Payloads   yaml.Node `yaml:"payloads"`
	Rules      yaml.Node `yaml:"rules"`
	Expression string    `yaml:"expression"`
	Info       Info      `yaml:"info"`
	Extractors yaml.Node `yaml:"extractors"`
	Extractor  yaml.Node `yaml:"extractor"`
	Gopoc      string    `yaml:"gopoc"`
}

type rawRule struct {
	Request        yaml.Node `yaml:"request"`
	Expression     string    `yaml:"expression"`
	Expressions    []string  `yaml:"expressions"`
	Output         yaml.Node `yaml:"output"`
	Extractors     yaml.Node `yaml:"extractors"`
	Extractor      yaml.Node `yaml:"extractor"`
	StopIfMatch    bool      `yaml:"stop_if_match"`
	StopIfMismatch bool      `yaml:"stop_if_mismatch"`
	BeforeSleep    int       `yaml:"before_sleep"`
	Brute          yaml.Node `yaml:"brute"`
	Search         string    `yaml:"search"`
}

type rawRequest struct {
	Type            string    `yaml:"type"`
	Host            string    `yaml:"host"`
	Port            int       `yaml:"port"`
	Data            string    `yaml:"data"`
	DataType        string    `yaml:"data-type"`
	ReadSize        int       `yaml:"read-size"`
	ReadTimeout     int       `yaml:"read-timeout"`
	Steps           []rawStep `yaml:"steps"`
	Raw             string    `yaml:"raw"`
	Method          string    `yaml:"method"`
	Path            string    `yaml:"path"`
	Headers         yaml.Node `yaml:"headers"`
	Body            string    `yaml:"body"`
	FollowRedirects bool      `yaml:"follow_redirects"`
}

type rawStep struct {
	Write *rawWrite `yaml:"write"`
	Read  *rawRead  `yaml:"read"`
}

type rawWrite struct {
	Data     string `yaml:"data"`
	DataType string `yaml:"data-type"`
}

type rawRead struct {
	ReadSize    int    `yaml:"read-size"`
	ReadTimeout int    `yaml:"read-timeout"`
	ReadUntil   string `yaml:"read-until"`
	ReadType    string `yaml:"read-type"`
	SaveAs      string `yaml:"save-as"`
}

type rawExtractor struct {
	Name string `yaml:"name"`
	// Extractor covers the legacy nested form:
	//   extractors:
	//     - type: regex
	//       extractor: {ext1: '...', version: 'ext1["version"]'}
	Extractor yaml.Node `yaml:"extractor"`
	Type      string    `yaml:"type"`
	Part      string    `yaml:"part"`
	Regex     string    `yaml:"regex"`
	Group     string    `yaml:"group"`
	All       bool      `yaml:"all"`
	Path      string    `yaml:"path"`
	Key       string    `yaml:"key"`
	Value     string    `yaml:"value"`
	// Mode covers xray's extractor mode field (unused)
	Mode string `yaml:"mode"`
}

// LoadOptions are the load-time filters.
type LoadOptions struct {
	// Severities keeps only these levels (empty means all)
	Severities []string
	// Tags filters by tag (matching any one is enough)
	Tags []string
	// Keyword filters by substring of id/name/tags/author/description,
	// case-insensitive
	Keyword string
	// MaxPocs caps how many templates are loaded (0 means unlimited)
	MaxPocs int
	// AllowOOB decides whether templates that need an out-of-band (OOB) callback
	// may be loaded. It should only be true once a callback collector is
	// reachable: without one these templates "run fine but never match", and
	// skipping them is the more honest answer.
	AllowOOB bool
	// AllowDNSOOB says a DNS callback suffix is configured.
	// A mock collector usually only has HTTP: without a suffix, templates that
	// only reference {{oob.DNS}} cannot be verified, so they are skipped here
	// with a reason rather than silently scanning nothing.
	AllowDNSOOB bool
}

// Skip records a skipped template and why.
type Skip struct {
	File   string
	ID     string
	Reason string
}

// Collection is the load result.
type Collection struct {
	Pocs    []*Poc
	Skipped []Skip
	Files   int
	// Filtered counts templates dropped by the severity/tag/keyword filters.
	// It is counted separately instead of being pushed into Skipped: filtering a
	// full corpus by severity "skips" over a thousand templates, and recording
	// each one would waste memory and drown ReasonSummary in noise. But when the
	// result is empty we still have to be able to say "the filter excluded them
	// all".
	Filtered int
}

// Count returns the number of loaded templates.
func (c *Collection) Count() int {
	if c == nil {
		return 0
	}
	return len(c.Pocs)
}

// ReasonSummary aggregates skip reasons (identical reasons are counted together)
// so a startup log can state the whole picture in one line.
func (c *Collection) ReasonSummary() string {
	if c == nil || len(c.Skipped) == 0 {
		return ""
	}
	count := map[string]int{}
	var order []string
	for _, s := range c.Skipped {
		key := s.Reason
		if i := strings.Index(key, ": "); i > 0 {
			key = key[:i]
		}
		if _, ok := count[key]; !ok {
			order = append(order, key)
		}
		count[key]++
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		parts = append(parts, fmt.Sprintf("%s (%d)", k, count[k]))
	}
	return strings.Join(parts, ", ")
}

// LoadPath loads every template under a file or directory (recursively).
func LoadPath(path string, opt LoadOptions) (*Collection, error) {
	col := &Collection{}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read PoC path %s: %w", path, err)
	}
	var files, links []string
	if st.IsDir() {
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == ".idea" || strings.HasPrefix(name, "._") {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				// A corpus is read-only content. A planted link would otherwise point
				// the loader at a file the caller never named, and its contents would
				// be reported under the link's name.
				links = append(links, p)
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext == ".yaml" || ext == ".yml" {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed to walk PoC directory %s: %w", path, err)
		}
	} else {
		files = append(files, path)
	}
	sort.Strings(files)
	sort.Strings(links)
	for _, p := range links {
		col.Files++
		col.Skipped = append(col.Skipped, Skip{File: p, Reason: "symbolic link refused"})
	}

	seen := make(map[string]string, len(files))
	for _, f := range files {
		col.Files++
		p, err := ParseFile(f)
		if err != nil {
			col.Skipped = append(col.Skipped, Skip{File: f, Reason: "parse failed: " + err.Error()})
			continue
		}
		if p.NeedsJS() {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "needs a javascript rule (no JS runtime is bundled)"})
			continue
		}
		if p.NeedsGo() {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "needs gopoc/go scripts"})
			continue
		}
		if p.NeedsOOB() {
			// Out-of-band templates are not "broken"; they need a collector on the
			// other side. Without one the request goes out but the callback never
			// arrives, so running them only stretches the scan for nothing.
			p.RequiresOOB = true
			if !opt.AllowOOB {
				col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "needs an OOB callback collector (OOB loading is disabled)"})
				continue
			}
			// With an HTTP-only collector, DNS-only callbacks (JNDI/ping/nslookup)
			// can never be verified: skip those with a reason instead of letting
			// them scan emptily.
			if useHTTP, useDNS := p.OOBRefs(); useDNS && !useHTTP && !opt.AllowDNSOOB {
				col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "needs a DNS-only OOB callback (a DNS callback suffix must be configured)"})
				continue
			}
		}
		if fn := p.UsesUnsupportedFunc(); fn != "" {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "needs an unimplemented expression function: " + fn})
			continue
		}
		if problems := p.Validate(); len(problems) > 0 {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "validation failed: " + strings.Join(problems, "; ")})
			continue
		}
		if prev, dup := seen[p.ID]; dup {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: fmt.Sprintf("duplicate id (already used by %s)", prev)})
			continue
		}
		// Deduplicate by id first (independent of the filters, so "which file
		// wins" depends only on path order), then apply the filters so they
		// cannot change the dedup outcome.
		seen[p.ID] = f
		if !matchFilter(p, opt) {
			col.Filtered++
			continue
		}
		p.File = f
		col.Pocs = append(col.Pocs, p)
	}

	sort.SliceStable(col.Pocs, func(i, j int) bool {
		wi, wj := col.Pocs[i].SeverityOf().Weight(), col.Pocs[j].SeverityOf().Weight()
		if wi != wj {
			return wi > wj
		}
		return col.Pocs[i].ID < col.Pocs[j].ID
	})
	if opt.MaxPocs > 0 && len(col.Pocs) > opt.MaxPocs {
		col.Pocs = col.Pocs[:opt.MaxPocs]
	}
	return col, nil
}

func matchFilter(p *Poc, opt LoadOptions) bool {
	if len(opt.Severities) > 0 {
		want := false
		sev := strings.ToLower(string(p.SeverityOf()))
		for _, s := range opt.Severities {
			if strings.ToLower(strings.TrimSpace(s)) == sev {
				want = true
				break
			}
		}
		if !want {
			return false
		}
	}
	if len(opt.Tags) > 0 {
		want := false
		for _, t := range opt.Tags {
			if p.HasTag(t) {
				want = true
				break
			}
		}
		if !want {
			return false
		}
	}
	if kw := strings.TrimSpace(opt.Keyword); kw != "" {
		hay := strings.ToLower(strings.Join([]string{
			p.ID, p.Info.Name, strings.Join(p.Tags, ","), p.Info.Author, p.Info.Description,
		}, "\n"))
		if !strings.Contains(hay, strings.ToLower(kw)) {
			return false
		}
	}
	return true
}

// ParseFile parses a single template file.
func ParseFile(path string) (*Poc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, path)
}

// Parse parses a template from bytes.
//
// Three formats are supported and detected from the structure (the filename
// suffix is not looked at):
//   - xray v2 compatible (has rules);
//   - afrog (close to xray: rules + expression, same path);
//   - nuclei (has http/requests and no rules), adapted by nuclei.go.
func Parse(data []byte, file string) (*Poc, error) {
	// The nuclei check has to come before the xray parse: nuclei templates also
	// carry id/info, so parsing them as xray yields "has an id but no rules" and
	// reports an error that means nothing to the user.
	if isNucleiTemplate(data) {
		return convertNuclei(data, file)
	}

	var rp rawPoc
	if err := yaml.Unmarshal(data, &rp); err != nil {
		return nil, err
	}
	if rp.ID == "" && rp.Info.Name == "" && !hasRules(rp.Rules) {
		return nil, fmt.Errorf("not a valid PoC (missing id/info/rules)")
	}
	p, err := convert(&rp, file)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func hasRules(n yaml.Node) bool {
	n = resolve(n)
	return n.Kind == yaml.MappingNode && len(n.Content) > 0
}

func convert(rp *rawPoc, file string) (*Poc, error) {
	p := &Poc{
		ID:         strings.TrimSpace(rp.ID),
		Transport:  strings.TrimSpace(rp.Transport),
		Expression: strings.TrimSpace(rp.Expression),
		Info:       rp.Info,
		File:       file,
	}
	if p.ID == "" {
		p.ID = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	p.Severity = ParseSeverity(rp.Info.Severity)
	p.Tags = splitTags(rp.Info.Tags)

	set, err := parseVars(rp.Set)
	if err != nil {
		return nil, fmt.Errorf("failed to parse set: %w", err)
	}
	p.Set = set

	payloads, err := parsePayloads(rp.Payloads)
	if err != nil {
		return nil, fmt.Errorf("failed to parse payloads: %w", err)
	}
	p.Payloads = payloads

	rules, err := parseRules(rp.Rules)
	if err != nil {
		return nil, fmt.Errorf("failed to parse rules: %w", err)
	}
	p.Rules = rules

	exts, err := parseExtractorsNode(rp.Extractors, false)
	if err != nil {
		return nil, fmt.Errorf("failed to parse extractors: %w", err)
	}
	legacy, err := parseLegacyExtractorNode(rp.Extractor)
	if err != nil {
		return nil, fmt.Errorf("failed to parse extractor: %w", err)
	}
	p.Extractors = append(exts, legacy...)
	return p, nil
}

func splitTags(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// resolve unwraps a document node.
func resolve(n yaml.Node) yaml.Node {
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		return *n.Content[0]
	}
	return n
}

func isZeroNode(n yaml.Node) bool {
	n = resolve(n)
	return n.Kind == 0 && n.Value == "" && len(n.Content) == 0
}

// mapPairs returns ordered key/value pairs.
func mapPairs(n yaml.Node) ([][2]*yaml.Node, error) {
	n = resolve(n)
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected a mapping, got kind=%d", n.Kind)
	}
	if len(n.Content)%2 != 0 {
		return nil, fmt.Errorf("mapping content is incomplete")
	}
	pairs := make([][2]*yaml.Node, 0, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		pairs = append(pairs, [2]*yaml.Node{n.Content[i], n.Content[i+1]})
	}
	return pairs, nil
}

func nodeString(n *yaml.Node) string {
	if n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// parseVars parses an ordered mapping such as set or payloads.
func parseVars(n yaml.Node) ([]SetVar, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]SetVar, 0, len(pairs))
	for _, kv := range pairs {
		key := nodeString(kv[0])
		val, err := nodeToValue(kv[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		out = append(out, SetVar{Key: key, Value: val})
	}
	return out, nil
}

// nodeToValue turns a yaml node into a variable value: scalar -> string/int/bool,
// sequence -> []any.
func nodeToValue(n *yaml.Node) (any, error) {
	nn := *n
	switch nn.Kind {
	case yaml.ScalarNode:
		// Strings are kept verbatim: the value may be an expression
		// (randomLowercase(6)) that only the executor evaluates.
		if nn.Tag == "!!str" || nn.Tag == "!!timestamp" || nn.Tag == "" {
			return nn.Value, nil
		}
		var v any
		if err := nn.Decode(&v); err != nil {
			return nil, err
		}
		return v, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(nn.Content))
		for _, c := range nn.Content {
			v, err := nodeToValue(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(nn.Content)/2)
		for i := 0; i < len(nn.Content); i += 2 {
			v, err := nodeToValue(nn.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[nodeString(nn.Content[i])] = v
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported node kind=%d", nn.Kind)
	}
}

// parsePayloads accepts both spellings:
//
//	payloads:
//	  continue: false
//	  payloads:
//	    p: [1,2]
//
// and the direct form:
//
//	payloads:
//	  p: [1,2]
func parsePayloads(n yaml.Node) ([]SetVar, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	if nn.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("payloads must be a mapping")
	}
	// Detect the wrapper form that carries continue/payloads
	for i := 0; i < len(nn.Content); i += 2 {
		key := nodeString(nn.Content[i])
		if key == "payloads" && nn.Content[i+1].Kind == yaml.MappingNode {
			return parseVars(*nn.Content[i+1])
		}
	}
	return parseVars(nn)
}

func parseRules(n yaml.Node) ([]Rule, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(pairs))
	for _, kv := range pairs {
		key := nodeString(kv[0])
		var rr rawRule
		if err := kv[1].Decode(&rr); err != nil {
			return nil, fmt.Errorf("rule %s: %w", key, err)
		}
		rule, err := convertRule(key, &rr)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", key, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

func convertRule(key string, rr *rawRule) (Rule, error) {
	r := Rule{
		Key:            key,
		Expression:     strings.TrimSpace(rr.Expression),
		Expressions:    rr.Expressions,
		StopIfMatch:    rr.StopIfMatch,
		StopIfMismatch: rr.StopIfMismatch,
		BeforeSleep:    rr.BeforeSleep,
		Search:         rr.Search,
	}
	req, err := convertRequest(rr.Request)
	if err != nil {
		return r, err
	}
	r.Request = req

	out, err := parseLegacyExtractorNode(rr.Output)
	if err != nil {
		return r, fmt.Errorf("output: %w", err)
	}
	r.Output = out

	exts, err := parseExtractorsNode(rr.Extractors, false)
	if err != nil {
		return r, fmt.Errorf("extractors: %w", err)
	}
	legacy, err := parseLegacyExtractorNode(rr.Extractor)
	if err != nil {
		return r, fmt.Errorf("extractor: %w", err)
	}
	r.Extractors = append(exts, legacy...)

	brute, err := parseBrute(rr.Brute)
	if err != nil {
		return r, fmt.Errorf("brute: %w", err)
	}
	r.Brute = brute
	return r, nil
}

func convertRequest(n yaml.Node) (Request, error) {
	var out Request
	if isZeroNode(n) {
		return out, nil
	}
	var rr rawRequest
	if err := n.Decode(&rr); err != nil {
		return out, err
	}
	out.Type = strings.ToLower(strings.TrimSpace(rr.Type))
	out.Host = rr.Host
	out.Port = rr.Port
	out.Data = rr.Data
	out.DataType = strings.ToLower(strings.TrimSpace(rr.DataType))
	out.ReadSize = rr.ReadSize
	out.ReadTimeout = rr.ReadTimeout
	out.Raw = rr.Raw
	out.Method = strings.TrimSpace(rr.Method)
	out.Path = rr.Path
	// Accept upstream templates that put the path in method (method: /api/upload)
	if strings.TrimSpace(out.Path) == "" && strings.HasPrefix(out.Method, "/") {
		out.Path = out.Method
		out.Method = "GET"
	}
	out.Body = rr.Body
	out.FollowRedirects = rr.FollowRedirects

	if !isZeroNode(rr.Headers) {
		pairs, err := mapPairs(rr.Headers)
		if err != nil {
			return out, fmt.Errorf("headers: %w", err)
		}
		for _, kv := range pairs {
			out.Headers = append(out.Headers, Header{Key: nodeString(kv[0]), Value: nodeString(kv[1])})
		}
	}
	for _, s := range rr.Steps {
		step := Step{}
		if s.Write != nil {
			step.Write = &WriteStep{Data: s.Write.Data, DataType: strings.ToLower(strings.TrimSpace(s.Write.DataType))}
		}
		if s.Read != nil {
			step.Read = &ReadStep{
				ReadSize:    s.Read.ReadSize,
				ReadTimeout: s.Read.ReadTimeout,
				ReadUntil:   s.Read.ReadUntil,
				ReadType:    s.Read.ReadType,
				SaveAs:      s.Read.SaveAs,
			}
		}
		if step.Write == nil && step.Read == nil {
			continue
		}
		out.Steps = append(out.Steps, step)
	}
	return out, nil
}

func parseBrute(n yaml.Node) (Brute, error) {
	var b Brute
	if isZeroNode(n) {
		return b, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return b, err
	}
	for _, kv := range pairs {
		key := nodeString(kv[0])
		switch strings.ToLower(key) {
		case "mode":
			b.Mode = strings.ToLower(nodeString(kv[1]))
		case "commit":
			b.Commit = strings.ToLower(nodeString(kv[1]))
		case "continue":
			var v bool
			if err := kv[1].Decode(&v); err == nil {
				b.Continue = v
			}
		default:
			val, err := nodeToValue(kv[1])
			if err != nil {
				return b, fmt.Errorf("%s: %w", key, err)
			}
			b.Vars = append(b.Vars, SetVar{Key: key, Value: val})
		}
	}
	if b.Commit == "" {
		b.Commit = "winner"
	}
	// Accept the pitchfork spelling
	if b.Mode == "pitchfork" {
		b.Mode = "pitchfork"
	}
	return b, nil
}

// parseExtractorsNode parses extractors: a sequence, a single mapping, or the
// legacy name->expr mapping.
func parseExtractorsNode(n yaml.Node, legacyOnly bool) ([]Extractor, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	switch nn.Kind {
	case yaml.SequenceNode:
		var out []Extractor
		for _, item := range nn.Content {
			list, err := parseExtractorItem(item)
			if err != nil {
				return nil, err
			}
			out = append(out, list...)
		}
		return out, nil
	case yaml.MappingNode:
		// Either a single extractor or the legacy name->expr form
		if isTypedExtractor(nn) {
			return parseExtractorItem(&nn)
		}
		return parseLegacyExtractorNode(nn)
	default:
		return nil, fmt.Errorf("extractors must be a list or a mapping")
	}
}

func isTypedExtractor(n yaml.Node) bool {
	for i := 0; i < len(n.Content); i += 2 {
		key := nodeString(n.Content[i])
		switch key {
		case "name", "type", "part", "regex", "group", "all", "path", "key", "value":
			return true
		}
	}
	return false
}

func parseExtractorItem(n *yaml.Node) ([]Extractor, error) {
	nn := resolve(*n)
	var re rawExtractor
	if err := nn.Decode(&re); err != nil {
		return nil, err
	}
	if !isZeroNode(re.Extractor) {
		// The nested form under type: word is "variable name -> literal", not an
		// expression
		if strings.EqualFold(strings.TrimSpace(re.Type), "word") {
			return parseWordExtractorNode(re.Extractor)
		}
		return parseLegacyExtractorNode(re.Extractor)
	}
	e := Extractor{
		Name:  strings.TrimSpace(re.Name),
		Type:  strings.ToLower(strings.TrimSpace(re.Type)),
		Part:  strings.ToLower(strings.TrimSpace(re.Part)),
		Regex: re.Regex,
		Group: re.Group,
		All:   re.All,
		Path:  re.Path,
		Key:   re.Key,
		Value: re.Value,
	}
	if e.Type == "" {
		// Infer the type from the fields present (same logic as mainstream
		// template migrations)
		switch {
		case e.Regex != "":
			e.Type = "regex"
		case e.Path != "":
			e.Type = "json"
		case e.Key != "":
			e.Type = "kval"
		case e.Value != "":
			e.Type = "cel"
		default:
			e.Type = "regex"
		}
	}
	return []Extractor{e}, nil
}

// parseWordExtractorNode parses the nested type: word form:
//
//	extractors:
//	  - type: word
//	    extractor:
//	      admin: "/console/login"
func parseWordExtractorNode(n yaml.Node) ([]Extractor, error) {
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]Extractor, 0, len(pairs))
	for _, kv := range pairs {
		val := resolve(*kv[1])
		if val.Kind != yaml.ScalarNode {
			continue
		}
		out = append(out, Extractor{Name: nodeString(kv[0]), Type: "literal", Value: val.Value})
	}
	return out, nil
}

// parseLegacyExtractorNode parses the legacy extractor/output form:
//
//	output:
//	  token: response.body.bsubmatch(b'"token":"([^"]+)"')[1]
func parseLegacyExtractorNode(n yaml.Node) ([]Extractor, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	if nn.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("legacy extractor must be a mapping")
	}
	pairs, err := mapPairs(nn)
	if err != nil {
		return nil, err
	}
	out := make([]Extractor, 0, len(pairs))
	for _, kv := range pairs {
		name := nodeString(kv[0])
		val := resolve(*kv[1])
		switch val.Kind {
		case yaml.ScalarNode:
			expr := val.Value
			typ := "cel"
			switch strings.ToLower(val.Tag) {
			case "!!int", "!!float", "!!bool":
				typ = "literal"
			}
			out = append(out, Extractor{Name: name, Type: typ, Value: expr})
		case yaml.MappingNode:
			list, err := parseExtractorItem(&val)
			if err != nil {
				return nil, err
			}
			for _, e := range list {
				if e.Name == "" {
					e.Name = name
				}
				out = append(out, e)
			}
		default:
			return nil, fmt.Errorf("%s: unsupported extractor form", name)
		}
	}
	return out, nil
}
