// Package webtech parses and matches web-technology fingerprint rules.
//
// Derived from Lscan's pkg/webtech/webtech.go (MIT License, Copyright (c) 2026
// Lscan contributors).
//
// Rule format follows the wappalyzer YAML schema:
//
//   - id: nginx
//     name: nginx
//     category: web-server
//     cpe: cpe:/a:igor_sysoev:nginx
//     match:
//   - source: header
//     header: server
//     pattern: '(?i)\bnginx(?:/(?<version>[\d.]+))?'
//     version: ${version}
//
// Two rule sets are embedded (see embedded.go and data/README.md) and merged
// here; an operator-supplied file can replace them through LoadFile. A DB is
// read-only after construction, so one DB may be shared by concurrent Match
// calls.
package webtech

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// fpMaxBody caps the response body considered during matching.
//
// Cost is roughly candidate rules x body length, because Go's regexp must scan
// the whole input on a miss. Measured: a dense 1 MB page (~800 candidates) took
// 1.5 s; truncating to 256 KB took 0.4 s. Over 95% of real pages are already
// under 256 KB, and anything larger is usually a download or media response
// that carries no technology signal.
const fpMaxBody = 256 << 10

// Confidence is the strength of a match.
type Confidence int

const (
	ConfidenceProbable Confidence = 2
	ConfidenceCertain  Confidence = 3
)

// Rule is one technology rule.
//
// Both yaml and json tags are needed: the built-in library comes from a YAML
// file and a JSON one, and encoding/json parses the 1 MB JSON an order of
// magnitude faster than the YAML parser.
type Rule struct {
	ID       string      `yaml:"id" json:"id"`
	Name     string      `yaml:"name" json:"name"`
	Category string      `yaml:"category" json:"category"`
	CPE      string      `yaml:"cpe" json:"cpe"`
	Soft     bool        `yaml:"softmatch" json:"softmatch"`
	Match    []MatchRule `yaml:"match" json:"match"`

	order int
}

// MatchRule is a single matching condition within a rule.
type MatchRule struct {
	Source     string `yaml:"source" json:"source"`
	Header     string `yaml:"header" json:"header"`
	Key        string `yaml:"key" json:"key"`
	Pattern    string `yaml:"pattern" json:"pattern"`
	Confidence string `yaml:"confidence" json:"confidence"`
	Version    string `yaml:"version" json:"version"`
	CPE        string `yaml:"cpe" json:"cpe"`

	// hasPattern separates "regex match" from "presence only" (no pattern).
	// Regexes are deliberately not compiled here: compiling all ~20k patterns of
	// the merged library costs ~40 MB of live heap, while one Match only touches
	// the few dozen patterns that survive the prefilter. See regexcache.go.
	hasPattern bool

	literal  string
	foldCase bool
	hasLit   bool
}

// Material is everything about one response that rules may look at.
//
// ScriptSrc / Scripts / CSS come from same-origin asset fetching. About a
// quarter of the wappalyzer rules decide on script URL or script/CSS content
// alone, so an SPA whose entry HTML is a stub is otherwise unrecognisable.
// Leaving the three empty simply means those rules cannot fire; it does not
// produce false positives.
type Material struct {
	Header      map[string]string
	HeaderBlock string
	Body        []byte
	Title       string
	Cookies     map[string]string
	Meta        map[string]string
	URL         string
	FaviconHash int64
	HasFavicon  bool
	ScriptSrc   string // one same-origin script URL per line
	Scripts     string // same-origin script bodies, concatenated and capped
	CSS         string // same-origin stylesheets, concatenated and capped

	// bodyStr is the read-only string view of Body, filled once by Match.
	// Without it every candidate rule converts the whole []byte again: a 1 MB
	// page times a few hundred candidates is a few hundred MB of copying, ~90%
	// of the measured per-page time.
	bodyStr string
}

// Technology is one matched technology.
type Technology struct {
	Name       string
	Version    string
	Category   string
	CPE        string
	Confidence Confidence
	RuleID     string
	// Evidence quotes matched page content: treat as untrusted before it reaches
	// a prompt, a log line or the UI.
	Evidence string
}

// DB is a rule set.
type DB struct {
	Rules  []*Rule
	byID   map[string]*Rule
	source map[string]int
	pf     *prefilter
}

// LoadFile parses a rule set from a YAML or JSON file.
func LoadFile(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse parses one YAML (or JSON) rule set.
func Parse(data []byte) (*DB, error) {
	rules, err := parseEntries(data)
	if err != nil {
		return nil, err
	}
	return newDB(rules, false), nil
}

// Merge parses and combines several rule sets.
//
// This is how the built-in library is assembled: curated rules first, the broad
// wappalyzer catalogue second. On an id collision the earlier rule keeps its
// metadata (name/category/cpe/softmatch) and the later rule's match entries are
// unioned in:
//
//   - Dropping the later rule silently loses coverage. A curated "vue" rule may
//     only read the body while wappalyzer's reads <script src>; without the
//     union an SPA is not identified.
//   - Replacing metadata wholesale is wrong too: the wappalyzer catalogue is
//     coarser and full of softmatch rules, which would dilute curated precision.
//
// Matches within a rule are OR-ed and each carries its own confidence, so
// unioning only widens recognition. Measured collisions: 69 id groups.
func Merge(parts ...[]byte) (*DB, error) {
	var all []*Rule
	for i, part := range parts {
		rules, err := parseEntries(part)
		if err != nil {
			return nil, fmt.Errorf("rule part %d: %w", i+1, err)
		}
		all = append(all, rules...)
	}
	return newDB(all, true), nil
}

// parseEntries parses and validates rules; id de-duplication is newDB's job.
func parseEntries(data []byte) ([]*Rule, error) {
	var rules []*Rule
	trimmed := bytes.TrimSpace(data)
	switch {
	case len(trimmed) > 0 && trimmed[0] == '[':
		if err := json.Unmarshal(trimmed, &rules); err != nil {
			return nil, fmt.Errorf("parse JSON fingerprint rules: %w", err)
		}
	default:
		if err := yaml.Unmarshal(data, &rules); err != nil {
			return nil, fmt.Errorf("parse fingerprint rules: %w", err)
		}
	}

	out := make([]*Rule, 0, len(rules))
	for i, r := range rules {
		if r == nil || strings.TrimSpace(r.Name) == "" || len(r.Match) == 0 {
			continue
		}
		r.order = i
		if r.ID == "" {
			r.ID = strings.ToLower(strings.ReplaceAll(r.Name, " ", "-"))
		}
		ok := false
		for j := range r.Match {
			m := &r.Match[j]
			m.Source = strings.ToLower(strings.TrimSpace(m.Source))
			if m.Source == "" {
				m.Source = "body"
			}
			pat := strings.TrimSpace(m.Pattern)
			if pat == "" {
				// No pattern means "present, therefore matched" (cookie or header name).
				m.hasLit = false
				ok = true
				continue
			}
			// Syntax check only, to reject bad patterns at load time; the compiled
			// result is dropped and re-obtained through regexCache on first use.
			if _, err := regexp.Compile(pat); err != nil {
				continue
			}
			m.hasPattern = true
			m.literal, m.foldCase, m.hasLit = literalHint(pat)
			ok = true
		}
		if !ok {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// newDB de-duplicates rules and builds the prefilter index.
//
// firstWins keeps the earlier rule on an id collision (Merge); otherwise the
// later rule replaces the earlier one, which is the single-file Parse contract.
func newDB(rules []*Rule, firstWins bool) *DB {
	db := &DB{
		Rules:  make([]*Rule, 0, len(rules)),
		byID:   make(map[string]*Rule, len(rules)),
		source: make(map[string]int),
	}
	for _, r := range rules {
		key := strings.ToLower(r.ID)
		if old, dup := db.byID[key]; dup {
			if firstWins {
				mergeMatches(old, r)
				continue
			}
			db.Rules = removeRule(db.Rules, old)
		}
		db.byID[key] = r
		db.Rules = append(db.Rules, r)
		db.source[r.Match[0].Source]++
	}
	db.pf = buildPrefilter(db.Rules)
	return db
}

// mergeMatches unions extra's match entries into dst, keyed by
// source/header/key/pattern.
func mergeMatches(dst, extra *Rule) {
	if dst == nil || extra == nil {
		return
	}
	seen := make(map[string]struct{}, len(dst.Match))
	key := func(m *MatchRule) string {
		return m.Source + "\x00" + m.Header + "\x00" + m.Key + "\x00" + m.Pattern
	}
	for i := range dst.Match {
		seen[key(&dst.Match[i])] = struct{}{}
	}
	for i := range extra.Match {
		m := extra.Match[i]
		if _, dup := seen[key(&m)]; dup {
			continue
		}
		dst.Match = append(dst.Match, m)
	}
}

func removeRule(rules []*Rule, target *Rule) []*Rule {
	out := rules[:0]
	for _, r := range rules {
		if r != target {
			out = append(out, r)
		}
	}
	return out
}

// literalHint extracts a substring that must occur for the pattern to match,
// for the prefilter. It gives up rather than risk dropping a candidate, so
// patterns starting with a character class get no literal and stay unfiltered.
func literalHint(pattern string) (lit string, fold bool, ok bool) {
	p := pattern
	if strings.HasPrefix(p, "(?i)") {
		fold = true
		p = p[4:]
	} else if strings.HasPrefix(p, "(?i:") {
		fold = true
	}
	// Strip the group wrapper some rules put around the whole pattern.
	p = strings.TrimPrefix(p, "^(?:")
	p = strings.TrimPrefix(p, "(?:")
	p = strings.TrimPrefix(p, "^")
	var b strings.Builder
	escaped := false
	for _, r := range p {
		if escaped {
			// Zero-width assertions: skip and keep reading the literal behind them.
			if strings.ContainsRune("bBAzZ", r) {
				escaped = false
				continue
			}
			// Character classes: the literal collected so far is still mandatory,
			// but nothing after it is.
			if strings.ContainsRune("dDsSwWnrtfv0123456789", r) {
				break
			}
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if strings.ContainsRune(`.|?*+()[]{}^$`, r) {
			break
		}
		b.WriteRune(r)
	}
	lit = b.String()
	if len(lit) < 3 {
		return "", fold, false
	}
	return lit, fold, true
}

// Match runs the whole rule set against one response. Results are ordered by
// descending confidence, then by rule id, and are stable.
func (db *DB) Match(m Material) []Technology {
	if db == nil || len(db.Rules) == 0 {
		return nil
	}
	if len(m.Body) > fpMaxBody {
		m.Body = m.Body[:fpMaxBody]
	}
	if len(m.Body) > 0 {
		m.bodyStr = string(m.Body)
	}
	// Prefilter: only candidates run regexes (prefilter.go). A nil pf means no
	// prefiltering; tests build such a DB to prove both paths agree.
	var cand []bool
	if db.pf != nil {
		cand = db.pf.candidates(db.blob(m), len(db.Rules))
		defer putCandidateBuf(cand)
	}

	var out []Technology
	seen := map[string]int{}
	for i, r := range db.Rules {
		if cand != nil && !cand[i] {
			continue
		}
		tech, ok := matchRule(r, m)
		if !ok {
			continue
		}
		key := strings.ToLower(tech.Name) + "\x00" + tech.Version
		if idx, dup := seen[key]; dup {
			if tech.Confidence > out[idx].Confidence {
				out[idx] = tech
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, tech)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func matchRule(r *Rule, m Material) (Technology, bool) {
	for i := range r.Match {
		mr := &r.Match[i]
		text, ok := sourceText(mr, m)
		if !ok {
			continue
		}
		if !mr.hasPattern {
			return Technology{
				Name: r.Name, Category: r.Category, CPE: r.CPE,
				Confidence: confidenceOf(r, mr), RuleID: r.ID,
				Evidence: fmt.Sprintf("%s %s: present", mr.Source, mr.Key),
			}, true
		}
		if mr.hasLit {
			hay := text
			needle := mr.literal
			if mr.foldCase {
				hay = strings.ToLower(hay)
				needle = strings.ToLower(needle)
			}
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		re := ruleRegexCache.get(mr.Pattern)
		if re == nil { // parseEntries rejects invalid patterns; belt and braces
			continue
		}
		sub := re.FindStringSubmatch(text)
		if sub == nil {
			continue
		}
		tech := Technology{
			Name: r.Name, Category: r.Category, CPE: firstNonEmpty(mr.CPE, r.CPE),
			Confidence: confidenceOf(r, mr), RuleID: r.ID,
			Evidence: evidenceOf(mr, sub),
		}
		if mr.Version != "" {
			tech.Version = expandVersion(mr.Version, re.SubexpNames(), sub)
		} else if idx := namedGroupIndex(re.SubexpNames(), "version"); idx > 0 && idx < len(sub) {
			tech.Version = sub[idx]
		}
		return tech, true
	}
	return Technology{}, false
}

func confidenceOf(r *Rule, m *MatchRule) Confidence {
	switch strings.ToLower(strings.TrimSpace(m.Confidence)) {
	case "certain":
		return ConfidenceCertain
	case "probable":
		return ConfidenceProbable
	}
	if r.Soft {
		return ConfidenceProbable
	}
	return ConfidenceCertain
}

func evidenceOf(m *MatchRule, sub []string) string {
	sample := ""
	if len(sub) > 0 {
		sample = sub[0]
	}
	sample = strings.Join(strings.Fields(sample), " ")
	if len(sample) > 120 {
		sample = sample[:120] + "…"
	}
	if m.Key != "" {
		return fmt.Sprintf("%s %s: %s", m.Source, m.Key, sample)
	}
	return fmt.Sprintf("%s: %s", m.Source, sample)
}

// expandVersion renders a version template from the regex submatches.
//
// Both syntaxes appear in the merged library because the two sources differ:
// curated rules use ${version} / ${name} (named groups), the wappalyzer
// catalogue uses $1 / $2 (positional groups).
//
// Anything left unexpanded means the groups do not line up, so the version is
// dropped instead of emitted: a literal "Python/$1" reads like a real version.
func expandVersion(tpl string, names []string, sub []string) string {
	out := tpl
	for i, name := range names {
		if i == 0 || name == "" || i >= len(sub) || sub[i] == "" {
			continue
		}
		out = strings.ReplaceAll(out, "${"+name+"}", sub[i])
	}
	out = strings.ReplaceAll(out, "${version}", firstVersion(sub))
	for i := 1; i <= 9 && i < len(sub); i++ {
		if sub[i] == "" {
			continue
		}
		out = strings.ReplaceAll(out, "$"+strconv.Itoa(i), sub[i])
	}
	if strings.Contains(out, "$") {
		return ""
	}
	return strings.TrimSpace(out)
}

func namedGroupIndex(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

func firstVersion(sub []string) string {
	for i := 1; i < len(sub); i++ {
		if sub[i] != "" {
			return sub[i]
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// sourceText resolves the text a match condition looks at. Keys of map
// sources are matched case-insensitively; header additionally falls back to a
// line scan of HeaderBlock.
func sourceText(m *MatchRule, mat Material) (string, bool) {
	switch m.Source {
	case "header", "headers":
		if m.Header != "" {
			v, ok := mat.Header[strings.ToLower(m.Header)]
			if !ok {
				for k, val := range mat.Header {
					if strings.EqualFold(k, m.Header) {
						return val, true
					}
				}
				return "", false
			}
			return v, true
		}
		if mat.HeaderBlock == "" {
			return "", false
		}
		return mat.HeaderBlock, true
	case "body", "html", "text":
		if mat.bodyStr != "" {
			return mat.bodyStr, true
		}
		if len(mat.Body) == 0 {
			return "", false
		}
		return string(mat.Body), true
	case "title":
		if mat.Title == "" {
			return "", false
		}
		return mat.Title, true
	case "favicon":
		if !mat.HasFavicon {
			return "", false
		}
		return strconv.FormatInt(mat.FaviconHash, 10), true
	case "cookies", "cookie":
		if m.Key == "" {
			return "", false
		}
		v, ok := mat.Cookies[m.Key]
		if !ok {
			for k, val := range mat.Cookies {
				if strings.EqualFold(k, m.Key) {
					return val, true
				}
			}
			return "", false
		}
		return v, true
	case "meta":
		if m.Key == "" {
			return "", false
		}
		v, ok := mat.Meta[m.Key]
		if !ok {
			for k, val := range mat.Meta {
				if strings.EqualFold(k, m.Key) {
					return val, true
				}
			}
			return "", false
		}
		return v, true
	case "url":
		if mat.URL == "" {
			return "", false
		}
		return mat.URL, true
	case "scriptsrc":
		if mat.ScriptSrc == "" {
			return "", false
		}
		return mat.ScriptSrc, true
	case "scripts":
		if mat.Scripts == "" {
			return "", false
		}
		return mat.Scripts, true
	case "css":
		if mat.CSS == "" {
			return "", false
		}
		return mat.CSS, true
	default:
		return "", false
	}
}

// ---- process-wide file cache: one path is parsed once ----

var cache sync.Map // path -> *DB

// LoadCached parses a rule set at most once per path.
func LoadCached(path string) (*DB, error) {
	if v, ok := cache.Load(path); ok {
		return v.(*DB), nil
	}
	db, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	cache.Store(path, db)
	return db, nil
}

// Names renders technologies as "Name/version" strings for result fields.
func Names(techs []Technology) []string {
	out := make([]string, 0, len(techs))
	for _, t := range techs {
		if t.Version != "" {
			out = append(out, t.Name+"/"+t.Version)
			continue
		}
		out = append(out, t.Name)
	}
	return out
}
