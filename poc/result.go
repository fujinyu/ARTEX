package poc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The hit file is the interface this layer exposes to the rest of the platform: the
// agent feeds it to the existing ingest as nuclei-jsonl, so the field names and their
// meanings have to be the ones that parser already reads. Nothing here renames or
// reinterprets them.
//
// A hit is a lead, not a finding. The ingest says so in the fact it writes, and this
// layer does nothing to argue otherwise: it reports what matched, and the evidence it
// leaves behind is what a reader needs in order to decide.

// maxMatchedLineBytes bounds the one response line quoted into a hit record. The full
// response is already on disk as evidence; the quote exists so a reader skimming the
// hit file can see what the match looked like without opening a file per line.
const maxMatchedLineBytes = 200

// Hit is one nuclei-compatible result record.
type Hit struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	// Host is the scanned target: a URL for the HTTP shapes, host:port for a raw
	// service probe. The ingest turns a URL here into a service asset and a bare
	// host into an address asset, so the shape decides what the graph learns.
	Host string `json:"host"`
	// MatchedAt is where the match was seen, which for a redirect is the final URL
	// rather than the one asked for.
	MatchedAt string `json:"matched-at"`
	// MatcherName is the rule key that decided the result, the field that lets a
	// reader find the rule inside the template.
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`

	// The fields below are additions. encoding/json ignores unknown keys, so the
	// existing parser is unaffected and an agent reading the file directly gets the
	// context the nuclei shape has nowhere to carry.
	ArtexClass     string `json:"artex-class,omitempty"`
	ArtexTransport string `json:"artex-transport,omitempty"`
	ArtexRunID     string `json:"artex-run-id,omitempty"`
	MatchedLine    string `json:"matched-line,omitempty"`
}

// HitOf turns a hit result into its record. Non-hits have no record: a line in the hit
// file asserts that something matched, and the other three verdicts assert nothing of
// the kind. They are reported in the run summary instead.
func HitOf(r Result, runID string) (Hit, bool) {
	if r.Verdict != VerdictHit || r.Poc == nil {
		return Hit{}, false
	}
	var h Hit
	h.TemplateID = r.Poc.ID
	if h.TemplateID == "" {
		h.TemplateID = strings.TrimSuffix(filepath.Base(r.Poc.File), filepath.Ext(r.Poc.File))
	}
	h.Info.Name = r.Poc.Name()
	h.Info.Severity = string(r.Poc.SeverityOf())
	h.MatchedAt = matchLocation(r)
	if httpTransport(r.Transport) {
		h.Host = stripUserinfo(r.Target.BaseURL())
	} else {
		// A service probe has no URL to name. Writing one anyway makes the ingest
		// record an HTTP service on, say, port 6379, because it turns any URL in this
		// field into a service asset.
		h.Host = r.Target.HostPort()
	}
	h.MatcherName = r.Rule
	for _, e := range r.Results {
		h.Extracted = append(h.Extracted, clipRunes(e.Name+"="+e.Value, MaxExtractedValueBytes))
	}
	h.ArtexClass = string(r.Class)
	h.ArtexTransport = r.Transport
	h.ArtexRunID = runID
	if len(r.Evid) > 0 {
		h.MatchedLine = clipRunes(firstLine(string(r.Evid[0].Response)), maxMatchedLineBytes)
	}
	return h, true
}

// httpTransport reports whether an exchange produced an HTTP response, the only shape
// the ingest can turn into a service asset. An unset token reads as HTTP because the
// executor records a token for every exchange it attempts; the raw transports are the
// ones listed here.
func httpTransport(token string) bool {
	switch token {
	case "tcp", "ssl", "udp":
		return false
	default:
		return true
	}
}

// matchLocation is the place the record claims the match happened. An HTTP shape names
// the URL that answered, including wherever a redirect ended up; a raw exchange has no
// URL, so it names host:port.
func matchLocation(r Result) string {
	if !httpTransport(r.Transport) {
		return r.Target.HostPort()
	}
	if raw := stripUserinfo(r.URL); raw != "" {
		return raw
	}
	return stripUserinfo(r.Target.BaseURL())
}

// WriteHits writes one JSONL line per hit and reports how many it wrote. Ordering is
// fixed so two runs over the same corpus and targets produce comparable files: a run
// result set is otherwise ordered by completion, and a diff of completion order says
// nothing about the scan.
func WriteHits(w io.Writer, results []Result, runID string) (int, error) {
	SortResults(results)
	bw := bufio.NewWriter(w)
	n := 0
	for _, r := range results {
		h, ok := HitOf(r, runID)
		if !ok {
			continue
		}
		line, err := json.Marshal(h)
		if err != nil {
			return n, fmt.Errorf("poc: encode hit %s: %w", h.TemplateID, err)
		}
		if _, err := bw.Write(append(line, '\n')); err != nil {
			return n, err
		}
		n++
	}
	if err := bw.Flush(); err != nil {
		return n, err
	}
	return n, nil
}

// SortResults puts results in the order the reports use: target, then template, then
// rule. A stable order is what makes an evidence directory and a hit file readable
// side by side.
func SortResults(results []Result) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if at, bt := a.Target.BaseURL(), b.Target.BaseURL(); at != bt {
			return at < bt
		}
		aID, bID := pocID(a.Poc), pocID(b.Poc)
		if aID != bID {
			return aID < bID
		}
		return a.Rule < b.Rule
	})
}

func pocID(p *Poc) string {
	if p == nil {
		return ""
	}
	if p.ID != "" {
		return p.ID
	}
	return p.File
}

// WriteEvidence stores the exchanges that decided one hit under dir, one subdirectory
// per target so that the same template hitting twenty hosts leaves twenty distinct sets
// of files rather than overwriting itself. It returns the paths relative to dir, which
// is what the run summary prints next to the hit.
//
// The names are derivable from the record alone — dir/<host[:port]>/<n>-<rule>-<template-id>
// — so a reader holding only the hit file can find the bytes it needs, which is the
// point of keeping them: a match the agent cannot bind to traffic is a match it has to
// re-run.
func WriteEvidence(dir string, r Result) ([]string, error) {
	if dir == "" || len(r.Evid) == 0 {
		return nil, nil
	}
	sub := filepath.Join(dir, slug(r.Target.HostPort()))
	if err := os.MkdirAll(sub, 0o700); err != nil {
		return nil, fmt.Errorf("poc: create evidence directory: %w", err)
	}
	id := slug(pocID(r.Poc))
	var names []string
	for i, e := range r.Evid {
		rule := strings.TrimSpace(e.Rule)
		if rule == "" {
			// A template without rule keys still decides a hit, and the file name has
			// to say which exchange this is. r0 is the key the loaders give that case.
			rule = "r0"
		}
		base := fmt.Sprintf("%d-%s-%s", i+1, slug(rule), id)
		for _, part := range []struct {
			ext  string
			data []byte
		}{{".req", e.Request}, {".resp", e.Response}} {
			rel := filepath.Join(slug(r.Target.HostPort()), base+part.ext)
			// 0600: these bytes carry whatever the template put in a request body, which
			// for an authenticated probe means credentials.
			if err := os.WriteFile(filepath.Join(sub, base+part.ext), part.data, 0o600); err != nil {
				return names, fmt.Errorf("poc: write evidence %s: %w", rel, err)
			}
			names = append(names, rel)
		}
	}
	return names, nil
}

// slug reduces an uncontrolled name to something safe as a filename. Template ids and
// host strings arrive from files and from user input, and neither gets to choose where
// bytes land on disk.
func slug(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	out = strings.Trim(out, "._")
	if out == "" {
		return "x"
	}
	return clipRunes(out, 80)
}

// clipRunes truncates to at most n bytes without cutting a multi-byte rune in half,
// which a byte slice would do to a Chinese banner.
func clipRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := 0
	for i, r := range s {
		next := i + len(string(r))
		if next > n {
			break
		}
		cut = next
	}
	return s[:cut] + "..."
}

func firstLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

// stripUserinfo removes a user:pass@ component from a URL or host string. A template
// that authenticates through the URL must not have the credential echoed into the hit
// file, which is the artifact that gets ingested and quoted.
func stripUserinfo(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return removeAuth(raw)
	}
	rest := raw[i+3:]
	slash := strings.IndexAny(rest, "/?#")
	authority, tail := rest, ""
	if slash >= 0 {
		authority, tail = rest[:slash], rest[slash:]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	return raw[:i+3] + authority + tail
}

// removeAuth handles the schemeless form, where an @ is only an authority separator if
// it appears before any path character.
func removeAuth(raw string) string {
	at := strings.IndexByte(raw, '@')
	if at < 0 {
		return raw
	}
	if cut := strings.IndexAny(raw, "/?#"); cut >= 0 && cut < at {
		return raw
	}
	return raw[at+1:]
}
