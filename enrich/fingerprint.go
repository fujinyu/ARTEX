package enrich

// Passive web fingerprinting for the HTTP probe.
//
// attrs.http already declares `technologies` and `favicon_mmh3`, and both the
// UI and the ScopeSentry sync write them, but the async probe never filled
// them: a site discovered by enrichment reached the graph without any stack
// attribution. Everything the matcher needs except the favicon is already in
// hand by the time the probe has a body, so this adds no new probe type; the
// favicon is one extra gated GET because its hash is a cross-source join key.

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/fingerprint/mmh3"
	"github.com/Autumn-27/artex/fingerprint/webtech"
	"github.com/Autumn-27/artex/intercept"
)

const (
	// headerBlockCap bounds the header text handed to the matcher. A target can
	// send arbitrarily large headers, and the matcher copies what it is given.
	headerBlockCap = 8 << 10
	// maxFaviconBytes bounds the favicon read for hashing. A body over the cap is
	// discarded rather than hashed: a hash of a truncated icon matches nothing.
	maxFaviconBytes = 128 << 10
	// faviconTimeout caps the extra request so a slow icon cannot hold a worker
	// for the full httpTimeout the page already consumed.
	faviconTimeout = 3 * time.Second
	// maxTechNames caps the list written to one asset. The merged corpus matches
	// generously; past a handful the extra entries are noise, not signal.
	maxTechNames = 16
	// maxMetaTags bounds how many <meta> tags are inspected.
	maxMetaTags = 128
	// maxCookieVal caps one cookie value.
	maxCookieVal = 256
)

// reTechName gates a matched technology before it is stored. The version half
// of "Name/version" is a capture out of the target's own response, so anything
// that is not a plain token is dropped instead of landing in the asset graph.
var reTechName = regexp.MustCompile(`^[A-Za-z0-9 ._/+-]{1,128}$`)

var (
	reMetaTag   = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reMetaKey   = regexp.MustCompile(`(?is)\b(?:name|http-equiv)\s*=\s*["']?([^"'>\s/]+)`)
	reMetaValue = regexp.MustCompile(`(?is)\bcontent\s*=\s*["']([^"']{1,256})`)
)

// fingerprints is what the probe adds to an HTTP service asset.
type fingerprints struct {
	technologies []string
	faviconMMH3  string
}

var (
	webtechOnce sync.Once
	webtechDB   *webtech.DB
)

// webtechRules loads the pinned rule corpus once per process. Parsing the
// merged set costs a few hundred milliseconds, so it happens on the first
// probe rather than at startup. A failure disables matching for the process
// instead of retrying per request.
func webtechRules() *webtech.DB {
	webtechOnce.Do(func() {
		db, err := webtech.Builtin()
		if err != nil {
			slog.Warn("[enrich] web fingerprinting disabled", "err", err)
			return
		}
		webtechDB = db
	})
	return webtechDB
}

// collectFingerprints matches the response already read and, when a gate
// allows it, fetches the favicon. It never fails the probe: an unavailable
// favicon or rule set leaves the corresponding field empty.
func collectFingerprints(ctx context.Context, client *http.Client, gate func(context.Context, string) error, rawURL string, resp *http.Response, body []byte, title string) fingerprints {
	hash, mmh3Str, has := probeFavicon(ctx, client, gate, rawURL)
	m := webtech.Material{
		Header:      lowerHeaders(resp.Header),
		HeaderBlock: headerBlock(resp),
		Body:        body,
		Title:       title,
		Cookies:     cookieMap(resp.Header),
		Meta:        extractMeta(body),
		URL:         rawURL,
		FaviconHash: hash,
		HasFavicon:  has,
	}
	return fingerprints{technologies: matchTechnologies(m), faviconMMH3: mmh3Str}
}

// matchTechnologies returns at most maxTechNames allowlisted labels, best match
// first. Match already sorts by descending confidence and dedupes on
// name+version, so here only the base name is deduped: "nginx" and "nginx/1.18"
// describe one component.
func matchTechnologies(m webtech.Material) []string {
	rules := webtechRules()
	if rules == nil {
		return nil
	}
	return gateTechNames(webtech.Names(rules.Match(m)))
}

func gateTechNames(names []string) []string {
	out := make([]string, 0, maxTechNames)
	seen := make(map[string]bool, maxTechNames)
	for _, name := range names {
		if !reTechName.MatchString(name) {
			continue
		}
		base := strings.ToLower(name)
		if i := strings.IndexByte(base, '/'); i >= 0 {
			base = base[:i]
		}
		if seen[base] {
			continue
		}
		seen[base] = true
		out = append(out, name)
		if len(out) == maxTechNames {
			break
		}
	}
	return out
}

func lowerHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vs := range h {
		if len(vs) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		if _, dup := out[lk]; !dup {
			out[lk] = strings.Join(vs, ", ")
		}
	}
	return out
}

// headerBlock renders the response headers the way a scanner quotes them, so
// rules written against a raw block still match. Keys are sorted to keep the
// block stable across repeat probes of the same target.
func headerBlock(resp *http.Response) string {
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("HTTP/" + resp.Proto + " " + resp.Status + "\r\n")
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			line := k + ": " + v + "\r\n"
			if b.Len()+len(line) > headerBlockCap {
				return b.String()
			}
			b.WriteString(line)
		}
	}
	return b.String()
}

func cookieMap(h http.Header) map[string]string {
	lines := h.Values("Set-Cookie")
	if len(lines) == 0 {
		return nil
	}
	out := make(map[string]string, len(lines))
	for _, line := range lines {
		name, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 {
			continue
		}
		if i := strings.IndexByte(val, ';'); i >= 0 {
			val = val[:i]
		}
		val = strings.TrimSpace(val)
		if len(val) > maxCookieVal {
			val = val[:maxCookieVal]
		}
		if _, dup := out[name]; !dup {
			out[name] = val
		}
	}
	return out
}

func extractMeta(body []byte) map[string]string {
	var out map[string]string
	for _, tag := range reMetaTag.FindAll(body, maxMetaTags) {
		key := reMetaKey.FindSubmatch(tag)
		val := reMetaValue.FindSubmatch(tag)
		if key == nil || val == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(string(key[1])))
		if name == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		if _, dup := out[name]; !dup {
			out[name] = strings.TrimSpace(string(val[1]))
		}
	}
	return out
}

// faviconURL is the site-root icon of rawURL: same scheme, host and port, path
// replaced. A URL that is not plain HTTP(S) or has no host gets nothing.
func faviconURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	u.Path = "/favicon.ico"
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// probeFavicon fetches the site icon and returns its signed MMH3 hash, the same
// value in decimal form for the asset column, and whether it applies at all.
// The URL is re-checked against the egress gate: it is a different URL from the
// one the page probe was approved for.
func probeFavicon(ctx context.Context, client *http.Client, gate func(context.Context, string) error, rawURL string) (int64, string, bool) {
	fu := faviconURL(rawURL)
	if fu == "" || client == nil {
		return 0, "", false
	}
	fctx, cancel := context.WithTimeout(ctx, faviconTimeout)
	defer cancel()
	if gate != nil {
		if err := gate(fctx, fu); err != nil {
			return 0, "", false
		}
	}
	req, err := http.NewRequestWithContext(fctx, "GET", fu, nil)
	if err != nil {
		return 0, "", false
	}
	intercept.ApplyAssessmentUserAgent(req)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFaviconBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxFaviconBytes {
		return 0, "", false
	}
	h := mmh3.FaviconHash(data)
	return h, strconv.FormatInt(h, 10), true
}
