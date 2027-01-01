package poc

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/poc/expr"
)

// placeholderRe matches the {{...}} form. It is deliberately non-greedy so a line
// carrying two placeholders renders both, and it never treats an unbalanced brace
// as a placeholder.
var placeholderRe = regexp.MustCompile(`\{\{(.+?)\}\}`)

// randomAlphabet is the character set the corpus expects for generated tokens:
// lowercase and digits, so a value interpolated into a filename, a boundary or a
// URL query cannot need escaping.
const randomAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// RandomString returns n characters from randomAlphabet. It uses crypto/rand
// rather than a seeded generator because these values become upload filenames and
// multipart boundaries that a concurrent scan against the same target must not
// collide with, and a guessable boundary lets an attacker pre-seed a match.
func RandomString(n int) string {
	b := make([]byte, n)
	limit := big.NewInt(int64(len(randomAlphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, limit)
		if err != nil {
			// crypto/rand has no failure mode on the platforms this runs on; if it
			// ever did, a fixed token is safer than no token at all, because the
			// caller only uses the value to identify its own traffic.
			b[i] = 'x'
			continue
		}
		b[i] = randomAlphabet[v.Int64()]
	}
	return string(b)
}

// state is the variable table for one execution of one template. It is created per
// target so that values generated for one target, such as an upload filename, never
// leak into another target's request.
type state struct {
	vars map[string]any
	// request and response hold the namespaces of the most recent exchange. They are
	// kept beside the table because extractors read parts through them rather than
	// through the {{...}} path.
	request  map[string]any
	response map[string]any
	// hasResponse distinguishes "a send produced nothing" from "a send produced an
	// empty answer". Extractors must fail in the first case and may match in the
	// second, and a rule that reads response.status has to see 0 rather than an
	// absent variable.
	hasResponse bool
	// errs collects why this execution could not be decided, bounded by maxErrors.
	errs []string
	// extracted holds the reported extractor values, bounded by maxExtractedValues.
	extracted []Extracted
	// lastSend is the rendered request of the current exchange, kept so that a
	// template reading the request namespace sees what actually went out.
	lastSend *SendRequest
	// class is the structural classification the gate made for this template. A write
	// class suppresses redirect following, because a 30x answer would repeat a request
	// that already landed state on the target.
	class Class
	// trustedHits and neutralRules carry the 404 evidence grading across a template's
	// rule chain: how many matches are worth reporting, and which ones were only a
	// request-completion gate. See notfound.go.
	trustedHits  int
	neutralRules []string
	// suppressed records matches that were graded away, bounded by maxSuppressed.
	suppressed []string
	// oobConsulted records that the template asked whether a callback arrived. It is a
	// question the executor cannot answer at this moment, not a false, and it is what
	// turns a no-hit into an inconclusive with the pending reason. See applyOOB.
	oobConsulted bool
}

// applyOOB gives a template the callback namespace, before set and payloads run,
// because a corpus template puts the token in either place. base is the callback URL
// an allocation handed out and already carries its token; the recorder binds a
// callback to the exchange that carried it by finding that URL's token in the request,
// so nothing here has to know the token separately.
//
// Only the HTTP channel is named. A DNS callback needs a hostname this build has no
// suffix for, and gate() refuses a template that references one before it is rendered,
// so a payload never receives an unrendered placeholder. ProtocolHTTP is seeded
// because the corpus writes the check as oobCheck(oob.ProtocolHTTP, 3): an argument
// that does not resolve would fail the expression before the function is ever called,
// and the run would report a negative for a check that was never made.
//
// oobCheck consults rather than answers. The callback may still be in flight while the
// expression is evaluated, and the executor cannot wait for it: the wait belongs to the
// agent, across tool calls, not to a template's timeout. So the check records that it
// was asked and returns false. That false is not "the callback did not arrive" —
// nothing at this point can know whether it did.
func (s *state) applyOOB(base string) {
	if base == "" {
		return
	}
	s.vars["oob"] = map[string]any{"HTTP": base, "ProtocolHTTP": "http"}
	s.vars["oobCheck"] = func(args ...any) (any, error) {
		s.oobConsulted = true
		return false, nil
	}
}

// newState builds the namespace every template may assume before its first set
// clause runs. The names follow the xray v2 vocabulary the corpus is written
// against, so a template that references {{host}} works without editing.
func newState(t Target) *state {
	base := t.BaseURL()
	s := &state{vars: map[string]any{
		"target":     base,
		"fulltarget": base,
		"host":       t.Host,
		"hostname":   t.Host,
		"Host":       t.HostPort(),
		"Port":       int64(t.Port),
		"scheme":     t.Scheme,
		"randstr":    RandomString(8),
		"randbody":   RandomString(10),
		"rboundary":  "----artex" + RandomString(10),
		"rfilename":  RandomString(6),
		// rboundary2 exists in the corpus as a second boundary for requests that
		// carry two multipart parts.
		"rboundary2":    "----artex" + RandomString(10),
		"response_text": "",
	}}
	// request.url must be readable before the first request goes out: templates
	// derive hosturl, origin and referer values from it inside set.
	s.record(&SendRequest{URL: base, Method: "GET"}, nil)
	return s
}

// record publishes one exchange into the namespace. res may be nil, which means the
// request was attempted and did not produce an answer: the request side is still
// published, because templates test for exactly that shape.
func (s *state) record(req *SendRequest, res *SendResult) {
	s.lastSend = req
	s.setExchange(requestVars(req, res), responseVars(res))
	s.hasResponse = res != nil
	s.vars["response_text"] = ""
	if res != nil {
		s.vars["response_text"] = string(res.Body)
	}
}

// setExchange publishes the request and response namespaces of the exchange the
// next expression will be evaluated against.
func (s *state) setExchange(req, resp map[string]any) {
	s.request = req
	s.response = resp
	s.vars["request"] = req
	s.vars["response"] = resp
}

// applyVars evaluates set and payload clauses in document order. Later entries may
// reference earlier ones, which is how the corpus builds a token from a first
// response before naming a file with it.
func (s *state) applyVars(list []SetVar) {
	for _, sv := range list {
		if sv.Key == "" {
			continue
		}
		s.vars[sv.Key] = s.evalValue(sv.Value)
	}
}

// evalValue turns a set or payload value into a variable. A string is first tried
// as an expression, because the corpus writes both "randomLowercase(6)" and plain
// literals in the same field, and only falls back to the rendered text when it does
// not compile or does not evaluate.
func (s *state) evalValue(v any) any {
	switch x := v.(type) {
	case string:
		if x == "" {
			return ""
		}
		rendered := s.render(x)
		if prog, err := expr.Compile(rendered); err == nil {
			if val, err := prog.Eval(s.vars); err == nil {
				return val
			}
		}
		return rendered
	case []any:
		out := make([]any, 0, len(x))
		for _, it := range x {
			out = append(out, s.evalValue(it))
		}
		return out
	default:
		return v
	}
}

// render substitutes {{name}} occurrences. An unknown name is left verbatim rather
// than blanked: a template that references a variable this build does not provide
// should produce a request the reader can recognise as broken, and an expression
// that depends on it fails loudly instead of matching an empty string.
func (s *state) render(text string) string {
	if !strings.Contains(text, "{{") {
		return text
	}
	return placeholderRe.ReplaceAllStringFunc(text, func(m string) string {
		inner := strings.TrimSpace(m[2 : len(m)-2])
		if inner == "" {
			return m
		}
		if v, ok := s.vars[inner]; ok {
			return textOrPlaceholder(v, m)
		}
		prog, err := expr.Compile(inner)
		if err != nil {
			return m
		}
		v, err := prog.Eval(s.vars)
		if err != nil {
			return m
		}
		return textOrPlaceholder(v, m)
	})
}

// textOrPlaceholder renders a variable for interpolation, or returns the placeholder
// untouched when the value has no single-line text form. A list is the case that
// matters: payload variables are lists, and flattening one would put "[a b]" into a
// path or a body, producing a request that looks rendered and is not.
func textOrPlaceholder(v any, placeholder string) string {
	if _, isList := v.([]any); isList {
		return placeholder
	}
	return stringifyVar(v)
}

// stringifyVar renders one variable for text interpolation. A fmt.Stringer wins
// over the generic form, which is what makes urlObject usable inside a path.
func stringifyVar(v any) string {
	if str, ok := v.(fmt.Stringer); ok {
		return str.String()
	}
	return expr.ToString(v)
}

// requestVars builds the request namespace of an exchange. res may be nil, which is
// how a failed send still records what was attempted.
func requestVars(req *SendRequest, res *SendResult) map[string]any {
	headers := map[string]string{}
	if req != nil {
		for _, h := range req.Headers {
			key := strings.TrimSpace(h.Key)
			if prev, ok := headers[key]; ok && prev != "" {
				headers[key] = prev + "; " + h.Value
				continue
			}
			headers[key] = h.Value
		}
		if req.HostOverride != "" {
			headers["Host"] = req.HostOverride
		}
	}
	raw := []byte{}
	if res != nil && len(res.RequestRaw) > 0 {
		raw = append([]byte(nil), res.RequestRaw...)
	}
	m := map[string]any{
		"url":          urlValue(requestURL(req)),
		"method":       requestMethod(req),
		"headers":      headers,
		"content_type": headers["Content-Type"],
		"raw":          raw,
		"raw_header":   []byte(""),
		"body":         []byte{},
	}
	if req != nil && len(req.Body) > 0 {
		m["body"] = append([]byte(nil), req.Body...)
	}
	return m
}

func requestURL(req *SendRequest) string {
	if req == nil {
		return ""
	}
	return req.URL
}

func requestMethod(req *SendRequest) string {
	if req == nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(req.Method))
}

// responseVars builds the response namespace. Field names match the xray v2
// vocabulary: body carries the decoded payload, raw the whole wire response,
// raw_header only the head.
//
// The nil case is not a convenience. A template such as
// "response.status == 200 && !response.body.bcontains(...)" is evaluated after a
// send that failed, and an absent key makes the whole expression error out instead
// of answering false.
func responseVars(res *SendResult) map[string]any {
	if res == nil {
		return emptyResponseVars()
	}
	headers := map[string]string{}
	var contentType string
	for _, h := range res.Headers {
		key := strings.TrimSpace(h.Key)
		if prev, ok := headers[key]; ok && prev != "" {
			headers[key] = prev + "; " + h.Value
		} else {
			headers[key] = h.Value
		}
		if strings.EqualFold(key, "Content-Type") {
			contentType = strings.TrimSpace(h.Value)
		}
	}
	body := res.Body
	if body == nil {
		body = []byte{}
	}
	raw := res.ResponseRaw
	if len(raw) == 0 {
		raw = body
	}
	return map[string]any{
		"status":       int64(res.Status),
		"body":         body,
		"headers":      headers,
		"content_type": contentType,
		"raw":          raw,
		"raw_header":   res.HeadBytes,
		"latency":      int64(res.Latency.Milliseconds()),
		"url":          urlValue(res.FinalURL),
		"proto":        res.Proto,
	}
}

func emptyResponseVars() map[string]any {
	return map[string]any{
		"status":       int64(0),
		"body":         []byte{},
		"headers":      map[string]string{},
		"content_type": "",
		"raw":          []byte{},
		"raw_header":   []byte{},
		"latency":      int64(0),
		"url":          urlValue(""),
		"proto":        "",
	}
}

// urlObject backs request.url and anything derived from it. It is both a map, so
// templates can read url.host and url.domain through expr.MapLike, and a
// fmt.Stringer, so {{hosturl}} inside a header value interpolates as a URL instead
// of a flattened Go map.
type urlObject map[string]any

// MapValue implements expr.MapLike with case-insensitive fallback, matching how the
// corpus writes url.Host as often as url.host.
func (u urlObject) MapValue(key string) (any, bool) {
	if v, ok := u[key]; ok {
		return v, true
	}
	for k, v := range u {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// String renders the standard scheme://host/path?query#form.
func (u urlObject) String() string {
	scheme, _ := u["scheme"].(string)
	host, _ := u["host"].(string)
	path, _ := u["path"].(string)
	query, _ := u["query"].(string)
	fragment, _ := u["fragment"].(string)
	var b strings.Builder
	if scheme != "" {
		b.WriteString(scheme)
		b.WriteString("://")
	}
	b.WriteString(host)
	if path != "" {
		b.WriteString(path)
	}
	if query != "" {
		b.WriteString("?")
		b.WriteString(query)
	}
	if fragment != "" {
		b.WriteString("#")
		b.WriteString(fragment)
	}
	return b.String()
}

// urlValue parses a URL into the namespace form. An unparsable or empty value still
// yields a fully keyed object so field access reports an empty string rather than a
// missing-variable error.
func urlValue(raw string) urlObject {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme == "" && u.Host == "") {
		return urlObject{
			"scheme": "", "domain": "", "host": "", "port": "",
			"path": "", "query": "", "fragment": "",
		}
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return urlObject{
		"scheme":   u.Scheme,
		"domain":   u.Hostname(),
		"host":     u.Host,
		"port":     port,
		"path":     u.Path,
		"query":    u.RawQuery,
		"fragment": u.Fragment,
	}
}

// buildURL joins a template path onto the target base, keeping the corpus's path
// dialect: a leading ^ replaces the base path outright, a bare path is appended
// below it, and spaces and fragments are escaped because templates write them
// literally.
func buildURL(base *url.URL, path string) string {
	path = strings.TrimSpace(path)
	if base == nil {
		return path
	}
	escape := func(s string) string {
		return strings.NewReplacer(" ", "%20", "#", "%23").Replace(s)
	}
	if path == "" || path == "/" {
		u := *base
		if u.Path == "" {
			u.Path = "/"
		}
		return u.String()
	}
	if strings.HasPrefix(path, "^") {
		raw := escape(strings.TrimPrefix(path, "^"))
		if !strings.HasPrefix(raw, "/") {
			raw = "/" + raw
		}
		return base.Scheme + "://" + base.Host + raw
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = escape(path)
	u := *base
	u.RawQuery = ""
	u.Fragment = ""
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/") + path
}
