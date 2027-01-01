package enrich

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/fingerprint/mmh3"
	"github.com/Autumn-27/artex/fingerprint/webtech"
)

func TestFaviconURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://app.example.test/", "https://app.example.test/favicon.ico"},
		{"https://app.example.test:8443/deep/path?a=1#frag", "https://app.example.test:8443/favicon.ico"},
		{"http://127.0.0.1", "http://127.0.0.1/favicon.ico"},
		{"ftp://app.example.test/", ""},
		{"https:///favicon", ""},
		{"://broken", ""},
		{"https://app.example.test/%zz/x", ""},
	}
	for _, c := range cases {
		if got := faviconURL(c.in); got != c.want {
			t.Errorf("faviconURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestExtractMeta(t *testing.T) {
	body := []byte(`<html><head>
		<meta name="generator" content="WordPress 6.4">
		<meta HTTP-EQUIV="X-UA-Compatible" content="IE=Edge">
		<meta name="description" content="first">
		<meta name="description" content="second must lose">
		<meta name="empty">
		<meta content="no key">
	</head></html>`)
	got := extractMeta(body)
	if got["generator"] != "WordPress 6.4" {
		t.Errorf("generator = %q", got["generator"])
	}
	if got["x-ua-compatible"] != "IE=Edge" {
		t.Errorf("http-equiv key = %q, want it lowercased into the same map", got["x-ua-compatible"])
	}
	if got["description"] != "first" {
		t.Errorf("description = %q, want the first occurrence kept", got["description"])
	}
	if _, ok := got["empty"]; ok {
		t.Error("a meta tag without content must not produce an entry")
	}
	if _, ok := got["no key"]; ok {
		t.Error("a meta tag without a name must not produce an entry")
	}
	if extractMeta([]byte("<html></html>")) != nil {
		t.Error("no meta tags must yield a nil map, not an empty one")
	}
}

func TestCookieMap(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "SESSIONID=abc123; Path=/; HttpOnly")
	h.Add("Set-Cookie", "tracking=xyz")
	h.Add("Set-Cookie", "novalue")
	h.Add("Set-Cookie", " long = spaced ; Path=/")
	h.Add("Set-Cookie", "dup=one; Path=/")
	h.Add("Set-Cookie", "dup=two; Path=/")
	got := cookieMap(h)
	if got["SESSIONID"] != "abc123" {
		t.Errorf("SESSIONID = %q, want the attributes trimmed off", got["SESSIONID"])
	}
	if got["long"] != "spaced" {
		t.Errorf("long = %q", got["long"])
	}
	if got["dup"] != "one" {
		t.Errorf("dup = %q, want the first value kept", got["dup"])
	}
	if _, ok := got["novalue"]; ok {
		t.Error("a cookie without '=' must be skipped")
	}
	if cookieMap(http.Header{}) != nil {
		t.Error("no Set-Cookie must yield a nil map")
	}
}

func TestLowerHeaders(t *testing.T) {
	h := http.Header{"Server": []string{"nginx/1.18.0"}, "X-Powered-By": []string{"PHP/7.4"}}
	got := lowerHeaders(h)
	if got["server"] != "nginx/1.18.0" {
		t.Errorf("the matcher looks headers up lowercased; got %v", got)
	}
	if lowerHeaders(http.Header{}) != nil {
		t.Error("empty headers must yield a nil map")
	}
}

// The matcher copies whatever it is handed, so an uncapped header block is an
// unbounded allocation per probe.
func TestHeaderBlockIsCapped(t *testing.T) {
	h := http.Header{}
	for i := 0; i < 200; i++ {
		h.Add("X-Junk-"+strings.Repeat("y", 30), strings.Repeat("z", 200))
	}
	resp := &http.Response{Proto: "1.1", Status: "200 OK", Header: h}
	got := headerBlock(resp)
	// 64 slack for the status line, which the cap does not cover.
	if len(got) > headerBlockCap+64 {
		t.Fatalf("header block is %d bytes, cap is %d", len(got), headerBlockCap)
	}
	if !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") {
		t.Error("header block must open with the status line")
	}
}

// Repeated probes of one target should not shuffle the stored evidence.
func TestHeaderBlockIsStable(t *testing.T) {
	resp := func() *http.Response {
		return &http.Response{Proto: "1.1", Status: "200 OK", Header: http.Header{
			"B": []string{"2"}, "A": []string{"1"}, "C": []string{"3"},
		}}
	}
	first := headerBlock(resp())
	for i := 0; i < 20; i++ {
		if headerBlock(resp()) != first {
			t.Fatal("header block ordering varies between runs over the same headers")
		}
	}
	if !strings.Contains(first, "A: 1\r\nB: 2\r\nC: 3\r\n") {
		t.Errorf("header block is not key-sorted: %q", first)
	}
}

func TestMatchTechnologiesFromResponseShape(t *testing.T) {
	m := webtech.Material{
		Header: map[string]string{"server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3"},
		Body:   []byte(`<html><head><meta name="generator" content="WordPress 6.4"><title>Blog</title></head><body>wp-content/themes/x/style.css</body></html>`),
		Title:  "Blog",
		URL:    "https://blog.example.test/",
	}
	got := matchTechnologies(m)
	if len(got) == 0 {
		t.Fatal("nothing matched a response carrying Server, X-Powered-By and a generator meta")
	}
	joined := strings.ToLower(strings.Join(got, ","))
	for _, want := range []string{"nginx", "php", "wordpress"} {
		if !strings.Contains(joined, want) {
			t.Errorf("%s missing from %v", want, got)
		}
	}
	for _, n := range got {
		if !reTechName.MatchString(n) {
			t.Errorf("matched name %q escaped the allowlist", n)
		}
	}
}

// The version half of a match is captured from the target's own text, so a
// target can steer it. Nothing but a plain token may reach the asset graph.
func TestGateTechNames(t *testing.T) {
	long := strings.Repeat("a", 129)
	got := gateTechNames([]string{
		"Nginx/1.18.0",
		"Apache HTTP Server",
		"Bad\nNewline",
		"Quote\"Here",
		"Semi;Colon",
		"<script>",
		long,
		"",
		"Nginx/1.16.0",
	})
	want := []string{"Nginx/1.18.0", "Apache HTTP Server"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("gateTechNames = %q, want %q", got, want)
	}

	capped := make([]string, 0, maxTechNames+5)
	for i := 0; i < maxTechNames+5; i++ {
		capped = append(capped, "tech"+strconv.Itoa(i))
	}
	if got := gateTechNames(capped); len(got) != maxTechNames {
		t.Fatalf("got %d names, want the cap at %d", len(got), maxTechNames)
	}
}

func TestProbeFaviconHashesServedIcon(t *testing.T) {
	icon := bytes.Repeat([]byte{0x00, 0x00, 0x01, 0x00, 0x01}, 200)
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/vnd.microsoft.icon")
			_, _ = w.Write(icon)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	hash, dec, ok := probeFavicon(context.Background(), srv.Client(), nil, srv.URL+"/blog/post?a=1")
	if !ok {
		t.Fatalf("no favicon recorded; paths served: %v", paths)
	}
	if want := mmh3.FaviconHash(icon); hash != want {
		t.Errorf("hash = %d, want %d", hash, want)
	}
	if dec != strconv.FormatInt(mmh3.FaviconHash(icon), 10) {
		t.Errorf("decimal form = %q", dec)
	}
	if paths[len(paths)-1] != "/favicon.ico" {
		t.Errorf("requested %v, want the icon from the site root", paths)
	}
}

// A 404, a redirect, an error and an over-cap body must all record nothing.
// Storing a hash of a truncated icon is worse than storing none: it looks like
// a match and never produces one.
func TestProbeFaviconRecordsNothing(t *testing.T) {
	oversize := bytes.Repeat([]byte{0x42}, maxFaviconBytes+1)
	cases := []struct {
		name  string
		serve http.HandlerFunc
	}{
		{"404", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", http.StatusNotFound) }},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusMovedPermanently)
		}},
		{"500", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }},
		{"over cap", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(oversize) }},
		{"empty body", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/favicon.ico" {
				http.Error(w, "unreachable", http.StatusBadRequest)
				return
			}
			c.serve(w, r)
		}))
		if _, _, ok := probeFavicon(context.Background(), srv.Client(), nil, srv.URL+"/blog/post?a=1"); ok {
			t.Errorf("%s: a %s icon must record nothing", c.name, c.name)
		}
		srv.Close()
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("icon-bytes"))
	}))
	defer okSrv.Close()
	if _, _, ok := probeFavicon(context.Background(), okSrv.Client(), nil, okSrv.URL+"/blog/"); !ok {
		t.Fatal("a plain 200 icon must be recorded")
	}
}

// The icon URL is a different URL from the page the probe was approved for, so
// it needs its own gate check; a denial must not silently send it anyway.
func TestProbeFaviconRespectsEgressGate(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("icon"))
	}))
	defer srv.Close()

	denial := errors.New("outside the approved scope")
	gate := func(_ context.Context, u string) error {
		if !strings.HasSuffix(u, "/favicon.ico") {
			t.Errorf("gate saw %q, want the icon URL", u)
		}
		return denial
	}
	if _, _, ok := probeFavicon(context.Background(), srv.Client(), gate, srv.URL+"/"); ok {
		t.Fatal("a denied icon URL still reported a hash")
	}
	if hits != 0 {
		t.Fatalf("gate denial happened after %d requests reached the target", hits)
	}

	// A gate that allows the icon must let it through.
	if _, _, ok := probeFavicon(context.Background(), srv.Client(), func(context.Context, string) error { return nil }, srv.URL+"/"); !ok {
		t.Fatal("an allowed icon produced no hash")
	}
	if hits != 1 {
		t.Fatalf("hits = %d, want exactly one request past the gate", hits)
	}
}

// A non-web URL must not be fetched at all.
func TestProbeFaviconSkipsNonWeb(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	if _, _, ok := probeFavicon(context.Background(), srv.Client(), nil, "ftp://app.example.test/"); ok || called {
		t.Error("an ftp page triggered an icon fetch")
	}
	if _, _, ok := probeFavicon(context.Background(), nil, nil, "https://app.example.test/"); ok {
		t.Error("a nil client produced a hash")
	}
}
