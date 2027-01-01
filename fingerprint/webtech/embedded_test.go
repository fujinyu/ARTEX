// Test suite ported from Lscan's pkg/webtech/embedded_test.go (MIT License,
// Copyright (c) 2026 Lscan contributors).

package webtech

import (
	"strings"
	"testing"
)

// TestBuiltinLoads is the guard against silently lost data: without the count
// floor a truncated or deleted rule file still builds, and the capability is just
// gone.
func TestBuiltinLoads(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatalf("built-in library failed to load: %v", err)
	}
	n, sources := db.Stats()
	if n < 15000 {
		t.Fatalf("built-in rule count too low: %d", n)
	}
	if len(sources) < 5 {
		t.Fatalf("unexpected material sources: %v", sources)
	}
	// Both sources must contribute: header mostly from afrog, scriptsrc from
	// wappalyzer.
	if sources["scriptsrc"] == 0 || sources["header"] == 0 {
		t.Fatalf("incomplete rule sources: %v", sources)
	}
	t.Logf("built-in rules: %d, sources: %v", n, sources)
}

// TestBuiltinMatchesRealWorld checks the library recognises real responses, not
// just that the rule count is large.
func TestBuiltinMatchesRealWorld(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		m    Material
		want []string
	}{
		{
			name: "nginx+php",
			m: Material{
				Header:      map[string]string{"server": "nginx/1.24.0", "x-powered-by": "PHP/8.1.2"},
				HeaderBlock: "Server: nginx/1.24.0\r\nX-Powered-By: PHP/8.1.2\r\n",
				Body:        []byte("<html><title>index</title></html>"),
				Title:       "index",
			},
			want: []string{"Nginx", "PHP"},
		},
		{
			name: "wordpress+jquery",
			m: Material{
				Header:      map[string]string{"server": "Apache"},
				HeaderBlock: "Server: Apache\r\n",
				Body:        []byte(`<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>`),
				Title:       "Blog",
				Meta:        map[string]string{"generator": "WordPress 6.4"},
			},
			want: []string{"WordPress"},
		},
		{
			name: "favicon mmh3 (signed decimal, Shodan convention)",
			m: Material{
				FaviconHash: 1691956220, // XXL-JOB
				HasFavicon:  true,
			},
			want: []string{"XXL-JOB"},
		},
		{
			name: "vue version from body",
			m: Material{
				Body: []byte(`<html><script src="/js/vue.global.prod.3.4.21.js"></script><div id="app"></div></html>`),
			},
			want: []string{"Vue.js"},
		},
		{
			name: "vue from script src (entry merged from wappalyzer)",
			m: Material{
				ScriptSrc: "http://10.0.0.5:8080/js/vue.js",
				Body:      []byte("<html><div id=app></div></html>"),
			},
			want: []string{"Vue.js"},
		},
		{
			name: "thinkphp cookie presence check",
			m: Material{
				Cookies: map[string]string{"thinkphp_show_page_trace": "1"},
				Body:    []byte("<html></html>"),
			},
			want: []string{"ThinkPHP"},
		},
	}
	for _, c := range cases {
		got := map[string]bool{}
		for _, tech := range db.Match(c.m) {
			got[tech.Name] = true
		}
		for _, want := range c.want {
			if !got[want] {
				t.Errorf("%s: missing %q, got %v", c.name, want, keys(got))
			}
		}
	}
}

// TestPrefilterDoesNotChangeResult: the prefilter may only speed matching up.
// Both paths must return the identical set on the same material.
func TestPrefilterDoesNotChangeResult(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	plain := &DB{Rules: db.Rules, byID: db.byID, source: db.source} // pf == nil

	materials := []Material{
		{
			Header:      map[string]string{"server": "nginx"},
			HeaderBlock: "Server: nginx\r\nX-Powered-By: ASP.NET\r\n",
			Body:        []byte(`<html><script src="/js/react.production.min.js"></script><div id="root"></div></html>`),
			Title:       "Dashboard",
		},
		{
			Header:      map[string]string{"set-cookie": "PHPSESSID=abc; THINKPHP=1"},
			HeaderBlock: "Set-Cookie: PHPSESSID=abc\r\n",
			Cookies:     map[string]string{"PHPSESSID": "abc", "THINKPHP": "1"},
			Body:        []byte("<html><body>Welcome</body></html>"),
			Title:       "Welcome",
		},
		{Body: []byte("<html>hello</html>"), Title: "hello"},
	}
	for i, m := range materials {
		fast := techKeys(db.Match(m))
		slow := techKeys(plain.Match(m))
		if fast != slow {
			t.Fatalf("material %d: prefilter changed the result\nwith:    %s\nwithout: %s", i, fast, slow)
		}
	}
}

// TestMergeFirstWins: a later rule set must not override an earlier rule.
func TestMergeFirstWins(t *testing.T) {
	first := []byte(`
- id: dup
  name: Curated
  match:
    - source: header
      header: server
      pattern: 'curated'
`)
	second := []byte(`[{"id":"dup","name":"Wappalyzer","match":[{"source":"header","header":"server","pattern":"wap"}]}]`)
	db, err := Merge(first, second)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 1 || db.Rules[0].Name != "Curated" {
		t.Fatalf("merge must keep the first rule: %+v", db.Rules)
	}
	// The colliding rule's match entries must be unioned in, so both markers work.
	if n := len(db.Rules[0].Match); n != 2 {
		t.Fatalf("matches should be merged (2), got %d", n)
	}
	got := db.Match(Material{Header: map[string]string{"server": "wap-test"}, HeaderBlock: "Server: wap-test\r\n"})
	if len(got) != 1 {
		t.Fatalf("merged match entry did not fire: %+v", got)
	}

	// Single-file Parse still means "last one wins" (historic contract).
	both := append(append([]byte{}, first...), []byte(`
- id: dup
  name: Second
  match:
    - source: header
      header: server
      pattern: 'second'
`)...)
	db2, err := Parse(both)
	if err != nil {
		t.Fatal(err)
	}
	if len(db2.Rules) != 1 || db2.Rules[0].Name != "Second" {
		t.Fatalf("Parse semantics changed: %+v", db2.Rules)
	}
}

// TestMaterialBlobIncludesAssets: blob must carry every material, otherwise the
// prefilter silently drops asset-based rules.
func TestMaterialBlobIncludesAssets(t *testing.T) {
	db, _ := Builtin()
	m := Material{
		ScriptSrc: "http://localhost/app/vendor.js",
		Scripts:   "var X_VUE_APP = 1",
		CSS:       ".el-button{color:red}",
		Cookies:   map[string]string{"SESSION": "s1"},
		Meta:      map[string]string{"generator": "Hugo"},
		Title:     "t",
	}
	blob := string(db.blob(m))
	for _, want := range []string{"vendor.js", "x_vue_app", "el-button", "session", "hugo"} {
		if !strings.Contains(blob, want) {
			t.Fatalf("blob missing %q:\n%s", want, blob)
		}
	}
}

func techKeys(techs []Technology) string {
	return strings.Join(Names(techs), ",")
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
