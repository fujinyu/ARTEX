// Test suite ported from Lscan's pkg/webtech/webtech_test.go (MIT License,
// Copyright (c) 2026 Lscan contributors).

package webtech

import (
	"strings"
	"testing"
)

const demoRules = `
- id: nginx
  name: nginx
  category: web-server
  cpe: cpe:/a:igor_sysoev:nginx
  match:
    - source: header
      header: server
      pattern: '(?i)\bnginx(?:/(?<version>[\d.]+))?'
      version: ${version}

- id: spring-boot
  name: Spring Boot
  category: framework
  softmatch: true
  match:
    - source: header
      header: x-application-context
      pattern: '(?i)application'

- id: vue
  name: Vue.js
  category: javascript-framework
  match:
    - source: body
      pattern: '(?i)<div id="app"'

- id: jquery
  name: jQuery
  category: javascript-library
  softmatch: true
  match:
    - source: body
      pattern: 'jquery(?:-|\.)(?<version>[\d.]+)(?:\.min)?\.js'

- id: grafana-favicon
  name: Grafana
  category: monitoring
  match:
    - source: favicon
      pattern: '^-1471262484$'

- id: session
  name: Some Session
  category: framework
  match:
    - source: cookies
      key: JSESSIONID

- id: generator
  name: WordPress
  category: cms
  match:
    - source: meta
      key: generator
      pattern: '(?i)wordpress'

- id: title-check
  name: Admin Panel
  category: panel
  match:
    - source: title
      pattern: '(?i)Control\s?Panel'
`

func mustDB(t *testing.T) *DB {
	t.Helper()
	db, err := Parse([]byte(demoRules))
	if err != nil {
		t.Fatalf("parse rules: %v", err)
	}
	return db
}

func TestMatchHeaderWithVersion(t *testing.T) {
	db := mustDB(t)
	techs := db.Match(Material{Header: map[string]string{"server": "nginx/1.25.3"}})
	if len(techs) != 1 {
		t.Fatalf("match count = %d", len(techs))
	}
	if techs[0].Name != "nginx" || techs[0].Version != "1.25.3" {
		t.Fatalf("unexpected match: %+v", techs[0])
	}
	if techs[0].Confidence != ConfidenceCertain {
		t.Fatalf("confidence = %d", techs[0].Confidence)
	}
	if !strings.Contains(techs[0].Evidence, "header:") {
		t.Fatalf("missing evidence: %q", techs[0].Evidence)
	}
}

func TestMatchPrefilterAndSoftmatch(t *testing.T) {
	db := mustDB(t)
	techs := db.Match(Material{
		Header: map[string]string{"x-application-context": "application,prod"},
		Body:   []byte(`<html><div id="app"></div><script src="/static/jquery-3.6.0.min.js"></script></html>`),
	})
	names := map[string]Technology{}
	for _, tc := range techs {
		names[tc.Name] = tc
	}
	if _, ok := names["Spring Boot"]; !ok {
		t.Fatalf("Spring Boot not matched: %+v", techs)
	}
	if names["Spring Boot"].Confidence != ConfidenceProbable {
		t.Fatalf("softmatch must be probable: %+v", names["Spring Boot"])
	}
	if names["Vue.js"].Confidence != ConfidenceCertain {
		t.Fatalf("non-soft rule must be certain: %+v", names["Vue.js"])
	}
	if names["jQuery"].Version != "3.6.0" {
		t.Fatalf("jQuery version = %q", names["jQuery"].Version)
	}
}

func TestMatchFaviconCookieMetaTitle(t *testing.T) {
	db := mustDB(t)
	techs := db.Match(Material{
		FaviconHash: -1471262484,
		HasFavicon:  true,
		Cookies:     map[string]string{"JSESSIONID": "abc"},
		Meta:        map[string]string{"generator": "WordPress 6.4"},
		Title:       "Site Control Panel",
	})
	got := map[string]bool{}
	for _, tc := range techs {
		got[tc.Name] = true
	}
	for _, want := range []string{"Grafana", "Some Session", "WordPress", "Admin Panel"} {
		if !got[want] {
			t.Fatalf("missing match %s: %+v", want, techs)
		}
	}
}

func TestNoFalsePositive(t *testing.T) {
	db := mustDB(t)
	techs := db.Match(Material{
		Header: map[string]string{"server": "Apache/2.4"},
		Body:   []byte("<html>hello</html>"),
		Title:  "hello",
	})
	if len(techs) != 0 {
		t.Fatalf("unexpected matches: %+v", techs)
	}
}

func TestLiteralHint(t *testing.T) {
	cases := []struct {
		pattern string
		wantLit string
		wantOK  bool
	}{
		{`(?i)\bnginx(?:/(?<version>[\d.]+))?`, "nginx", true},
		{`^[a-z]+$`, "", false},
		{`jquery-([\d.]+)\.js`, "jquery-", true},
		{`(?i)(?:wordpress)`, "wordpress", true},
		{`^admin`, "admin", true},
	}
	for _, c := range cases {
		lit, _, ok := literalHint(c.pattern)
		if ok != c.wantOK || lit != c.wantLit {
			t.Fatalf("literalHint(%q) = %q,%v; want %q,%v", c.pattern, lit, ok, c.wantLit, c.wantOK)
		}
	}
}

func TestParseSkipsInvalid(t *testing.T) {
	db, err := Parse([]byte(`
- id: broken
  name: Broken
  match:
    - source: body
      pattern: "[unclosed"
- id: good
  name: Good
  match:
    - source: body
      pattern: "good-marker"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 1 || db.Rules[0].Name != "Good" {
		t.Fatalf("invalid regex must be skipped: %+v", db.Rules)
	}
}

func TestNames(t *testing.T) {
	techs := []Technology{{Name: "nginx", Version: "1.2"}, {Name: "Vue.js"}}
	got := strings.Join(Names(techs), ",")
	if got != "nginx/1.2,Vue.js" {
		t.Fatalf("Names = %q", got)
	}
}
