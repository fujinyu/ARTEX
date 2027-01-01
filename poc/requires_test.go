package poc

import "testing"

func parseOne(t *testing.T, src string) *Poc {
	t.Helper()
	p, err := Parse([]byte(src), "x.yaml")
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	return p
}

func TestRequiresParsing(t *testing.T) {
	p := parseOne(t, `id: a
info:
  name: A
  severity: high
  requires: "FrameworkA, LibB<3.5"
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	if len(p.Info.Requires) != 2 || p.Info.Requires[0] != "frameworka" || p.Info.Requires[1] != "libb<3.5" {
		t.Fatalf("wrong requires parse: %v", p.Info.Requires)
	}

	p = parseOne(t, `id: b
info:
  name: B
  severity: low
  requires: [appserver, webserver]
  requires-mode: opportunistic
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	if len(p.Info.Requires) != 2 || p.Info.RequiresMode != "opportunistic" {
		t.Fatalf("wrong requires list/mode parse: %v %q", p.Info.Requires, p.Info.RequiresMode)
	}
}

func TestRequireContext(t *testing.T) {
	p := parseOne(t, `id: gate
info:
  name: Gate
  severity: high
  requires: frameworka
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	cases := []struct {
		name  string
		techs []string
		want  bool
	}{
		{"unknown stack passes", nil, true},
		{"match", []string{"FrameworkA/2.7", "WebServer"}, true},
		{"definite mismatch skips", []string{"WebServer/1.25"}, false},
	}
	for _, c := range cases {
		if got, _ := p.RequireContext(c.techs); got != c.want {
			t.Fatalf("%s: RequireContext(%v) = %v, want %v", c.name, c.techs, got, c.want)
		}
	}

	// opportunistic mode does not skip on a mismatch
	p.Info.RequiresMode = "opportunistic"
	if ok, _ := p.RequireContext([]string{"WebServer"}); !ok {
		t.Fatal("opportunistic mode should pass")
	}
}

func TestSplitRequire(t *testing.T) {
	cases := []struct {
		in            string
		name, op, ver string
	}{
		{"frameworka", "frameworka", "", ""},
		{"libb<3.5", "libb", "<", "3.5"},
		{"appserver>=5.0", "appserver", ">=", "5.0"},
		{"webserver==1.2", "webserver", "==", "1.2"},
	}
	for _, c := range cases {
		n, o, v := SplitRequire(c.in)
		if n != c.name || o != c.op || v != c.ver {
			t.Fatalf("SplitRequire(%q) = %q,%q,%q", c.in, n, o, v)
		}
	}
}
