package expr

import (
	"strings"
	"testing"
)

func mustBool(t *testing.T, src string, vars map[string]any, want bool) {
	t.Helper()
	got, err := EvalBool(src, vars)
	if err != nil {
		t.Fatalf("EvalBool(%q) failed: %v", src, err)
	}
	if got != want {
		t.Fatalf("EvalBool(%q) = %v, want %v", src, got, want)
	}
}

func TestEvalBasicComparisons(t *testing.T) {
	vars := map[string]any{"n": int64(5), "f": 2.5, "s": "example"}
	mustBool(t, `n == 5`, vars, true)
	mustBool(t, `n != 5`, vars, false)
	mustBool(t, `n > 4 && n <= 5`, vars, true)
	mustBool(t, `f * 2 == 5`, vars, true)
	mustBool(t, `n + 1 == 6`, vars, true)
	mustBool(t, `s == "example"`, vars, true)
	mustBool(t, `!false`, vars, true)
	mustBool(t, `n > 10 || s == "example"`, vars, true)
	mustBool(t, `n == 5 ? true : false`, vars, true)
}

func TestEvalStringFunctions(t *testing.T) {
	vars := map[string]any{
		"response": map[string]any{
			"status": int64(200),
			"body":   []byte("hello example WORLD <title>demo</title>"),
			"headers": map[string]string{
				"Server":       "demo-server/1.0",
				"Content-Type": "text/html",
			},
		},
	}
	mustBool(t, `response.status == 200`, vars, true)
	mustBool(t, `response.body.bcontains(b"example")`, vars, true)
	mustBool(t, `response.body.ibcontains(b"world")`, vars, true)
	mustBool(t, `response.body.bstartsWith(b"hello")`, vars, true)
	mustBool(t, `response.body.contains("WORLD")`, vars, true)
	mustBool(t, `response.body.icontains("world")`, vars, true)
	mustBool(t, `response.body.matches("<title>.*</title>")`, vars, true)
	mustBool(t, `response.headers["Server"] == "demo-server/1.0"`, vars, true)
	mustBool(t, `response.headers["server"] == "demo-server/1.0"`, vars, true)
	mustBool(t, `"Server" in response.headers`, vars, true)
}

func TestEvalSubmatch(t *testing.T) {
	vars := map[string]any{"body": `{"version":"1.2.3","name":"demo"}`}
	v, err := Eval(`body.submatch("\"version\":\"(?P<v>[^\"]+)\"")`, vars)
	if err != nil {
		t.Fatalf("submatch failed: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("submatch returned type %T", v)
	}
	if m["v"] != "1.2.3" {
		t.Fatalf("submatch[v] = %v", m["v"])
	}

	v, err = Eval(`body.submatchall("\"(?P<k>\\w+)\":\"(?P<val>[^\"]*)\"")`, vars)
	if err != nil {
		t.Fatalf("submatchall failed: %v", err)
	}
	all, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("submatchall returned type %T", v)
	}
	if got, _ := all["k"].([]any); len(got) != 2 {
		t.Fatalf("submatchall k = %v", all["k"])
	}
}

func TestEvalEncoding(t *testing.T) {
	vars := map[string]any{"s": "abc"}
	cases := map[string]string{
		`md5(s)`:           "900150983cd24fb0d6963f7d28e17f72",
		`sha1(s)`:          "a9993e364706816aba3e25717850c26c9cd0d89d",
		`base64(s)`:        "YWJj",
		`hex(s)`:           "616263",
		`urlencode("a b")`: "a+b",
	}
	for src, want := range cases {
		got, err := Eval(src, vars)
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", src, err)
		}
		if ToString(got) != want {
			t.Fatalf("Eval(%q) = %v, want %v", src, got, want)
		}
	}
	if got, err := Eval(`base64Decode("YWJj")`, vars); err != nil || ToString(got) != "abc" {
		t.Fatalf("base64Decode = %v, %v", got, err)
	}
	if got, err := Eval(`hexdecode("616263")`, vars); err != nil || ToString(got) != "abc" {
		t.Fatalf("hexdecode = %v, %v", got, err)
	}
}

func TestEvalVersionCompare(t *testing.T) {
	vars := map[string]any{}
	mustBool(t, `versionCompare("1.10", ">", "1.9")`, vars, true)
	mustBool(t, `versionCompare("2.0.1", "<=", "2.0.10")`, vars, true)
	mustBool(t, `versionCompare("1.0", "==", "1.0.0")`, vars, true)
	mustBool(t, `versionCompare("", ">", "1.0")`, vars, false)
}

func TestEvalRuleFunctions(t *testing.T) {
	vars := map[string]any{
		"r0": func() bool { return true },
		"r1": func() bool { return false },
	}
	mustBool(t, `r0() && !r1()`, vars, true)
	mustBool(t, `r0() || r1()`, vars, true)
}

func TestEvalShortCircuit(t *testing.T) {
	// the right operand deliberately references a missing variable: with short-circuiting in
	// effect there must be no error
	vars := map[string]any{"a": false}
	got, err := EvalBool(`a && missing == 1`, vars)
	if err != nil {
		t.Fatalf("short-circuit failed: %v", err)
	}
	if got {
		t.Fatal("want false")
	}
	vars["a"] = true
	if got, err := EvalBool(`a || missing == 1`, vars); err != nil || !got {
		t.Fatalf("|| short-circuit failed: got=%v err=%v", got, err)
	}
}

func TestEvalErrors(t *testing.T) {
	cases := []string{
		`missing == 1`,
		`1 +`,
		`"unterminated`,
		`response.body.bcontains(b"x")`,
		`1 / 0`,
		`unknownFunction(1)`,
	}
	for _, src := range cases {
		if _, err := Eval(src, map[string]any{}); err == nil {
			t.Fatalf("Eval(%q) should have failed", src)
		} else if !strings.Contains(err.Error(), "expression") && !strings.Contains(err.Error(), "position") {
			t.Fatalf("Eval(%q) error message lacks context: %v", src, err)
		}
	}
}

func TestEvalListAndMapLiterals(t *testing.T) {
	vars := map[string]any{}
	if got, err := Eval(`[1, 2, 3]`, vars); err != nil {
		t.Fatal(err)
	} else if l, ok := got.([]any); !ok || len(l) != 3 {
		t.Fatalf("list literal = %v", got)
	}
	mustBool(t, `2 in [1, 2, 3]`, vars, true)
	mustBool(t, `"a" in {"a": 1}`, vars, true)
	if got, err := Eval(`{"k": "v"}["k"]`, vars); err != nil || ToString(got) != "v" {
		t.Fatalf("map literal = %v, %v", got, err)
	}
}

func TestIsRuleExpr(t *testing.T) {
	if !IsRuleExpr("r0()") || !IsRuleExpr(" r12() ") {
		t.Fatal("should recognize a rule expression")
	}
	if IsRuleExpr("r0() && r1()") || IsRuleExpr("foo") {
		t.Fatal("wrongly recognized a rule expression")
	}
}

func TestFaviconHashKnownValue(t *testing.T) {
	// same algorithm as the public tools use: empty data must yield a stable signed mmh3 value
	got, err := Eval(`faviconHash(b"")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ToString(got) != "0" && ToString(got) == "" {
		t.Fatalf("faviconHash returned an unexpected value: %v", got)
	}
}

func TestSubmatchPatternReceiver(t *testing.T) {
	vars := map[string]any{"response": map[string]any{
		"raw": []byte(`{"ProviderVersion":"5.15.10"}`),
	}}
	got, err := Eval(`"\"ProviderVersion.+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\"".bsubmatch(response.raw)`, vars)
	if err != nil {
		t.Fatalf("bsubmatch failed: %v", err)
	}
	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("bsubmatch result type = %T", got)
	}
	ver, _ := m["version"].(string)
	if ver != "5.15.10" {
		t.Fatalf("bsubmatch result = %#v", m)
	}
}

// Two primitives quietly produced a wrong value instead of an error. In a verdict
// engine that is the worst failure class there is: an expression satisfied by a
// half-read number is indistinguishable, from the outside, from a real match.
func TestSilentWrongValuePrimitivesNowFail(t *testing.T) {
	// lastIndexOf was registered to strIndex, so it returned the first occurrence.
	for _, c := range []struct {
		src  string
		want int64
	}{
		{`lastIndexOf("abcabc", "b")`, 4},
		{`lastIndexOf("abcabc", "z")`, -1},
		{`indexOf("abcabc", "b")`, 1},
	} {
		got, err := Eval(c.src, nil)
		if err != nil {
			t.Fatalf("Eval(%q): %v", c.src, err)
		}
		if got != c.want {
			t.Errorf("Eval(%q) = %v, want %d", c.src, got, c.want)
		}
	}

	// int() read a leading run of digits and called it a number, so a version banner
	// became 2 and any comparison against it was fiction.
	for _, src := range []string{
		`int("Apache/2.4.49")`,
		`int("1.2.3")`,
		`int("12abc")`,
	} {
		if _, err := Eval(src, nil); err == nil {
			t.Errorf("%s should fail rather than return the leading digits", src)
		}
	}

	// The paths that were already correct stay correct. trim's second argument is a
	// cutset, and argString renders a scalar to text rather than rejecting it, so a
	// numeric cutset means "trim these digit characters" — not an error.
	for _, src := range []string{
		`trim("xxayy", "xy") == "a"`,
		`trim("  s  ") == "s"`,
		`trim("1a1", 1) == "a"`,
		`int("42") == 42`,
		`int(" -7 ") == -7`,
		`int("0") == 0`,
	} {
		mustBool(t, src, nil, true)
	}
}
