package expr

import (
	"strings"
	"testing"
	"time"
)

// Regression: an invalid UTF-8 byte made the lexer spin in place.
//
// A lone continuation byte such as 0xE4 is treated as a letter by isIdentStart(rune(c))
// (rune(0xE4) = 'ä'), but scanIdent decodes RuneError/size=1 via DecodeRuneInString and breaks
// immediately, so the returned next still equals the current position -- the for loop never
// advances, burning CPU while appending tokens without limit until OOM. Template expressions come
// from external YAML, so this must report an error instead of spinning.
//
// This case was found by FuzzEval (corpus: testdata/fuzz/FuzzEval).
func TestLexRejectsInvalidUTF8(t *testing.T) {
	for _, src := range []string{
		"b\xe4\xe3",
		"\xe4",
		"a \xff",
	} {
		done := make(chan error, 1)
		go func(s string) {
			_, err := Compile(s)
			done <- err
		}(src)
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("Compile(%q) should have failed", src)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Compile(%q) never returned (lexer infinite loop)", src)
		}
	}
}

// Regression: a divisor such as % 0.1, non-zero as a float but zero after truncation, triggered
// integer divide by zero.
func TestEvalModuloByZeroAfterTruncation(t *testing.T) {
	for _, src := range []string{
		"0 % 0.1",
		"1 % 0.5",
		"7 % -0.2",
		"0 % 0",
	} {
		v, err := Eval(src, nil)
		if err == nil {
			t.Fatalf("Eval(%q) should report a modulo divide-by-zero, got %v", src, v)
		}
		if !strings.Contains(err.Error(), "0") {
			t.Fatalf("Eval(%q) error message is not specific enough: %v", src, err)
		}
	}
}

// Ordinary remainders must not break because of that fix.
func TestEvalModuloStillWorks(t *testing.T) {
	v, err := Eval("7 % 3", nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if got, ok := v.(int64); !ok || got != 1 {
		t.Fatalf("7 %% 3 = %v(%T), want 1", v, v)
	}
}

// A panic during evaluation must be turned into an error -- one bad template must not take the
// scanning process down.
func TestEvalNeverPanics(t *testing.T) {
	cases := []string{
		`1 / 0`,
		`[][0]`,
		`{"a":1}["a"]["b"]`,
		`"abc".nope()`,
		`1 + "a"`,
		`len(1)`,
	}
	for _, src := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Eval(%q) panicked: %v", src, r)
				}
			}()
			_, _ = Eval(src, nil)
		}()
	}
}
