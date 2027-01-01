package poc

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/poc/expr"
)

// TestCompileCorpus is the compatibility regression over the bundled PoC corpus:
// load every template and compile every expression inside them.
//
// The point is not "100% compatible with every upstream template" but catching
// capability regressions in the expression parser early: the moment some CEL
// syntax (raw strings r"...", say) stops being implemented, this reports it.
func TestCompileCorpus(t *testing.T) {
	dir := "../pocs"
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus %s is missing; it is vendored, so this gate may not be skipped: %v", dir, err)
	}
	// Compile the out-of-band templates as well: they go through the same
	// expression parser and the corpus contains plenty of them, so testing only
	// the "no OOB" view would leave that group without regression coverage.
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("failed to load the PoC corpus: %v", err)
	}
	if len(col.Pocs) < 1000 {
		t.Fatalf("only %d templates loaded, compatibility looks wrong", len(col.Pocs))
	}

	total, bad := 0, 0
	var samples []string
	for _, p := range col.Pocs {
		exprs := []string{p.Expression}
		for _, r := range p.Rules {
			exprs = append(exprs, r.Expression)
			exprs = append(exprs, r.Expressions...)
			for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
				if strings.EqualFold(e.Type, "cel") {
					exprs = append(exprs, e.Value)
				}
			}
		}
		for _, s := range exprs {
			if strings.TrimSpace(s) == "" || strings.Contains(s, "{{") {
				continue
			}
			total++
			if _, err := expr.Compile(s); err != nil {
				bad++
				if len(samples) < 5 {
					samples = append(samples, fmt.Sprintf("%s: %v", p.ID, err))
				}
			}
		}
	}
	rate := float64(bad) * 100 / float64(total)
	t.Logf("PoC corpus: %d templates, %d expressions, %d failed to compile (%.2f%%)", len(col.Pocs), total, bad, rate)
	for _, s := range samples {
		t.Logf("failure sample: %s", s)
	}
	// A handful of upstream templates are simply malformed (nested quotes, for
	// example), but the overall rate must stay above 99.5%.
	if rate > 0.5 {
		t.Fatalf("expression compatibility too low: %.2f%% failed", rate)
	}
}
