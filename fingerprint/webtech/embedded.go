// Derived from Lscan's pkg/webtech/embedded.go (MIT License, Copyright (c)
// 2026 Lscan contributors). go:embed of the built-in fingerprint rule sets.

package webtech

import (
	_ "embed"
	"fmt"
	"sync"
	"time"
)

// The rule sets are embedded rather than loaded from disk: a fingerprint library
// that must be supplied out of band is effectively absent, and the modern
// middleware and SPA rules are exactly what a bare installation lacks. The data
// is 2.74 MiB and ~16.4k rules; external loading still works through LoadFile and
// LoadCached, which now mean "replace the built-in library".
//
// Merge order keeps curated afrog rules first and the broad wappalyzer catalogue
// second. Measured: 10,529 rules from afrog-rules.yaml, 5,965 from
// wappalyzer.json, ~16,425 after merge. Provenance and licences: data/README.md.
//
//go:embed data/afrog-rules.yaml
var builtinRulesYAML []byte

//go:embed data/wappalyzer.json
var builtinWappalyzerJSON []byte

// BuiltinSource names the origins of the built-in data, for logs.
const BuiltinSource = "afrog rules.yaml + wappalyzer.json"

var (
	builtinOnce sync.Once
	builtinDB   *DB
	builtinErr  error
	builtinCost time.Duration
)

// Builtin returns the built-in rule set. The first call parses both sources and
// syntax-checks every pattern (~0.2-0.3 s, measured on Apple M2 Pro); regex
// compilation stays lazy (regexcache.go). The result is read-only afterwards, so
// concurrent callers share one DB safely.
func Builtin() (*DB, error) {
	builtinOnce.Do(func() {
		start := time.Now()
		builtinDB, builtinErr = Merge(builtinRulesYAML, builtinWappalyzerJSON)
		builtinCost = time.Since(start)
	})
	if builtinErr != nil {
		return nil, fmt.Errorf("built-in web tech library unavailable: %w", builtinErr)
	}
	return builtinDB, nil
}

// BuiltinInfo reports the rule count and the one-off load cost, loading if needed.
func BuiltinInfo() (rules int, load time.Duration, err error) {
	db, err := Builtin()
	if err != nil {
		return 0, builtinCost, err
	}
	return len(db.Rules), builtinCost, nil
}

// Stats reports library size for logs and diagnostics. The per-source counts are
// approximate: one is credited per rule, from its first match condition.
func (db *DB) Stats() (rules int, sources map[string]int) {
	if db == nil {
		return 0, nil
	}
	out := make(map[string]int, len(db.source))
	for k, v := range db.source {
		out[k] = v
	}
	return len(db.Rules), out
}
