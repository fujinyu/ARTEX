// Derived from Lscan's pkg/webtech/regexcache.go (MIT License, Copyright (c)
// 2026 Lscan contributors). Bounded lazily-compiled regex cache.

package webtech

import (
	"regexp"
	"sync"
)

// maxRuleRegexCache bounds the compiled-regex cache.
//
// The merged library carries 16,425 rules and 20,539 patterns; compiling them at
// load costs ~40 MB of live heap while one Match touches the few dozen patterns
// that survive the prefilter. Compiling on first use with ring eviction keeps
// memory proportional to what a scan actually touches, under a fixed ceiling.
// 4096 patterns is roughly 8 MB: enough for the working set of a scan, far below
// load-time compilation.
const maxRuleRegexCache = 4096

// ruleRegexCacheT caches compiled regexes keyed by pattern.
//
// Keyed by pattern, not by (rule, condition), because the same pattern recurs
// across rules even after de-duplication. A nil value records a failed compile;
// parseEntries already rejects invalid patterns, so this only avoids recompiling
// a doomed pattern on every match.
type ruleRegexCacheT struct {
	mu   sync.Mutex
	m    map[string]*regexp.Regexp
	keys []string // ring eviction order, at most maxRuleRegexCache long
	next int
}

var ruleRegexCache = &ruleRegexCacheT{m: make(map[string]*regexp.Regexp, 512)}

// get returns (compiling if needed) the regex for pattern, or nil on failure.
func (c *ruleRegexCacheT) get(pattern string) *regexp.Regexp {
	c.mu.Lock()
	defer c.mu.Unlock()
	if re, ok := c.m[pattern]; ok {
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	if len(c.keys) < maxRuleRegexCache {
		c.keys = append(c.keys, pattern)
	} else {
		delete(c.m, c.keys[c.next])
		c.keys[c.next] = pattern
		c.next = (c.next + 1) % maxRuleRegexCache
	}
	c.m[pattern] = re
	return re
}

// len reports the number of cached entries, including failed-compile slots.
func (c *ruleRegexCacheT) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
