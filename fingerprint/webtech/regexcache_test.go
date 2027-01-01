// Test suite ported from Lscan's pkg/webtech/regexcache_test.go (MIT License,
// Copyright (c) 2026 Lscan contributors).

package webtech

import (
	"fmt"
	"regexp"
	"testing"
)

func TestRuleRegexCacheReuse(t *testing.T) {
	const pat = `(?i)nginx/(?<version>[\d.]+)`
	a := ruleRegexCache.get(pat)
	if a == nil {
		t.Fatal("valid pattern failed to compile")
	}
	if b := ruleRegexCache.get(pat); a != b {
		t.Fatal("same pattern did not hit the cache (different *regexp.Regexp)")
	}
	// Caching must not change matching semantics.
	if got := a.FindStringSubmatch("Server: nginx/1.24.0"); len(got) == 0 || got[1] != "1.24.0" {
		t.Fatalf("unexpected match: %v", got)
	}
}

func TestRuleRegexCacheInvalidPattern(t *testing.T) {
	const bad = `(?P<`
	if re := ruleRegexCache.get(bad); re != nil {
		t.Fatal("invalid pattern must return nil")
	}
	// Still nil on the second lookup, without panicking: failures are cached too.
	if re := ruleRegexCache.get(bad); re != nil {
		t.Fatal("invalid pattern must stay nil")
	}
}

// TestRuleRegexCacheCap: the cache must stay bounded and evict in ring order.
func TestRuleRegexCacheCap(t *testing.T) {
	c := &ruleRegexCacheT{m: make(map[string]*regexp.Regexp, 8)}
	for i := 0; i < maxRuleRegexCache+64; i++ {
		c.get(fmt.Sprintf("x%d", i))
	}
	if n := c.len(); n != maxRuleRegexCache {
		t.Fatalf("cache size %d, want %d", n, maxRuleRegexCache)
	}
	if len(c.keys) != maxRuleRegexCache {
		t.Fatalf("eviction queue %d, want %d", len(c.keys), maxRuleRegexCache)
	}
	// The oldest 64 entries must be gone.
	for i := 0; i < 64; i++ {
		if _, ok := c.m[fmt.Sprintf("x%d", i)]; ok {
			t.Fatalf("x%d should have been evicted", i)
		}
	}
}
