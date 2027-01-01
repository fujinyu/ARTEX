package traffic

import (
	"time"
)

const (
	stagnationThrottleInterval = time.Second
	stagnationThrottleTTL      = 10 * time.Minute
	stagnationThrottleMaxKeys  = 1024
)

type throttleKey struct{ host, method, template string }

type throttleEntry struct {
	expires  time.Time
	lastPass time.Time
}

// MarkStagnationThrottle registers an endpoint the stagnation tracker judged
// tarpit-like: subsequent requests for it are paced at one per interval until
// the entry expires. Re-marking refreshes the TTL.
func (t *Traffic) MarkStagnationThrottle(host, method, template string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = stagnationThrottleTTL
	}
	k := throttleKey{host, method, template}
	now := time.Now()
	t.throttleMu.Lock()
	defer t.throttleMu.Unlock()
	if t.throttles == nil {
		t.throttles = map[throttleKey]*throttleEntry{}
	}
	if e, ok := t.throttles[k]; ok {
		e.expires = now.Add(ttl)
		return
	}
	for len(t.throttles) >= stagnationThrottleMaxKeys {
		t.evictOneThrottleLocked(now)
	}
	t.throttles[k] = &throttleEntry{expires: now.Add(ttl)}
}

func (t *Traffic) throttleDelay(host, method, template string) time.Duration {
	k := throttleKey{host, method, template}
	now := time.Now()
	t.throttleMu.Lock()
	defer t.throttleMu.Unlock()
	e, ok := t.throttles[k]
	if !ok {
		return 0
	}
	if now.After(e.expires) {
		delete(t.throttles, k)
		return 0
	}
	if !e.lastPass.IsZero() {
		if wait := stagnationThrottleInterval - now.Sub(e.lastPass); wait > 0 {
			e.lastPass = now.Add(wait)
			return wait
		}
	}
	e.lastPass = now
	return 0
}

func (t *Traffic) clearStagnationThrottle(host, method, template string) {
	t.throttleMu.Lock()
	defer t.throttleMu.Unlock()
	delete(t.throttles, throttleKey{host, method, template})
}

// evictOneThrottleLocked drops the entry expiring soonest (caller holds throttleMu).
func (t *Traffic) evictOneThrottleLocked(now time.Time) {
	var oldest throttleKey
	var oldestAt time.Time
	first := true
	for k, e := range t.throttles {
		if !e.expires.After(now) {
			delete(t.throttles, k)
			return
		}
		if first || e.expires.Before(oldestAt) {
			oldest, oldestAt, first = k, e.expires, false
		}
	}
	if !first {
		delete(t.throttles, oldest)
	}
}
