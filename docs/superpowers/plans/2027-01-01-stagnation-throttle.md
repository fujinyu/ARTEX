# 停滞端点代理限流 + 静态资源豁免 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **本仓库特别约定（覆盖技能默认）**：按 AGENTS.md 第九节，AI 不执行任何 git 操作。每个任务末尾的"提交"步骤替换为：输出变更文件清单 + 建议 commit message，由人工执行。

**Goal:** 对已判定为停滞（tarpit 型）的端点在代理侧降频放行，并让静态资源不再触发停滞判定。

**Architecture:** 不新建检测器。复用 `traffic.StagnationTracker` 的既有判定（`server/stagnation.go` 的 stagnationLink 消费 `StagnationEvent`），新增两个增量：① traffic 侧节流注册表 + sink 请求路径延迟放行；② observer 喂入前静态资源豁免。

**Tech Stack:** Go 标准库 + go-mitmproxy sink 钩子；无新依赖、无新表、无新环境变量。

**Spec:** `docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md` 第 4 节

## Global Constraints

- 不修改响应字节；不动 `egress/`、`sandbox/`。
- 节流参数为包内常量：间隔 `1s`、TTL `10m`、注册表上限 `1024` 键。
- 静态资源扩展名清单：`.js .css .png .jpg .jpeg .gif .svg .ico .woff .woff2 .ttf .map .mp4`。
- 每个能力文件配同名 `_test.go`；判定逻辑写成纯函数。
- 验证：`bash scripts/verify.sh --go-only` + `go test -race ./traffic ./server` + 三平台交叉编译（darwin/arm64、darwin/amd64、windows/amd64）。

---

### Task 1: traffic 节流注册表

**Files:**
- Create: `traffic/stagnation_throttle.go`
- Test: `traffic/stagnation_throttle_test.go`

**Interfaces:**
- Consumes: `Traffic` 结构（`traffic/traffic.go`，节流表作为其新字段）。
- Produces:
  - `func (t *Traffic) MarkStagnationThrottle(host, method, template string, ttl time.Duration)` — ttl<=0 用默认 10m；重复标记续期。
  - `func (t *Traffic) throttleDelay(host, method, template string) time.Duration` — 未登记返回 0；登记且距上次放行不足 1s 返回剩余等待；调用即记账（更新 lastPass）。
  - `func (t *Traffic) clearStagnationThrottle(host, method, template string)` — 测试与解除用。

- [ ] **Step 1: 写失败测试**

```go
// traffic/stagnation_throttle_test.go
package traffic

import (
	"testing"
	"time"
)

func TestStagnationThrottleDelay(t *testing.T) {
	tr := &Traffic{}
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("unmarked key must not throttle, got %v", d)
	}
	tr.MarkStagnationThrottle("h", "GET", "/t", time.Minute)
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("first pass after mark must be immediate, got %v", d)
	}
	if d := tr.throttleDelay("h", "GET", "/t"); d <= 0 || d > stagnationThrottleInterval {
		t.Fatalf("second pass must wait up to interval, got %v", d)
	}
	tr.clearStagnationThrottle("h", "GET", "/t")
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("cleared key must not throttle, got %v", d)
	}
}

func TestStagnationThrottleExpiry(t *testing.T) {
	tr := &Traffic{}
	tr.MarkStagnationThrottle("h", "GET", "/t", time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if d := tr.throttleDelay("h", "GET", "/t"); d != 0 {
		t.Fatalf("expired entry must not throttle, got %v", d)
	}
}

func TestStagnationThrottleEviction(t *testing.T) {
	tr := &Traffic{}
	for i := 0; i < stagnationThrottleMaxKeys+10; i++ {
		tr.MarkStagnationThrottle("h", "GET", fmtSprint(i), stagnationThrottleTTL)
	}
	tr.throttleMu.Lock()
	n := len(tr.throttles)
	tr.throttleMu.Unlock()
	if n > stagnationThrottleMaxKeys {
		t.Fatalf("registry must cap at %d keys, got %d", stagnationThrottleMaxKeys, n)
	}
}
```

（`fmtSprint` 用 `strconv.Itoa` 即可，测试内直接 import strconv。）

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./traffic -run TestStagnationThrottle -race`
Expected: 编译失败（`throttleDelay` 等未定义）。

- [ ] **Step 3: 最小实现**

```go
// traffic/stagnation_throttle.go
package traffic

import (
	"sync"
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
```

同时在 `traffic/traffic.go` 的 `Traffic` 结构体加两个字段（紧邻既有 sync 字段，加注释）：

```go
	throttleMu sync.Mutex
	throttles  map[throttleKey]*throttleEntry // stagnation-paced endpoints
```

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./traffic -run TestStagnationThrottle -race`
Expected: PASS

- [ ] **Step 5: 提交（人工）**

变更清单：`traffic/stagnation_throttle.go`、`traffic/stagnation_throttle_test.go`、`traffic/traffic.go`（+2 字段）。
建议 commit message：`feat(traffic): pace requests to endpoints the stagnation tracker flagged`

---

### Task 2: 静态资源豁免（纯函数 + observer 接线）

**Files:**
- Modify: `traffic/stagnation.go`（新增导出纯函数）
- Modify: `server/stagnation.go:259`（`(*stagnationLink).observed` 喂入前过滤）
- Test: `traffic/stagnation_static_test.go`

**Interfaces:**
- Consumes: `traffic.Observed`（`URL` 字段）。
- Produces: `func IsStaticAssetPath(path string) bool` — path 以豁免扩展名结尾（大小写不敏感）返回 true。

- [ ] **Step 1: 写失败测试**

```go
// traffic/stagnation_static_test.go
package traffic

import "testing"

func TestIsStaticAssetPath(t *testing.T) {
	for _, p := range []string{"/a/b.js", "/x.CSS", "/img/logo.png", "/f.woff2", "/m/map"} {
		want := p != "/m/map"
		if got := IsStaticAssetPath(p); got != want {
			t.Fatalf("IsStaticAssetPath(%q) = %v, want %v", p, got, want)
		}
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./traffic -run TestIsStaticAssetPath`
Expected: FAIL（未定义）。

- [ ] **Step 3: 实现 + 接线**

`traffic/stagnation.go` 追加：

```go
// staticAssetExts are path suffixes whose responses are expected to be
// identical across requests; feeding them to the stagnation tracker would
// warn on normal behaviour.
var staticAssetExts = []string{
	".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
	".woff", ".woff2", ".ttf", ".map", ".mp4",
}

// IsStaticAssetPath reports whether path ends in a static-asset extension
// (case-insensitive).
func IsStaticAssetPath(path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range staticAssetExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
```

`server/stagnation.go` 的 `observed(o traffic.Observed)`（259 行起）在构造
`StagnationSample` 喂 tracker 之前加早退：

```go
	if u, err := url.Parse(o.URL); err == nil && traffic.IsStaticAssetPath(u.EscapedPath()) {
		return
	}
```

（`url` 已在该文件 import；若 observed 内已有解析好的 URL 变量则复用，不重复解析。）

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./traffic -run TestIsStaticAssetPath && go test ./server -run Stagnation -race`
Expected: PASS（server 侧无 PG 依赖的 stagnation 用例照常过；需 PG 的用例按既有跳过规则处理）。

- [ ] **Step 5: 提交（人工）**

变更清单：`traffic/stagnation.go`、`traffic/stagnation_static_test.go`、`server/stagnation.go`。
建议 commit message：`feat(traffic): exempt static assets from stagnation tracking`

---

### Task 3: 判定 → 登记 → sink 延迟放行接线

**Files:**
- Modify: `server/stagnation.go:417`（`handleStagnation`）
- Modify: `traffic/rewrite_flow.go:459`（`(*sink).Request`）
- Test: `server/stagnation_throttle_test.go`

**Interfaces:**
- Consumes: Task 1 的 `MarkStagnationThrottle`；`traffic.StagnationEvent{Warn bool; Tier int; Key EndpointKey{Host, Method, Template}}`；`traffic.StagnationRepeat()`（基准 R，导出）。
- Produces: 完整链路——第二档及以上告警（`Tier >= 3R`）登记节流；sink 对已登记端点延迟放行。

- [ ] **Step 1: 写失败测试**

```go
// server/stagnation_throttle_test.go
package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func TestHandleStagnationMarksThrottle(t *testing.T) {
	// 直接验证判定条件纯函数：第二档（3R）起登记，第一档（R）不登记。
	base := traffic.StagnationRepeat()
	if !shouldThrottleStagnation(traffic.StagnationEvent{Warn: true, Tier: 3 * base}) {
		t.Fatal("tier 3R must throttle")
	}
	if shouldThrottleStagnation(traffic.StagnationEvent{Warn: true, Tier: base}) {
		t.Fatal("first tier must not throttle")
	}
	if shouldThrottleStagnation(traffic.StagnationEvent{Warn: false, Tier: 3 * base}) {
		t.Fatal("non-warn event must not throttle")
	}
	_ = time.Now
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./server -run TestHandleStagnationMarksThrottle`
Expected: FAIL（`shouldThrottleStagnation` 未定义）。

- [ ] **Step 3: 实现 + 接线**

`server/stagnation.go` 追加纯函数并在 `handleStagnation(ev traffic.StagnationEvent)`（417 行）开头调用：

```go
// shouldThrottleStagnation reports whether a stagnation event crossed the
// second warning tier (3R): the endpoint answers identically often enough
// that further probes at full speed only burn budget.
func shouldThrottleStagnation(ev traffic.StagnationEvent) bool {
	return ev.Warn && ev.Tier >= 3*traffic.StagnationRepeat()
}
```

`handleStagnation` 内（取 `l.m.traffic` 非 nil 时）：

```go
	if shouldThrottleStagnation(ev) && l.m != nil && l.m.traffic != nil {
		l.m.traffic.MarkStagnationThrottle(ev.Key.Host, ev.Key.Method, ev.Key.Template, 0)
	}
```

`traffic/rewrite_flow.go` 的 `(*sink).Request`（459 行），在两个 bypass 早退之后、`applyRequestRewrites` 之前插入：

```go
	if d := s.t.throttleDelay(f.Request.URL.Host, f.Request.Method,
		db.TemplatePath(f.Request.URL.EscapedPath())); d > 0 {
		time.Sleep(d)
	}
```

（`db` 与 `time` 均为 traffic 包既有依赖；sleep 只阻塞该 flow 的 goroutine。）

- [ ] **Step 4: 跑测试确认通过 + 全量验证**

Run:
```bash
go test ./server -run TestHandleStagnationMarksThrottle
go test ./traffic -race
bash scripts/verify.sh --go-only
GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./... && GOOS=windows GOARCH=amd64 go build ./...
```
Expected: 全部 PASS。

- [ ] **Step 5: 提交（人工）**

变更清单：`server/stagnation.go`、`server/stagnation_throttle_test.go`、`traffic/rewrite_flow.go`。
建议 commit message：`feat(traffic): pace proxy requests to tier-2+ stagnation endpoints`
