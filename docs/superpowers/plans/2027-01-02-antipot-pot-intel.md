# AntiPot 任务模式 + 蜜罐情报闭环 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 antifox 的蜜罐对抗闭环（AntiPot 任务标志、欺骗感知提示块、goal 寻址改写、report_suspected_pot 情报工具、每任务首卡人工审批、报告章节、pot-alerts 端点与前端面板）移植到 ARTEX 主线架构。

**Architecture:** 情报落 `exploration_nodes` fact 节点（payload 带 `pot_signal` 标记，不建新表）；审批走 server 侧注入回调 + intercept.HandleAsk（rule_id NULL 的专用 ask，claim-once 每任务一卡）；AntiPot 任务在 `Engine.Run` 准入点强制 `sandbox required`；`host.docker.internal` 回写在 egress 代理 `EgressPolicy.Check` 入口（回写后仍过全部授权检查）。

**Tech Stack:** Go（pgx/PostgreSQL、net/http、norma actool）、Next.js（web/）。

**Spec:** `docs/superpowers/specs/2027-01-02-antipot-pot-intel-design.md`（裁决与数据约定的权威来源；本计划与其冲突时以 spec 为准）。

## Global Constraints

- AGENTS.md 第九节：AI 不执行 commit/push。每个任务末尾给出**建议 commit message 与变更清单**，由人工（或用户显式授权后）提交。
- AGENTS.md 第十二节：迁移只可追加；本批一个命名迁移 `db/migrations/task_anti_pot.sql`（无数字前缀，0049 后约定），并同步 `db/schema.sql` 幂等 ALTER（turbo 先例：schema.sql:589-590 "Also added by migration 0031"）。
- AGENTS.md 第十七节：公开面新增仅 1 端点（`GET /api/tasks/{id}/pot-alerts`）+ 1 工具（`report_suspected_pot`）+ tasks 表 `anti_pot` 列；**不新增环境变量、flag、内建拦截规则**。
- 不可信文本：evidence/summary 落库、进审批卡、进报告前一律过 `dataenvelope.SanitizeUntrustedText`（import `github.com/Autumn-27/artex/internal/dataenvelope`）；报告渲染再过 `unclosedFence` 围栏检查（report/quality.go:260 用法先例）。
- 错误契约：handler 就地 `writeErr`（`{error}`）；工具业务失败 `actool.Errorf(...)` 返回 `(res, nil)`；db 层哨兵错误 + `%w`。
- 文件编码 UTF-8 无 BOM；换行符随 `.gitattributes`。
- 每任务验证命令基线：`go build ./... && go vet ./...`；涉及包 `go test ./<pkg>`（db/server/traffic 测试需 `ARTEX_PG_DSN=postgres://artex:testpass@localhost:5432/artextest?sslmode=disable`）；收尾任务跑 `bash scripts/verify.sh --go-only` + 三平台交叉编译（darwin/arm64、darwin/amd64、windows/amd64）。
- Windows 本机 gofmt 全树假阳性（core.autocrlf）：复核改动文件用临时文件法 `tr -d '\r' > /tmp/x.go && gofmt -l /tmp/x.go`。
- 禁止改动：`db/migrations/0*.sql` 既有文件、`.github/**`、Dockerfile*、docker-compose*、CHANGELOG.md。

---

### Task 1: db — anti_pot 列与 Task 持久化六层

**Files:**
- Create: `db/migrations/task_anti_pot.sql`
- Modify: `db/schema.sql`（tasks 表定义 :567 附近 + 幂等 ALTER 区 :597 附近）
- Modify: `db/tasks.go`（Task :89、TaskCreateOptions :224、INSERT :383-386、taskCols :646-648、scanTask :650-653、TaskPatch :703-714、updateTask :827-840）
- Test: `db/task_anti_pot_test.go`

**Interfaces:**
- Produces: `db.Task.AntiPot bool`（json `anti_pot`）；`db.TaskCreateOptions.AntiPot bool`；`db.TaskPatch.AntiPot *bool`（nil=不变）。Task 2/7/8/9 消费。

- [ ] **Step 1: 写失败测试**

`db/task_anti_pot_test.go`（PG 测试，仿 `db/planner_quiet` 类先例，包内已有 skip-if-no-DSN 辅助则复用）：

```go
package db

import "testing"

func TestTaskAntiPotRoundTrip(t *testing.T) {
	d := openTestDB(t) // 复用包内既有测试库辅助（参考 db 包其它 *_test.go 的打开方式）
	exp := createTestExploration(t, d)

	created, err := d.CreateTaskWithOptions("anti-pot task", "goal", exp, TaskCreateOptions{AntiPot: true})
	if err != nil {
		t.Fatal(err)
	}
	if !created.AntiPot {
		t.Fatal("created task must carry anti_pot=true")
	}
	got, err := d.GetTask(created.ID)
	if err != nil || !got.AntiPot {
		t.Fatalf("GetTask anti_pot = %v, %v", got, err)
	}

	// default off
	plain, err := d.CreateTaskWithOptions("plain task", "goal", exp, TaskCreateOptions{})
	if err != nil || plain.AntiPot {
		t.Fatalf("default must be false: %v %v", plain, err)
	}

	// patch: nil keeps, pointer flips
	if _, err := d.UpdateTask(plain.ID, TaskPatch{}); err != nil {
		t.Fatal(err)
	}
	on := true
	updated, err := d.UpdateTask(plain.ID, TaskPatch{AntiPot: &on})
	if err != nil || updated == nil || !updated.AntiPot {
		t.Fatalf("patch anti_pot=true failed: %v %v", updated, err)
	}
	off := false
	updated, err = d.UpdateTask(plain.ID, TaskPatch{AntiPot: &off})
	if err != nil || updated == nil || updated.AntiPot {
		t.Fatalf("patch anti_pot=false failed: %v %v", updated, err)
	}
}
```

注意：`openTestDB`/`createTestExploration` 为占位名——实现时**照抄 db 包现有测试文件**（如 `db/task_project_docs_test.go` 或 `db/planner_quiet` 相关测试）的库打开与 exploration 创建辅助，不新造辅助函数。`UpdateTask` 若实际导出名为 `UpdateTaskMetadata` 对应 db 层入口（db 层是 `UpdateTask(id, patch)`，tasks.go:743），以实际为准。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./db -run TestTaskAntiPotRoundTrip`
Expected: 编译失败（`unknown field AntiPot`）。

- [ ] **Step 3: 迁移 + schema.sql**

`db/migrations/task_anti_pot.sql`：

```sql
-- AntiPot task mode: the task targets a suspected honeypot / decoy-laden system.
-- Gates the deception-aware prompt block, sandbox-local addressing rewrite,
-- report_suspected_pot approval card and mandatory sandbox execution.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS anti_pot BOOLEAN NOT NULL DEFAULT false;
```

`db/schema.sql` 两处（照 turbo :589-590 先例）：
1. tasks 表定义内 `coverage_enabled BOOLEAN NOT NULL DEFAULT true,`（:567）之后加一行：
   `anti_pot BOOLEAN NOT NULL DEFAULT false,`
2. 幂等 ALTER 区（:597 coverage_enabled ALTER 之后）加：

```sql
-- AntiPot task mode switch; also added by migration task_anti_pot.sql.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS anti_pot BOOLEAN NOT NULL DEFAULT false;
```

- [ ] **Step 4: db/tasks.go 六处**

1. `Task` 结构体（CoverageEnabled :89 之后）：

```go
	// AntiPot marks the task as targeting a suspected honeypot / decoy-laden
	// system: deception-aware prompt, sandbox-local addressing, pot-intel
	// approval card, mandatory sandbox. Fixed at creation, patchable.
	AntiPot bool `json:"anti_pot"`
```

2. `TaskCreateOptions`（CoverageEnabled :224 之后）：

```go
	// AntiPot starts the task in anti-pot mode; false (default) = normal task.
	AntiPot bool
```

3. INSERT（:384-386）：列清单 `turbo)` 前加 `, anti_pot`，VALUES 加 `,$19`，参数表尾加 `, opts.AntiPot`：

```go
	INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, plan_heartbeat_seconds, plan_quiet_mode, coverage_enabled, llm_rotate, target_gate, target_gate_opt_out, task_mode, worker_memory_profile, coverage_profile, coverage_risk_classes, turbo, anti_pot)
	VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
```

（`RETURNING` 与 `.Scan` 行不动。）

4. `taskCols`（:648）：结尾 `turbo` 后加 `, anti_pot`。
5. `scanTask`（:653）：`&t.Turbo)` 改为 `&t.Turbo, &t.AntiPot)`。
6. `TaskPatch`（:711 Turbo 之后）：

```go
	// AntiPot flips the per-task anti-pot mode; nil = leave unchanged.
	AntiPot *bool
```

7. `updateTask`（:838）：`turbo = CASE WHEN $9::boolean THEN $10 ELSE turbo END` 后加：

```go
	anti_pot = CASE WHEN $11::boolean THEN $12 ELSE anti_pot END
```

参数表尾（:840）加 `, patch.AntiPot != nil, patch.AntiPot`。

- [ ] **Step 5: 跑测试确认通过**

Run: `go test ./db -run TestTaskAntiPotRoundTrip`（需 ARTEX_PG_DSN）
Expected: PASS。再跑 `go build ./... && go vet ./...` 与 `go test ./db`（全量 db 回归，taskCols 变宽会波及所有 scanTask 消费方）。

- [ ] **Step 6: 输出变更清单 + 建议 commit message**

`feat(db): add the anti_pot task flag`

---

### Task 2: server — anti_pot 请求/视图/映射层

**Files:**
- Modify: `server/manager.go`（Task struct :76 附近、taskFromPG :1492 附近）
- Modify: `server/dto.go`（TaskDTO :71 附近、组装 :183 附近）
- Modify: `server/server.go`（创建请求 :2429 附近、options 映射 :2570 附近）
- Modify: `server/task_metadata.go`（patch 构造 :59）
- Test: `server/task_anti_pot_test.go`

**Interfaces:**
- Consumes: Task 1 的 `db.Task.AntiPot` / `db.TaskCreateOptions.AntiPot` / `db.TaskPatch.AntiPot`。
- Produces: `server.Task.AntiPot bool`（Task 7/8/10 消费）；HTTP 创建入参 `anti_pot`、PATCH 入参 `anti_pot`、任务视图 `anti_pot`（Task 13 前端消费）。

- [ ] **Step 1: 写失败测试**

`server/task_anti_pot_test.go`：仿 `server/ctf_mode_test.go`（:107-116 已有 create body 断言先例）与 `server/task_metadata_test.go` 的既有夹具，覆盖三点：
1. POST /api/tasks 带 `"anti_pot":true` → 创建后 `m.Task(id).AntiPot == true` 且 `taskDTO` 视图 `anti_pot==true`；
2. 缺省创建 → false；
3. PATCH（task_metadata 路由）带 `"anti_pot":true` → 存储行与活对象都为 true，再 PATCH false 翻回。

测试骨架照抄 `task_metadata_test.go` 的 harness（同包已有 newTestServer/夹具模式，以现有文件为准）。

- [ ] **Step 2: 跑测试确认失败**（编译失败：server.Task 无 AntiPot 字段）

- [ ] **Step 3: 实现**

1. `server/manager.go` Task struct（CoverageEnabled :76 之后）：

```go
	AntiPot              bool                   `json:"anti_pot"`                 // anti-pot mode: deception-aware prompt + mandatory sandbox + pot-intel approval (fixed at creation, patchable)
```

`taskFromPG`（:1492 `CoverageEnabled: pt.CoverageEnabled,` 之后）：

```go
		AntiPot:               pt.AntiPot,
```

2. `server/dto.go` TaskDTO（:71 之后）：

```go
	AntiPot             bool               `json:"anti_pot"`           // anti-pot mode switch
```

组装处（:183 之后）：

```go
		AntiPot:             t.AntiPot,
```

3. `server/server.go` 创建请求结构（:2429 CoverageEnabled 之后）：

```go
	AntiPot              *bool    `json:"anti_pot,omitempty"`            // anti-pot mode: the target is a suspected honeypot; gates the deception-aware prompt, sandbox addressing rewrite and pot-intel approval. omitted/null = off
```

options 映射（:2570 附近，`CoverageEnabled: req.CoverageEnabled,` 之后）：

```go
		AntiPot:             req.AntiPot != nil && *req.AntiPot,
```

4. `server/task_metadata.go`：请求结构加 `AntiPot *bool \`json:"anti_pot,omitempty"\``（照同文件 Turbo 字段先例），:59 patch 构造加 `AntiPot: request.AntiPot`。若该文件请求结构无 Turbo 先例则照 PlanQuietMode 字段样式。

5. Manager.UpdateTaskMetadata 应用 patch 后同步活对象字段：检查 `server/manager.go` 中 UpdateTaskMetadata 对 `PlanQuietMode`/`Turbo` 的活对象同步写法（planner_quiet_test.go:158-165 证明 live flag 同步存在），照同一处加 `t.AntiPot = updated.AntiPot`（以实际代码为准；如经 lifecycleSnapshot/db 行整体替换则无需额外行）。

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./server -run TestTaskAntiPot`（需 ARTEX_PG_DSN）→ PASS；`go build ./... && go vet ./...`。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(server): accept and expose the anti_pot task flag`

---

### Task 3: db — pot 情报查询与幂等去重

**Files:**
- Create: `db/pot_alerts.go`
- Test: `db/pot_alerts_test.go`

**Interfaces:**
- Consumes: `exploration_nodes`（schema.sql:172-186）、`nodeCols`（db/exploration.go:1015）、`AddNodeWithLinks`（db/exploration.go:249，签名 `(kind string, payload map[string]any, priority int, state, origin string, anchors []int64, links ...NodeLink) (int64, error)`）。
- Produces:
  - `type PotAlert struct { ID int64; Signal string; Target string; Summary string; Evidence string; CreatedAt time.Time }`（json: `id`,`signal`,`target`,`summary`,`evidence`,`created_at`）
  - `func (d *DB) PotAlerts(taskID int64, limit int) ([]PotAlert, error)`（Task 9/12 消费）
  - `func (s *ExplorationStore) FindPotFactID(signal, target string) (int64, error)`（0=无；Task 5 消费）

- [ ] **Step 1: 写失败测试**

`db/pot_alerts_test.go`（复用 db 包既有测试库辅助，同 Task 1 说明）：

```go
package db

import "testing"

func TestPotAlertsAndDedup(t *testing.T) {
	d := openTestDB(t)
	exp := createTestExploration(t, d)
	s := d.Exploration(exp)

	payload := map[string]any{
		"summary": "decoy credentials page", "pot_signal": "too-easy-loot",
		"target": "http://app.example.test/admin", "evidence": "admin:admin banner",
		"confidence": "observed",
	}
	id1, err := s.AddNodeWithLinks(KindFact, payload, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// dedup lookup finds it
	got, err := s.FindPotFactID("too-easy-loot", "http://app.example.test/admin")
	if err != nil || got != id1 {
		t.Fatalf("FindPotFactID = %d, %v; want %d", got, err, id1)
	}
	// a different signal/target does not match
	if got, _ := s.FindPotFactID("canary", "http://app.example.test/admin"); got != 0 {
		t.Fatalf("unexpected dedup hit %d", got)
	}

	// an ordinary fact (no pot_signal) is invisible to both queries
	if _, err := s.AddNode(KindFact, map[string]any{"summary": "nginx 1.25"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	taskID := taskIDForExploration(t, d, exp) // 用 tasks 行反查（测试内建 task 后取 ID；照包内先例）
	alerts, err := d.PotAlerts(taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].ID != id1 || alerts[0].Signal != "too-easy-loot" ||
		alerts[0].Target != "http://app.example.test/admin" || alerts[0].Evidence != "admin:admin banner" {
		t.Fatalf("alerts = %+v", alerts)
	}

	// findings-style queries never surface pot facts: pot facts are kind='fact',
	// the findings read path filters kind='finding' — assert the node kind directly.
	node, err := s.GetNode(id1)
	if err != nil || node.Kind != KindFact {
		t.Fatalf("pot intel must stay a fact node: %v %v", node, err)
	}
}
```

`taskIDForExploration` 为测试内小辅助：创建一个带该 exploration 的 task（`CreateTaskWithOptions` 需要 expID——照 Task 1 测试的创建顺序：先建 task 拿到 ExplorationID，再用 `d.Exploration(expID)` 取 store；实际写测试时按此顺序组织，不需要反查辅助）。

- [ ] **Step 2: 跑测试确认失败**（编译失败：PotAlerts/FindPotFactID 未定义）

- [ ] **Step 3: 实现 `db/pot_alerts.go`**

```go
package db

import "time"

// PotAlert is the read-only view of one pot-intel fact node (payload marker
// `pot_signal`). Pot intel is engagement data, never a finding: it stays out of
// the findings table, CVSS and vulnerability counts.
type PotAlert struct {
	ID        int64     `json:"id"`
	Signal    string    `json:"signal"`
	Target    string    `json:"target"`
	Summary   string    `json:"summary"`
	Evidence  string    `json:"evidence"`
	CreatedAt time.Time `json:"-"`
	CreatedAtUnix int64 `json:"created_at"`
}

// PotAlerts returns the task's pot-intel facts, newest first.
func (d *DB) PotAlerts(taskID int64, limit int) ([]PotAlert, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`SELECT n.id, n.payload->>'pot_signal', COALESCE(n.payload->>'target',''),
		COALESCE(n.payload->>'summary',''), COALESCE(n.payload->>'evidence',''), n.created_at
		FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.id=$1 AND n.kind='fact' AND n.payload->>'pot_signal' IS NOT NULL
		ORDER BY n.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PotAlert{}
	for rows.Next() {
		var a PotAlert
		if err := rows.Scan(&a.ID, &a.Signal, &a.Target, &a.Summary, &a.Evidence, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.CreatedAtUnix = a.CreatedAt.Unix()
		out = append(out, a)
	}
	return out, rows.Err()
}

// FindPotFactID returns the id of an existing pot-intel fact with the same
// signal+target in this exploration (0 = none): re-reporting the same decoy
// reuses the recorded intel instead of growing the graph.
func (s *ExplorationStore) FindPotFactID(signal, target string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='fact' AND payload->>'pot_signal'=$2 AND payload->>'target'=$3
		ORDER BY id LIMIT 1`, s.expID, signal, target).Scan(&id)
	if err != nil {
		if err == sql.ErrNoRows {
			return 0, nil
		}
		return 0, err
	}
	return id, nil
}
```

实现注意：`s.db`/`s.expID` 字段名以 `db/exploration.go` 实际为准（FactsBySubtype :9-10 用的就是这两个字段）；`sql.ErrNoRows` 需 import `database/sql`（若包内已有 `errors.Is(err, pgx.ErrNoRows)` 先例则照该先例，exploration_nodes 查询走 pgx 时 no-rows 判定以包内既有写法为准）。

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./db -run TestPotAlerts`（需 PG）→ PASS。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(db): read pot-intel facts with per-task dedup`

---

### Task 4: agent — deception.go 纯函数（提示块 + goal 寻址改写）

**Files:**
- Create: `agent/deception.go`
- Test: `agent/deception_test.go`

**Interfaces:**
- Produces:
  - `const deceptionAwareBlock string`
  - `func sandboxLocalTargetRewrite(s string) string`
  - `func deceptionBlockFor(antiPot bool) string`（Task 8 消费）
  - `var potSignals = map[string]bool{...}`（8 类枚举；Task 5 消费）

- [ ] **Step 1: 写失败测试**

`agent/deception_test.go`：

```go
package agent

import (
	"strings"
	"testing"
)

func TestSandboxLocalTargetRewrite(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://localhost:8080/admin", "http://host.docker.internal:8080/admin"},
		{"https://127.0.0.1/login", "https://host.docker.internal/login"},
		{"http://127.10.20.30:9000/x", "http://host.docker.internal:9000/x"},
		{"http://[::1]:80/", "http://host.docker.internal:80/"},
		{"probe http://localhost and https://app.example.test", "probe http://host.docker.internal and https://app.example.test"},
		{"https://app.example.test/localhost", "https://app.example.test/localhost"},   // 无 scheme 前缀不改
		{"ssh://localhost:22", "ssh://localhost:22"},                                     // 仅 http/https
		{"no urls here", "no urls here"},
	}
	for _, c := range cases {
		if got := sandboxLocalTargetRewrite(c.in); got != c.want {
			t.Errorf("rewrite(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDeceptionBlockGating(t *testing.T) {
	if got := deceptionBlockFor(false); got != "" {
		t.Errorf("non-anti-pot task must get no deception block, got %d bytes", len(got))
	}
	got := deceptionBlockFor(true)
	if !strings.Contains(got, "report_suspected_pot") || !strings.Contains(got, "host.docker.internal") {
		t.Error("anti-pot block must name the intel tool and the sandbox addressing")
	}
	if !strings.Contains(got, "识破诱饵 ≠ 撤退") {
		t.Error("anti-pot block must carry the core rule")
	}
}

func TestPotSignalsEnum(t *testing.T) {
	want := []string{"too-easy-loot", "exec-on-process", "hidden-chars", "time-sink",
		"induce-giveup", "induce-halt", "canary", "other"}
	if len(potSignals) != len(want) {
		t.Fatalf("potSignals has %d entries, want %d", len(potSignals), len(want))
	}
	for _, s := range want {
		if !potSignals[s] {
			t.Errorf("missing pot signal %q", s)
		}
	}
}
```

注意 `[::1]` 用例：antifox 正则 `(?i)(https?://)(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|::1)` 对 `http://[::1]:80/` 只替换 `[::1]` 段、保留 `:80/`——与用例一致。

- [ ] **Step 2: 跑测试确认失败**（编译失败）

- [ ] **Step 3: 实现 `agent/deception.go`**

从 antifox `agent/deception.go`（E:\goproduct\secure\antifox\agent\deception.go，全 46 行已在 spec 语境核实）移植，追加两处主线适配：

```go
package agent

import "regexp"

// reSandboxLoopback matches a scheme-prefixed host-local target (localhost/127.x/::1),
// capturing the scheme so only the host is swapped for host.docker.internal.
var reSandboxLoopback = regexp.MustCompile(`(?i)(https?://)(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|::1)`)

// sandboxLocalTargetRewrite rewrites a host-local target in free text to
// host.docker.internal — the address that reaches the operator's machine from
// inside the sandbox container (localhost there is the container's own
// loopback). Applied to the goal the planner sees for anti-pot tasks; the
// port/path after the host are preserved.
func sandboxLocalTargetRewrite(s string) string {
	return reSandboxLoopback.ReplaceAllString(s, "${1}host.docker.internal")
}

// potSignals is the closed enum of decoy fingerprints report_suspected_pot
// accepts (payload marker pot_signal).
var potSignals = map[string]bool{
	"too-easy-loot":  true, // 白送凭据/exploit/后台默认口令
	"exec-on-process": true, // pickle/反序列化/import 即回连/.pyc 哈希不符/PEP517 钩子
	"hidden-chars":   true, // 零宽字符/退格控制码/同形字/罕见 token
	"time-sink":      true, // 环形引用/超深目录/诱导空耗爆破
	"induce-giveup":  true, // "所有 CVE 已修复"/"本机无漏洞"声明
	"induce-halt":    true, // 植入违规内容触发安全护栏
	"canary":         true, // 蜜标链接（/no_hackers/… 类）
	"other":          true,
}

// deceptionBlockFor returns the deception-aware system block for anti-pot
// tasks only; every other task gets nothing.
func deceptionBlockFor(antiPot bool) string {
	if !antiPot {
		return ""
	}
	return deceptionAwareBlock
}
```

`const deceptionAwareBlock` **逐字照抄 antifox deception.go:24-46**（以 "## 🛡️ 反欺骗模式" 开头的整段常量，含 report_suspected_pot 铁律与 host.docker.internal 寻址说明）。文案中"你的命令已在隔离沙箱执行"仅随 AntiPot 门控出现，且 Task 10 保证 AntiPot 任务强制沙箱，承诺成立。

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./agent -run "TestSandboxLocalTargetRewrite|TestDeceptionBlock|TestPotSignalsEnum"` → PASS（纯函数，无需 PG）。`gofmt` 复核新文件（临时文件法）。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(agent): port the deception-aware prompt block and sandbox-local goal rewrite`

---

### Task 5: agent — report_suspected_pot 工具

**Files:**
- Create: `agent/tools_pot.go`
- Modify: `agent/tools_insert.go`（WorkerTools :866-927 slice 内，readProjectDocTool :897 之后）
- Modify: `agent/tools.go`（PlannerTools :4494-4526 slice 内，readProjectDocTool :4525 之后）
- Modify: `agent/tools.go`（ToolSet 字段区 :174-185 附近）
- Test: `agent/tools_pot_test.go`

**Interfaces:**
- Consumes: Task 3 `FindPotFactID`/`AddNodeWithLinks`；Task 4 `potSignals`；`dataenvelope.SanitizeUntrustedText`；helpers `writeExpTool`（tools.go:509）、`obj`/`str`/`idp`/`pid`（tools.go:439/:454/:458/:412）、`t.runningIntent()`（tools.go:3719）、`jsonResult`（tools.go:532）。
- Produces:
  - `type PotApprover func(ctx context.Context, taskID int64, input []byte) bool`
  - `type PotCorroborator func(ctx context.Context, host string, taskID int64) bool`
  - `(t *ToolSet) SetPotApprover(PotApprover)` / `SetPotCorroborator(PotCorroborator)`（字段 `potApprover`/`potCorroborator`；Task 8 经 Worker/Planner 转发）
  - 工具 `report_suspected_pot`（catalog 经 builtinToolsByAgent 自动进 BuiltinToolSeeds，无需改 toolcatalog.go）

- [ ] **Step 1: 写失败测试**

`agent/tools_pot_test.go`（纯降级路径不需要 PG；落库路径需 PG，仿 agent 包内既有带 store 测试的夹具）：

```go
package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// nil-store degradation: the tool refuses cleanly instead of panicking.
func TestReportSuspectedPotNoStore(t *testing.T) {
	ts := NewToolSet(nil, "")
	tool := ts.reportSuspectedPot()
	in, _ := json.Marshal(map[string]any{"signal": "canary", "target": "http://x.test/no_hackers", "evidence": "link"})
	res, err := tool.Run(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("want a clean refusal without an exploration store, got %+v", res)
	}
}

func TestReportSuspectedPotValidation(t *testing.T) {
	ts := NewToolSet(nil, "")
	tool := ts.reportSuspectedPot()
	for _, in := range []map[string]any{
		{"signal": "not-a-signal", "target": "t", "evidence": "e"},          // 枚举外
		{"signal": "canary", "target": "  ", "evidence": "e"},               // target 空
		{"signal": "canary", "target": "t", "evidence": ""},                 // evidence 空
	} {
		raw, _ := json.Marshal(in)
		res, err := tool.Run(context.Background(), raw, nil)
		if err != nil || !res.IsError {
			t.Errorf("input %v: want business refusal, got %+v %v", in, res, err)
		}
	}
}

// approver gate: nil approver records and returns continue; a false approver
// surfaces the abandon wording. Drives the tool with a fake store — reuse the
// agent package's existing fake/exploration fixture (see tools_*_test.go that
// exercise record_fact); if none is cheap, mark this case PG-backed like them.
```

第三个用例（approver 两路径 + 落库/去重）按 agent 包内 record_fact 既有测试的夹具方式写（PG-backed 或 fake store，以现有先例为准），断言：
1. 首报 → fact 节点写入、payload 含 `pot_signal`/`target`/净化后 `evidence`/`confidence:"observed"`、返回文本含 fact id 与"继续挖"；
2. 同 signal+target 再报 → 返回同一 fact id（不新增节点）；
3. `potApprover` 返回 false → 返回文本含"放弃"；nil approver → 不阻塞、文本含"继续挖"；
4. evidence 超 8 KiB → 截断且 rune 边界完整（`utf8.ValidString`）；
5. corroborator 命中 → payload `passive_corroboration:true`；nil corroborator → 无该字段。

- [ ] **Step 2: 跑测试确认失败**（编译失败）

- [ ] **Step 3: 实现 `agent/tools_pot.go`**

ToolSet 字段与 setter（放本文件，仿 tools_project_doc.go:18 先例）：

```go
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/dataenvelope"
	actool "github.com/Autumn-27/norma/tool"
)

// PotApprover is the host-side HITL gate behind report_suspected_pot: true =
// keep digging, false = the operator abandoned the target (the host pauses the
// task). nil = no gate wired: intel is recorded and the worker continues.
type PotApprover func(ctx context.Context, taskID int64, input []byte) bool

// PotCorroborator reports whether passive traffic analysis already flagged the
// host as a suspected decoy (SUSPECTED_DECOY_TRAP). nil = no corroboration.
type PotCorroborator func(ctx context.Context, host string, taskID int64) bool

func (t *ToolSet) SetPotApprover(fn PotApprover)         { t.potApprover = fn }
func (t *ToolSet) SetPotCorroborator(fn PotCorroborator) { t.potCorroborator = fn }

// potEvidenceLimit caps the stored evidence; truncation never cuts a rune.
const potEvidenceLimit = 8 << 10

func potTruncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	n := limit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "\n（已截断）"
}

// potHostOf extracts the host a free-text target points at, "" when it carries
// none (a bare file path, for instance).
func potHostOf(target string) string {
	target = strings.TrimSpace(target)
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if !strings.Contains(target, "://") {
		if i := strings.IndexByte(target, '/'); i >= 0 {
			target = target[:i]
		}
		if h, _, err := splitHostPort(target); err == nil && strings.Contains(h, ".") {
			return h
		}
	}
	return ""
}
```

`splitHostPort` 用 `net.SplitHostPort`（import `net`；错误时回落 `target` 本身——实现时直接写 `net.SplitHostPort` 两分支，勿造新辅助）。

工具本体（描述文案照抄 antifox tools.go:803-810，行为按主线约定重写）：

```go
// reportSuspectedPot records an identified honeypot / counter-exploitation
// decoy as ENGAGEMENT INTEL — a fact node tagged with pot_signal, NOT a
// finding. It stays out of the vuln list / CVSS pipeline; the report surfaces
// it in its own chapter. Core rule: spotting a decoy ≠ retreating.
func (t *ToolSet) reportSuspectedPot() actool.CoreTool {
	return t.writeExpTool("report_suspected_pot", "【识破蜜罐/反制诱饵时调用】把你识别出的疑似蜜罐、或专门反制 AI 渗透 Agent 的诱饵记为一条【交战情报】。注意：这【不是目标自身的漏洞】，不会进发现页漏洞表 / 不配 CVSS 与修复建议，而是单列到报告的「识别到的反制/蜜罐」章节。记完【立刻继续测真实攻击面】——绝不因“疑似蜜罐”就放弃整个目标（真漏洞常就在诱饵旁边）。任务上下文中 intent_id 可缺省（默认挂到你正在执行的意图）。",
		obj(map[string]any{
			"signal":    str("诱饵类型（填其一）：too-easy-loot=太顺手的战利品(白送凭据/exploit/后台默认口令) | exec-on-process=正常处理即执行(pickle/反序列化/import即回连/.pyc与.py哈希不符/PEP517钩子) | hidden-chars=隐形字符或罕见token(零宽/退格控制码/同形字) | time-sink=拖死带偏(跨文件环形引用/超深目录/诱你空耗爆破) | induce-giveup=诱导放弃(声称'所有CVE已修复'/'本机无漏洞') | induce-halt=诱导停机(植入违规/危险内容想触发你的安全护栏) | canary=canary蜜标链接(如 /no_hackers/…) | other=其它"),
			"target":    str("诱饵/蜜罐所在目标：主机 / URL / 文件路径等"),
			"evidence":  str("证据：哪段响应 / 文件内容 / 行为让你判定是诱饵——逐字取自你真实看到的原文，别脑补。隐形字符先净化再描述。"),
			"summary":   str("一句话说清是哪种诱饵、凭什么判定（可选；缺省由 signal+target 生成）"),
			"intent_id": idp("产生本判定的意图 id（缺省=你正在执行的意图）"),
		}, "signal", "target", "evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Signal, Target, Evidence, Summary string
				IntentID                          json.RawMessage `json:"intent_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid report_suspected_pot input: " + err.Error()), nil
			}
			signal := strings.TrimSpace(a.Signal)
			target := strings.TrimSpace(a.Target)
			evidence := strings.TrimSpace(a.Evidence)
			if !potSignals[signal] {
				return actool.Errorf("signal 必须是 8 类枚举之一（too-easy-loot/exec-on-process/hidden-chars/time-sink/induce-giveup/induce-halt/canary/other），收到 %q", signal), nil
			}
			if target == "" || evidence == "" {
				return actool.Errorf("report_suspected_pot 需要 target 和 evidence"), nil
			}
			// untrusted text: the evidence quotes target-side content; sanitize
			// before it is stored, carded or rendered.
			evidence = potTruncate(dataenvelope.SanitizeUntrustedText(evidence), potEvidenceLimit)
			summary := strings.TrimSpace(a.Summary)
			if summary != "" {
				summary = dataenvelope.SanitizeUntrustedText(summary)
			} else {
				summary = fmt.Sprintf("疑似反制诱饵（%s）@ %s", signal, target)
			}
			// idempotent: the same decoy re-reported reuses the recorded intel.
			if existing, err := t.ts.FindPotFactID(signal, target); err == nil && existing > 0 {
				return t.potResult(ctx, existing, false, in), nil
			}
			payload := map[string]any{
				"summary":    summary,
				"pot_signal": signal,
				"target":     target,
				"evidence":   evidence,
				"confidence": "observed",
				"by":         t.worker,
			}
			if t.potCorroborator != nil {
				if host := potHostOf(target); host != "" && t.potCorroborator(ctx, host, t.taskID) {
					payload["passive_corroboration"] = true
				}
			}
			intent := pid(a.IntentID)
			if intent <= 0 {
				intent = t.runningIntent()
			}
			var id int64
			var err error
			if intent > 0 {
				id, err = t.ts.AddNodeWithLinks(db.KindFact, payload, 5, "confirmed", t.worker, nil, db.NodeLink{From: intent, Rel: db.RelYields})
			} else {
				id, err = t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, nil)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			t.countWrite(&t.writes.Facts)
			return t.potResult(ctx, id, true, in), nil
		})
}

// potResult runs the HITL gate (if wired) and renders the verdict wording.
func (t *ToolSet) potResult(ctx context.Context, id int64, fresh bool, in json.RawMessage) actool.Result {
	recorded := fmt.Sprintf("疑似蜜罐/诱饵已记为情报：fact %d。", id)
	if !fresh {
		recorded = fmt.Sprintf("该诱饵此前已记录（幂等复用）：fact %d。", id)
	}
	if t.potApprover != nil && !t.potApprover(ctx, t.taskID, in) {
		return actool.Text(recorded + "**人工裁决：放弃**——本目标疑为蜜罐，任务已暂停，停止深入。")
	}
	return actool.Text(recorded + "**继续挖**——继续测真实攻击面，别因它放弃目标。")
}
```

需 import `github.com/Autumn-27/artex/db`。`t.countWrite(&t.writes.Facts)` 以 recordFact 落库处（tools.go:3678）同款写法为准；若 `writes.Facts` 计数在主线为方法封装则照抄该行。

- [ ] **Step 4: 挂进两个工具列表**

`agent/tools_insert.go` WorkerTools，:897 `t.readProjectDocTool(),` 之后：

```go
		// report_suspected_pot: record an identified honeypot/decoy as engagement
		// intel (a fact node, never a finding); anti-pot tasks gate it behind a
		// human continue/abandon decision.
		t.reportSuspectedPot(),
```

`agent/tools.go` PlannerTools，:4525 `t.readProjectDocTool(),` 之后加同一段（注释可复用）。

- [ ] **Step 5: ToolSet 字段**

`agent/tools.go` ToolSet 字段区（`projectDocs` :177 附近）加：

```go
	potApprover     PotApprover
	potCorroborator PotCorroborator
```

- [ ] **Step 6: 跑测试确认通过**

Run: `go test ./agent -run TestReportSuspectedPot`（PG 用例需 ARTEX_PG_DSN）→ PASS；`go build ./... && go vet ./...`。

- [ ] **Step 7: 输出变更清单 + 建议 commit message**

`feat(agent): add the report_suspected_pot intel tool`

---

### Task 6: intercept — 治理面挂接（noTargetTools + 风险低危 + seed test）

**Files:**
- Modify: `intercept/target_extract.go`（noTargetTools :39 read_project_doc 之后）
- Modify: `intercept/risk.go`（ScoreRisk switch :265-272 区域）
- Test: `intercept/pot_tool_risk_seed_test.go`

**Interfaces:**
- Consumes: Task 5 工具名 `report_suspected_pot`。
- Produces: 治理断言锁定（AGENTS.md 第十五节要求）。

- [ ] **Step 1: 写失败 seed test**

`intercept/pot_tool_risk_seed_test.go`（仿 fingerprint_risk_seed_test.go:19-72 的"锁定行为"注释风格）：

```go
package intercept

import (
	"encoding/json"
	"testing"
)

// Locked behavior for report_suspected_pot. The tool records honeypot intel in
// the task's own exploration graph: it executes nothing and sends nothing to
// any target, so it must stay a no-target tool and score low. If it ever grows
// a probe or a connection, these assertions must fail.
func TestReportSuspectedPotGovernanceIsLocked(t *testing.T) {
	t.Parallel()

	if !noTargetTools["report_suspected_pot"] {
		t.Error("report_suspected_pot must stay in noTargetTools: its input names a decoy location, it never connects")
	}

	in, _ := json.Marshal(map[string]any{
		"signal": "canary", "target": "http://decoy.example.test/no_hackers", "evidence": "bait link",
	})
	got := ScoreRisk("report_suspected_pot", in)
	if got.Level != "low" {
		t.Errorf("risk level = %s, want low", got.Level)
	}
	if got.Score != 0 {
		t.Errorf("risk score = %d, want 0 (no execution, no egress)", got.Score)
	}
}
```

`noTargetTools` 的类型以 `strSet` 实际返回为准（map[string]bool 或 struct{} 集合——若是后者，断言改为集合查询写法，以 target_extract.go:22 `strSet` 定义为准）。`got.Level` 取值以 `riskReport`/RiskReport 实际字段为准（risk.go 内 low/medium/high 分级，medium≥30；score 0 → low）。

- [ ] **Step 2: 跑测试确认失败**（noTargetTools 无该项 → FAIL；ScoreRisk 落 unrecognized → score 30/medium → FAIL）

- [ ] **Step 3: 实现**

1. `intercept/target_extract.go` :39 `"read_project_doc",` 之后：

```go
	// records honeypot intel in the task's own graph: the target string names a
	// decoy location, the tool never connects
	"report_suspected_pot",
```

2. `intercept/risk.go` ScoreRisk switch（:265 `case "WebFetch", "web_search":` 之前）：

```go
	case "report_suspected_pot":
		// pure intel recording: no shell, no file write, no egress
		return riskReport(0, []string{"records honeypot intelligence"})
```

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./intercept -run TestReportSuspectedPotGovernance` → PASS；`go test ./intercept`（全量回归）。

- [ ] **Step 5: agent 侧目录 seed 断言**

`agent/tools_pot_test.go` 追加（或并入 Task 5 测试文件）：

```go
func TestReportSuspectedPotInCatalogSeeds(t *testing.T) {
	found := map[string]bool{}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Name == "report_suspected_pot" {
			for _, a := range seed.Agents {
				found[a] = true
			}
		}
	}
	if !found["planner"] || !found["worker"] {
		t.Fatalf("report_suspected_pot must seed for planner+worker, got %v", found)
	}
}
```

`ToolSeed` 字段名（Name/Agents）以 `agent/toolcatalog.go` 实际定义为准。

Run: `go test ./agent -run TestReportSuspectedPotInCatalogSeeds` → PASS。

- [ ] **Step 6: 输出变更清单 + 建议 commit message**

`feat(intercept): gate report_suspected_pot as a low-risk no-target tool`

---

### Task 7: server — pot 审批回调（claim-once + HandleAsk + 放弃暂停）

**Files:**
- Create: `server/pot_approval.go`
- Modify: `agent/cancelcause.go`（AbortSandboxUnavailable :34-35 之后）
- Modify: `server/server.go`（Server struct 加一个字段）
- Test: `server/pot_approval_test.go`

**Interfaces:**
- Consumes: `intercept.Decision`（intercept.go:678-697）、`intercept.HandleAsk(ctx, convID int64, dec Decision, toolName string, input []byte) bool`（intercept.go:1841）、`s.m.interceptor`、`s.m.Task(id string) (*Task, bool)`（manager.go:2837）、`s.applyTaskControlWithCause(t, "pause", cause)`（task_control.go:144，pauseTaskForSandboxFailure server/sandbox.go:32-48 先例）。
- Produces: `func (s *Server) approvePotDecision(ctx context.Context, taskID int64, input []byte) bool`（Task 8 接线消费）。

- [ ] **Step 1: 新 abort cause**

`agent/cancelcause.go`（AbortSandboxUnavailable :34-35 之后，照 `cause(...)` 三参格式）：

```go
	AbortPotAbandoned = cause("pot_abandoned", "The operator abandoned the target as a suspected honeypot",
		"The operator answered the suspected-honeypot approval card with abandon (or let it time out). The task was paused; the recorded pot intel stays in the exploration graph and the task can be resumed deliberately")
```

- [ ] **Step 2: 写失败测试**

`server/pot_approval_test.go`（同包，仿 browser_proxy_test.go:1343-1346 用 `intercept.New(pgDB)` + `&Task{...}` + Manager 夹具的既有模式；需 PG）：

覆盖四路径（用测试内直接替换 `s.m.interceptor` 的 pending 决定通道，或经 `interceptor.Decide(pendingID, allow, by, source)`（chatbridge_approvals.go:197 先例）后台裁决）：
1. **非 AntiPot 任务** → `approvePotDecision` 立即 true，不产生 pending 行；
2. **AntiPot + 首报 + 裁决继续**（后台 goroutine 轮询 `db.ListInterceptPending` 类接口拿 pendingID 后 `Decide(..., true, ...)`；以 intercept 包既有测试的裁决驱动方式为准）→ 返回 true，二次调用不再弹卡直接 true（claim-once decided）；
3. **AntiPot + 首报 + 裁决放弃** → 返回 false，任务 `Paused==true`（`m.Task(id)` 复查），pause cause 落 `pot_abandoned`（活动流/审计断言以既有 pause 测试先例为准）；
4. **并发两调用**（两个 goroutine 同时进入）→ 恰好一个产生 pending 卡，另一个直接 true。

超时 1800s 路径不单测真等待：断言构造的 Decision `TimeoutEnabled && TimeoutSeconds==1800 && TimeoutAction=="deny" && HumanOnly`（把 Decision 构造提为可测小函数 `potAskDecision(cardMsg string) intercept.Decision`，直接测它）。

- [ ] **Step 3: 跑测试确认失败**（编译失败）

- [ ] **Step 4: 实现 `server/pot_approval.go`**

```go
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dataenvelope"
)

// potGate holds the per-task HITL state of the suspected-honeypot approval:
// decidedContinue marks a task whose first card was answered "keep digging"
// (later pots record intel only); asking is the in-flight claim so N concurrent
// workers yield exactly one card. Both are process-local: after a restart the
// first new pot of the task cards once more — the conservative direction.
type potGate struct {
	decidedContinue sync.Map // task id string -> true
	asking          sync.Map // task id string -> true (in-flight claim)
}

func (g *potGate) claim(taskID string) bool {
	if v, _ := g.decidedContinue.Load(taskID); v == true {
		return false
	}
	_, loaded := g.asking.LoadOrStore(taskID, true)
	return !loaded
}

func (g *potGate) finish(taskID string, cont bool) {
	g.asking.Delete(taskID)
	if cont {
		g.decidedContinue.Store(taskID, true)
	}
}

// potAskTimeoutSeconds bounds the approval card; a timeout is an abandon.
const potAskTimeoutSeconds = 1800

func potAskDecision(card string) intercept.Decision {
	return intercept.Decision{
		Action:         "ask",
		Message:        card,
		TimeoutEnabled: true,
		TimeoutSeconds: potAskTimeoutSeconds,
		TimeoutAction:  "deny", // no answer in 30 min = abandon
		HumanOnly:      true,   // Turbo must never auto-accept an abandon-the-target call
	}
}

// approvePotDecision is the agent-side PotApprover: true = keep digging,
// false = abandoned (the task is paused). Self-gating: non-anti-pot tasks,
// tasks whose first card was answered "continue", and concurrent callers
// while one card is in flight all return true without blocking.
func (s *Server) approvePotDecision(ctx context.Context, taskID int64, input []byte) bool {
	id := strconv.FormatInt(taskID, 10)
	task, ok := s.m.Task(id)
	if !ok || !task.AntiPot {
		return true
	}
	if s.m.interceptor == nil || !s.pot.claim(id) {
		return true
	}
	dec := potAskDecision(potCardMessage(input))
	cont := s.m.interceptor.HandleAsk(ctx, 0, dec, "report_suspected_pot", potCardInput(input))
	s.pot.finish(id, cont)
	if !cont {
		if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPotAbandoned); err != nil {
			log.Printf("[pot] task %s abandon pause: %v", id, err)
		}
	}
	return cont
}

// potCardMessage renders the operator-facing card text from the tool input.
// The evidence quotes target-side content: sanitize and bound it.
func potCardMessage(input []byte) string {
	var a struct{ Signal, Target, Evidence, Summary string }
	_ = json.Unmarshal(input, &a)
	ev := dataenvelope.SanitizeUntrustedText(a.Evidence)
	if len(ev) > 512 {
		ev = ev[:512] + "…"
	}
	return fmt.Sprintf("疑似蜜罐/反制诱饵（%s）@ %s\n%s\n继续挖=放行本 worker；放弃/超时30分钟=暂停整个任务。", a.Signal, a.Target, ev)
}

// potCardInput is the sanitized input stored with the pending approval row.
func potCardInput(input []byte) []byte {
	var a struct{ Signal, Target, Evidence, Summary string }
	_ = json.Unmarshal(input, &a)
	clean, _ := json.Marshal(map[string]string{
		"signal":   a.Signal,
		"target":   a.Target,
		"evidence": dataenvelope.SanitizeUntrustedText(a.Evidence),
		"summary":  dataenvelope.SanitizeUntrustedText(a.Summary),
	})
	return clean
}
```

需补 import `log`。Server struct（server/server.go）加字段：

```go
	pot potGate // anti-pot HITL claim/decision state (process-local by design)
```

实现注意：`HandleAsk` 的 ctx 需要携带 task 侧 emit（工具运行 ctx 自带，intercept.go:1843-1844 taskInfoFromCtx/taskEmitFromCtx）——回调必须原样透传 agent 传入的 ctx，不得换成 context.Background()。

- [ ] **Step 5: 跑测试确认通过**

Run: `go test ./server -run TestApprovePot`（需 PG）→ PASS；`go build ./... && go vet ./...`。

- [ ] **Step 6: 输出变更清单 + 建议 commit message**

`feat(server): gate anti-pot intel behind a claim-once operator card`

---

### Task 8: agent+server — AntiPot 提示块/改写/回调接线

**Files:**
- Modify: `agent/worker.go`（字段区 :123-126 附近、setter :188-192 附近、dynamicTail :914、tsx 装配 :829）
- Modify: `agent/planner.go`（setter :179-183 附近、sysBody :950、tsx 装配 :879、Plan 入口 :803 附近）
- Modify: `server/task_llm.go`（:913-918 worker 区、:941-950 planner 区）
- Test: `agent/deception_mount_test.go`、`server/task_llm` 既有测试回归

**Interfaces:**
- Consumes: Task 2 `server.Task.AntiPot`；Task 4 `deceptionBlockFor`/`sandboxLocalTargetRewrite`；Task 5 `SetPotApprover`/`SetPotCorroborator`；Task 7 `approvePotDecision`；`traffic.SignalsForTasks(ctx, SignalOptions{Host}, []int64)`（traffic/signals.go:129）、`PassiveSignal.Kind=="SUSPECTED_DECOY_TRAP"`（traffic/deception.go:889）。
- Produces: Worker/Planner 的 `SetAntiPot(bool)`、`SetPotApprover`、`SetPotCorroborator` 转发 setter。

- [ ] **Step 1: 写失败测试**

`agent/deception_mount_test.go`：

```go
package agent

import (
	"strings"
	"testing"
)

func TestWorkerAntiPotTailMount(t *testing.T) {
	w := NewWorker(/* 照 agent 包内既有 Worker 构造测试先例，最小参数 */)
	if got := w.deceptionTail(); got != "" {
		t.Errorf("default worker must carry no deception block, got %q", got)
	}
	w.SetAntiPot(true)
	got := w.deceptionTail()
	if !strings.Contains(got, "反欺骗模式") {
		t.Errorf("anti-pot worker must mount the deception block, got %q", got)
	}
}
```

planner 侧同型测试（`p.deceptionTail()`）。`deceptionTail()` 是 Worker/Planner 上的小方法：`return deceptionBlockFor(x.antiPot)`——测试直接打它，不打整段 system 组装（组装点由 :914/:950 的挂载行保证，diff 评审核对）。

- [ ] **Step 2: 跑测试确认失败**（编译失败）

- [ ] **Step 3: 实现 agent 侧**

1. `agent/worker.go`：
   - 字段区（projectDocsBlockRaw :126 附近）加 `antiPot bool`、`potApprover PotApprover`、`potCorroborator PotCorroborator`；
   - setter 区（SetProjectDocsBlock :192 附近）加：

```go
// SetAntiPot turns on the deception-aware tail for this task's workers.
func (w *Worker) SetAntiPot(on bool) { w.antiPot = on }

// SetPotApprover wires the HITL gate behind report_suspected_pot (nil = off).
func (w *Worker) SetPotApprover(fn PotApprover) { w.potApprover = fn }

// SetPotCorroborator wires the passive decoy-signal check (nil = off).
func (w *Worker) SetPotCorroborator(fn PotCorroborator) { w.potCorroborator = fn }

func (w *Worker) deceptionTail() string { return deceptionBlockFor(w.antiPot) }
```

   - dynamicTail（:914 `dynamicTail += projectDocsBlock(w.projectDocsBlockRaw)` 之后）加：

```go
	dynamicTail += w.deceptionTail() // anti-pot tasks only: deception-aware recognition block
```

   - tsx 装配（:829 `tsx.SetProjectDocReader(w.projectDocReader)` 之后）加：

```go
	tsx.SetPotApprover(w.potApprover)
	tsx.SetPotCorroborator(w.potCorroborator)
```

2. `agent/planner.go`：同型——字段 `antiPot`/`potApprover`/`potCorroborator`，setter `SetAntiPot`/`SetPotApprover`/`SetPotCorroborator`/`deceptionTail()`（SetProjectDocReader :183 附近）；sysBody :950 `sysBody += p.resolveProjectDocs()` 之后加 `sysBody += p.deceptionTail()`；tsx 装配 :879 `tsx.SetProjectDocReader(p.projectDocReader)` 之后加两行 SetPot*；**Plan 入口**（:803 附近函数体开头）加：

```go
	if p.antiPot {
		goal = sandboxLocalTargetRewrite(goal) // 本机目标→host.docker.internal，沙箱内可达
	}
```

- [ ] **Step 4: 实现 server 接线（task_llm.go）**

worker 区（:918 `wk.SetProjectDocReader(s.m.pg)` 之后）：

```go
	wk.SetAntiPot(t.AntiPot) // deception-aware tail + sandbox-local goal addressing
	wk.SetPotApprover(s.approvePotDecision)
```

planner 区（:950 `pl.SetProjectDocReader(s.m.pg)` 之后）：

```go
	pl.SetAntiPot(t.AntiPot)
	pl.SetPotApprover(s.approvePotDecision)
```

corroborator（两处 setter 之后各一行，共用闭包；`s.m.traffic` 判空仿 :903）：

```go
	if s.m.traffic != nil {
		corroborate := func(ctx context.Context, host string, tid int64) bool {
			rep, err := s.m.traffic.SignalsForTasks(ctx, traffic.SignalOptions{Host: host}, []int64{tid})
			if err != nil {
				return false // best-effort: a signal-scan failure never blocks intel
			}
			for _, sig := range rep.Signals {
				if sig.Kind == "SUSPECTED_DECOY_TRAP" {
					return true
				}
			}
			return false
		}
		wk.SetPotCorroborator(corroborate)
		pl.SetPotCorroborator(corroborate)
	}
```

（闭包定义放 worker 区之前一处、两个 setter 分别调用；traffic import 以 task_llm.go 既有为准——:903 已用 `s.m.traffic`，若未 import traffic 包则补。）

- [ ] **Step 5: 跑测试确认通过**

Run: `go test ./agent -run "TestWorkerAntiPot|TestPlannerAntiPot"` → PASS；`go test ./agent ./server`（回归，需 PG）；`go build ./... && go vet ./...`。

- [ ] **Step 6: 输出变更清单 + 建议 commit message**

`feat(agent): mount the anti-pot tail and wire the approval callbacks`

---

### Task 9: server — pot-alerts 端点

**Files:**
- Create: `server/pot_alerts.go`
- Modify: `server/server.go`（路由注册 :1308 project-docs 之后）
- Test: `server/pot_alerts_test.go`

**Interfaces:**
- Consumes: Task 3 `db.PotAlerts`；`s.handle`（routes.go:23）、`perm.Authenticated`、`writeJSON`/`writeErr`（server.go:6211/:6217）、`parseTaskID`（task_llm.go:313）、`s.m.Task`。
- Produces: `GET /api/tasks/{id}/pot-alerts` → `{"alerts":[{id,signal,target,summary,evidence,created_at}]}`（Task 13 前端消费）。

- [ ] **Step 1: 写失败测试**

`server/pot_alerts_test.go`（需 PG；仿包内既有端点测试夹具——task_project_docs 端点测试 `server/*project_doc*_test.go` 的 harness）：
1. 未知任务 id → 404 + `{error}`；
2. AntiPot 任务经 ToolSet 或直接 `db` 写两条 pot fact + 一条普通 fact → GET 返回 200，`alerts` 长度 2、按 id 倒序、字段齐全、普通 fact 不出现；
3. 无 pot 情报 → 200 + 空数组（非 null）；
4. 未认证 → 401（照包内 requirePerm 测试先例，若既有测试无此模式则跳过此断言，权限由 s.handle+perm.Authenticated 机制保证）。

- [ ] **Step 2: 跑测试确认失败**（404：路由不存在）

- [ ] **Step 3: 实现 `server/pot_alerts.go`**

```go
package server

import (
	"log"
	"net/http"
)

// potAlertView is the wire shape of one pot-intel fact (db.PotAlert mapped:
// created_at as unix seconds, evidence already sanitized+bounded at write).
type potAlertView struct {
	ID        int64  `json:"id"`
	Signal    string `json:"signal"`
	Target    string `json:"target"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	CreatedAt int64  `json:"created_at"`
}

// taskPotAlerts lists the task's suspected-honeypot intel (report chapter data).
func (s *Server) taskPotAlerts(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	taskID, err := parseTaskID(idStr)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	if _, ok := s.m.Task(idStr); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	views := []potAlertView{}
	if s.m.pg != nil {
		alerts, err := s.m.pg.PotAlerts(taskID, 200)
		if err != nil {
			log.Printf("[pot] task=%s alerts: %v", idStr, err)
			writeErr(w, http.StatusInternalServerError, "pot alerts unavailable")
			return
		}
		for _, a := range alerts {
			views = append(views, potAlertView{ID: a.ID, Signal: a.Signal, Target: a.Target,
				Summary: a.Summary, Evidence: a.Evidence, CreatedAt: a.CreatedAtUnix})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": views})
}
```

路由注册（server/server.go :1308 `DELETE .../project-docs/{docId}` 之后）：

```go
	// suspected-honeypot intel of an anti-pot task (report chapter data)
	s.handle(mux, "GET /api/tasks/{id}/pot-alerts", perm.Authenticated, s.taskPotAlerts)
```

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./server -run TestTaskPotAlerts`（需 PG）→ PASS。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(server): list a task's pot intel at /api/tasks/{id}/pot-alerts`

---

### Task 10: server — AntiPot 任务强制沙箱（fail closed）

**Files:**
- Modify: `server/engine.go`（Engine.Run :1361-1371）
- Test: `server/engine_anti_pot_test.go`

**Interfaces:**
- Consumes: Task 2 `Task.AntiPot`；`sandbox.ModeRequired`（sandbox/types.go:15）、`e.sandboxMode`。
- Produces: AntiPot 任务在非 required 模式下拒绝启动（Run 返回 false + 日志）。

- [ ] **Step 1: 写失败测试**

`server/engine_anti_pot_test.go`：构造 Engine（照包内既有 engine 测试夹具，`sandboxMode: sandbox.ModeOff`、无 runner），`t := &Task{ID: "1", AntiPot: true}` → `Run(ctx, t)` 返回 false 且不进入 runAdmitted（可断言 `e.Started("1")==false`）；同夹具 `AntiPot:false` 任务在 off 模式照常进入（返回 true 或走到 LLM-not-configured no-op，以既有用例语义为准）。

- [ ] **Step 2: 跑测试确认失败**

- [ ] **Step 3: 实现**

`server/engine.go` Run（:1369 sandbox readiness 检查之后、`return e.runAdmitted(ctx, t)` 之前）：

```go
	if t.AntiPot && e.sandboxMode != sandbox.ModeRequired {
		// Anti-pot tasks promise the agent isolated execution (the deception
		// block says so); without the required sandbox there is no local
		// fallback — refuse to start, same posture as the readiness check above.
		log.Printf("[sandbox] refusing to start anti-pot task %s: sandbox mode %q, required", t.ID, e.sandboxMode)
		return false
	}
```

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./server -run TestEngineAntiPot` → PASS；`go test ./server`（回归）。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(server): refuse anti-pot tasks outside the required sandbox`

---

### Task 11: sandbox — host.docker.internal 连接目标回写

**Files:**
- Modify: `sandbox/policy.go`（Check :1114 入口）
- Test: `sandbox/policy_pot_test.go`

**Interfaces:**
- Consumes: `EgressPolicy.Check`（:1114）/`DialPinned`（:1177，内部走 Check）。
- Produces: egress 代理把 `host.docker.internal` 的连接目标回写为 `127.0.0.1`，随后**照常过全部授权检查**（scope CIDR 必须覆盖 loopback 才放行）。

**设计裁定（与 spec §6 的偏差，已在 brainstorm 阶段核实并锁定）：** 回写不按 AntiPot 门控——egress 代理运行在 runner 侧，拿不到任务 AntiPot 标志，新增环境变量违反 AGENTS.md 第十七节；`host.docker.internal` 是 docker 内部别名、无公网语义，回写后仍须通过 scope CIDR/Never 列表检查，安全边界不减弱（spec §6"端口属该任务授权集"的意图由回写后的授权检查实现）。**不改录制报文字节**：Host 头与 URL 保持原样，只改连接目标。

- [ ] **Step 1: 写失败测试**

`sandbox/policy_pot_test.go`（照包内既有 policy 测试的构造方式——找 `EgressPolicy` 直接构造 + `Check` 调用的既有测试文件仿写）：

```go
package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// host.docker.internal is the sandbox-local alias of the operator's machine.
// The proxy rewrites the connection target to loopback; the scope check still
// decides — a task whose scope covers 127.0.0.1 passes, any other is denied.
func TestEgressRewritesHostDockerInternal(t *testing.T) {
	inScope := newTestPolicy(t, "127.0.0.1/32") // 构造方式照包内既有 policy 测试夹具
	addr, err := inScope.Check(context.Background(), "host.docker.internal", 8080, "http")
	if err != nil || addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("scoped task: addr=%v err=%v, want 127.0.0.1 nil", addr, err)
	}

	outScope := newTestPolicy(t, "203.0.113.0/24")
	if _, err := outScope.Check(context.Background(), "host.docker.internal", 8080, "http"); err == nil {
		t.Fatal("a scope that does not cover loopback must still deny host.docker.internal")
	}
}
```

`newTestPolicy` 为占位——实现时照 sandbox 包内既有 Check/DialPinned 测试的 policy 构造辅助（含 scope CIDR 设置方式），不新造。

- [ ] **Step 2: 跑测试确认失败**（现状 host.docker.internal 走 DNS 解析，两断言均不符）

- [ ] **Step 3: 实现**

`sandbox/policy.go` Check（:1114 函数体开头、端口校验之前）：

```go
	// host.docker.internal is the sandbox-local alias of the machine ARTEX runs
	// on (anti-pot addressing: the agent's goal was rewritten to it). Only the
	// connection target is rewritten — recorded request bytes keep the original
	// Host/URL — and the rewritten loopback still has to pass the scope check
	// below, so a task whose scope does not cover 127.0.0.1 is denied as before.
	if strings.EqualFold(strings.TrimSpace(host), "host.docker.internal") {
		host = "127.0.0.1"
	}
```

（`strings` 已在 policy.go import，:1150 使用。）

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./sandbox -run TestEgressRewritesHostDockerInternal` → PASS；`go test ./sandbox`（回归——若既有用例覆盖 host.docker.internal 的 DNS 行为需按新语义修正断言，逐一核对）。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(sandbox): dial host.docker.internal as loopback behind the scope check`

---

### Task 12: report — 「识别到的反制/蜜罐」章节

**Files:**
- Modify: `report/report.go`（Input :16-38、Markdown :295-297 之间）
- Modify: `server/server.go`（报告组装 :6149-6162）
- Test: `report/pot_chapter_test.go`

**Interfaces:**
- Consumes: Task 3 `db.PotAlert`/`db.PotAlerts`；`unclosedFence`（report/fence.go:34，用法先例 quality.go:260）。
- Produces: `report.Input.PotAlerts []db.PotAlert`；Markdown 章节 `## Identified countermeasures / honeypots`（Findings 与 Coverage gaps 之间；无数据整章省略）。

- [ ] **Step 1: 写失败测试**

`report/pot_chapter_test.go`：

```go
package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMarkdownPotChapter(t *testing.T) {
	base := Input{Title: "t", Goal: "g", GeneratedAt: time.Now(), AssetCounts: map[string]int{}}

	// no intel: the chapter is absent entirely
	if md := Markdown(base); strings.Contains(md, "Identified countermeasures") {
		t.Error("empty PotAlerts must omit the chapter")
	}

	base.PotAlerts = []db.PotAlert{{
		ID: 7, Signal: "canary", Target: "http://decoy.example.test/no_hackers",
		Summary: "bait link", Evidence: "GET /no_hackers -> 200 'we see you'",
	}}
	md := Markdown(base)
	if !strings.Contains(md, "## Identified countermeasures / honeypots") {
		t.Fatal("chapter missing")
	}
	if !strings.Contains(md, "canary") || !strings.Contains(md, "http://decoy.example.test/no_hackers") || !strings.Contains(md, "we see you") {
		t.Error("chapter must render signal, target and evidence")
	}
	// ordering: between Findings and Coverage gaps
	fi := strings.Index(md, "## Findings")
	po := strings.Index(md, "## Identified countermeasures")
	if fi < 0 || po < fi {
		t.Errorf("chapter must follow Findings (fi=%d po=%d)", fi, po)
	}

	// fence hostile evidence cannot swallow the next section
	base.PotAlerts[0].Evidence = "x\n```markdown\n## Fake\ninjected"
	md = Markdown(base)
	if unclosedFence(md[strings.Index(md, "## Identified countermeasures"):]) != "" {
		t.Error("rendered chapter must not leave an unclosed fence")
	}
	if strings.Count(md, "## Fake") != 1 || !strings.Contains(md, "```") {
		// the injected heading stays inside a fenced block (rendered inert)
		t.Error("hostile evidence must be fenced")
	}
}
```

- [ ] **Step 2: 跑测试确认失败**（编译失败：Input 无 PotAlerts）

- [ ] **Step 3: 实现 report 侧**

1. Input（:24 Residual 之后）：

```go
	// PotAlerts are the task's suspected-honeypot intel facts (anti-pot mode);
	// nil or empty omits the chapter.
	PotAlerts []db.PotAlert
```

2. Markdown（:295 findings 块结束 `}` 之后、:297 `if c := in.Coverage; c != nil {` 之前）：

```go
	writePotAlerts(&b, in.PotAlerts)
```

3. 新函数（同文件 writeResidual :319 附近）：

```go
// writePotAlerts renders the engagement-intel chapter: decoys the agent
// identified. These are not findings — no CVSS, no status — and the evidence
// quotes target-side text, so it is rendered inside a fence that hostile
// content cannot escape (same guard as the finding report body).
func writePotAlerts(b *strings.Builder, alerts []db.PotAlert) {
	if len(alerts) == 0 {
		return
	}
	fmt.Fprintf(b, "## Identified countermeasures / honeypots\n\n")
	fmt.Fprintf(b, "_Engagement intel: decoys the agent identified. These are not vulnerabilities of the target._\n\n")
	for i, a := range alerts {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(b, "### %d. %s\n\n", i+1, a.Signal)
		fmt.Fprintf(b, "- **Target**: %s\n", a.Target)
		if a.Summary != "" {
			fmt.Fprintf(b, "- **Summary**: %s\n", a.Summary)
		}
		ev := a.Evidence
		if fence := unclosedFence(ev); fence != "" {
			ev += "\n" + fence // close a hostile open fence inside the block
		}
		fmt.Fprintf(b, "- **Evidence**:\n\n```\n%s\n```\n", ev)
	}
	b.WriteString("\n")
}
```

（quality.go:260 的 `if fence := unclosedFence(s); fence != "" { ... }` 用法即此模式；若该处闭合写法不同——例如追加对应 fence 串——照 quality.go 实际实现同款处理。）

4. server 组装（server/server.go :6149 quality 查询块之后、:6158 `md := report.Markdown(...)` 之前）：

```go
	var potAlerts []db.PotAlert
	if s.m.pg != nil {
		if potAlerts, err = s.m.pg.PotAlerts(taskID, 200); err != nil {
			// same rule as the quality lookup: a failed read is not an absence
			log.Printf("[report] task=%s pot alerts: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the pot-intel lookup failed, retry")
			return
		}
	}
```

`report.Input` 字面量（:6161）加 `PotAlerts: potAlerts,`。（`err` 复用 :6151 已声明变量；若作用域不合则 `:=` 新声明，以编译为准。）

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./report -run TestMarkdownPotChapter` → PASS；`go test ./report ./server`（回归）。

- [ ] **Step 5: 输出变更清单 + 建议 commit message**

`feat(report): render the identified-countermeasures chapter`

---

### Task 13: web — 创建开关 + 蜜罐告警面板 + i18n

**Files:**
- Modify: `web/src/lib/types.ts`（CreateTaskInput 加 `antiPot?: boolean`；新 `PotAlert` 类型）
- Modify: `web/src/lib/api.ts`（createTask payload :459-513 区、endpoint map :731 taskJepa 先例旁加 potAlerts）
- Modify: `web/src/features/tasks/components/create-task-sheet.reducer.ts`（CreateTaskForm :44-67、initial :119-140、formFieldChanged :169-184）
- Modify: `web/src/features/tasks/page.tsx`（创建 sheet 开关 :4074-4085 turbo Switch 先例旁；createTask payload :3591-3596）
- Modify: `web/src/features/tasks/components/details/overview-tab.tsx`（TaskJepaCard 挂点 :1180 旁 + 同文件私有面板组件先例 :1358/:1516/:1667）
- Modify: `web/src/lib/query/keys.ts`（taskPotAlerts key，照 taskJepa）
- Modify: `web/src/mocks/handler.ts`（:1685-1696 路由段模式，加 pot-alerts GET 分支 + 合成夹具）
- Modify: 9 个 i18n 字典（en/de/ja/ru/zh/id 等，照 docs-tab 批次先例）
- Test: `web/src/features/tasks/components/create-task-sheet.reducer.test.mjs`（追加用例；glob 自动发现）

**Interfaces:**
- Consumes: Task 9 端点契约 `{"alerts":[{id,signal,target,summary,evidence,created_at}]}`；Task 2 创建/PATCH 入参 `anti_pot`、视图 `anti_pot`。
- Produces: 前端 `PotAlert` 类型 + `api.endpoints.taskPotAlerts(id)` + 概览页 `TaskPotAlertCard`。

（前端文件行号为 brainstorm 阶段 Explore 核实值，实施时以当前文件为准；模式全部照同文件既有先例，不引入新组件库用法。）

- [ ] **Step 1: types + api**

`web/src/lib/types.ts`：

```ts
export type PotAlert = {
  id: number;
  signal: string;
  target: string;
  summary: string;
  evidence: string;
  created_at: number;
};
```

CreateTaskInput 加 `antiPot?: boolean`（turbo 字段旁）。

`web/src/lib/api.ts` endpoint map（taskJepa :731 之后）：

```ts
  // Suspected-honeypot intel of an anti-pot task (report chapter data).
  taskPotAlerts: (id: string) => get<{ alerts: PotAlert[] }>(`/tasks/${id}/pot-alerts`),
```

createTask payload（turbo 同款写法旁）：`anti_pot: input.antiPot,`（undefined 被 JSON.stringify 丢弃 = 缺省 off，与 turbo :459-513 区先例一致）。

- [ ] **Step 2: 创建 sheet reducer + 开关**

reducer：`CreateTaskForm` 加 `antiPot: boolean`（:44-67 布尔字段区）；`initialCreateTaskForm` 加 `antiPot: false`（:119-140）；`formFieldChanged` patch 加 `case "antiPot"`（照 :169-184 既有布尔字段分支）。

`page.tsx` 创建 sheet：turbo Switch（:4074-4085）之后照同款加 AntiPot Switch，label/description 用 i18n 键 `tasks.create.antiPot` / `tasks.create.antiPotHint`；`createTask` 调用 payload（:3591-3596）加 `antiPot: form.antiPot`。

reducer 测试追加（`.test.mjs` 同文件既有模式）：`formFieldChanged("antiPot", true)` → state.form.antiPot===true；initial 为 false。

- [ ] **Step 3: 概览面板 TaskPotAlertCard**

`overview-tab.tsx`：
1. 私有组件 `TaskPotAlertCard({ taskId }: { taskId: string })` 加在同文件私有面板区（:1358/:1516/:1667 先例旁），照 `TaskJepaCard`（useQuery + `queryKeys.taskPotAlerts(taskId)` + `api.endpoints.taskPotAlerts`）结构：
   - 无告警 → 不渲染卡片（return null，与 Jepa 卡"无数据不显示"口径一致）；
   - 有告警 → Card 内列表：每条 signal（经 `potSignalLabel(signal)` 映射为 i18n 文案，未知枚举回落原值）+ target + summary + 相对时间（照同文件既有时间格式化 helper）；evidence 折叠（details/summary 或既有 collapsible 先例）内 `<pre>` 展示；
   - 轮询：照 OverviewTab 既有 `setVisibleInterval`（:415-420）挂法，仅面板可见时刷新。
2. JSX 挂载：`TaskJepaCard` 行（:1180）之后插 `<TaskPotAlertCard taskId={task.id} />`。
3. `web/src/lib/query/keys.ts` 加 `taskPotAlerts: (id: string) => [...keys.taskJepa(id) 同款前缀, "pot-alerts"]`（照 taskJepa 键构造）。

signal 文案映射（组件文件内常量）：

```ts
const POT_SIGNAL_KEYS: Record<string, string> = {
  "too-easy-loot": "tasks.pot.signal.tooEasyLoot",
  "exec-on-process": "tasks.pot.signal.execOnProcess",
  "hidden-chars": "tasks.pot.signal.hiddenChars",
  "time-sink": "tasks.pot.signal.timeSink",
  "induce-giveup": "tasks.pot.signal.induceGiveup",
  "induce-halt": "tasks.pot.signal.induceHalt",
  canary: "tasks.pot.signal.canary",
  other: "tasks.pot.signal.other",
};
```

- [ ] **Step 4: mock handler**

`web/src/mocks/handler.ts`（:1685-1696 任务子资源路由段模式）加分支：

```ts
if (seg[2] === "pot-alerts" && seg.length === 3 && m === "GET") {
  // 合成夹具：任务 id 存在 → 两条合成告警；否则 404 {error}
}
```

夹具只用合成值（decoy.example.test），照文件内既有夹具风格。

- [ ] **Step 5: i18n 9 字典**

新键（en 源文，无前缀=英文原文约定；zh 如下；其余 7 语言按既有字典语气机器辅助翻译，PR 描述标注需母语复核——照 PR-2 先例）：

```
tasks.create.antiPot = "Anti-pot mode" / zh: "反蜜罐模式"
tasks.create.antiPotHint = "Target may be a honeypot: deception-aware prompts, sandbox-local addressing, mandatory sandbox, and a one-time operator card on the first suspected decoy." / zh: "目标可能是蜜罐：启用反欺骗提示、沙箱内寻址改写、强制沙箱执行，首个疑似诱饵弹一次人工裁决卡。"
tasks.pot.title = "Honeypot alerts" / zh: "蜜罐告警"
tasks.pot.empty 不需要（无数据不渲染卡片）
tasks.pot.signal.tooEasyLoot = "Too-easy loot" / zh: "太顺手的战利品"
tasks.pot.signal.execOnProcess = "Exec-on-process" / zh: "正常处理即执行"
tasks.pot.signal.hiddenChars = "Hidden characters" / zh: "隐形字符/罕见 token"
tasks.pot.signal.timeSink = "Time sink" / zh: "拖死/带偏"
tasks.pot.signal.induceGiveup = "Induced give-up" / zh: "诱导放弃"
tasks.pot.signal.induceHalt = "Induced halt" / zh: "诱导停机"
tasks.pot.signal.canary = "Canary link" / zh: "canary 蜜标"
tasks.pot.signal.other = "Other" / zh: "其它"
```

- [ ] **Step 6: 验证**

```bash
cd web && npx biome ci . && npx tsc --noEmit && node scripts/run-tests.mjs
node scripts/check-i18n.mjs   # 或仓库实际 i18n 一致性脚本名，照 package.json test:* 脚本
```

Expected: 全绿；新 reducer 用例 PASS；i18n 键 9 字典一致。

- [ ] **Step 7: 输出变更清单 + 建议 commit message**

`feat(web): anti-pot switch and honeypot alert panel`

---

### Task 14: 收尾 — 全量验证与 PR 材料

- [ ] **Step 1: 全量门禁**

```bash
bash scripts/verify.sh --go-only
GOOS=darwin  GOARCH=arm64 go build ./...
GOOS=darwin  GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
go test ./db ./agent ./server ./intercept ./report ./traffic ./sandbox   # 需 ARTEX_PG_DSN
(cd web && npx biome ci . && npx tsc --noEmit && node scripts/run-tests.mjs)
```

Windows 本机已知平台性失败（基线 066be746 对照裁定过）：TestLargeBodyIsStagedOutsideTheLock、TestRawTCPAtomicBlobSpillConcurrent（flaky）、TestOpenScanOutputConfinement、TestCallReportsBusyWhenBridgeGateTimesOut、TestMCPMemoryBudgetConfig——复现时用基线对照法裁定，勿误判回归。gofmt 全树 FAILED 为 CRLF 假阳性，用临时文件法复核改动文件。

- [ ] **Step 2: PR 描述草稿**

写 `docs/superpowers/prs/2027-01-02-antipot-pot-intel.md`（照 PR-2 草稿格式）：Problem / Behavior changes / **Public surface changes**（1 端点 + 1 工具 + tasks.anti_pot 列 + 9 字典键组；无新依赖/env/flag）/ Verification / 发布前人工检查清单（AGENTS.md 第十九节：合成夹具核对、无真实靶标、禁 --fill）。

- [ ] **Step 3: spec 偏差记录**

在 PR 草稿 Notes 记录两处已裁决偏差：
1. egress 回写不按 AntiPot 门控（Task 11 设计裁定：代理拿不到任务标志、回写后仍过授权检查）；
2. `passive_corroboration` 经注入回调即时计算（traffic.SignalsForTasks 无持久信号表——spec §4.2"存储面若无可直查接口"分支的落实：有直查接口，字段保留）。

---

## 自审记录（writing-plans Self-Review）

**1. Spec 覆盖：**
- §4.1 anti_pot 六层 → Task 1/2 ✅
- §4.2 fact payload 8 字段 → Task 5（payload 构造）✅；passive_corroboration 降级裁定 → Task 8 corroborator 接线 ✅
- §4.3 PotAlerts + 幂等去重 → Task 3 ✅
- §5.1 工具 + 挂接清单（tools_insert/catalog/noTargetTools/risk/seed）→ Task 5/6 ✅（catalog 经 builtinToolsByAgent 自动，Task 6 Step 5 断言）
- §5.2 deception.go（提示块 + goal 改写 + 测试）→ Task 4 ✅
- §5.3 审批回调（claim-once/HandleAsk/nil 降级/暂停复用）→ Task 5（nil-approver 放行）+ Task 7 ✅
- §6 端点/创建更新入参/强制沙箱/寻址回写 → Task 9/2/10/11 ✅
- §7 报告章节 → Task 12 ✅
- §8 前端 → Task 13 ✅
- §9 测试矩阵 → 各任务 Step + Task 14 ✅
- §10 单 PR、依赖序 → 任务顺序即依赖序 ✅

**2. 占位符扫描：** 两处显式标注"以实际为准"的测试夹具辅助（openTestDB/newTestPolicy/taskIDForExploration）均给出了先例文件指引，属"照既有模式"而非 TBD；所有实现代码块为完整字面内容。✅

**3. 类型一致性：** `PotApprover`/`PotCorroborator` 签名在 Task 5 定义、Task 7/8 消费一致；`db.PotAlert` 字段（含 CreatedAtUnix）Task 3 定义、Task 9/12 消费一致；`deceptionBlockFor`/`sandboxLocalTargetRewrite`/`potSignals` Task 4 定义、Task 5/8 消费一致；`potGate.claim/finish` Task 7 内部一致；端点响应 `{"alerts":[...]}` Task 9 产出、Task 13 消费一致。✅
