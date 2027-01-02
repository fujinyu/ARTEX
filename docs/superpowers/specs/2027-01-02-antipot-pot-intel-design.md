# antifox → ARTEX 迁移第三批设计：AntiPot 任务模式 + 蜜罐情报闭环

日期：2027-01-02
状态：已与操作者确认（4 项分叉全部裁决，见第 2 节）
来源：antifox（E:\goproduct\secure\antifox，ARTEX v0.1.1 二次开发分支）蜜罐对抗闭环盘点结论
前序：`docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md`（第一批已交付：停滞节流 + 项目文档）

## 1. 背景与目标

antifox v2.3 的蜜罐对抗是一条跨四包的闭环：认知识别（deception 提示块）、隔离执行
（一次性容器）、诱饵情报记录（report_suspected_pot → fact 节点）、人工审批裁决
（每任务首卡）。ARTEX 主线已有蜜罐检测底座——`traffic/decoy_guessed.go` 的被动
`SUSPECTED_DECOY_TRAP` 信号、`agent/decoy_evidence.go` 的 finding 疑点标注与
prove_goal fail-closed 闸门——但没有"agent 主动上报诱饵情报"的语义面，也没有
pot 告警的审批与产品化出口。

本批目标：把这条闭环按主线架构移植，并补上 antifox 自己缺位的报告章节。

### 非目标

- 不搬 `agent/provenance.go` 控制信令签名（独立防线，另批评估）。
- 不做拖死墙检测与响应头注入（停滞节流已在第一批交付；响应头注入篡改录制
  证据，与主线证据链契约冲突，永久不搬）。
- 不做 egress 白名单额外收紧、不做 MCP 强制入沙箱断言（第 2 节裁决）。
- pot 信号不配 CVSS、不进 findings 表、不参与漏洞统计。
- 不新增环境变量与 flag（AGENTS.md 第十七节）。

## 2. 已确认的设计决策

| 决策点 | 结论 |
|---|---|
| 范围 | 全套 AntiPot 任务模式：任务布尔标志（六层模板）+ 门控欺骗感知提示块 + 寻址改写 + 上报闭环 |
| 沙箱绑定 | 提示/寻址层 + AntiPot 任务强制走主线既有沙箱 runner；出口沿用既有 egress 目标闸门，不额外收紧 |
| 审批触发面 | 仅 AntiPot 任务、每任务首个 pot 信号弹一次卡；非 AntiPot 任务记录后直接放行 |
| 审批语义 | 继续挖 → 放行本 worker；放弃 → 暂停整任务；超时 1800s → 按放弃处理 |
| 审批实现 | 方案 A：`SetPotApprover` 回调 + claim-once 原子抢占 + `intercept.HandleAsk`（rule_id 置 NULL 的专用 ask），不播种内建拦截规则 |
| 可见面 | 报告章节 + `GET /api/tasks/{id}/pot-alerts` + 前端告警面板（全套产品化链路） |

## 3. 共用约定

- **不可信文本**：evidence/summary 来自模型对目标侧内容的转述，落库、进审批卡、
  进报告前一律过 `internal/dataenvelope.SanitizeUntrustedText`；报告渲染再过
  `report/fence.go` 围栏。
- **数据库**：只追加命名迁移（不带数字前缀），本批一个：
  `db/migrations/task_anti_pot.sql`。pot 情报不建新表，落 `exploration_nodes`
  fact 节点。
- **公开面**：新端点 1 个（pot-alerts 列表，`perm.Authenticated`）+ 新 agent
  工具 1 个（`report_suspected_pot`）+ tasks 表新列 `anti_pot`（创建/更新入参
  随之扩展）。无新依赖、无新环境变量。
- **错误处理**：db 层哨兵错误 + `%w` 包装；handler 就地 `writeErr`（`{error}`
  契约）；工具业务失败用 `actool.Errorf` 返回 `(res, nil)`。
- **验证**：`bash scripts/verify.sh --go-only`、`go test ./db ./agent ./server
  ./intercept ./report ./traffic`（需 `ARTEX_PG_DSN`）、三平台交叉编译
  （darwin/arm64、darwin/amd64、windows/amd64）、web 侧 `npx biome ci .` +
  `npx tsc --noEmit` + `node scripts/run-tests.mjs`。

## 4. 数据层

### 4.1 anti_pot 任务标志

命名迁移 `db/migrations/task_anti_pot.sql`：

```sql
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS anti_pot BOOLEAN NOT NULL DEFAULT false;
```

`db/tasks.go` 照 `coverage_enabled` 先例走全：`Task` 字段、`CreateTaskOptions`、
INSERT 列、scan 列、更新路径。`server/dto.go` 与创建/更新 handler 同步。

### 4.2 pot 情报 fact 节点

`report_suspected_pot` 写 `exploration_nodes` 的 `KindFact` 节点（经
`AddNodeWithLinks` + `RelYields` 链接到 intent），payload 约定：

| 字段 | 类型 | 说明 |
|---|---|---|
| `pot_signal` | string | 8 类枚举：`too-easy-loot` / `exec-on-process` / `hidden-chars` / `time-sink` / `induce-giveup` / `induce-halt` / `canary` / `other` |
| `target` | string | 诱饵位置（URL/路径/文件），必填 |
| `evidence` | string | 逐字证据，必填，净化后截断至 8 KiB（rune 边界） |
| `summary` | string | 可选一句话概述，净化 |
| `confidence` | string | 固定 `"observed"` |
| `passive_corroboration` | bool | 可选；落库前按 target host 对照被动 `SUSPECTED_DECOY_TRAP` 信号存储面，命中则置 true。该存储面若无可直查接口，本字段整体降级不做（只保留幂等去重），在实施计划阶段核实后锁定 |

与 findings 的隔离靠 `kind` 区分（findings 查询限定 `kind='finding'`），另在
工具 seed 测试中加"pot fact 不出现在 findings 查询面"的断言。

### 4.3 查询与去重

- `db.PotAlerts(taskID int64, limit int) ([]PotAlert, error)`：
  `kind='fact' AND payload->>'pot_signal' IS NOT NULL`，按 id 倒序；
  `PotAlert` 视图结构体在 db 层定义（不外泄节点原始行）。
- 幂等去重：同任务 + 同 `pot_signal` + 同 `target` 再报 → 返回既有 fact id，
  不新建节点（查询走 payload 匹配，命中即复用）。

## 5. Agent 层

### 5.1 `report_suspected_pot` 工具

- 入参 schema：`signal`（必填，枚举同上）、`target`（必填）、`evidence`（必填）、
  `summary`（可选）、`intent_id`（可选）。
- 行为：净化 → 去重 → 写 fact + RelYields → 若任务为 AntiPot，调用审批回调
  （见 5.3）；返回文本含 fact id 与裁决结果指引（"继续挖真实攻击面"或"任务将
  暂停"）。
- 挂接清单走全（AGENTS.md 第十五节）：
  - `agent/tools_insert.go` planner + worker 工具列表；
  - `agent/toolcatalog.go` `BuiltinToolSeeds` 自动展开；
  - `intercept/target_extract.go` `noTargetTools` 补精确名（纯记录，不发靶标
    流量）；
  - `intercept/risk.go` 风险判定为低危（无 shell、无出站），配 `_seed_test.go`
    锁定：目录遍历断言、noTargetTools 断言、风险类断言、nil-approver 降级断言；
  - 不进 `toolRAGCore`；不进 `intercept/deferrable_builtin.go`。

### 5.2 `agent/deception.go`（新文件）

- `deceptionAwareBlock`：欺骗感知系统提示块，**仅 AntiPot 任务**追加到 planner
  与 worker 系统提示（挂载点与项目文档尾块同链，位置固定保证跨轮稳定）。内容
  按 antifox 语义重写：高危诱饵指纹清单（太顺手的战利品、"正常处理即执行"产物、
  隐形字符/同形字、环形引用/拖死、诱导放弃、诱导停机、canary 蜜标）+ 铁律
  （识破诱饵 ≠ 撤退：记情报、继续测真实攻击面）+ 沙箱内寻址说明
  （host.docker.internal）。文案中"你的命令已在隔离沙箱执行"仅对 AntiPot 任务
  成立，随门控一起出现，无越权承诺。
- `sandboxLocalTargetRewrite(goal string) string`：纯函数，把 goal 文本中
  scheme 前缀的 localhost / 127.x.x.x / [::1] / ::1 主机段替换为
  host.docker.internal，端口路径保留。仅 AntiPot 任务对 planner 可见 goal 应用。
- 同名 `deception_test.go`：改写纯函数用例 + 提示块门控（AntiPot 开/关）用例。

### 5.3 审批回调（方案 A）

- worker/planner 装配点新增 `SetPotApprover(func(ctx, taskID, input) bool)`
  注入（`server/task_llm.go` 接线，同 `SetProjectDocReader` 先例）。
- 回调实现（server 侧）：非 AntiPot 任务直接返回 true；AntiPot 任务经
  claim-once（`sync.Map.LoadOrStore`，每任务仅首个 pot 弹卡）→
  `intercept.HandleAsk`，tool_name=`report_suspected_pot`、rule_id NULL、
  卡面内容（signal/target/净化后 evidence 摘要）；裁决"继续" → true，
  "放弃"/超时 1800s → 暂停整任务并返回 false。裁决结果记入任务级状态，
  同任务后续 pot 不再弹卡、直接记录放行。
- 回调未接线（nil）或无 PG：直接放行记录（干净降级），seed 测试锁定。
- "暂停整任务"复用主线既有任务暂停面（具体挂点在实施计划阶段核实）。

## 6. Server / 代理层

- `GET /api/tasks/{id}/pot-alerts`：`perm.Authenticated`，走 `s.handle`；
  任务不存在 → 404；返回 `[]PotAlert` 视图（id/signal/target/summary/
  created_at，evidence 全文随查随返、已截断至 8 KiB）。
- 任务创建/更新接受 `anti_pot`（DTO + handler 校验，布尔）。
- AntiPot 任务强制沙箱：装配时要求隔离执行环境，沙箱不可用 → 任务启动失败
  （fail closed，与主线隔离自检口径一致）；具体强制位挂点在实施计划阶段核实。
- 代理寻址回写：AntiPot 任务的出站腿中，`host.docker.internal` 且端口属该任务
  授权集 → 连接目标回写 127.0.0.1。**只在 dialer/连接目标层改写，不改录制报文
  字节**（Host 头保持原样，证据链真实；与第一批"不改响应字节"口径一致）。

## 7. 报告层

- `report/report.go` `Markdown` 在 `## Findings` 与 `## Coverage gaps` 之间新增
  `## Identified countermeasures / honeypots` 章节：逐条渲染 signal 类别、
  target、summary、evidence（围栏内），无数据时章节整体省略。
- `report.Input` 扩 `PotAlerts` 字段，由 server 组装点（`Markdown` 调用处）
  填充 `db.PotAlerts` 结果。
- evidence/summary 渲染前过 `unclosedFence` 围栏检查与净化，防不可信文本吞
  章节或注入 Markdown。

## 8. 前端

- 任务创建 sheet：AntiPot 开关（`create-task-sheet.reducer` + `types.ts` +
  `api.ts`），i18n 9 语言字典补键。
- 任务详情**概览标签页**新增"蜜罐告警"面板：列表展示 signal（枚举译为文案）/
  target/summary/时间，复用既有卡片组件与查询缓存原语；数据源
  `GET /api/tasks/{id}/pot-alerts`，走 `apiFetch` + `{error}` 还原；mock
  handler 补合成夹具。
- reducer + 同名 `.test.mjs`；`check-i18n` 一致性过。

## 9. 测试

- `db`：迁移生效、`PotAlerts` 查询、幂等去重、findings 查询面不含 pot fact
  （需 PG）。
- `agent`：工具 seed 测试（目录/noTargetTools/风险类/nil-approver 降级）、
  审批回调四路径（claim-once、继续、放弃、超时）、goal 改写纯函数、提示块
  门控。
- `server`：pot-alerts 端点契约（200/404/权限）、anti_pot 创建/更新入参、
  代理寻址回写单测（授权端口命中/未命中）。
- `report`：章节渲染（有/无数据）、围栏与净化 golden 用例。
- `web`：reducer 测试、`tsc`、`biome ci`、`run-tests.mjs`、i18n 一致性。
- 全量：`verify.sh --go-only` + 三平台交叉编译。

## 10. 实施与验收顺序

单 PR 交付（同一能力闭环，拆开无独立验收价值）；实施计划按依赖序拆任务：
db 迁移与查询 → agent 工具与审批回调 → server 端点与寻址回写 → report 章节 →
前端。每个任务过 SDD 评审闭环。PR 描述点名公开面变化（1 端点 + 1 工具 +
tasks 新列）。

## 11. 风险与缓解

| 风险 | 缓解 |
|---|---|
| evidence 携带目标侧注入文本进审批卡/报告 | 三重防线：SanitizeUntrustedText 落库前、卡面摘要净化、报告围栏 |
| 审批卡超时把任务挂死 | 1800s 超时按放弃处理（暂停任务），不无限阻塞 worker |
| claim-once 状态在进程重启后丢失 | 可接受：重启后同任务再报 pot 会再弹一次卡，裁决语义不变（保守方向） |
| host.docker.internal 回写误伤非授权端口 | 回写条件带"端口属授权集"约束，未命中不改写、走既有 egress 闸门 |
| AntiPot 强制沙箱在无 runner 环境不可用 | fail closed：任务启动失败并给出明确错误，不降级为无沙箱执行 |
| antifox 报告章节缺位、无可照搬实现 | 章节按主线 report.Markdown 既有结构新写，数据源即 PotAlerts，测试覆盖有/无数据两态 |
