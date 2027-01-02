# PR-3 描述草稿 — AntiPot 任务模式 + 蜜罐情报闭环

> 状态：待人工审阅（发布前按 AGENTS.md 第十九节逐项检查）。
> 对应提交（dev 分支，已落库）：ad3919b6 / ab5e38a7 / 3fa461d1 / 068ba368 / f3486685 / da9811e4 / 9398d527 / 3463e45e / 3944fd91 / 6d5bcaa3
> Spec：docs/superpowers/specs/2027-01-02-antipot-pot-intel-design.md
> Plan：docs/superpowers/plans/2027-01-02-antipot-pot-intel.md

---

## 实际 commit 切分（按序，编译顺序自洽）

> 说明：原计划 12 切分中，`server/server.go` 同时承载 Task 2/7/9/12 的片段，且
> `Server.pot` 字段锚在该文件结构体上，逐任务拆分需要同一文件多版本重写且中间
> commit 无法编译，故服务端四个任务合并为 3463e45e 一条。

1. `ad3919b6 feat(db): add the anti_pot task flag and the honeypot alert store`（Task 1/3）
2. `ab5e38a7 feat(agent): classify honeypot signals and mount the deception block`（Task 4）
3. `3fa461d1 feat(agent): add the report_suspected_pot tool with approver and corroborator`（Task 5）
4. `068ba368 feat(agent): wire deception awareness into planner and worker agents`（Task 7 cancelcause + Task 8）
5. `f3486685 feat(intercept): score report_suspected_pot as a no-target reporting tool`（Task 6）
6. `da9811e4 feat(sandbox): dial host.docker.internal as loopback behind the scope check`（Task 11）
7. `9398d527 feat(report): render the identified-countermeasures chapter`（Task 12 report 侧）
8. `3463e45e feat(server): anti-pot mode — task flag plumbing, one-time decoy ruling card, alerts endpoint and report wiring`（Task 2/7/9 + Task 8 server 接线 + Task 12 server 侧）
9. `3944fd91 feat(server): refuse to start anti-pot tasks without the required sandbox`（Task 10）
10. `6d5bcaa3 feat(web): anti-pot switch and honeypot alert panel`（Task 13）

---

**Title:** `feat: anti-pot task mode — deception-aware agent, operator ruling card, honeypot intel loop`

**Body:**

```markdown
## Problem

The agent currently engages every target at face value. When a target is
a honeypot or decoy, it burns budget chasing planted loot, can be talked
into giving up or halting by injected content, and leaves the operator
no record of the deception attempt.

This is the third batch of the antifox capability migration (spec:
docs/superpowers/specs/2027-01-02-antipot-pot-intel-design.md). It adds
an opt-in anti-pot task mode: a deception-aware system block, a
report_suspected_pot tool that records honeypot signals as engagement
intel, a one-time operator ruling card on the first suspected decoy, and
a honeypot-alert loop through API, console panel and final report.

## Behavior changes

- `tasks.anti_pot` column (additive migration
  `db/migrations/task_anti_pot.sql`); create accepts `anti_pot` as an
  explicit `*bool`, PATCH metadata can toggle it, the task DTO exposes it.
- Anti-pot tasks mount a deception-aware block into both the planner
  system tail and the worker dynamic tail; the planner also rewrites the
  engagement goal framing for the task.
- New agent tool `report_suspected_pot`: reports one of eight deception
  signals (too-easy-loot, exec-on-process, hidden-chars, time-sink,
  induce-giveup, induce-halt, canary, other) with target, summary and
  capped evidence (8 KiB, rune-safe). Deduplicated per
  (task, signal, target); canary reporting excludes common source-file
  extensions so README-style bait is not chased twice.
- The first suspected decoy opens a one-time operator ruling card
  (claim-once gate): approve keeps digging, deny or a 1800 s timeout
  abandons the target and pauses the task with a dedicated
  AbortPotAbandoned cause.
- Passive corroboration: a report is cross-checked against recorded
  traffic signals (SUSPECTED_DECOY_TRAP) through an injected callback,
  so agent claims gain or lose confidence from actual captured traffic.
- Egress: `host.docker.internal` is rewritten to `127.0.0.1` at the
  connection target only — recorded bytes keep the original Host/URL —
  and the rewritten loopback still requires an explicit loopback scope.
- Engine: an anti-pot task refuses to start unless the sandbox runs in
  `required` mode (the deception block promises isolation; there is no
  local fallback).
- Guard/intercept: `report_suspected_pot` joins `noTargetTools` and is
  pre-scored as a zero-risk reporting call.
- Report: a new "Identified countermeasures / honeypots" chapter after
  Findings lists the alerts; evidence renders inside a dynamic-length
  fence so hostile backtick runs in the evidence cannot escape it.
- Web console: anti-pot switch in the create-task sheet (off by
  default, with the sandbox requirement stated in the hint) and a
  honeypot-alert card on the task overview tab (10 s while-visible
  polling, evidence in a collapsible block).

## Public surface changes

- 1 HTTP endpoint, `perm.Authenticated`, standard `{error}` contract:
  `GET /api/tasks/{id}/pot-alerts` (newest-first, empty array not null,
  404 for unknown tasks)
- 1 new builtin agent tool: `report_suspected_pot` (tool catalog seed
  for planner + worker, `noTargetTools` entry, risk pre-score)
- 1 task field across create / PATCH / view: `anti_pot`
- 1 new Markdown report chapter
- 1 additive DB migration (`task_anti_pot.sql`)
- 11 new locale keys across all 9 dictionaries
- No new dependencies, environment variables, flags or build tags.

## Verification

- [x] `go test ./db ./agent ./server ./intercept ./report ./traffic
      ./sandbox` with `ARTEX_PG_DSN` set — every failure reproduced
      identically at the pre-PR base commit 1382156d (Windows platform
      issues, not regressions): TestLargeBodyIsStagedOutsideTheLock,
      TestRawTCPAtomicBlobSpillConcurrent (flaky),
      TestOpenScanOutputConfinement, TestCallReportsBusyWhenBridgeGateTimesOut,
      TestMCPMemoryBudgetConfig, TestDeliveryStateTransitions,
      TestPromoteStagedUploads ×2, TestIngestScanOutputPG (symlink
      privileges); the sandbox FAIL set is 38 vs 39 at baseline (one
      extra baseline flake).
- [x] `go build ./...`, `go vet ./...`, `go mod tidy -diff`,
      `go mod verify`; cross-build ok for darwin/arm64, darwin/amd64,
      windows/amd64.
- [x] gofmt: all changed Go files clean after CRLF stripping (the
      working-tree flags are the known core.autocrlf false positives).
- [x] `(cd web && npx tsc --noEmit && node scripts/run-tests.mjs)` —
      692 pass; biome clean on an LF-normalized copy (repo pins
      lineEnding=lf); `check-i18n.mjs` — all 9 dictionaries aligned;
      locale diff is pure insertion (11 keys × 9 files).
- [ ] CI (Linux runner) green run remains the final gate.

## Notes

- Deviations from the plan, each ruled during implementation:
  1. The `host.docker.internal` loopback rewrite is deliberately not
     gated on anti-pot mode — it is connection-layer only and the
     explicit-loopback scope rule still decides admission.
  2. Passive corroboration is computed live through the injected
     callback rather than persisted (spec §4.2 branch).
  3. The plan's unclosed-fence append for report evidence was defective
     (an inner fence could close the outer wrapper and the trailing
     fence reopen it); replaced with a wrapper fence longer than any
     backtick run in the evidence.
  4. AbortPotAbandoned's short cause text was trimmed to satisfy the
     existing ≤40-rune convention in TestAbortCausesAreWellFormed.
  5. The ruling card's pause cause is asserted indirectly
     (engine.IsPaused + Paused state); the exact cause text is only
     observable on a live run context.
  6. Plan paths for the web task UI were stale; the change landed on
     the current `src/app/(main)/function/tasks/` layout, and the
     PotAlert type follows the TaskJepaView precedent in `api.ts`.
- Non-native locale strings (de / es / fr / id / pt-BR / tr / vi) are
  machine-aided and would benefit from a native-speaker skim; zh-CN and
  zh-TW were written directly.
- All examples and test fixtures are synthetic (decoy.example.test and
  the like); no real targets, customers or credentials anywhere in the
  diff.
```

---

## 发布前检查清单（人工）

- [x] 10 个 commit 已按上文切分落在 dev（见 commit 清单）
- [ ] 推送前逐条 `git show --stat <sha>` 复核切分与文件归属
- [ ] 勾选最后一项前，在 Linux / CI 复核 `bash scripts/verify.sh`（含三平台交叉编译）
- [ ] `git diff main...dev --stat` 过一遍文件清单，确认无真实靶标 URL、客户名、机密
- [ ] 确认目标仓库为公开仓且本描述不含私有上下文
- [ ] 禁用 `gh pr create --fill`，用上方人工审阅过的标题与正文
- [ ] 本文件与 docs/superpowers/ 下的 spec、plan 属过程文档，确认是否随 PR 提交或先行排除
