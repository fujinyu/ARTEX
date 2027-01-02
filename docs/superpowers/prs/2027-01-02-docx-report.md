# PR-4 描述草稿 — DOCX 报告镜像（batch 4）

> 状态：待人工审阅（发布前按 AGENTS.md 第十九节逐项检查）。
> 对应提交（dev 分支，本地未 push）：5a3eb4b5 / 1ee782fd / 5e31f103 / f55aa19f / 42439387 / 53542280 / 5118b124
> 过程文档提交（是否随 PR 发布由维护者裁量）：dc01f896（spec）、235b2a53（plan）
> Spec：docs/superpowers/specs/2027-01-02-docx-report-design.md
> Plan：docs/superpowers/plans/2027-01-02-docx-report.md

---

## 实际 commit 切分（按序，每个中间 commit 可编译）

1. `5a3eb4b5 feat(deps): add fumiama/go-docx for the report docx renderer`（Task 1：go.mod +2 / go.sum +4，仅 fumiama 两行；首个 import 落地后 `go mod tidy -diff` 转绿）
2. `1ee782fd refactor(report): converge the triage, cap and assessment gates into shared pure functions`（Task 2：Markdown 侧零行为变化，证据为一次性 golden-dump 夹具比对：harness 覆盖 8 个渲染签名（`Markdown` / `FindingsMarkdown` / `SingleFindingMarkdown` / `detailedReport` / `detailedReportLimit` / `detailedReportFull` / `staleReportNotice` / `writeAssessment`），新旧两侧的合并 dump 各 79,392 字节且逐字节一致（临时 harness 已删除），另有未改动的既有 Markdown 断言测试；新增 `report/select_findings_test.go` 锁契约）
3. `5e31f103 feat(report): render the docx cover and summary with the shared gates`（Task 3：`report/docx.go` 骨架 + 封面/Summary + `docxDecode` 标准库反解基架）
4. `f55aa19f feat(report): render the findings chapter with severity colors and capped bodies`（Task 4：Finding 章 + 严重度着色 + 等宽正文）
5. `42439387 feat(report): complete the docx mirror with the honeypot, coverage and residual chapters`（Task 5：尾部三节 + `TestWriteDocxSample` 人工复核样例导出）
6. `53542280 feat(server): serve the task report as .docx via ?format=docx`（Task 6：getReport 出口分支 + `filenameToken` 防 header injection + 400/500 语义 + server 测试）
7. `5118b124 feat(web): download the task report as .docx`（Task 7：`api.downloadReportDocx` + 报告页 `.docx` 按钮，零新增 i18n 键）

---

**Title:** `feat: docx report mirror — render the task report as a Word document`

**Body:**

```markdown
## Problem

Task reports are only delivered as Markdown (`GET /api/report`,
renderer `report.Markdown(report.Input)`). Pentest delivery normally
expects an archivable, annotatable Word document, and operators had no
way to get one without hand-converting the markdown.

This is batch 4 of the antifox capability migration (spec:
docs/superpowers/specs/2027-01-02-docx-report-design.md). It adds a
second renderer over the same `report.Input` — a pure-Go docx mirror of
the existing Markdown report, chapter for chapter. The antifox source
rendered docx through a python-docx subprocess bound to enrichment,
per-target grouping and evidence screenshots; those subsystems were
deliberately not ported (mirror tier only, no Python runtime, no LLM
narration).

## Behavior changes

- New renderer `report.Docx(in Input, build string) ([]byte, error)`
  (`report/docx.go`; the only file importing the new dependency):
  cover page (title / task goal / generated-at / build version),
  Summary with the one `Severity | Count` table plus a separate
  `Verification:` quality line, Findings (severity-colored H2s:
  critical/high red, medium orange, low blue, informational gray;
  status, CVSS, assessment paragraphs, stale hint, and the detailed
  report body converted to fenced-marker-free monospace paragraphs),
  Identified countermeasures / honeypots, Coverage gaps and Untested
  surface — the same chapter set and omission rules as the Markdown
  renderer.
- Same-caliber guarantee: docx and Markdown consume the same shared pure
  functions (triage exclusion, severity-stable ordering, `findingCounts`,
  the `reportMaxGaps` cap, the 8 KiB body budget with rune-boundary
  truncation, stale-report hint, assessment field set). The refactor
  commit lifts those judgments out of `Markdown` into package-level pure
  functions; Markdown output stays byte-identical (the Task 2 one-off
  golden-dump diff covered the 8 rendering signatures `Markdown`,
  `FindingsMarkdown`, `SingleFindingMarkdown`, `detailedReport`,
  `detailedReportLimit`, `detailedReportFull`, `staleReportNotice`,
  `writeAssessment`; the old-vs-new combined dumps, 79,392 bytes each, are
  byte-identical, transient harness since removed — plus the untouched
  existing md tests).
- Untrusted-text handling is inherited, not duplicated: the ingest-side
  `SanitizeUntrustedText` chain is unchanged upstream (outside the
  report package), and the renderer keeps the shared `cappedReportBody`
  UTF-8 hardening with the same 8 KiB cap plus `docxStripFences`; docx
  text goes through encoding/xml escaping, and a seed test asserts
  hostile `<`/`&`/fake-tag content round-trips back as plain text only.
- Server: `GET /api/report` gains `?format=docx`. Empty or `md` keeps
  the current response byte-for-byte; unknown values return 400
  (`bad format: …`, validated before task resolution, matching the
  findings-export precedent style). The docx response sets the OOXML
  content type and `Content-Disposition: attachment` with a
  `filenameToken`-sanitized task id (quotes/CR/LF/non-alphanumerics
  flattened; rune-safe 40-rune cap) so no control bytes reach the
  header. A render failure returns 500 with the `{error}` contract and
  logs the task id — no partial deliverable.
- Web console: a `.docx` download button next to the existing md
  download on the report tab (hidden in MOCK/demo builds), using the
  same authenticated blob-download pattern as the findings export;
  zero new locale keys (all three strings pre-exist in all 9
  dictionaries).

## Public surface changes

- 1 new query-parameter **value** on the existing authenticated route
  `GET /api/report`: `format=docx` (no new route, endpoint, flag,
  environment variable, DB migration or settings key).
- 1 new frontend button on the task report tab.
- 1 new Go dependency: `github.com/fumiama/go-docx
  v0.0.0-20250506085032-0c30fd09304b` (AGPL-3.0; compatible with the
  repo-root AGPL-3.0 license — operator approval recorded 2027-01-02;
  transitively pulls `github.com/fumiama/imgsz v0.0.2`, GPL-3.0-only).
- No new agent tools, no new HTTP endpoints, no new env vars.

## Verification

- [x] `bash scripts/verify.sh --go-only --keep-going`: `go mod tidy -diff`,
      `go mod verify`, `go build ./...`, `go vet ./...` PASS. The gofmt
      step reds on the whole tree (known `core.autocrlf=true` checkout
      artifact); all 9 changed/added Go files are gofmt-clean after CRLF
      stripping and are committed as pure LF (byte-level `tr -cd '\r'`
      count = 0 on every batch blob). The full-suite `go test -p 1`
      failures (agent / cmd/artex-mcp-bridge / cmd/artex-runner /
      sandbox / server / traffic, 81 cases) are the documented Windows
      platform issues reproduced at the pre-batch base (symlink
      privileges, long-path temp dirs, `TestExecPython` exits 9009 with
      no local python shim); none are in code paths this batch touches.
- [x] `go test ./report` with `ARTEX_PG_DSN` (from gitignored
      `.env.testpg`) — PASS (`ok github.com/Autumn-27/artex/report`);
      includes the seed locks: chapter-order parity vs Markdown, triage
      exclusions absent, fence-marker stripping, same-cap truncation,
      hostile-XML round-trip.
- [x] Server gate with `ARTEX_PG_DSN`:
      `go test ./server -run 'TestReport|TestFilenameToken' -v` — all
      seven top-level cases RUN + PASS, incl. the batch additions
      `TestReportDocxFormat` (docx headers, 400-before-404 ordering) and
      `TestFilenameToken`. The package-wide `go test ./server` does not
      complete on this Windows box within 15–25 min (561 passes before
      the timeout, 16 failures); every failure is pre-existing: the
      `TestPromoteStagedUploads*` family also fails without PG and
      reproduced at the pre-batch baseline worktree `dc01f896`, the
      intent-loop and target-gated custom-tool failures reproduced
      verbatim there, and `TestScriptToolFailureIsError` is a
      python-probe skip/fail flake in unchanged code (skipped at
      baseline, failed on dev; the batch does not touch
      `customtool*`). None touch code this batch changed (the server
      diff is the `getReport` branch + `filenameToken`). CI runs
      `./server` under `-race` with a 20 min timeout on the server-a/b
      PG shards — that remains the authoritative full-package gate.
- [x] `go test ./report -run TestWriteDocxSample -v` — RUN + PASS; the
      sample docx was exported for the manual review gate (path in the
      checklist below). The binary closes the loop inside the tests
      themselves: `archive/zip` + `encoding/xml` decode of
      `document.xml` plus a `[Content_Types].xml` skeleton check.
- [x] `(cd web && npx tsc --noEmit && node scripts/run-tests.mjs)` —
      692/692 pass. Biome ran clean at Task 7 via the in-repo
      LF-normalized-copy method (repo pins `lineEnding=lf`).
- [x] Cross-builds: `go build ./...` native + `GOOS=windows
      GOARCH=amd64` + `GOOS=darwin GOARCH=arm64` + `GOOS=darwin
      GOARCH=amd64` — all ok.
- [ ] `go test -race ./report ./server` — **not runnable on this
      Windows box** (`CGO_ENABLED=0`, no gcc; same disposition as
      batches 2–3). CI carries `-race` (`scripts/verify.sh --full` /
      the `go` job); green CI run remains the final gate.
- [ ] Manual three-reader check (Word / WPS / LibreOffice) of the
      sample docx — 待人工复核（样本已导出至
      `.superpowers/sdd/2027-01-02-docx-report/task-8-sample.docx`，
      该目录 gitignored，本体不入仓）。
- [ ] Manual click-through of the web button against a live backend —
      deferred from Task 7 to CI/human review.

## Notes

- Spec deviations, both ruled during implementation:
  1. The renderer signature is `Docx(in, build)` rather than the spec
     §4 sketch `Docx(in)`: the cover's Version field needs
     `server.BuildVersion`, and threading it as an argument keeps the
     report package free of a back-reference to server globals.
  2. Spec §7 proposed decoding the rendered docx in tests via
     `server/docextract.go`; the tests instead use a stdlib-only
     decoder (`archive/zip` + `encoding/xml`, `docxDecode` in
     `report/docx_test.go`) — same self-proving loop, zero new deps,
     and it avoids a test-side import from `report` into `server`.
- Deferred review minors are recorded in the SDD ledger
  (`.superpowers/sdd/2027-01-02-docx-report/progress.md`): docx button
  visible label omits the "Download" word (brief-specified), no direct
  assertion of the literal `format=md` value or the docx 500 branch (the
  default empty format's md response is asserted), the zero-findings
  copy lacks a docx-side assertion (behavior at `report/docx.go:147`,
  md-side assertion at `report/report_test.go:557`, same wording on
  both sides) parked as a follow-up test item. The disposition→meaning
  table duplication was converged into `residualDispositions` by the
  final cleanup commit.
- All examples and test fixtures are synthetic: targets are
  demo.example.test / decoy.example.test / a.test, versions 9.9.9-test /
  9.9.9-sample. No real targets, customers or credentials anywhere in
  the diff.
```

---

## 发布前检查清单（人工）

- [ ] 逐条 `git show --stat <sha>` 复核 7 个 commit 的切分与文件归属（按上文清单）
- [ ] `git diff main...dev --stat` 过一遍文件清单：本批代码面全部合成夹具
      （demo/decoy.example.test、a.test、9.9.9-test/sample），无真实靶标 URL、
      客户名、机密；main...dev 同时含批次1–3 与批次5 在途 docs 提交
      （dc01f896..acb7dd38 中非本批的 docs(knowledge) 条目属批次5，另行评审），
      本批已过密检、批次5 docs 已核无真实 DSN/凭据（详见 task-8-report.md）
- [ ] 确认目标仓库为公开仓且本描述不含私有上下文
- [ ] 样例 docx（task-8-sample.docx）**不入仓**——保留在 gitignored 的
      `.superpowers/sdd/2027-01-02-docx-report/` 下，仅人工下载打开
- [ ] Word / WPS / LibreOffice 三阅读器各开一次样本：封面分页、表格边框、
      着色标题、等宽段、长文中文字符不糊 → 待人工复核
- [ ] web 按钮对真实后端的点击冒烟（Task 7 延期项）
- [ ] 禁用 `gh pr create --fill`，用上方人工审阅过的标题与正文
- [ ] 本文件与 docs/superpowers/ 下的 spec、plan 属过程文档，确认是否随 PR 提交或先行排除
