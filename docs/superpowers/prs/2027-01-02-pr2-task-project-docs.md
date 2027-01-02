# PR-2 描述草稿 — task project documents

> 状态：待人工审阅（发布前按 AGENTS.md 第十九节逐项检查）。
> 对应提交（dev 分支）：4b993258 / 20c7ea3a / b30eee63 / 949bed68 / 1382156d
> Spec：docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md §5

---

**Title:** `feat: task project documents — upload, extraction, prompt injection, read tool, UI tab`

**Body:**

```markdown
## Problem

Tasks currently carry their authorization scope, test rules and scoring
criteria only as a free-text goal description. Operators had no way to
attach the actual project documents (authorization letters, scope lists,
scoring rules) so that the agent reasons over them.

This is the second batch of the antifox capability migration (spec:
docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md §5).
The response-header injection and RAG flags from the source branch were
deliberately not ported — they conflict with the evidence-chain contract
and belong to a later batch.

## Behavior changes

- New table `task_project_docs` (additive named migration
  `db/migrations/task_project_docs.sql`, FK to tasks with ON DELETE
  CASCADE). Document text is stored only after extraction +
  untrusted-text sanitization.
- Upload of per-task project documents in 7 formats
  (md / txt / csv / json / yaml / docx / pdf):
  - docx: stdlib `archive/zip` + `encoding/xml`, namespace-suffix match
    on `w:t` / `w:p`; rejects non-zip and missing main part.
  - pdf: text layer via `github.com/ledongthuc/pdf` (approved new
    dependency, pure Go); encrypted / text-less PDFs return a readable
    400 instead of storing an empty document.
- Operator project documents are hard-injected into both the planner
  system tail and the worker dynamic tail, re-read from DB each round,
  capped at 24 KiB with a rune-boundary truncation marker. The block is
  framed as data-not-instructions: it may never widen authorization.
- New read-only agent tool `read_project_doc` ({doc_id} → sanitized
  full text, truncated at 100 KiB), task-scoped; degrades to an
  "not enabled" message when no store is attached.
- New task-detail "project documents" tab in the web console (upload,
  list, delete with confirm; the to-context toggle is fixed at upload —
  switching is delete + re-upload this batch).

## Public surface changes

- 3 HTTP endpoints, all `perm.Authenticated`, standard `{error}`
  contract:
  - `POST   /api/tasks/{id}/project-docs` (multipart; 16 MiB per file
    enforced via MaxBytesReader, 20 docs per task, extension whitelist)
  - `GET    /api/tasks/{id}/project-docs`
  - `DELETE /api/tasks/{id}/project-docs/{docId}`
- 1 new builtin agent tool: `read_project_doc` (tool catalog seed,
  planner + worker tool lists, `noTargetTools` entry — inputs carry no
  target).
- 1 new Go dependency: `github.com/ledongthuc/pdf` (no new env vars,
  flags or build tags).
- 1 new locale key group across all 9 dictionaries.

## Verification

- [x] `go test ./server ./agent ./intercept ./db` (db cases need
      `ARTEX_PG_DSN`)
- [x] mutation check on the upload size-limit test (removing
      MaxBytesReader flips it FAIL → confirms the test is discriminating)
- [x] `(cd web && npx tsc --noEmit && node scripts/run-tests.mjs)` —
      691 pass; i18n consistency check: 3111 keys × 9 locales
- [x] `go build ./...`, `go vet ./...`, `go mod tidy -diff` pass;
      cross-build ok for darwin/arm64, darwin/amd64, windows/amd64.
      Local `verify.sh --go-only` gofmt failure is the known
      core.autocrlf whole-tree false positive — all 25 changed Go
      files are gofmt-clean after CRLF stripping. The 5 test failures
      (traffic x2, agent x1, mcp-bridge x1, artex-runner x1) were
      reproduced identically at the pre-PR base commit and are
      Windows platform issues, not regressions.
- [ ] CI (Linux runner) green run remains the final gate.

## Notes

- Reviews: upload path got two fix rounds (streamed size cap, filename
  sanitization via `filepath.Base` + `SanitizeUntrustedText` with
  empty-name fallback); all findings addressed.
- Non-zh/en locale strings are machine-aided and would benefit from a
  native-speaker skim.
- All examples and test fixtures are synthetic; no real targets or
  customer documents anywhere in the diff.
```

---

## 发布前检查清单（人工）

- [ ] 勾选第三个验证项前，在 Linux / CI 复核 `verify.sh --go-only` 与三平台交叉编译
- [ ] `git diff main...dev --stat` 过一遍文件清单，确认无真实靶标 URL、客户名、机密
- [ ] 确认目标仓库为公开仓且本描述不含私有上下文
- [ ] 禁用 `gh pr create --fill`，用上方人工审阅过的标题与正文
- [ ] 本文件属草稿，不随 PR 提交（或提交前删除/移动）
