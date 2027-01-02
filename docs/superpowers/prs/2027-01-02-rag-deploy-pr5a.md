# PR-5a 描述草稿 — RAG 部署面（pgvector 换库 + 本地嵌入 sidecar）

> 状态：待人工审阅（发布前按 AGENTS.md 第十九节逐项检查）。
> 对应提交（dev 分支，本地未 push）：c32f7d7d / 0542d108 / 76976a23 / 61699742 / 8e771dc7 / 43a72730
> 同分支在途的 batch-4 提交（不属本 PR，见下表标注）：a5b40fbe / 6a3faecf
> Spec：docs/superpowers/specs/2027-01-02-knowledge-rag-design.md（§9 部署面）
> Plan：docs/superpowers/plans/2027-01-02-rag-deploy.md

---

## 实际 commit 切分（按任务归组；真实时序见 `git log --oneline --reverse fed64013..HEAD`，本表不含本草稿提交与其后的措辞修订提交）

| Commit | 归属 | 内容 |
|---|---|---|
| `c32f7d7d feat(deploy): pin the bundled database to the pgvector image` | PR-5a Task 1 | 5 处 DB 引用换钉 pgvector 镜像（compose ×3 / values.yaml / install.sh 裸 tag 升级为 digest）+ `sandbox/compose_db_pins_test.go` 统一定位测试 |
| `0542d108 fix(helm): run the bundled postgres as the Debian image user 999` | PR-5a Task 2 | `deploy/helm/artex/templates/postgres.yaml` securityContext 70→999（alpine→Debian 基座） |
| `76976a23 feat(deploy): add the optional rag embeddings sidecar` | PR-5a Task 3 | 两个主 compose 增加 `rag-embeddings`（profile `rag`、digest 钉定、`platform: linux/amd64`、无宿主端口、`tei-cache` 卷）+ `TestRagSidecarIsPinnedAndOffByDefault` |
| `61699742 docs(ops): cover the pgvector upgrade path and the rag sidecar` | PR-5a Task 4 | `docs/OPS.md` +46：升级小节（dump/restore 四步，line 110）+ RAG sidecar 运维小节（line 202） |
| `8e771dc7 docs(knowledge): errate the batch-5 CI and README assumptions` | PR-5a Task 5 | spec §9 勘误块（评审后经验证的事实修正） |
| `43a72730 docs(knowledge): correct the helm README errata` | PR-5a Task 5 修复轮 | 勘误条目 3 改写成真话：helm README 存在且镜像无关、无过期 postgres 引用 |
| `a5b40fbe refactor(report): converge the docx mirror's duplicated wording and stale locks` | **batch-4，超出本 PR 范围** | report/* 收敛 + docx PR 笔记（随 batch-4 PR 评审，仅因同处 dev 分支出现在区间内） |
| `6a3faecf docs(docx-report): retire the fulfilled duplication park from the PR notes` | **batch-4，超出本 PR 范围** | 同上 |

---

**Title:** `feat(deploy): move the bundled database to pgvector and gate a local embedding sidecar`

**Body:**

```markdown
## Problem

The knowledge-base migration (batch-5 design spec §9) needs the pgvector
extension, and the deployment surface ships a plain
`postgres:16-alpine` at five separate references — four digest-pinned with
`sha256:e7642…` (three compose files and the Helm values) and a bare tag
in install.sh. A partial bump
would leave some installs on a plain postgres whose migration silently
takes the degraded (no-vector) path. Local self-hosted operators also
had no pinned way to run embeddings without sending text to a remote
API.

This PR is the deployment surface of that migration (plan
docs/superpowers/plans/2027-01-02-rag-deploy.md): one image swap done
uniformly, a `TestDatabaseImagePinsAreUniform` tripwire so the six pins
cannot drift, and an optional embedding sidecar that `docker compose
up` never starts by default.

## Image digest ledger (AGENTS section 14)

| Role | Old | New | Verify |
|---|---|---|---|
| Bundled DB | `postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93` | `pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061` | top-level index digest; `linux/amd64` + `linux/arm64` present (registry API, 2027-01-02) |
| Embedding sidecar (new) | — | `ghcr.io/huggingface/text-embeddings-inference:cpu-1.9@sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d` | index covers `linux/amd64` only (the cpu-2.x lines stopped publishing CPU images), so the service declares `platform: linux/amd64` |

## Behavior changes

- Bundled DB image swap at all six references (docker-compose.yml,
  docker-compose.ghcr.yml, docker-compose.orbstack.yml data-init reusing
  the base image, deploy/helm/artex/values.yaml, install.sh — the latter
  moves from a bare `postgres:16-alpine` tag to tag+digest; plus the
  matching pin constant in sandbox/compose_db_pins_test.go). Existing
  deployments cannot attach the old data volume (PostgreSQL 16→17 on-disk
  format + collation change): upgrade is dump and restore, four steps,
  documented in docs/OPS.md "Upgrading the bundled database to the
  pgvector image" (line ~110). External databases are unaffected: the
  feature only needs the `vector` extension (PostgreSQL 13+).
- Helm: the bundled postgres StatefulSet now runs as uid/gid 999 +
  fsGroup 999 (the Debian image user; the alpine user was 70).
  Operators must recycle the pgdata PVC on upgrade — covered in the OPS
  subsection; the StatefulSet does not recycle volumes by itself.
- New optional `rag-embeddings` compose service in docker-compose.yml
  and docker-compose.ghcr.yml: pinned TEI cpu image, gated behind the
  `rag` compose profile (off by default — `up` never starts it), no host
  ports (panel-only, on the default compose network; task and sandbox
  networks never see it), model `BAAI/bge-m3` (dim 1024), endpoint
  `http://rag-embeddings:80`, weights cached in the new named volume
  `tei-cache`. Hardened: read_only rootfs, tmpfs /tmp, cap_drop ALL,
  no-new-privileges, pids/mem/cpu limits.
- `sandbox/compose_db_pins_test.go` (new, test-only): parses the compose
  YAML and fails if any pin drifts, if a stale `postgres:16-alpine`
  reference survives, or if the sidecar loses its profile gate /
  platform pin / volume declaration.

## Public surface changes (AGENTS section 17)

- 0 new HTTP endpoints, 0 new flags, 0 new environment variables,
  0 new dependencies (the test reuses `gopkg.in/yaml.v3`, already a
  module dependency; `slices` is stdlib).
- 1 new compose profile (`rag`) + 1 new compose service
  (`rag-embeddings`) + 1 new named volume (`tei-cache`). The name
  contract (`rag-embeddings` / `tei-cache` / profile `rag` /
  `http://rag-embeddings:80` / `BAAI/bge-m3`) is recorded once here and
  kept identical across compose ×2, OPS and spec.
- Third-party image pins change per the digest ledger above; operator
  approval for the swap recorded 2027-01-02 (high-risk surface, AGENTS
  section 5/14 flow).

## Verification

- [x] `go test ./sandbox -run "TestRagSidecar|TestDatabaseImagePins|TestComposePanelIsOffTheEgressNetwork|TestComposeDockerMemoryObserveEnv" -count=1 -v`
      — all four top-level tests show `=== RUN` and PASS (RagSidecar
      subcases: docker-compose.yml + docker-compose.ghcr.yml;
      DB pins cover all five files; 0.806s ok). Run with
      `ARTEX_PG_DSN` loaded from the gitignored `.env.testpg`.
- [x] `go vet ./sandbox` — clean.
- [x] `gofmt -l sandbox/compose_db_pins_test.go` — clean (no autocrlf
      discrimination needed); committed blobs verified 0 CR bytes
      (`git show <sha>:… | tr -cd '\r' | wc -c` = 0 at c32f7d7d,
      76976a23 and HEAD).
- [x] `bash -n install.sh` — clean. `scripts/test-verify.sh` — ok
      (web CI parity / failure reporting / ARTEX_GO_TEST_P / gofmt
      working-tree checks).
- [x] `git diff --stat fed64013..HEAD` — 13 files (this count excludes the
      draft commit itself; 14 files at the current HEAD), all attributable:
      9 files to this PR (compose ×3, values.yaml, postgres.yaml,
      install.sh, sandbox test, docs/OPS.md, spec) + 4 files from the
      two batch-4 commits riding the same branch (report/*, docx PR
      notes).
- [ ] CI helm job — `helm template` render of the 999 securityContext
      and values digest is the authoritative gate (no local helm).
- [ ] CI shell job — `shellcheck` of install.sh (local gate was
      `bash -n` only).
- [ ] `go test -race ./sandbox` — **not runnable on this Windows box**
      (`CGO_ENABLED=0`, no gcc; same disposition as prior batches). CI
      carries `-race`; a green CI run is the final gate.

## Notes

- Operator decision left open: whether to add a one-line pgvector
  upgrade caveat to deploy/helm/artex/README.md. The README is
  image-agnostic with no stale postgres refs, and touching it is
  outside the operator-approved helm scope for this plan; the OPS
  upgrade subsection already covers the k8s volume-recycling trap.
- The Task-5 spec errata went through a Needs-Fixes round: the plan
  claimed deploy/helm/artex/README.md did not exist; it does (since
  16e4e034, image-agnostic). The errata was rewritten truthfully in
  43a72730 after 8e771dc7.
- The orbstack data-init container keeps reusing the base file's pinned
  DB image; the mkdir shell semantics survive the alpine→Debian switch
  (both ship /bin/sh).
- arm64 self-hosts cannot run the amd64-only TEI cpu index locally;
  OPS routes them to a remote embedding endpoint (settings, direct
  mode) instead.
```

---

## 发布前检查清单（人工，AGENTS §19）

- [ ] 逐条 `git show --stat <sha>` 复核 6 个 PR-5a commit 的文件归属（按上表）
- [ ] `git log --oneline fed64013..HEAD` 与本表一致；确认 a5b40fbe / 6a3faecf 两个
      batch-4 提交在 PR 切分时不落入本 PR diff（同分支在途，按批次各自成 PR）
- [ ] 全 diff 审查：所有镜像均为公开 registry 镜像（docker.io pgvector、ghcr.io
      huggingface），所有配置为合成/占位值；无靶标 URL、客户名、域名、机密、
      DSN、私有仓库引用；分支名 dev→目标分支名无敏感信息
- [ ] 确认目标仓库为公开仓且本描述不含私有上下文
- [ ] 高危面留痕：pgvector 换库为操作者 2027-01-02 具名授权（SDD ledger 记录）；
      digest 新旧对照已按 AGENTS §14 写入正文
- [ ] CI 绿为最终门禁：helm job 渲染、shell job shellcheck、`-race` 全量
- [ ] 禁用 `gh pr create --fill` / `--fill-verbose`，使用上方人工审阅过的标题与正文
