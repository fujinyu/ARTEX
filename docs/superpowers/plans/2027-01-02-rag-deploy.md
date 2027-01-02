# 批次5 PR-5a（部署面）实施计划 — pgvector 数据库镜像与 RAG sidecar

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 ARTEX 捆绑数据库从 `postgres:16-alpine` 统一切换为 `pgvector/pgvector:1.0.0-pg17`（钉定 digest），helm 安全上下文对齐 Debian 基座，compose 增加默认关闭的 RAG embedding sidecar 可选服务，并落盘存量升级与运维文档。

**Architecture:** 纯部署面改动（compose ×3、helm、install.sh、docs），零 Go 生产代码、零迁移、零新环境变量/flag/端点；新增一个跨文件一致性 Go 测试把 6 处镜像引用钉成同一字符串，防止部分改动漂移。后续 PR-5b..5e（迁移、包骨架、检索、ingest、前端）不在本计划内。

**Tech Stack:** docker-compose（YAML）、Helm chart、PostgreSQL 17 + pgvector、HuggingFace text-embeddings-inference（TEI CPU）、Go 标准测试 + `gopkg.in/yaml.v3`（已在模块内）。

**Spec:** docs/superpowers/specs/2027-01-02-knowledge-rag-design.md §9（本计划实现其部署面；两处事实勘误由 Task 5 写回 spec）

## Global Constraints

- 解释说明用简体中文；代码、标识符、日志、commit message、文档正文用英文（OPS.md 现有英文口径）。
- 所有文本文件 UTF-8 无 BOM；换行符交给 `.gitattributes`，不要手工改写。
- `docker-compose*.yml`、`deploy/helm/**`、`install.sh` 属 AGENTS 第五节高危面：**操作者已点名批准本次镜像替换（2027-01-02，"镜像用 pgvector/pgvector"）**；改动严格限于本计划列出的行——镜像引用替换 ×6、helm securityContext 三行+注释一处、新增 sidecar 服务块、文档小节——其余结构一律不动。
- 禁改 `CHANGELOG.md`（其中旧 digest 行 :287 属历史记录，不追改）、`.github/**`（本 PR 无 CI 改动，见勘误事实）、`Dockerfile*`、已合入的 `db/migrations/*`。
- digest 钉定按 AGENTS 第十四节：PR 描述记录新旧 digest 对照（Task 6 的 PR 草稿承载）。
- 零新环境变量、零新 flag、零新 HTTP 端点、零新 Go/npm 依赖；`.env.example` 与 `config.example.json` 不动。compose 的 `profiles:` 不是环境变量。
- 每个任务末尾在 `dev` 分支本地 commit（已授权），**禁止 push**。
- Go 改动（仅测试文件）需过 `gofmt`（LF 归一副本甄别 core.autocrlf 假阳性，批次3既定方法）与 `go vet ./sandbox`；compose 测试为纯文件读取断言，不需要 PG。

## 已核实事实（执行者直接采信，无需重查）

- **新 DB 镜像**：`pgvector/pgvector:1.0.0-pg17`，顶层 index digest `sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061`，含 `linux/amd64` 与 `linux/arm64`（2027-01-02 registry API 核实）。
- **旧钉定值**（本次全部替换）：`postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93`，带 digest 出现在 4 处：`docker-compose.yml:12`（postgres 服务）、`docker-compose.ghcr.yml:30`（同）、`docker-compose.orbstack.yml:7`（`artex-data-init` 一次性容器复用同镜像跑 `/bin/sh -c mkdir`——Debian 基座有 `/bin/sh`，语义不变）、`deploy/helm/artex/values.yaml:243`。裸 tag `postgres:16-alpine` 1 处：`install.sh:410`（`docker create` 拉起本地 pg 容器——本次顺带升级为 tag+digest 钉定）。
- pgvector 镜像与官方 postgres 镜像同 entrypoint/env 契约：`POSTGRES_USER/PASSWORD/DB`、`POSTGRES_HOST_AUTH_METHOD=scram-sha-256`（compose 注释声明隔离自检依赖它）、`PGDATA` 均照常生效；镜像内含 pgvector 扩展（trusted extension，非超级用户可 `CREATE EXTENSION`）。PG16→17 + alpine→Debian：卷**不可原位挂载**（官方镜像明示 collation 不兼容），升级走 dump/restore（Task 4 文档）。
- **TEI sidecar 镜像**：`ghcr.io/huggingface/text-embeddings-inference:cpu-1.9`，index digest `sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d`，**仅 linux/amd64**（cpu-2.x 系 CPU 镜像已停发，404）。服务块必须带 `platform: linux/amd64`；arm64 本机的处置口径写 OPS（Task 4）。
- TEI 容器默认监听 80，健康检查端点 `/health`，但镜像内不保证有 curl/wget——**sidecar 不加 healthcheck**（不臆造工具存在）；模型经容器 ENTRYPOINT 参数传：`command: ["--model-id", "BAAI/bge-m3"]`（dim 1024，spec 已定）；权重缓存挂 `/data`（TEI 官方挂载点）。
- **CI 面零改动**：`ci.yml` 的 PostgreSQL 是 GitHub runner 预装（`&start-postgres` 锚点 `sudo systemctl start postgresql`，ci.yml:126-156，注释明示避免匿名 registry 限流），**不是容器 service**——spec §9 的"CI service 镜像同步换"假设不成立，Task 5 写勘误。runner 上无 pgvector → 批次5语义层测试的向量路径按 spec §6 降级形态在 CI 验证、vector 形态本机 compose 验证。
- 无现成断言挡路：`deploy/helm/test/chartcheck/main.go` 对 postgres 只断言 NetworkPolicy/ServiceAccount，**无 uid 值断言**；`deploy/helm/test/check.sh` 无镜像断言；`sandbox/dockerfile_pins_test.go` 的 release-pin 断言只查 `ARTEX_IMAGE_TAG`；`deploy/helm/` 下**没有 README**（spec 的"helm README 同步"落空，同步面=values.yaml 注释，Task 5 记勘误）；docs/README 全部译本无 postgres 镜像引用（`grep postgres:16 docs/ README*` 零命中）；`sandbox/*_test.go` 的 compose 测试只按服务名取值，新增服务不影响。
- 两个 compose 文件各有 `x-logging: &default-logging` 锚点（docker-compose.yml:4 / docker-compose.ghcr.yml:22），新服务用 `logging: *default-logging`。
- `scripts/backup.sh` 已有恢复先例（其头注释）：`gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'`。
- 本机无 docker/helm/kubectl/shellcheck CLI（Git Bash）：compose 验证靠 Go 测试解析断言；helm 面验证靠 CI 的 helm job（本 PR 触碰 `deploy/helm/**` 必然触发）与 `docker-compose*.yml`/chart 的人工 diff 复读；shell 面用 `bash -n install.sh`。

---

### Task 1: DB 钉定统一 ×6 + 一致性锁测试（TDD）

**Files:**
- Create: `sandbox/compose_db_pins_test.go`
- Modify: `docker-compose.yml:12`、`docker-compose.ghcr.yml:30`、`docker-compose.orbstack.yml:7`、`deploy/helm/artex/values.yaml:243`、`install.sh:410`

**Interfaces:**
- Consumes: 无（首任务）
- Produces: `TestDatabaseImagePinsAreUniform`（后续 Task 在同文件追加 sidecar 断言）；常量 `wantDBImageRef` 成为全仓 DB 镜像引用的单一真值

- [ ] **Step 1: 写失败测试**

创建 `sandbox/compose_db_pins_test.go`：

```go
package sandbox

import (
	"os"
	"strings"
	"testing"
)

// wantDBImageRef is the pinned bundled-database image. The knowledge-base
// migration needs the pgvector extension, so every deployment path must run
// the same image: a partial bump would leave some installs on a plain
// postgres whose migration silently takes the degraded (no-vector) path.
// Update all six references together and keep the digest current (AGENTS
// section 14: record old and new digests in the PR description).
const wantDBImageRef = "pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061"

func TestDatabaseImagePinsAreUniform(t *testing.T) {
	for _, f := range []struct {
		path string
		want int
	}{
		{"../docker-compose.yml", 1},
		{"../docker-compose.ghcr.yml", 1},
		{"../docker-compose.orbstack.yml", 1},
		{"../deploy/helm/artex/values.yaml", 1},
		{"../install.sh", 1},
	} {
		raw, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatalf("read %s: %v", f.path, err)
		}
		text := string(raw)
		if n := strings.Count(text, wantDBImageRef); n != f.want {
			t.Errorf("%s: %d references to the pinned database image, want %d", f.path, n, f.want)
		}
		if strings.Contains(text, "postgres:16-alpine") {
			t.Errorf("%s: stale postgres:16-alpine reference left in place", f.path)
		}
	}
}
```

- [ ] **Step 2: 跑测试确认 RED**

Run: `go test ./sandbox -run TestDatabaseImagePinsAreUniform -count=1`
Expected: FAIL，五个文件各报 "0 references" 与 "stale postgres:16-alpine"。

- [ ] **Step 3: 替换六处引用**

逐文件用编辑器替换（禁止脚本批量改）：

1. `docker-compose.yml:12`、`docker-compose.ghcr.yml:30`、`docker-compose.orbstack.yml:7`：整串 `postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93` → `pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061`（orbstack 行上方注释 "Reuse the base file's pinned postgres image" 仍成立，不改）。
2. `deploy/helm/artex/values.yaml:243`：同上整串替换。
3. `install.sh:410`：`-v artex-pg:/var/lib/postgresql/data postgres:16-alpine)"` → `-v artex-pg:/var/lib/postgresql/data pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061)"`。

- [ ] **Step 4: 跑测试确认 GREEN + 语法门**

Run: `go test ./sandbox -run TestDatabaseImagePinsAreUniform -count=1 && go vet ./sandbox && bash -n install.sh`
Expected: 全绿无输出（vet/bash -n 静默）。

- [ ] **Step 5: Commit**

```bash
git add sandbox/compose_db_pins_test.go docker-compose.yml docker-compose.ghcr.yml docker-compose.orbstack.yml deploy/helm/artex/values.yaml install.sh
git commit -m "feat(deploy): pin the bundled database to the pgvector image"
```

---

### Task 2: helm 安全上下文对齐 Debian 基座

**Files:**
- Modify: `deploy/helm/artex/templates/postgres.yaml:48-52`

**Interfaces:**
- Consumes: Task 1 的新镜像引用（values.yaml 已指向 pgvector）
- Produces: 无代码接口；chartcheck 的 mutation 测试与 ValidatingAdmissionPolicy 由 CI helm job 复核

- [ ] **Step 1: 改三行 uid + 注释**

`deploy/helm/artex/templates/postgres.yaml` 的 pod securityContext 块：

```yaml
      securityContext:
        # The postgres user of the pgvector (Debian-based) image.
        runAsUser: 999
        runAsGroup: 999
        runAsNonRoot: true
        fsGroup: 999
```

（原为注释 "The postgres user of the alpine image." 与三处 `70`。除这四行外该文件零改动——env、probes、mounts 均与基座无关。）

- [ ] **Step 2: 复读 diff 确认范围**

Run: `git diff -- deploy/helm/`
Expected: 仅 postgres.yaml 四处（1 注释 + 3 数字）+ Task 1 已提交的 values.yaml 不再出现在 diff。本机无 helm CLI，渲染与 admission 断言由 CI 的 helm job（lint/render/chartcheck，无集群）覆盖——在 Task 6 的 PR 草稿"验证清单"里标注此依赖。

- [ ] **Step 3: Commit**

```bash
git add deploy/helm/artex/templates/postgres.yaml
git commit -m "fix(helm): run the bundled postgres as the Debian image user 999"
```

---

### Task 3: compose RAG embedding sidecar（默认关闭）+ 服务钉定测试

**Files:**
- Modify: `sandbox/compose_db_pins_test.go`（追加测试函数）
- Modify: `docker-compose.yml`（services 尾部 `artex-egress-proxy` 块后、`networks:` 前插入服务；顶层 `volumes:` 加一行）
- Modify: `docker-compose.ghcr.yml`（同位置插入；该文件结构镜像 base）

**Interfaces:**
- Consumes: Task 1 的 `sandbox/compose_db_pins_test.go`（同包同文件追加）
- Produces: compose 服务名 `rag-embeddings`、面板内 URL `http://rag-embeddings:80`、profile 名 `rag`、卷名 `tei-cache`——Task 4 文档与批次5后续 PR（5d 的 embedder direct 模式）引用这些名字

- [ ] **Step 1: 写失败测试**

在 `sandbox/compose_db_pins_test.go` 追加：

```go
// wantTEIImageRef pins the embedding sidecar. The cpu index of
// text-embeddings-inference covers linux/amd64 only (the cpu-2.x lines
// stopped publishing CPU images), hence the service's platform directive.
const wantTEIImageRef = "ghcr.io/huggingface/text-embeddings-inference:cpu-1.9@sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d"

func TestRagSidecarIsPinnedAndOffByDefault(t *testing.T) {
	for _, file := range []string{"../docker-compose.yml", "../docker-compose.ghcr.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Services map[string]struct {
					Image    string   `yaml:"image"`
					Profiles []string `yaml:"profiles"`
					Platform string   `yaml:"platform"`
					Ports    []string `yaml:"ports"`
					Networks []string `yaml:"networks"`
				} `yaml:"services"`
				Volumes map[string]any `yaml:"volumes"`
			}
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			svc, ok := doc.Services["rag-embeddings"]
			if !ok {
				t.Fatalf("%s: no rag-embeddings service", file)
			}
			if svc.Image != wantTEIImageRef {
				t.Errorf("image = %q, want the pinned TEI cpu image", svc.Image)
			}
			if !slices.Equal(svc.Profiles, []string{"rag"}) {
				t.Errorf("profiles = %v, want [rag]: up must not start it by default", svc.Profiles)
			}
			if svc.Platform != "linux/amd64" {
				t.Errorf("platform = %q, want linux/amd64 (the cpu index is amd64-only)", svc.Platform)
			}
			if len(svc.Ports) != 0 {
				t.Errorf("ports = %v, want none: the panel reaches it on the compose network only", svc.Ports)
			}
			if _, ok := doc.Volumes["tei-cache"]; !ok {
				t.Error("tei-cache volume not declared: model weights would re-download on every recreate")
			}
		})
	}
}
```

（import 追加 `"slices"` 与 `"gopkg.in/yaml.v3"`；文件顶部现有 import 块内加。）

- [ ] **Step 2: 跑测试确认 RED**

Run: `go test ./sandbox -run "TestRagSidecar|TestDatabaseImagePins" -count=1`
Expected: FAIL `no rag-embeddings service`（两个子测试各一次）；pin 测试仍 PASS。

- [ ] **Step 3: 在 docker-compose.yml 插入服务块**

位置：`services:` 内、`artex-egress-proxy` 块之后、顶层 `networks:` 之前：

```yaml
  # Optional local embedding sidecar for the knowledge base (see docs/OPS.md
  # and the batch-5 design spec). Off by default: `up` never starts it.
  # Enable with `docker compose --profile rag up -d`, then point the embedding
  # base_url on the system settings page at http://rag-embeddings:80.
  # First start downloads BAAI/bge-m3 (~2.3 GB) from HuggingFace into the
  # tei-cache volume; pre-populate it for offline hosts (docs/OPS.md).
  # The cpu image line is linux/amd64 only — arm64 hosts use a remote
  # embedding endpoint instead (settings, direct mode).
  rag-embeddings:
    image: ghcr.io/huggingface/text-embeddings-inference:cpu-1.9@sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d
    platform: linux/amd64
    profiles: ["rag"]
    command: ["--model-id", "BAAI/bge-m3"]
    # No host port: only the panel reaches it, on the default network. The
    # first-start download needs that network's route out; sandbox and task
    # networks never see this service.
    networks:
      - default
    volumes:
      - tei-cache:/data
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=64m
    cap_drop:
      - ALL
    security_opt:
      - "no-new-privileges:true"
    pids_limit: 256
    mem_limit: 2g
    cpus: 1.0
    logging: *default-logging
    restart: unless-stopped
```

顶层 `volumes:` 块（`pgdata:` 之后）追加：

```yaml
  tei-cache:
```

- [ ] **Step 4: 在 docker-compose.ghcr.yml 同位置插入同一服务块**

内容与 Step 3 完全一致（该文件同样有 `x-logging: &default-logging` 与顶层 `volumes: pgdata:`；先 `grep -n "volumes:" docker-compose.ghcr.yml` 定位，追加 `tei-cache:`）。注释首行保留 "see docs/OPS.md" 指引即可，不必重复多行说明——两文件注释文案一致更利于后续 diff。

- [ ] **Step 5: 跑测试确认 GREEN**

Run: `go test ./sandbox -run "TestRagSidecar|TestDatabaseImagePins" -count=1 && go vet ./sandbox`
Expected: 全绿。

- [ ] **Step 6: Commit**

```bash
git add sandbox/compose_db_pins_test.go docker-compose.yml docker-compose.ghcr.yml
git commit -m "feat(deploy): add the optional rag embeddings sidecar"
```

---

### Task 4: 存量升级与 sidecar 运维文档（docs/OPS.md）

**Files:**
- Modify: `docs/OPS.md`（§3 Backup and restore 之后追加升级小节；文件尾部新增 sidecar 小节）

**Interfaces:**
- Consumes: Task 1 新镜像引用、Task 3 的服务名/URL/卷名/profile 名
- Produces: 运维口径（后续 PR 引用 "docs/OPS.md, RAG embedding sidecar" 一节）

- [ ] **Step 1: 读挂点**

读 `docs/OPS.md` §3（Backup and restore，约 :70-109）与其后小节标题、文件尾部，确认插入位置与现有标题层级风格（`##`/`###`）。

- [ ] **Step 2: 在 §3 末尾追加升级小节**

```markdown
### Upgrading the bundled database to the pgvector image

The bundled database moved from `postgres:16-alpine` to
`pgvector/pgvector:1.0.0-pg17` (PostgreSQL 16 -> 17 on a Debian base).
The old data volume cannot be mounted by the new image: the two images
disagree on collation ordering and the major versions differ in the
on-disk format, so PostgreSQL refuses to start. Upgrade is dump and
restore, in this order:

1. Back up while the old container is still running: `scripts/backup.sh`
   (compose) — or for Helm, `kubectl exec` the same `pg_dumpall` into a
   local file.
2. Stop the stack and remove the volume: `docker compose down` then
   `docker volume rm <project>_pgdata` (Helm: delete the StatefulSet and
   its `pgdata` PVC after `helm upgrade` changed the image — the
   StatefulSet will not recycle the volume by itself).
3. Start again: the new image initialises an empty 17 cluster.
4. Restore with the command from `scripts/backup.sh`'s header —
   gunzip into `psql` inside the fresh `postgres` service.

External databases are unaffected: the knowledge-base feature only needs
the `vector` extension (PostgreSQL 13+), so a self-hosted PostgreSQL 16
with pgvector installed keeps working. Verify the restore with
`psql -c '\dt'` before deleting any volume backups.
```

- [ ] **Step 3: 文件尾部新增小节**

```markdown
## RAG embedding sidecar

`docker compose --profile rag up -d` starts `rag-embeddings`, a local
CPU embedding router (HuggingFace text-embeddings-inference, pinned by
digest) that serves the OpenAI-compatible `/embeddings` API for the
knowledge base. It is off by default: without the profile nothing
starts and the panel never calls it.

- Reachable inside the compose network only at `http://rag-embeddings:80`
  (no host port). Configure it on the system settings page (embedding
  base URL), together with the model name `BAAI/bge-m3`.
- First start downloads ~2.3 GB of model weights from HuggingFace into
  the `tei-cache` volume. For an offline host, run the same image once
  on a connected machine with the same volume, or copy the model
  directory into the volume:
  `docker run --rm -v <project>_tei-cache:/data ghcr.io/huggingface/text-embeddings-inference:cpu-1.9 --model-id BAAI/bge-m3`
  then `docker cp` out of a throwaway container if the volume came from
  another machine.
- The pinned CPU image is linux/amd64 only. On arm64 hosts, point the
  embedding settings at a remote endpoint instead of this sidecar.
```

- [ ] **Step 4: 复读渲染确认**

人工通读两小节 + `grep -n "rag-embeddings\|tei-cache" docs/OPS.md docker-compose.yml docker-compose.ghcr.yml` 交叉核对名字一致（服务名、URL、卷名、profile）。

- [ ] **Step 5: Commit**

```bash
git add docs/OPS.md
git commit -m "docs(ops): cover the pgvector upgrade path and the rag sidecar"
```

---

### Task 5: spec §9 事实勘误

**Files:**
- Modify: `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md` §9

**Interfaces:**
- Consumes: 计划头"已核实事实"
- Produces: spec 与实际一致（后续 PR-5b..5e 的读者不再被 CI/README 两条误导）

- [ ] **Step 1: 在 §9 末尾追加勘误块**

```markdown
> **勘误（PR-5a 实施核实，2027-01-02）**
> 1. CI 面无 service 镜像可换：ci.yml 用的是 GitHub runner 预装 PostgreSQL
>    （`&start-postgres`，注释明示为避免匿名 registry 限流）。CI 零改动；
>    向量路径在本机 compose + pgvector 验证，CI 恒走 spec §6 的降级形态。
> 2. TEI CPU 路线钉定为 `cpu-1.9@sha256:2538ea1c…`（index 仅含
>    linux/amd64；cpu-2.x 系已停发 CPU 镜像）。arm64 走 remote direct
>    模式，不引入 Ollama 备选。
> 3. deploy/helm/ 下没有 README：同步面为 values.yaml 注释与 docs/OPS.md
>    的升级小节（PR-5a 已落）。
```

（digest 写全值于 PR-5a 计划与本勘误的省略形式均可——勘误块保留省略号即可，权威值在 compose 与测试。）

- [ ] **Step 2: Commit**

```bash
git add docs/superpowers/specs/2027-01-02-knowledge-rag-design.md
git commit -m "docs(knowledge): errate the batch-5 CI and README assumptions"
```

---

### Task 6: 全量门禁 + PR 草稿

**Files:**
- Create: `docs/superpowers/prs/2027-01-02-rag-deploy-pr5a.md`

**Interfaces:**
- Consumes: Task 1-5 全部提交
- Produces: 待人工审阅的 PR 草稿（含 digest 新旧对照，AGENTS §14/§19）

- [ ] **Step 1: 全量校验**

```bash
go test ./sandbox -run "TestRagSidecar|TestDatabaseImagePins|TestComposePanelIsOffTheEgressNetwork|TestComposeDockerMemoryObserveEnv" -count=1
go vet ./sandbox
gofmt -l sandbox/compose_db_pins_test.go   # core.autocrlf 假阳性用 LF 归一副本甄别
bash -n install.sh
bash scripts/test-verify.sh                 # verify.sh 与 CI 对齐自测（不跑镜像面）
git diff --stat f55aa19f..HEAD              # 复核改动范围：6 文件 + 3 文档/测试，无一超纲
```

Expected: 全绿。compose 改动已由 Go 测试解析验证（YAML 合法 + 断言成立）；helm 渲染由 CI helm job 兜底（PR 草稿标注）。

- [ ] **Step 2: 写 PR 草稿**

创建 `docs/superpowers/prs/2027-01-02-rag-deploy-pr5a.md`，含：

- 标题建议：`feat(deploy): move the bundled database to pgvector and gate a local embedding sidecar`
- **Digest 对照表（AGENTS §14 强制）**：
  - DB：旧 `postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93` → 新 `pgvector/pgvector:1.0.0-pg17@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061`（顶层 index，amd64+arm64 已核）
  - 新增 TEI：`ghcr.io/huggingface/text-embeddings-inference:cpu-1.9@sha256:2538ea1c9640d3763b15af668039d24172d063b42337b0c27796fc2be180c78d`（index 仅 amd64，服务带 platform 声明）
- 问题 / 行为变化（捆绑库升级需 dump/restore，指向 OPS 小节；sidecar 默认关闭；install.sh 由裸 tag 变 digest 钉定）
- 公开面增量：0 端点 / 0 flag / 0 环境变量 / 0 依赖；1 compose profile（`rag`）+ 1 compose 服务 + 1 卷
- 验证清单（勾选本机项；标注 Linux/CI 项：helm job、shell job 的 shellcheck install.sh）
- AGENTS §19 发布前检查清单（分支名、diff 无靶标/客户/机密——本 PR 全部为公开镜像与合成配置）
- 状态头：`> 状态：待人工审阅（发布前按 AGENTS.md 第十九节逐项检查）`，对应 commit 清单留占位为"实施后回填"——Task 6 Step 3 用真实 `git log --oneline` 输出回填后才算完成

- [ ] **Step 3: 回填 commit 清单并 Commit**

```bash
git log --oneline f55aa19f..HEAD
git add docs/superpowers/prs/2027-01-02-rag-deploy-pr5a.md
git commit -m "docs(deploy): draft the PR-5a description with the digest ledger"
```

---

## 验收（整计划）

- `TestDatabaseImagePinsAreUniform`、`TestRagSidecarIsPinnedAndOffByDefault` 常绿；
- 六处 DB 引用 + 两处 TEI 引用全部 digest 钉定，仓内（除 CHANGELOG 历史行与 spec/plan 记录文本外）无 `postgres:16-alpine` 活跃引用；
- helm postgres pod 以 999 运行（CI helm job 复核）；
- OPS 升级/侧车两小节成文且名字与 compose 一致；
- PR 草稿含新旧 digest 对照，未 push，等人工审阅。
