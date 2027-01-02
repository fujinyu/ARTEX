# PR-5b 双层 RAG：迁移 + knowledgebase 包骨架 + embedder 双路配置 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 落地知识库数据模型（4 个追加式迁移）、`db/` 持久层、启动向量探针、`knowledgebase/` 包骨架（分块纯函数 + OpenAI 兼容 embedder 客户端 + 配置装载）与 settings 五处联动面，为 PR-5c 检索与 PR-5d ingest 铺好全部底座。

**Architecture:** 迁移按仓库惯例无编号小写下划线命名，`knowledge_chunks.embedding` 列由 DO 块按 `to_regtype('vector')` 产出双形态（`vector(1024)` + HNSW 部分索引 / `jsonb` 影子列）；`db.Open` 迁移后探针翻正 `knowledge_vector_available` 旗标并在扩展后补装时做列形态翻转；embedder 纯 `net/http`，direct（本地 sidecar）与 profile（复用 LLM 档位）两路由 settings 键值面驱动，`knowledge_embed_api_key` 进 `secretSettingKeys` 密文落库。

**Tech Stack:** Go 1.2x、pgx/v5、PostgreSQL（pgvector 可选）、标准库 net/http + httptest。

**Spec:** `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md`（§5 §7 §8 为本计划主体；§9 部署面已由 PR-5a 计划 `docs/superpowers/plans/2027-01-02-rag-deploy.md` 承担）。本计划使 spec 键名勘误一处：settings 键从点号 `knowledge.embed.*` 改为仓库通行的下划线 `knowledge_embed_*`（Task 7 提交勘误块）。

**Series:** PR-5b 不依赖 PR-5a 合入（vector 缺位时 DO 块自动落 jsonb 形态，功能整体降级 ILIKE）；PR-5c/5d/5e 依赖本计划产出的下表接口。

## Global Constraints

- 零新增 Go/npm/Python 依赖；embedder 只用标准库 `net/http`。
- 迁移文件只可追加新文件，禁触碰 `db/migrations/` 既有文件（CI 硬 gate）；新迁移用无编号小写下划线名，`-- depends-on:` 只写在文件顶部连续注释块内。
- 不改 `db/schema.sql`（新表由迁移创建；`set_updated_at()` 函数已在 schema.sql:7-9）。
- 不改 `web/`（前端 `Settings` interface 新字段归 PR-5e 一并做）。
- 不新增环境变量、不动 `.env.example` / `config.example.json`。
- 解释用简体中文；代码、标识符、日志、注释、commit message 用英文；UTF-8 无 BOM，换行交给 git。
- 实施在 `dev` 分支逐任务本地 commit，**禁止 push**。
- PG 测试注入：`cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ...`；`.env.testpg` 已 gitignored，凭据禁止写入任何持久文本。
- 本机 Windows 已知假阳性：gofmt/biome 的 CRLF 噪声按批次3/4 方法甄别；`go test -run` 过滤必须 `-v` 看到 RUN/PASS 才算执行。
- 高危面豁免说明：本计划四个新迁移属 spec 已批准的追加（pgvector 镜像替换已由操作者点名批准于 PR-5a）；除列出的改动文件外禁止顺手改任何东西。

## 已核实事实（2027-01-02 五路探查，写计划时的现场行号；执行时以 grep 现场为准）

- 迁移加载：`db/migrate.go:22-23` go:embed `migrations/*.sql`；`:102` 0049 冻结；无编号名 identity 与 `-- depends-on:` 解析 `:106,160-166,187-254`；schema.sql 先行、迁移后行（`db/db.go:638-652`）。
- 无迁移用过 `to_regtype`/`pg_type` 守卫（grep 0 hits）——DO 块新模式，先例形状：`0046_task_path_request_reason.sql:2-13`（pg_attribute+regclass）、`0049_drop_unused_indexes.sql:31-80`（to_regclass）。
- `set_updated_at()` 定义 `db/schema.sql:7-9`；触发器先例 `db/migrations/0028_proxy_pool.sql:33`。
- `task_project_docs.sql` 全文无触发器（14 行，形状即本计划 docs 表模板）；列 DEFAULT 开关先例 `task_anti_pot.sql:4`。
- settings 表 `db/schema.sql:365-369`（key/value/updated_at）；`GetSetting` `db/settings.go:20`（secret 键自动解密 `:28-31`）、`SetSetting` `:50`、`SetSettingsAtomic` `:61`、`SaveSettings` `:67`、`InsertSettingIfAbsent` `:110`、`GetBool` `:337`。
- 机密面 `db/secrets.go`：白名单 `secretSettingKeys` `:106`（现 7 项）、列派生 `secretSettingColumns()` `:108`、`enc:v1:` 前缀 `:24-35`；计数钉死测试 `db/secrets_test.go:154,261`。
- putSettings：`server/server.go:5229`，匿名指针字段 req struct `:5230-5272`；写前枚举校验先例 `noise_profile` `:5327-5334`；range 校验 `triage_profile_id` `:5340-5351`；NUL 循环 `:5288-5307`；masked-secret 保留 `:5310,5357-5358`；values 装配 `:5382-5413`；GET 装配 `settingsPayloadContext` `:5121-5190`（`brave_key_set` 回显先例）；`saveSettings` `server/manager.go:1002-1082`；键常量区 `server/manager.go:496-547`。
- 写前拒绝断言先例：`server/settings_validate_test.go:41` `TestPutSettingsRejectsBeforeWrite`。
- LLM 档位：`db/config.go:17-92` `LLMProfile`（APIKey/Proxy 读时解密 `:129-149`）；`ProfileByID` `:216`。
- `llmpool.Registry`（`llmpool/health.go:108-145`）按任意 int64 id 泛用（本计划不接，5d 队列复用）。
- PG 测试助手：`db.SkipPGUnavailable` `db/testpg.go:20`、`db.SuffixTestDatabase` `db/db.go:123`（TestMain 已建派生库）。
- 路由 401 全表（`server/routes_test.go:139-155`）经 perms map 自动覆盖——本计划无新路由，不受影响。

## 本计划产出的接口（PR-5c/5d/5e 按此消费，命名不得漂移）

- `db` 包：常量 `SettingKnowledgeEmbedMode/SettingKnowledgeEmbedProfileID/SettingKnowledgeEmbedBaseURL/SettingKnowledgeEmbedAPIKey/SettingKnowledgeEmbedModel/SettingKnowledgeVectorAvailable`、`MaxKnowledgeChunkRunes = 700`、`KnowledgeEmbedDim = 1024`；类型 `KnowledgeDoc/KnowledgeDocView/KnowledgeChunk/KnowledgeHit`；方法 `InsertKnowledgeDoc`、`GlobalKnowledgeDocUnchanged`、`ListKnowledgeDocs`、`DeleteKnowledgeDoc`、`ClaimUnembeddedChunks`、`SetChunkEmbedding`、`RetryChunkEmbed`、`SkipChunkEmbedForever`、`KnowledgeSemanticSearch`、`LogKnowledgeRetrieval`；哨兵 `ErrKnowledgeDocNotFound`、`ErrVectorUnavailable`。
- `knowledgebase` 包：`ChunkText(text string, maxRunes, overlap int) []string`、常量 `MaxChunkRunes/DefaultOverlap/EmbedDim`、`ModeOff/ModeProfile/ModeDirect`、`ParseEmbedMode`、`EmbedConfig{Mode,ProfileID,BaseURL,APIKey,Model}`、`LoadEmbedConfig(SettingGetter)`、`(EmbedConfig).Ready()`、`EmbedTarget{BaseURL,APIKey,Model,Client}`、`Embed(ctx, EmbedTarget, []string) ([][]float32, error)`、`ErrDimMismatch`、`EmbedError{Kind,Status}`。

## File Structure

| 文件 | 动作 | 职责 |
|---|---|---|
| `db/migrations/knowledge_docs.sql` | Create | 文档表（scope CHECK、global 部分唯一索引、updated_at 触发器） |
| `db/migrations/knowledge_chunks.sql` | Create | 分块表 + 退避列 + embedding 双形态 DO 块 |
| `db/migrations/knowledge_retrieval_logs.sql` | Create | 检索日志表 |
| `db/migrations/task_project_docs_knowledge_link.sql` | Create | 转入回链列 |
| `db/knowledge_migration_test.go` | Create | 迁移形态/约束 PG 断言 |
| `db/knowledge.go` | Create | 类型、常量、docs/chunks/队列/语义检索/日志持久化 |
| `db/knowledge_test.go` | Create | 持久化 PG 单测 |
| `db/knowledge_vector.go` | Create | 启动探针：旗标 + 列形态翻正 |
| `db/knowledge_vector_test.go` | Create | 探针自适应断言 |
| `knowledgebase/chunk.go` / `chunk_test.go` | Create | 分块纯函数 |
| `knowledgebase/embedder.go` / `embedder_test.go` | Create | OpenAI 兼容 /embeddings 客户端（httptest） |
| `knowledgebase/config.go` / `config_test.go` | Create | 模式枚举、配置装载、Ready 判定 |
| `db/secrets.go` | Modify | 白名单 +1 键 |
| `db/secrets_test.go` | Modify | 钉死计数同步（154/261 两处） |
| `db/db.go` | Modify | openWithMigrations 挂探针（1 行调用） |
| `server/server.go` | Modify | putSettings 五处联动 + GET 回显 |
| `server/knowledge_settings_test.go` | Create | 枚举拒绝/密文回环/掩码保留 |
| `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md` | Modify | 追加键名勘误块（只加不改正文） |
| `docs/superpowers/prs/2027-01-02-rag-migrations-pr5b.md` | Create | PR 草稿（不 push） |

---

### Task 1: 四个追加式迁移 + 形态测试

**Files:**
- Create: `db/migrations/knowledge_docs.sql`
- Create: `db/migrations/knowledge_chunks.sql`
- Create: `db/migrations/knowledge_retrieval_logs.sql`
- Create: `db/migrations/task_project_docs_knowledge_link.sql`
- Test: `db/knowledge_migration_test.go`

**Interfaces:**
- Consumes: schema.sql 的 `tasks(id)`、`task_project_docs(id)`、`set_updated_at()`。
- Produces: 下表结构（Task 2 的 SQL 以此为契约）。

- [ ] **Step 1: 写 `db/migrations/knowledge_docs.sql`**（全文照抄）

```sql
-- db/migrations/knowledge_docs.sql
-- Batch-5 RAG: two-tier knowledge documents. scope 'global' is the shared
-- library; scope 'task' is bound to one task. Retrieval predicates span both
-- tiers in a single query (spec 2027-01-02-knowledge-rag-design §5).
CREATE TABLE IF NOT EXISTS knowledge_docs (
    id           BIGSERIAL PRIMARY KEY,
    scope        TEXT NOT NULL CHECK (scope IN ('global','task')),
    task_id      BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT 'manual'
                 CHECK (source IN ('manual','upload','seed','project_doc')),
    content_hash TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((scope = 'task') = (task_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_scope ON knowledge_docs(scope, id);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_task  ON knowledge_docs(task_id, id);
-- Global-tier idempotent upsert target: re-seeding the same content never
-- inflates rows, and manual edits (new hash) surface as new rows instead of
-- overwriting. Scoped to global because task-tier docs may repeat freely.
CREATE UNIQUE INDEX IF NOT EXISTS uq_knowledge_docs_global
    ON knowledge_docs(title, content_hash) WHERE scope = 'global';
CREATE TRIGGER knowledge_docs_set_updated_at BEFORE UPDATE ON knowledge_docs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
```

- [ ] **Step 2: 写 `db/migrations/knowledge_chunks.sql`**（全文照抄）

```sql
-- db/migrations/knowledge_chunks.sql
-- -- depends-on: knowledge_docs.sql
-- Chunked text units of a knowledge doc. content is capped at 700 runes by
-- the application layer (db.MaxKnowledgeChunkRunes); ord preserves order.
-- embed_attempts/next_attempt_at carry the back-fill queue lease (same claim
-- shape as notification deliveries: claim bumps attempts + leases the row).
CREATE TABLE IF NOT EXISTS knowledge_chunks (
    id              BIGSERIAL PRIMARY KEY,
    doc_id          BIGINT NOT NULL REFERENCES knowledge_docs(id) ON DELETE CASCADE,
    ord             INT NOT NULL,
    content         TEXT NOT NULL,
    embed_model     TEXT,
    embedded_at     TIMESTAMPTZ,
    embed_attempts  INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (doc_id, ord)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_pending
    ON knowledge_chunks(id) WHERE embedded_at IS NULL;
-- Embedding column ships in two shapes (spec §5). When the vector type
-- resolves we get a real pgvector column plus an HNSW index over embedded
-- rows only; otherwise a JSONB shadow column keeps the schema complete and
-- the semantic layer stays off via knowledge_vector_available. The startup
-- probe (db/knowledge_vector.go) flips jsonb -> vector when the extension
-- shows up later; shadow rows are never written while the flag is false.
DO $$
BEGIN
    IF to_regtype('vector') IS NOT NULL THEN
        ALTER TABLE knowledge_chunks ADD COLUMN embedding vector(1024);
        CREATE INDEX IF NOT EXISTS knowledge_chunks_embedding_hnsw
            ON knowledge_chunks USING hnsw (embedding vector_cosine_ops)
            WHERE embedding IS NOT NULL;
    ELSE
        ALTER TABLE knowledge_chunks ADD COLUMN embedding JSONB;
    END IF;
END
$$;
```

- [ ] **Step 3: 写 `db/migrations/knowledge_retrieval_logs.sql`**（全文照抄）

```sql
-- db/migrations/knowledge_retrieval_logs.sql
-- -- depends-on: knowledge_chunks.sql
-- One row per search_knowledge / console retrieval call, hit or not
-- (spec §6.4). query is sanitized by the caller before it lands here.
-- Column trigger_kind instead of the spec's "trigger" to stay clear of the
-- SQL keyword (plan ruling; spec errata block records it).
CREATE TABLE IF NOT EXISTS knowledge_retrieval_logs (
    id           BIGSERIAL PRIMARY KEY,
    query        TEXT NOT NULL,
    mode         TEXT NOT NULL CHECK (mode IN ('semantic','keyword','keyword_fallback')),
    top_k        INT NOT NULL,
    hits         JSONB NOT NULL DEFAULT '[]',
    task_id      BIGINT,
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('agent','console')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_retrieval_logs_task
    ON knowledge_retrieval_logs(task_id, id);
```

- [ ] **Step 4: 写 `db/migrations/task_project_docs_knowledge_link.sql`**（全文照抄）

```sql
-- db/migrations/task_project_docs_knowledge_link.sql
-- -- depends-on: knowledge_docs.sql
-- Traceability pointer written by the "转入知识库" action (spec §5.4): the
-- to_context hard-injection channel stays untouched; this column only records
-- the knowledge doc a project doc was promoted into.
ALTER TABLE task_project_docs
    ADD COLUMN IF NOT EXISTS knowledge_doc_id BIGINT
    REFERENCES knowledge_docs(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_task_project_docs_kdoc
    ON task_project_docs(knowledge_doc_id) WHERE knowledge_doc_id IS NOT NULL;
```

- [ ] **Step 5: 写形态测试 `db/knowledge_migration_test.go`**

```go
package db

import (
	"context"
	"testing"
	"time"
)

// The whole feature must survive a fresh database that has no pgvector
// extension: the DO block falls back to the JSONB shadow column and every
// other constraint still holds. When the extension IS present (CI with the
// pgvector image) the same assertions run on the vector shape.
func TestKnowledgeSchemaShape(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var vecType bool
	if err := d.pool.QueryRow(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); err != nil {
		t.Fatal(err)
	}
	var colType string
	if err := d.pool.QueryRow(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType); err != nil {
		t.Fatal(err)
	}
	if vecType && colType != "vector" {
		t.Fatalf("extension present but embedding column is %q", colType)
	}
	if !vecType && colType != "jsonb" {
		t.Fatalf("extension absent but embedding column is %q (want jsonb shadow)", colType)
	}
}

func TestKnowledgeDocsConstraints(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// scope/task_id pairing is a table CHECK, not app convention.
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('task','t','h')`); err == nil {
		t.Fatal("task scope without task_id accepted")
	}
	var taskID int64
	if err := d.pool.QueryRow(ctx, `INSERT INTO tasks(description, goal) VALUES ('kd1','g') RETURNING id`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM tasks WHERE id=$1`, taskID) }()
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_docs(scope, task_id, title, content_hash) VALUES ('global',$1,'g','h')`, taskID); err == nil {
		t.Fatal("global scope with task_id accepted")
	}

	// Global tier dedups on (title, content_hash); task tier does not.
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('global','dup','h1')`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE title='dup'`)
		_, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE task_id=$1`, taskID)
	}()
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('global','dup','h1')
		 ON CONFLICT (title, content_hash) WHERE scope = 'global' DO NOTHING`); err != nil {
		t.Fatalf("conflict target must match the partial unique index: %v", err)
	}
	var n int
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM knowledge_docs WHERE title='dup'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("global upsert inflated to %d", n)
	}
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_docs(scope, task_id, title, content_hash) VALUES ('task',$1,'dup','h1')`, taskID); err != nil {
		t.Fatalf("task-tier duplicate of a global pair rejected: %v", err)
	}

	// chunks: UNIQUE(doc_id, ord) and FK cascade.
	var docID int64
	if err := d.pool.QueryRow(ctx, `SELECT id FROM knowledge_docs WHERE title='dup' AND scope='global'`).Scan(&docID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, 0, 'a')`, docID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx,
		`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, 0, 'b')`, docID); err == nil {
		t.Fatal("duplicate (doc_id, ord) accepted")
	}
	if _, err := d.pool.Exec(ctx, `DELETE FROM knowledge_docs WHERE id=$1`, docID); err != nil {
		t.Fatal(err)
	}
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM knowledge_chunks WHERE doc_id=$1`, docID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("chunks survived doc delete: %d", n)
	}
}

func TestProjectDocKnowledgeLinkColumn(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var typ string
	err := d.pool.QueryRow(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'task_project_docs' AND a.attname = 'knowledge_doc_id' AND a.attnum > 0`).Scan(&typ)
	if err != nil {
		t.Fatalf("link column missing: %v", err)
	}
	if typ != "int8" {
		t.Fatalf("knowledge_doc_id type = %q", typ)
	}
}
```

（`testDB(t)` 是 db 包既有测试助手——执行前先 grep `func testDB` 确认真名；若无则按同包既有测试的 `*DB` 获取方式适配，例如直接复用包级已开库或 `DB()` 助手。`tasks` 表最小列名以 schema.sql 现场为准，若 `description/goal` 名不同按现场修正 INSERT。）

- [ ] **Step 6: 跑测试**

```bash
cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ./db -run 'TestKnowledge|TestProjectDocKnowledgeLink' -v
```

Expected: 全部 RUN→PASS（本机 PG 无 vector 扩展时走 jsonb 分支断言）。

- [ ] **Step 7: 门禁 + Commit**

```bash
gofmt -l db && go vet ./db && go build ./...
git add db/migrations/knowledge_docs.sql db/migrations/knowledge_chunks.sql db/migrations/knowledge_retrieval_logs.sql db/migrations/task_project_docs_knowledge_link.sql db/knowledge_migration_test.go
git commit -m "feat(db): add the knowledge base schema with the dual-shape embedding column"
```

---

### Task 2: `db/knowledge.go` 持久层

**Files:**
- Create: `db/knowledge.go`
- Test: `db/knowledge_test.go`

**Interfaces:**
- Consumes: Task 1 表结构；`GetBool`（grep 现场签名后用于旗标读取）。
- Produces: 「本计划产出的接口」列全部 db 侧名。

- [ ] **Step 1: 写失败测试 `db/knowledge_test.go`**

```go
package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func newKnowledgeTestDoc(t *testing.T, d *DB, scope string, taskID int64) int64 {
	t.Helper()
	hash := HashKnowledgeContent("body text")
	doc := &KnowledgeDoc{Scope: scope, TaskID: taskID, Title: t.Name(), Source: "manual", ContentHash: hash}
	id, err := d.InsertKnowledgeDoc(context.Background(), doc, []string{"body", "text two"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, id)
	})
	return id
}

func TestHashKnowledgeContentStable(t *testing.T) {
	a := HashKnowledgeContent("x")
	b := HashKnowledgeContent("x")
	if a != b || len(a) != 64 {
		t.Fatalf("hash unstable or wrong length: %q %q", a, b)
	}
	if HashKnowledgeContent("y") == a {
		t.Fatal("different content same hash")
	}
}

func TestInsertKnowledgeDocRejectsBadShapes(t *testing.T) {
	d := testDB(t)
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "task", Title: "t", ContentHash: "h"}, []string{"a"}); err == nil {
		t.Fatal("task scope without task id accepted")
	}
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "global", Title: "t", ContentHash: "h"}, []string{strings.Repeat("字", MaxKnowledgeChunkRunes+1)}); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	if _, err := d.InsertKnowledgeDoc(context.Background(),
		&KnowledgeDoc{Scope: "global", Title: "t", ContentHash: "h"}, nil); err == nil {
		t.Fatal("empty chunk list accepted")
	}
}

func TestListAndDeleteKnowledgeDocs(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	views, total, err := d.ListKnowledgeDocs(context.Background(), "global", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total < 1 || len(views) < 1 {
		t.Fatalf("list empty: total=%d views=%d", total, len(views))
	}
	var found bool
	for _, v := range views {
		if v.ID == id {
			found = true
			if v.ChunkCount != 2 || v.EmbeddedCount != 0 {
				t.Fatalf("counts wrong: %+v", v)
			}
		}
	}
	if !found {
		t.Fatal("doc not listed")
	}
	if err := d.DeleteKnowledgeDoc(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteKnowledgeDoc(context.Background(), id); !errors.Is(err, ErrKnowledgeDocNotFound) {
		t.Fatalf("second delete err=%v", err)
	}
}

func TestGlobalKnowledgeDocUnchanged(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, id) }()
	hash := HashKnowledgeContent("body text")
	existing, ok, err := d.GlobalKnowledgeDocUnchanged(context.Background(), t.Name(), hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || existing != id {
		t.Fatalf("unchanged detection failed: id=%d ok=%v", existing, ok)
	}
	if _, ok, _ := d.GlobalKnowledgeDocUnchanged(context.Background(), t.Name(), "deadbeef"); ok {
		t.Fatal("different hash reported unchanged")
	}
}

func TestEmbedQueueClaimAndLease(t *testing.T) {
	d := testDB(t)
	id := newKnowledgeTestDoc(t, d, "global", 0)
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, id) }()

	chunks, err := d.ClaimUnembeddedChunks(context.Background(), 16, 60)
	if err != nil {
		t.Fatal(err)
	}
	var mine int
	for _, c := range chunks {
		if c.DocID == id {
			mine++
		}
	}
	if mine == 0 {
		t.Fatal("fresh chunks not claimable")
	}
	// The claim leased the rows: a second immediate claim must not see them.
	chunks2, err := d.ClaimUnembeddedChunks(context.Background(), 16, 60)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks2 {
		for _, first := range chunks {
			if c.ID == first.ID {
				t.Fatalf("leased chunk re-claimed: %d", c.ID)
			}
		}
	}
	// Retry releases with a backoff; a negative-lease release makes it claimable again.
	if err := d.RetryChunkEmbed(context.Background(), chunks[0].ID, 0); err != nil {
		t.Fatal(err)
	}
	// Skip parks the row out of the queue window for good (infinity lease).
	if err := d.SkipChunkEmbedForever(context.Background(), chunks[len(chunks)-1].ID); err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err := d.pool.QueryRow(context.Background(),
		`SELECT embed_attempts FROM knowledge_chunks WHERE id=$1`, chunks[0].ID).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("claim must bump attempts, got %d", attempts)
	}
}

func TestSetChunkEmbeddingGuardsVectorAvailability(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	// Whatever the local column shape is, SetChunkEmbedding must refuse while
	// the availability flag is false, and must reject dimension drift always.
	_, _ = d.pool.Exec(ctx, `INSERT INTO settings(key, value) VALUES ($1,'false')
		ON CONFLICT (key) DO UPDATE SET value='false'`, SettingKnowledgeVectorAvailable)
	if err := d.SetChunkEmbedding(ctx, 1, "m", make([]float32, KnowledgeEmbedDim)); !errors.Is(err, ErrVectorUnavailable) {
		t.Fatalf("flag-off write err=%v", err)
	}
	chunks, err := d.ClaimUnembeddedChunks(ctx, 4, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) > 0 {
		_, _ = d.pool.Exec(ctx, `INSERT INTO settings(key, value) VALUES ($1,'true')
			ON CONFLICT (key) DO UPDATE SET value='true'`, SettingKnowledgeVectorAvailable)
		defer func() {
			_, _ = d.pool.Exec(context.Background(), `INSERT INTO settings(key, value) VALUES ($1,'false')
				ON CONFLICT (key) DO UPDATE SET value='false'`, SettingKnowledgeVectorAvailable)
		}()
		var vecType bool
		if err := d.pool.QueryRow(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); !vecType {
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetChunkEmbedding(ctx, chunks[0].ID, "m", make([]float32, KnowledgeEmbedDim)); err == nil {
				t.Fatal("write accepted on jsonb shadow column")
			}
		} else if err := d.SetChunkEmbedding(ctx, chunks[0].ID, "m", make([]float32, 3)); err == nil {
			t.Fatal("wrong dimension accepted")
		}
	}
}

func TestLogKnowledgeRetrieval(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	hits := []KnowledgeHit{{ChunkID: 1, DocID: 2, Score: 0.5}}
	if err := d.LogKnowledgeRetrieval(ctx, "q", "keyword_fallback", 5, hits, 0, "agent"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_retrieval_logs WHERE query='q'`) }()
	var mode, kind string
	var topK int
	if err := d.pool.QueryRow(ctx, `SELECT mode, top_k, trigger_kind FROM knowledge_retrieval_logs
		WHERE query='q' ORDER BY id DESC LIMIT 1`).Scan(&mode, &topK, &kind); err != nil {
		t.Fatal(err)
	}
	if mode != "keyword_fallback" || topK != 5 || kind != "agent" {
		t.Fatalf("log row wrong: %s %d %s", mode, topK, kind)
	}
}
```

- [ ] **Step 2: 跑测试确认编译失败**（`go test ./db -run TestHash -v` → undefined 即 RED）

- [ ] **Step 3: 写 `db/knowledge.go`**

```go
package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Knowledge base settings keys (spec 2027-01-02-knowledge-rag-design §8,
// snake_case per repo convention; the dotted spec spelling is errata'd in the
// spec file). All values live in the plain settings KV table; the api key is
// sealed via the secretSettingKeys whitelist.
const (
	SettingKnowledgeEmbedMode       = "knowledge_embed_mode"
	SettingKnowledgeEmbedProfileID  = "knowledge_embed_profile_id"
	SettingKnowledgeEmbedBaseURL    = "knowledge_embed_base_url"
	SettingKnowledgeEmbedAPIKey     = "knowledge_embed_api_key"
	SettingKnowledgeEmbedModel      = "knowledge_embed_model"
	SettingKnowledgeVectorAvailable = "knowledge_vector_available"

	// MaxKnowledgeChunkRunes is the hard chunk size (spec §5: ≤700 字符).
	MaxKnowledgeChunkRunes = 700
	// KnowledgeEmbedDim is pinned to the vector(1024) column; changing models
	// of another dimension means re-ingesting, by design (spec §3).
	KnowledgeEmbedDim = 1024
)

var (
	// ErrKnowledgeDocNotFound marks a delete/update on a vanished doc.
	ErrKnowledgeDocNotFound = errors.New("knowledge doc not found")
	// ErrVectorUnavailable marks any touch of the embedding column while the
	// startup probe has not confirmed the vector shape.
	ErrVectorUnavailable = errors.New("pgvector unavailable: knowledge_vector_available is false")
)

// KnowledgeDoc is the persistent row; TaskID is 0 for the global tier.
type KnowledgeDoc struct {
	ID          int64
	Scope       string
	TaskID      int64
	Title       string
	Source      string
	ContentHash string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// KnowledgeDocView adds per-doc chunk progress for the console list.
type KnowledgeDocView struct {
	KnowledgeDoc
	ChunkCount    int
	EmbeddedCount int
}

// KnowledgeChunk is a claimable queue unit; embedding lives in the column,
// not on this struct.
type KnowledgeChunk struct {
	ID      int64
	DocID   int64
	Ord     int
	Content string
}

// KnowledgeHit is one retrieval result (Score in [0,1] semantics side).
type KnowledgeHit struct {
	ChunkID int64   `json:"chunk_id"`
	DocID   int64   `json:"doc_id"`
	Title   string  `json:"title,omitempty"`
	Scope   string  `json:"scope,omitempty"`
	Content string  `json:"content,omitempty"`
	Score   float64 `json:"score"`
}

// HashKnowledgeContent fingerprints doc content for idempotent seeding.
func HashKnowledgeContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// vectorLiteral encodes a float32 slice in pgvector text format.
func vectorLiteral(vec []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range vec {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(f), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// InsertKnowledgeDoc stores a doc and its chunks in one transaction.
// Chunks must already be sized by knowledgebase.ChunkText; anything longer
// than MaxKnowledgeChunkRunes is a caller bug and fails closed.
func (d *DB) InsertKnowledgeDoc(ctx context.Context, doc *KnowledgeDoc, chunks []string) (int64, error) {
	switch doc.Scope {
	case "task":
		if doc.TaskID <= 0 {
			return 0, errors.New("task scope requires a task id")
		}
	case "global":
		doc.TaskID = 0
	default:
		return 0, fmt.Errorf("bad knowledge scope %q", doc.Scope)
	}
	if len(chunks) == 0 {
		return 0, errors.New("knowledge doc needs at least one chunk")
	}
	for i, c := range chunks {
		if utf8.RuneCountInString(c) > MaxKnowledgeChunkRunes {
			return 0, fmt.Errorf("chunk %d exceeds %d runes", i, MaxKnowledgeChunkRunes)
		}
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO knowledge_docs(scope, task_id, title, source, content_hash, status)
		VALUES ($1, NULLIF($2, 0), $3, NULLIF($4, ''), NULLIF($5, ''), COALESCE(NULLIF($6, ''), 'active'))
		RETURNING id`,
		doc.Scope, doc.TaskID, doc.Title, doc.Source, doc.ContentHash, doc.Status).Scan(&id); err != nil {
		return 0, err
	}
	for i, c := range chunks {
		if _, err := tx.Exec(ctx,
			`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, $2, $3)`, id, i, c); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	doc.ID = id
	return id, nil
}

// GlobalKnowledgeDocUnchanged reports the global-tier row that already holds
// this exact (title, hash) pair, so seed/upload callers can skip no-op writes
// without touching manually edited rows (a different hash simply misses).
func (d *DB) GlobalKnowledgeDocUnchanged(ctx context.Context, title, hash string) (int64, bool, error) {
	var id int64
	err := d.pool.QueryRow(ctx, `
		SELECT id FROM knowledge_docs
		WHERE scope = 'global' AND title = $1 AND content_hash = $2`, title, hash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ListKnowledgeDocs pages docs with chunk progress; scope "" means all tiers.
func (d *DB) ListKnowledgeDocs(ctx context.Context, scope string, limit, offset int) ([]KnowledgeDocView, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var where string
	var args []any
	if scope == "global" || scope == "task" {
		where = "WHERE k.scope = $1"
		args = append(args, scope)
	}
	var total int
	if err := d.pool.QueryRow(ctx,
		`SELECT count(*) FROM knowledge_docs k `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.pool.Query(ctx, `
		SELECT k.id, k.scope, COALESCE(k.task_id, 0), k.title, k.source, k.content_hash, k.status,
		       k.created_at, k.updated_at,
		       count(c.id), count(c.id) FILTER (WHERE c.embedded_at IS NOT NULL)
		FROM knowledge_docs k
		LEFT JOIN knowledge_chunks c ON c.doc_id = k.id
		`+where+`
		GROUP BY k.id
		ORDER BY k.id DESC
		LIMIT $`+strconv.Itoa(len(args)+1)+` OFFSET $`+strconv.Itoa(len(args)+2),
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []KnowledgeDocView
	for rows.Next() {
		var v KnowledgeDocView
		if err := rows.Scan(&v.ID, &v.Scope, &v.TaskID, &v.Title, &v.Source, &v.ContentHash, &v.Status,
			&v.CreatedAt, &v.UpdatedAt, &v.ChunkCount, &v.EmbeddedCount); err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// DeleteKnowledgeDoc removes a doc; chunks cascade, retrieval logs stay for
// the audit trail (hits embed chunk ids, no FK).
func (d *DB) DeleteKnowledgeDoc(ctx context.Context, id int64) error {
	tag, err := d.pool.Exec(ctx, `DELETE FROM knowledge_docs WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrKnowledgeDocNotFound
	}
	return nil
}

// ClaimUnembeddedChunks leases one back-fill batch: it bumps attempts and
// parks rows until the lease expires, mirroring the notification delivery
// claim (db/notification_delivery.go). leaseSecs must exceed the worst
// embedder round-trip so a crashed worker's rows resurface on expiry.
func (d *DB) ClaimUnembeddedChunks(ctx context.Context, batch, leaseSecs int) ([]KnowledgeChunk, error) {
	if batch <= 0 || batch > 64 {
		batch = 16
	}
	if leaseSecs <= 0 {
		leaseSecs = 120
	}
	rows, err := d.pool.Query(ctx, `
		WITH picked AS (
			SELECT id FROM knowledge_chunks
			WHERE embedded_at IS NULL AND (next_attempt_at IS NULL OR next_attempt_at <= now())
			ORDER BY id
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		UPDATE knowledge_chunks k
		SET embed_attempts = embed_attempts + 1,
		    next_attempt_at = now() + make_interval(secs => $2)
		FROM picked
		WHERE k.id = picked.id
		RETURNING k.id, k.doc_id, k.ord, k.content`, batch, leaseSecs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeChunk
	for rows.Next() {
		var c KnowledgeChunk
		if err := rows.Scan(&c.ID, &c.DocID, &c.Ord, &c.Content); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetChunkEmbedding stores a vector for a claimed chunk. It refuses while the
// availability flag is false (the column would be the JSONB shadow) and while
// the dimension does not match the pinned column.
func (d *DB) SetChunkEmbedding(ctx context.Context, id int64, model string, vec []float32) error {
	ok, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrVectorUnavailable
	}
	if len(vec) != KnowledgeEmbedDim {
		return fmt.Errorf("embedding dim %d != column dim %d", len(vec), KnowledgeEmbedDim)
	}
	_, err = d.pool.Exec(ctx, `
		UPDATE knowledge_chunks
		SET embedding = $3::vector, embed_model = $4, embedded_at = now(), next_attempt_at = NULL
		WHERE id = $1 AND embedded_at IS NULL`, id, vec, vectorLiteral(vec), model)
	return err
}

// RetryChunkEmbed releases a failed claim early: next_attempt_at = now + backoff.
func (d *DB) RetryChunkEmbed(ctx context.Context, id int64, backoffSecs int) error {
	if backoffSecs < 0 {
		backoffSecs = 0
	}
	_, err := d.pool.Exec(ctx, `
		UPDATE knowledge_chunks SET next_attempt_at = now() + make_interval(secs => $2)
		WHERE id = $1 AND embedded_at IS NULL`, id, backoffSecs)
	return err
}

// SkipChunkEmbedForever parks a row out of the queue (model mismatch is a
// configuration fault, not a transient failure; re-ingest fixes it).
func (d *DB) SkipChunkEmbedForever(ctx context.Context, id int64) error {
	_, err := d.pool.Exec(ctx, `
		UPDATE knowledge_chunks SET next_attempt_at = 'infinity'::timestamptz
		WHERE id = $1 AND embedded_at IS NULL`, id)
	return err
}

// KnowledgeVectorAvailable reads the probe-maintained availability flag.
func (d *DB) KnowledgeVectorAvailable(ctx context.Context) (bool, error) {
	v, ok, err := d.GetSetting(SettingKnowledgeVectorAvailable)
	if err != nil || !ok {
		return false, err
	}
	return v == "true", nil
}

// KnowledgeSemanticSearch runs the cosine layer across both tiers, filtered
// to rows embedded with the current model so a model switch never mixes
// incomparable vectors (spec §6.2).
func (d *DB) KnowledgeSemanticSearch(ctx context.Context, taskID int64, vec []float32, model string, topK int) ([]KnowledgeHit, error) {
	ok, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrVectorUnavailable
	}
	if topK <= 0 || topK > 50 {
		topK = 5
	}
	if len(vec) != KnowledgeEmbedDim {
		return nil, fmt.Errorf("query embedding dim %d != column dim %d", len(vec), KnowledgeEmbedDim)
	}
	lit := vectorLiteral(vec)
	rows, err := d.pool.Query(ctx, `
		SELECT c.id, c.doc_id, k.title, k.scope, c.content, 1 - (c.embedding <=> $1::vector)
		FROM knowledge_chunks c JOIN knowledge_docs k ON k.id = c.doc_id
		WHERE c.embedding IS NOT NULL AND c.embed_model = $2
		  AND (k.scope = 'global' OR (k.scope = 'task' AND k.task_id = $3))
		ORDER BY c.embedding <=> $1::vector
		LIMIT $4`, lit, model, taskID, topK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeHit
	for rows.Next() {
		var h KnowledgeHit
		if err := rows.Scan(&h.ChunkID, &h.DocID, &h.Title, &h.Scope, &h.Content, &h.Score); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// LogKnowledgeRetrieval records every search, hit or not (spec §6.4).
func (d *DB) LogKnowledgeRetrieval(ctx context.Context, query, mode string, topK int, hits []KnowledgeHit, taskID int64, kind string) error {
	type logHit struct {
		ChunkID int64   `json:"chunk_id"`
		Score   float64 `json:"score"`
	}
	lh := make([]logHit, 0, len(hits))
	for _, h := range hits {
		lh = append(lh, logHit{h.ChunkID, h.Score})
	}
	raw, err := json.Marshal(lh)
	if err != nil {
		return err
	}
	_, err = d.pool.Exec(ctx, `
		INSERT INTO knowledge_retrieval_logs(query, mode, top_k, hits, task_id, trigger_kind)
		VALUES ($1, $2, $3, $4::jsonb, NULLIF($5, 0), $6)`,
		query, mode, topK, string(raw), taskID, kind)
	return err
}
```

（`pgx` 与 `time` import 以文件实际引用为准：`GlobalKnowledgeDocUnchanged` 用 `pgx.ErrNoRows` 需 `import "github.com/jackc/pgx/v5"`；同包其它文件已有先例。`d.pool` 字段名、`GetSetting` 签名以现场为准修正。）

- [ ] **Step 4: 跑测试转绿**

```bash
cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ./db -run 'TestHash|TestInsertKnowledge|TestListAndDelete|TestGlobalKnowledge|TestEmbedQueue|TestSetChunk|TestLogKnowledge' -v
```

Expected: RUN→PASS 全绿。注意 `TestEmbedQueueClaimAndLease` 会认领到别的测试遗留块——断言只按 DocID 归属过滤，勿加全表计数断言；`TestSetChunkEmbeddingGuardsVectorAvailability` 结束必须把旗标写回 'false'（defer 已含），避免污染同包后续用例。

- [ ] **Step 5: 门禁 + Commit**

```bash
gofmt -l db && go vet ./db && go build ./...
git add db/knowledge.go db/knowledge_test.go
git commit -m "feat(db): add knowledge base persistence, the embed queue lease and the semantic layer"
```

---

### Task 3: 启动向量探针与列形态翻正

**Files:**
- Create: `db/knowledge_vector.go`
- Modify: `db/db.go`（`openWithMigrations` 内挂 1 行调用）
- Test: `db/knowledge_vector_test.go`

**Interfaces:**
- Consumes: Task 1 表、Task 2 常量 `SettingKnowledgeVectorAvailable`。
- Produces: `(d *DB) RefreshKnowledgeVectorState(ctx) error`（导出，server 侧 5d 检索调试可复用）；启动后旗标真实反映列形态。

- [ ] **Step 1: 写自适应测试 `db/knowledge_vector_test.go`**

```go
package db

import (
	"context"
	"testing"
	"time"
)

// The probe never fails boot and the flag always agrees with the column
// shape, whichever way the local extension resolves (spec §5: boot must not
// depend on pgvector being present).
func TestRefreshKnowledgeVectorStateTracksReality(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := d.RefreshKnowledgeVectorState(ctx); err != nil {
		t.Fatalf("probe must not error on a healthy schema: %v", err)
	}
	if err := d.RefreshKnowledgeVectorState(ctx); err != nil {
		t.Fatalf("probe not idempotent: %v", err)
	}
	var vecType bool
	if err := d.pool.QueryRow(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); err != nil {
		t.Fatal(err)
	}
	avail, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if avail != vecType {
		t.Fatalf("flag=%v but extension resolves=%v", avail, vecType)
	}
	var colType string
	if err := d.pool.QueryRow(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType); err != nil {
		t.Fatal(err)
	}
	if vecType && colType != "vector" {
		t.Fatalf("extension available, column still %q after flip", colType)
	}
	if !vecType && colType != "jsonb" {
		t.Fatalf("extension missing, column is %q", colType)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**（`RefreshKnowledgeVectorState` undefined → RED）

- [ ] **Step 3: 写 `db/knowledge_vector.go`**

```go
package db

import (
	"context"
	"errors"
	"fmt"
	"log"
)

// RefreshKnowledgeVectorState is the startup probe behind
// knowledge_vector_available (spec §5/§6): it reads whether the vector type
// resolves and what shape knowledge_chunks.embedding actually has, flips a
// leftover JSONB shadow column to vector(1024) when the extension showed up
// after first boot (shadow rows were never written, so nothing is lost), and
// records the verdict in settings. Called from openWithMigrations under the
// schema advisory lock; must never abort boot.
func (d *DB) RefreshKnowledgeVectorState(ctx context.Context) error {
	var tableMissing bool
	if err := d.pool.QueryRow(ctx, `SELECT to_regclass('public.knowledge_chunks') IS NULL`).Scan(&tableMissing); err != nil {
		return err
	}
	if tableMissing {
		return nil // feature tables not created (or dropped): nothing to probe
	}
	var haveType bool
	if err := d.pool.QueryRow(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&haveType); err != nil {
		return err
	}
	var colType string
	err := d.pool.QueryRow(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("knowledge_chunks.embedding missing after migrations")
	}
	if err != nil {
		return err
	}
	switch {
	case !haveType:
		return d.setVectorAvailableFlag(ctx, false)
	case colType == "jsonb":
		tx, err := d.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `ALTER TABLE knowledge_chunks DROP COLUMN embedding`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE knowledge_chunks ADD COLUMN embedding vector(1024)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE INDEX IF NOT EXISTS knowledge_chunks_embedding_hnsw
			ON knowledge_chunks USING hnsw (embedding vector_cosine_ops)
			WHERE embedding IS NOT NULL`); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		log.Printf("[db] knowledge_chunks.embedding flipped jsonb -> vector(1024)")
		fallthrough
	case colType == "vector":
		return d.setVectorAvailableFlag(ctx, true)
	default:
		return fmt.Errorf("unexpected embedding column type %q", colType)
	}
}

func (d *DB) setVectorAvailableFlag(ctx context.Context, avail bool) error {
	v := "false"
	if avail {
		v = "true"
	}
	_, err := d.pool.Exec(ctx, `
		INSERT INTO settings(key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		SettingKnowledgeVectorAvailable, v)
	return err
}
```

（`pgx` import 按现场需要补；`settings` 表有 `updated_at` 默认，如现场列名不同以 schema.sql:365-369 为准。）

- [ ] **Step 4: 挂到启动路径**：`db/db.go` `openWithMigrations` 内，`applyMigrations` 成功之后、`seedBuiltins` 之前加：

```go
	if err := d.RefreshKnowledgeVectorState(ctx); err != nil {
		log.Printf("[db] knowledge vector probe failed (staying on keyword layer): %v", err)
	}
```

探针错误只降级不阻断（spec §1：启动永不被知识库拖死）。若该函数处 `d` 尚未构造完成，改为在构造后、返回前调用；执行时读 `openWithMigrations` 现场结构落位，禁止在 schema 锁外调。

- [ ] **Step 5: 跑测试转绿 + 全量 db 测试**

```bash
set -a && . ./.env.testpg && set +a && go test ./db -run 'TestRefreshKnowledgeVector' -v && go test ./db
```

- [ ] **Step 6: 门禁 + Commit**

```bash
gofmt -l db && go vet ./db && go build ./...
git add db/knowledge_vector.go db/knowledge_vector_test.go db/db.go
git commit -m "feat(db): probe pgvector availability at startup and flip the shadow column"
```

---

### Task 4: `knowledgebase.ChunkText` 分块纯函数

**Files:**
- Create: `knowledgebase/chunk.go`
- Test: `knowledgebase/chunk_test.go`

**Interfaces:**
- Consumes: 无（纯函数包不 import db/server）。
- Produces: `ChunkText(text string, maxRunes, overlap int) []string`、`MaxChunkRunes = 700`、`DefaultOverlap = 100`。

- [ ] **Step 1: 写失败测试 `knowledgebase/chunk_test.go`**

```go
package knowledgebase

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestChunkTextBoundaries(t *testing.T) {
	if got := ChunkText("", MaxChunkRunes, DefaultOverlap); got != nil {
		t.Fatalf("empty text -> %q", got)
	}
	if got := ChunkText("   \n  ", MaxChunkRunes, DefaultOverlap); got != nil {
		t.Fatalf("blank text -> %q", got)
	}
	exact := strings.Repeat("a", MaxChunkRunes)
	if got := ChunkText(exact, MaxChunkRunes, DefaultOverlap); len(got) != 1 || got[0] != exact {
		t.Fatalf("exact-size text split: %d chunks", len(got))
	}
	over := strings.Repeat("b", MaxChunkRunes+1)
	got := ChunkText(over, MaxChunkRunes, DefaultOverlap)
	if len(got) != 2 {
		t.Fatalf("want 2 chunks, got %d", len(got))
	}
	if utf8.RuneCountInString(got[0]) != MaxChunkRunes || got[1] != "b" {
		t.Fatalf("bad split: %d / %q", utf8.RuneCountInString(got[0]), got[1])
	}
	// overlap keeps context across the seam
	tail := []rune(got[0])[MaxChunkRunes-DefaultOverlap:]
	if !strings.HasPrefix(got[1], string(tail[:1])) {
		t.Fatalf("tail context lost")
	}
}

func TestChunkTextRuneSafe(t *testing.T) {
	text := strings.Repeat("知识分块", 200) // 800 runes, multi-byte
	got := ChunkText(text, MaxChunkRunes, DefaultOverlap)
	if len(got) < 2 {
		t.Fatalf("want multiple chunks, got %d", len(got))
	}
	for _, c := range got {
		if !utf8.ValidString(c) {
			t.Fatal("rune boundary torn")
		}
		if utf8.RuneCountInString(c) > MaxChunkRunes {
			t.Fatalf("chunk too long: %d", utf8.RuneCountInString(c))
		}
	}
	joined := strings.Join(got[1:], "")
	_ = joined
	// coverage: every rune of the input appears in some chunk
	for i := 0; i < len([]rune(text)); i++ {
		// spot check via reconstruction of the first chunk window
		if i < MaxChunkRunes {
			continue
		}
		r := []rune(text)[i]
		found := false
		for _, c := range got {
			if strings.ContainsRune(c, r) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("rune at %d lost", i)
		}
	}
}

func TestChunkTextDegenerateParams(t *testing.T) {
	text := strings.Repeat("x", 100)
	if got := ChunkText(text, 0, 0); len(got) != 1 || got[0] != text {
		t.Fatal("maxRunes<=0 must fall back to MaxChunkRunes")
	}
	if got := ChunkText(text, 10, 10); len(got) == 0 {
		t.Fatal("overlap>=max must self-heal, not vanish")
	}
	got := ChunkText(text, 10, -5)
	for _, c := range got {
		if utf8.RuneCountInString(c) > 10 {
			t.Fatal("negative overlap must clamp to 0")
		}
	}
}
```

- [ ] **Step 2: 确认 RED**（`go test ./knowledgebase` undefined）

- [ ] **Step 3: 写 `knowledgebase/chunk.go`**

```go
// Package knowledgebase holds the pure functions of the batch-5 RAG
// knowledge base: chunking, the embedder client and configuration. It must
// not import server/; the persistence boundary is db/.
package knowledgebase

import (
	"strings"
	"unicode/utf8"
)

// MaxChunkRunes mirrors db.MaxKnowledgeChunkRunes (spec §5: content ≤700
// characters). Kept as its own constant so the pure layer stays import-free.
const (
	MaxChunkRunes    = 700
	DefaultOverlap   = 100
	semanticSepRunes = 0
)

// ChunkText slices text into ≤maxRunes rune windows with a fixed overlap,
// keeping seam context retrievable by the keyword layer. Blank input yields
// no chunks; callers reject empty docs before ingest.
func ChunkText(text string, maxRunes, overlap int) []string {
	if maxRunes <= 0 {
		maxRunes = MaxChunkRunes
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= maxRunes {
		overlap = maxRunes / 2
	}
	r := []rune(strings.TrimSpace(text))
	if len(r) == 0 {
		return nil
	}
	if len(r) <= maxRunes {
		return []string{string(r)}
	}
	step := maxRunes - overlap
	out := make([]string, 0, 1+len(r)/step)
	for i := 0; i < len(r); i += step {
		end := i + maxRunes
		if end > len(r) {
			end = len(r)
		}
		out = append(out, string(r[i:end]))
		if end == len(r) {
			break
		}
	}
	return out
}

var _ = utf8.RuneCountInString // keep the import meaningful if helpers grow; drop with lint pressure
```

（末行 `var _ =` 是占位反模式——执行时若 utf8 未被实际引用就删掉 import 与该行，不留悬空。`semanticSepRunes` 无用则删。）

- [ ] **Step 4: 转绿 + Commit**

```bash
go test ./knowledgebase -v && gofmt -l knowledgebase && go vet ./knowledgebase
git add knowledgebase/chunk.go knowledgebase/chunk_test.go
git commit -m "feat(knowledge): add the rune-safe chunking pure function"
```

---

### Task 5: embedder 客户端与配置装载（httptest）

**Files:**
- Create: `knowledgebase/embedder.go`
- Create: `knowledgebase/config.go`
- Test: `knowledgebase/embedder_test.go`
- Test: `knowledgebase/config_test.go`

**Interfaces:**
- Consumes: Task 4 包骨架；`db.SettingKnowledge*` 常量（config.go import `github.com/Autumn-27/artex/db` —— 方向 knowledgebase→db 允许，5d 起 knowledgebase.Ingest 也走 db）。
- Produces: `EmbedTarget/Embed/ErrDimMismatch/EmbedError`、`EmbedConfig/LoadEmbedConfig/ParseEmbedMode/Mode*`（签名见「本计划产出的接口」）。

- [ ] **Step 1: 写失败测试 `knowledgebase/embedder_test.go`**

```go
package knowledgebase

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type embedReq struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

func fakeTEI(t *testing.T, dim int, status int) (*httptest.Server, *embedReq, *string) {
	t.Helper()
	var got embedReq
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/embeddings" {
			t.Errorf("path = %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		if status != 0 {
			http.Error(w, "boom", status)
			return
		}
		data := make([]struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}, len(got.Input))
		for i := range data {
			data[i].Index = len(got.Input) - 1 - i // shuffle: client must restore order
			data[i].Embedding = make([]float32, dim)
			data[i].Embedding[0] = float32(i)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	return srv, &got, &auth
}

func TestEmbedHappyPath(t *testing.T) {
	srv, got, auth := fakeTEI(t, EmbedDim, 0)
	defer srv.Close()
	vecs, err := Embed(context.Background(), EmbedTarget{BaseURL: srv.URL, APIKey: "k", Model: "bge-m3"}, []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "bge-m3" || len(got.Input) != 2 {
		t.Fatalf("request wrong: %+v", *got)
	}
	if *auth != "Bearer k" {
		t.Fatalf("auth = %q", *auth)
	}
	if len(vecs) != 2 || len(vecs[0]) != EmbedDim || vecs[0][0] != 1 || vecs[1][0] != 0 {
		t.Fatalf("order not restored by index: %v", vecs)
	}
}

func TestEmbedErrorsAreClassified(t *testing.T) {
	srv, _, _ := fakeTEI(t, EmbedDim, http.StatusInternalServerError)
	defer srv.Close()
	_, err := Embed(context.Background(), EmbedTarget{BaseURL: srv.URL, Model: "m"}, []string{"x"})
	var ee *EmbedError
	if !errors.As(err, &ee) || ee.Status != 500 {
		t.Fatalf("status error not surfaced: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer bad.Close()
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: bad.URL, Model: "m"}, []string{"x"}); err == nil {
		t.Fatal("garbage response accepted")
	}

	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[1,2,3]}]}`))
	}))
	defer short.Close()
	_, err = Embed(context.Background(), EmbedTarget{BaseURL: short.URL, Model: "m"}, []string{"x"})
	if !errors.Is(err, ErrDimMismatch) {
		t.Fatalf("dim drift err=%v", err)
	}
}

func TestEmbedConfigGuards(t *testing.T) {
	if _, err := Embed(context.Background(), EmbedTarget{Model: "m"}, []string{"x"}); err == nil {
		t.Fatal("empty base url accepted")
	}
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: "http://x"}, []string{"x"}); err == nil {
		t.Fatal("empty model accepted")
	}
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: "http://x", Model: "m"}, nil); err == nil {
		t.Fatal("empty input accepted")
	}
}
```

- [ ] **Step 2: 写失败测试 `knowledgebase/config_test.go`**

```go
package knowledgebase

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeSettings map[string]string

func (f fakeSettings) GetSetting(key string) (string, bool, error) {
	v, ok := f[key]
	return v, ok, nil
}

type brokenSettings struct{}

func (brokenSettings) GetSetting(string) (string, bool, error) { return "", false, errors.New("db down") }

func TestParseEmbedMode(t *testing.T) {
	for _, good := range []string{ModeOff, ModeProfile, ModeDirect} {
		if _, ok := ParseEmbedMode(good); !ok {
			t.Fatalf("%q rejected", good)
		}
	}
	if _, ok := ParseEmbedMode("AUTO"); ok {
		t.Fatal("mode parsing must be exact lowercase (caller lowercases first)")
	}
	if _, ok := ParseEmbedMode("magic"); ok {
		t.Fatal("unknown mode accepted")
	}
}

func TestLoadEmbedConfigDefaultsToOff(t *testing.T) {
	cfg, err := LoadEmbedConfig(fakeSettings{})
	if err != nil || cfg.Mode != ModeOff || cfg.Ready() {
		t.Fatalf("defaults wrong: %+v err=%v", cfg, err)
	}
}

func TestLoadEmbedConfigReady(t *testing.T) {
	cfg, err := LoadEmbedConfig(fakeSettings{
		db.SettingKnowledgeEmbedMode:  ModeDirect,
		db.SettingKnowledgeEmbedBaseURL: "http://tei:80",
		db.SettingKnowledgeEmbedModel:   "bge-m3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Ready() {
		t.Fatal("direct config with url+model must be ready")
	}
	if _, err := LoadEmbedConfig(brokenSettings{}); err == nil {
		t.Fatal("getter error must surface")
	}
	cfg, _ = LoadEmbedConfig(fakeSettings{db.SettingKnowledgeEmbedMode: ModeProfile})
	if cfg.Ready() {
		t.Fatal("profile mode without a positive id is not ready")
	}
}
```

- [ ] **Step 3: 确认 RED 后写 `knowledgebase/embedder.go`**

```go
package knowledgebase

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// EmbedDim is the pinned vector width (column vector(1024), bge-m3 default);
// any other response dimension is a configuration fault, not something to
// paper over (spec §8: no dim key).
const EmbedDim = 1024

// ErrDimMismatch trips the caller's fuse: the endpoint serves a model whose
// vectors are incomparable with the stored column.
var ErrDimMismatch = errors.New("embedding dimension mismatch")

// EmbedError classifies transport/endpoint failures so the queue can pick a
// backoff and the console can echo the error kind without swallowing it.
type EmbedError struct {
	Kind   string // "config" | "transport" | "status" | "decode"
	Status int    // HTTP status for Kind == "status"
	Err    error
}

func (e *EmbedError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("embed %s: http %d: %v", e.Kind, e.Status, e.Err)
	}
	return fmt.Sprintf("embed %s: %v", e.Kind, e.Err)
}

func (e *EmbedError) Unwrap() error { return e.Err }

// EmbedTarget is one resolved embedding endpoint. Client is optional; nil
// gets a default with a sane timeout. Proxy-aware clients are built by the
// server side (profile mode reuses the profile's proxy).
type EmbedTarget struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

type embeddingsResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
}

// Embed calls an OpenAI-compatible POST {base}/embeddings (TEI cpu image and
// remote providers both speak it) and returns one vector per input, in input
// order, regardless of the order the endpoint echoes.
func Embed(ctx context.Context, t EmbedTarget, texts []string) ([][]float32, error) {
	if t.BaseURL == "" || t.Model == "" {
		return nil, &EmbedError{Kind: "config", Err: errors.New("embedder needs base_url and model")}
	}
	if len(texts) == 0 {
		return nil, &EmbedError{Kind: "config", Err: errors.New("no text to embed")}
	}
	body, err := json.Marshal(map[string]any{"model": t.Model, "input": texts})
	if err != nil {
		return nil, &EmbedError{Kind: "config", Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(t.BaseURL, "/")+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, &EmbedError{Kind: "config", Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	if t.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, &EmbedError{Kind: "transport", Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, &EmbedError{Kind: "transport", Err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &EmbedError{Kind: "status", Status: resp.StatusCode,
			Err: fmt.Errorf("embedding endpoint returned %d", resp.StatusCode)}
	}
	var parsed embeddingsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, &EmbedError{Kind: "decode", Err: err}
	}
	if len(parsed.Data) != len(texts) {
		return nil, &EmbedError{Kind: "decode",
			Err: fmt.Errorf("endpoint echoed %d vectors for %d inputs", len(parsed.Data), len(texts))}
	}
	out := make([][]float32, len(texts))
	for _, d := range parsed.Data {
		if d.Index < 0 || d.Index >= len(texts) {
			return nil, &EmbedError{Kind: "decode", Err: fmt.Errorf("vector index %d out of range", d.Index)}
		}
		if len(d.Embedding) != EmbedDim {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrDimMismatch, len(d.Embedding), EmbedDim)
		}
		out[d.Index] = d.Embedding
	}
	for i, v := range out {
		if v == nil {
			return nil, &EmbedError{Kind: "decode", Err: fmt.Errorf("no vector for input %d", i)}
		}
	}
	return out, nil
}
```

- [ ] **Step 4: 写 `knowledgebase/config.go`**

```go
package knowledgebase

import (
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Embedder modes (spec §8; settings keys are the snake_case spelling settled
// by this batch — see db/knowledge.go).
const (
	ModeOff     = "off"
	ModeProfile = "profile"
	ModeDirect  = "direct"
)

// ParseEmbedMode validates the enum exactly; callers lowercase first. The
// 400 text on the wire lists these literals (ARTEX_JEPA_MODE style).
func ParseEmbedMode(s string) (string, bool) {
	switch s {
	case ModeOff, ModeProfile, ModeDirect:
		return s, true
	}
	return "", false
}

// SettingGetter is the settings read surface; *db.DB satisfies it.
type SettingGetter interface {
	GetSetting(key string) (string, bool, error)
}

// EmbedConfig is the resolved settings snapshot. ProfileID resolves through
// the existing llm_profiles surface (key/proxy/circuit state reused); direct
// points at a local sidecar. APIKey is decrypted by the settings layer.
type EmbedConfig struct {
	Mode      string
	ProfileID int64
	BaseURL   string
	APIKey    string
	Model     string
}

// Ready reports whether the config carries everything the semantic layer
// needs. It is intentionally about configuration only: column availability
// is knowledge_vector_available (db.DB.KnowledgeVectorAvailable).
func (c EmbedConfig) Ready() bool {
	switch c.Mode {
	case ModeProfile:
		return c.ProfileID > 0
	case ModeDirect:
		return c.BaseURL != "" && c.Model != ""
	}
	return false
}

// LoadEmbedConfig reads the six knowledge settings keys; absent keys mean
// the feature is off (fail-closed default, no new env surface).
func LoadEmbedConfig(g SettingGetter) (EmbedConfig, error) {
	cfg := EmbedConfig{Mode: ModeOff}
	var err error
	var ok bool
	if cfg.Mode, ok, err = g.GetSetting(db.SettingKnowledgeEmbedMode); err != nil {
		return cfg, err
	}
	if !ok || cfg.Mode == "" {
		cfg.Mode = ModeOff
	}
	if _, ok, err = g.GetSetting(db.SettingKnowledgeEmbedProfileID); err != nil {
		return cfg, err
	}
	if ok {
		raw, _, err := g.GetSetting(db.SettingKnowledgeEmbedProfileID)
		if err != nil {
			return cfg, err
		}
		if id, perr := strconv.ParseInt(raw, 10, 64); perr == nil {
			cfg.ProfileID = id
		}
	}
	for _, pair := range []struct {
		key string
		dst *string
	}{
		{db.SettingKnowledgeEmbedBaseURL, &cfg.BaseURL},
		{db.SettingKnowledgeEmbedAPIKey, &cfg.APIKey},
		{db.SettingKnowledgeEmbedModel, &cfg.Model},
	} {
		v, exists, err := g.GetSetting(pair.key)
		if err != nil {
			return cfg, err
		}
		if exists {
			*pair.dst = v
		}
	}
	return cfg, nil
}
```

- [ ] **Step 5: 转绿 + Commit**

```bash
go test ./knowledgebase -v && gofmt -l knowledgebase && go vet ./knowledgebase ./db && go build ./...
git add knowledgebase/embedder.go knowledgebase/embedder_test.go knowledgebase/config.go knowledgebase/config_test.go
git commit -m "feat(knowledge): add the OpenAI-compatible embedder client and settings-backed config"
```

---

### Task 6: settings 面五处联动 + api_key 密文化

**Files:**
- Modify: `db/secrets.go:106`（白名单 +1）
- Modify: `db/secrets_test.go:154,261`（钉死计数同步）
- Modify: `server/server.go`（putSettings req 字段/校验/values、settingsPayloadContext 回显）
- Modify: `server/manager.go`（如需键常量按现场惯例引用 db 常量即可，不重复定义）
- Test: `server/knowledge_settings_test.go`

**Interfaces:**
- Consumes: Task 5 `ParseEmbedMode`、Task 2 键常量。
- Produces: GET `/api/settings` 新回显键 `knowledge_embed_mode|knowledge_embed_profile_id|knowledge_embed_base_url|knowledge_embed_model|knowledge_embed_key_set|knowledge_vector_available`；PUT 同名可写（api_key 写-only）。5e 前端按此接线。

- [ ] **Step 1: 写失败测试 `server/knowledge_settings_test.go`**（PG 门；基架照抄 `server/settings_validate_test.go` 与 `asset_intercept_domain_pg_test.go` 的手搭 Manager/Server + `signJWT` + Bearer 闭包——执行时先读这两个文件的助手真名）

```go
package server

// 要点（实现时按先例落全码，禁止占位）：
//  1. PUT {"knowledge_embed_mode":"magic"} → 400 且 body 含
//     "knowledge_embed_mode must be off, profile or direct"；GET 回显仍为 "off"，
//     settings 表无该行（照抄 TestPutSettingsRejectsBeforeWrite 的事后读库断言）。
//  2. PUT {"knowledge_embed_mode":"DIRECT"} → 200，GET 回显 "direct"（存小写）。
//  3. PUT {"knowledge_embed_api_key":"sk-test-secret"} → GET 响应不含明文，
//     knowledge_embed_key_set == true；直读 settings 行 value 以 "enc:v1:" 开头
//     （经 d.pool 或既有测试 SQL 助手），且不含 "sk-test-secret" 子串。
//  4. 再次 PUT 同字段为掩码回显值（先例常量名 grep masked 得到）→ 库里密文不变
//     （解出仍为 sk-test-secret）。
//  5. PUT {"knowledge_embed_base_url":"ftp://x"} → 400；
//     PUT {"knowledge_embed_profile_id":"0"} → 400（非法整数入参或值域拒绝，
//     按 triage_profile_id 先例语义）。
//  6. GET 响应含 knowledge_vector_available，值为布尔（本机无扩展 → false）。
```

（该文件必须写完整 Go 代码再跑；上面六条是断言清单——落地时每条展开为子测试 `t.Run`。）

- [ ] **Step 2: 确认 RED**（未知键被静默丢弃 → 断言 1 的 400 失败）

- [ ] **Step 3: db 侧白名单**

`db/secrets.go:106` `secretSettingKeys` 追加 `"knowledge_embed_api_key"`。跑 `go test ./db -run 'Secret' -v`，把 `db/secrets_test.go:154,261` 两处钉死计数按报错现值 +1 修正（先读断言语义再改，勿盲改）。

- [ ] **Step 4: server 侧五处联动**

1. putSettings 匿名 req struct（`server/server.go:5230-5272` 尾部）加：

```go
	KnowledgeEmbedMode      *string `json:"knowledge_embed_mode"`
	KnowledgeEmbedProfileID *int64  `json:"knowledge_embed_profile_id"`
	KnowledgeEmbedBaseURL   *string `json:"knowledge_embed_base_url"`
	KnowledgeEmbedAPIKey    *string `json:"knowledge_embed_api_key"`
	KnowledgeEmbedModel     *string `json:"knowledge_embed_model"`
```

2. 写前校验（插到 noise_profile 校验块之后，保持"先全部校验、后写"结构）：

```go
	// knowledge embedder settings fail closed before any write, JEPA-style.
	knowledgeEmbedMode := ""
	if req.KnowledgeEmbedMode != nil {
		knowledgeEmbedMode = strings.ToLower(*req.KnowledgeEmbedMode)
		if _, ok := knowledgebase.ParseEmbedMode(knowledgeEmbedMode); !ok {
			writeErr(w, 400, "knowledge_embed_mode must be off, profile or direct")
			return
		}
	}
	if req.KnowledgeEmbedBaseURL != nil && *req.KnowledgeEmbedBaseURL != "" {
		u, err := url.Parse(*req.KnowledgeEmbedBaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "knowledge_embed_base_url must be an http(s) URL")
			return
		}
	}
	if req.KnowledgeEmbedProfileID != nil && *req.KnowledgeEmbedProfileID <= 0 {
		writeErr(w, 400, "knowledge_embed_profile_id must be positive")
		return
	}
```

（`url`、`knowledgebase` import 缺则补；NUL 检查若按字段清单循环，把三个字符串字段纳入既有 NUL 循环。）

3. values 装配区（`:5382-5400` 形态）加：

```go
	if knowledgeEmbedMode != "" {
		values[db.SettingKnowledgeEmbedMode] = knowledgeEmbedMode
	}
	if req.KnowledgeEmbedProfileID != nil {
		values[db.SettingKnowledgeEmbedProfileID] = strconv.FormatInt(*req.KnowledgeEmbedProfileID, 10)
	}
	if req.KnowledgeEmbedBaseURL != nil {
		values[db.SettingKnowledgeEmbedBaseURL] = *req.KnowledgeEmbedBaseURL
	}
	if req.KnowledgeEmbedAPIKey != nil && !isMaskedSetting(*req.KnowledgeEmbedAPIKey) { // 掩码保留：用 brave_search_api_key 同款判定（grep :5310 先例真名替换）
		values[db.SettingKnowledgeEmbedAPIKey] = *req.KnowledgeEmbedAPIKey
	}
	if req.KnowledgeEmbedModel != nil {
		values[db.SettingKnowledgeEmbedModel] = *req.KnowledgeEmbedModel
	}
```

4. GET 回显（`settingsPayloadContext` map 内，仿 `brave_key_set` 行）：

```go
	embedMode, embedKeySet := knowledgebase.ModeOff, false
	if v, ok, err := s.m.pg.GetSetting(db.SettingKnowledgeEmbedMode); err == nil && ok && v != "" {
		embedMode = v
	}
	if v, ok, _ := s.m.pg.GetSetting(db.SettingKnowledgeEmbedAPIKey); ok {
		embedKeySet = v != ""
	}
	embedBaseURL, embedModel := "", ""
	if v, ok, _ := s.m.pg.GetSetting(db.SettingKnowledgeEmbedBaseURL); ok {
		embedBaseURL = v
	}
	if v, ok, _ := s.m.pg.GetSetting(db.SettingKnowledgeEmbedModel); ok {
		embedModel = v
	}
	var embedProfileID int64
	if v, ok, _ := s.m.pg.GetSetting(db.SettingKnowledgeEmbedProfileID); ok {
		embedProfileID, _ = strconv.ParseInt(v, 10, 64)
	}
	vecAvail, _ := s.m.pg.KnowledgeVectorAvailable(context.Background())
	payload["knowledge_embed_mode"] = embedMode
	payload["knowledge_embed_profile_id"] = embedProfileID
	payload["knowledge_embed_base_url"] = embedBaseURL
	payload["knowledge_embed_model"] = embedModel
	payload["knowledge_embed_key_set"] = embedKeySet
	payload["knowledge_vector_available"] = vecAvail
```

（payload map 变量名与构造方式以 `settingsPayloadContext` 现场为准内联成同风格字面量条目；GET 错误一律宽松取默认——只读面不因脏值 500。）

- [ ] **Step 5: 跑测试转绿**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestPutSettingsKnowledge|Knowledge' -v && go test ./db -run 'Secret' -v
```

（测试函数名按 Step 1 展开后的真名过滤。）

- [ ] **Step 6: 门禁 + Commit**

```bash
gofmt -l db server && go vet ./db ./server && go build ./...
git add db/secrets.go db/secrets_test.go server/server.go server/knowledge_settings_test.go
git commit -m "feat(settings): expose the knowledge embedder settings with a sealed api key"
```

---

### Task 7: 全量门禁 + spec 勘误 + PR 草稿

**Files:**
- Modify: `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md`（文末追加勘误块）
- Create: `docs/superpowers/prs/2027-01-02-rag-migrations-pr5b.md`

- [ ] **Step 1: spec 勘误块**（只追加、不改正文；沿用 PR-5a Task 5 的勘误块格式）

```markdown
## 15. 勘误（实施期追加，2027-01-02）

- §5/§8 的 settings 键实施为仓库通行的小写下划线面：
  `knowledge_embed_mode` / `knowledge_embed_profile_id` / `knowledge_embed_base_url` /
  `knowledge_embed_api_key` / `knowledge_embed_model` / `knowledge_vector_available`
  （现库 settings 键全部 snake_case，无点号先例）。
- §5 检索日志列 `trigger` 实施为 `trigger_kind`，避开 SQL 关键字面。
- §7/§10 的「perms admin 档」实施为 `perm.Authenticated`：`server/perm` 只有
  Public/Authenticated 两级，仓库无 admin 档（PR-5d 计划按 routes.go 现状核对）。
```

- [ ] **Step 2: 全量门禁**

```bash
cd "E:/goproduct/secure/ARTEX"
bash scripts/verify.sh --go-only          # CRLF 假阳性按批次4方法甄别
set -a && . ./.env.testpg && set +a && go test ./db ./knowledgebase ./server
GOOS=windows GOARCH=amd64 go build ./... && GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./...
```

Expected: 全绿；`-race` 交 CI。

- [ ] **Step 3: PR 草稿 `docs/superpowers/prs/2027-01-02-rag-migrations-pr5b.md`**

要点（人工成文，含）：标题 `feat(knowledge): schema, persistence, embedder client and embedder settings (PR-5b)`；Summary 分点（迁移四件套与双形态列、探针翻正、embedder 双路、api_key 密文、settings 六处回显）；行为变化（无新端点/无新工具——纯底座；`GET /api/settings` 响应新增 6 键）；Test plan（列已跑命令 + `-race ./db ./knowledgebase ./server` CI + pgvector 环境（PR-5a 镜像）下 vector 分支待 CI 覆盖）；公开面变化清单（settings 键 ×6、迁移 ×4）；发布前脱敏检查（全文无真实 DSN/靶标/客户名）。

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/specs/2027-01-02-knowledge-rag-design.md docs/superpowers/prs/2027-01-02-rag-migrations-pr5b.md
git commit -m "docs(knowledge): record PR-5b spec errata and draft the PR body"
```

---

## Self-Review（计划完成后自查记录）

- **Spec 覆盖**：§5 数据模型（T1/T2/T3）、§6 语义层 db 侧 SQL（T2；纯函数判定与工具挂接归 5c）、§7 队列的 db 认领原语（T2；后台循环归 5d）、§8 配置面（T5/T6）、§10 公开面（settings 六键 + 迁移四件；端点/工具/前端在 5c/5d/5e）。§7 ingest 编排、6 端点、系统页明确不在本计划。
- **占位符**：Task 6 Step 1 的断言清单是六条完整语义（执行者须展开成代码，先例文件与助手名已给全）——保留，其余无 TBD。
- **类型一致性**：db 常量↔T2/T3/T6 引用一致；`ChunkText/Embed/ParseEmbedMode/LoadEmbedConfig/EmbedConfig` 签名与「产出接口」表一致；`trigger_kind` 在 T1 迁移与 T2 日志 INSERT/测试 SELECT 一致；`KnowledgeHit.ChunkID` json tag 与日志 hits 形状一致。
