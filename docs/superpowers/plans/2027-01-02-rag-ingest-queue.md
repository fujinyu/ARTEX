# PR-5d 双层 RAG：ingest 四入口 API + 补向量后台队列 — Implementation Plan

> **For agentic workers:** 每任务派新实现代理、任务评审收口后再进下一任务（superpowers:subagent-driven-development）；TDD RED→GREEN；`dev` 本地 commit，禁止 push。

**Goal:** 把知识写入收敛到唯一路径 `knowledgebase.Ingest`，开 7 个 HTTP 端点（手工录入 / 上传 / 内置语料 seed / 项目文档转入 / 列表 / 删除 / 检索调试），并落地补向量后台队列（租约领取批 16、指数退避、profile 模式熔断复用 `llmpool.Registry`、模型维度不符永久跳过）。

**Architecture:** server handler 只做参数校验与响应封装（分层规则第六条），ingest 编排与分块在 `knowledgebase`，SQL 全在 `db`；上传复用 `server/docextract.go` 的包私有 `extractProjectDoc` 与 projectDocs 的 multipart 帽先例；后台循环仿 Notifier 的 ticker+Run(s.ctx) 范式，领取原语用 PR-5b 已落地的 `ClaimUnembeddedChunks`（FOR UPDATE SKIP LOCKED 租约）。同时做一处 PR-5c 系内契约修正：`Search` 的 `taskID==0` 从硬拒绝改为「仅全局层」（检索调试入口需要），负数仍拒绝。

**Tech Stack:** Go 标准库 net/http、pgx（既有）、`internal/dataenvelope`（净化）、`knowledge` 内置分类库（只读复用）、`llmpool.Registry`（熔断复用）。零新增依赖。

**Spec:** `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md` §7（ingest 四入口 + 队列）、§6.4（日志 console 触发）、§10（公开面清单）。

**Depends:** PR-5b（migrations/embedder/settings）与 PR-5c（retrieve/search_knowledge）已落地。

## Global Constraints

- 零新增 Go/npm 依赖；不新增环境变量、不动 `.env.example`/`config.example.json`。
- 端点全部 `s.handle(mux, pattern, perm.Authenticated, h)` 注册（perm 无 admin 档——spec 勘误块已记；`server/routes_test.go:139-155` 自动覆盖 401，禁止手改该测试）。
- Handler 层禁止业务逻辑：校验 + 调 `knowledgebase`/`db` + `writeJSON/writeErr`（`{error}` 契约）。
- 写入面全部经 `knowledgebase.Ingest` 唯一路径；seed 幂等靠 global `(title, content_hash)` unchanged 检测，人工改过的行不被覆盖。
- 上传白名单 `.md/.txt/.docx`（不收 PDF）；单文件帽对齐 `maxProjectDocUpload`（16MiB）；非法 UTF-8 拒绝；文件名过 `dataenvelope.SanitizeUntrustedText`。
- 补向量循环永不 panic 出 goroutine、永不阻断启动；embedder 未配置/旗标未翻正时静默空转；诊断信息（错误类别、退避秒数）不被二次掩码吃掉（AGENTS 十八节）。
- `guard/`、`sandbox/`、egress 零改动（embedder 出站是面板进程行为，沿用 llm_profiles 先例）。
- 解释简体中文；代码/标识符/日志/注释/commit message 英文；UTF-8 无 BOM。
- `dev` 逐任务本地 commit、禁止 push；PG 注入 `cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ...`。
- Windows 假阳性甄别法沿用批次3/4。

## 已核实事实（batch5 notes；执行时现场 grep 为准）

来源 `.superpowers/planning/batch5-notes-server-http.md`、`batch5-notes-settings.md`、`batch5-notes-wiring.md`：

- 路由表：`server/routes.go:13-29` `apiMux{ServeMux, perms}`、`s.handle` `:27` 起；注册点在 `apiRoutes()`（`server.go:1244` 附近，project-docs 三件套先例 `:1307-1309`）；`writeJSON` `server.go:6265`、`writeErr` `:6271`；`decode` `server_mgmt.go:176`、`limitRequestBody` `:151-166`（`decodeMaxBytes=32<<20`）。
- 上传先例：`server/project_docs.go:46-118`——流帽 `:71`、`ParseMultipartForm(maxProjectDocUpload)` `:72`、白名单 `projectDocExts`（`docextract.go:16-19`）、400 `"unsupported document type"` `:85-88`、文件名净化 `:89`、`AddTaskProjectDoc` `:107`；常量 `:16-21`（`maxProjectDocUpload = 16<<20`、`projectDocMultipartOverhead = 64<<10`）。
- docx 反解：`extractProjectDoc(ext, raw)` `server/docextract.go:22`（同包直接调用；`:47 extractDocx`、输出已过净化链 `:44`）。
- project_docs 域：`db/task_project_docs.go` `AddTaskProjectDoc :26`、`GetTaskProjectDoc :52`、sentinel `ErrProjectDocNotFound :10`；`TaskProjectDoc` 字段 `:15-24`（含 Name/Ext/ContentText/TaskID）。
- 后台循环挂点：`server/server.go:420-473`（`go newNotifier(s).Run(s.ctx)` `:426`、`startTaskArchiveWorker()` `:471`）；ticker 范式 `traffic_retention.go:70-85`；worker 范式 `dreamer_background.go:276-290`。
- 通知领取先例：`db/notification_delivery.go:144-152`（FOR UPDATE SKIP LOCKED + state 翻转 + next_attempt_at）；退避表 `notifyBackoff={1s,5s,30s}` `server/notifier.go:91-95`。
- 熔断：`llmpool/health.go:118/122/145` `IsOpen/Pass/Trip(id, errMsg, hard)` 按任意 int64 泛用（冷却 1/5/30min）；进程级实例访问点 `server/llmpool.go:22-51`——**变量名执行时 grep**。
- skills 目录：`s.skillDir`（`server.New(..., skillDir, ...)`；先例 `fsListSkills` `server_mgmt.go:1276-1327` 遍历 `os.ReadDir(s.skillDir)` 找目录内 `SKILL.md`）。
- 内置分类库：`knowledge.Default()` `knowledge/knowledge.go:66`；文件形状 `{source,title,license,entries[]}`，`Entry{id,name,category[],status,description,truncated,url}` `:80-88`——执行时以结构体真名/字段核对。
- PR-5b/5c 已钉接口：`knowledgebase.ChunkText/MaxChunkRunes/DefaultOverlap/HashKnowledgeContent(=db)/Ingest 前置 db 方法全套`、`Searcher/Search(taskID<=0 现拒绝)/SanitizeQuery`、`db.InsertKnowledgeDoc/GlobalKnowledgeDocUnchanged/ListKnowledgeDocs/DeleteKnowledgeDoc/ClaimUnembeddedChunks/SetChunkEmbedding/RetryChunkEmbed/SkipChunkEmbedForever/LogKnowledgeRetrieval`、`LoadEmbedConfig/SemanticReady/ResolveTarget/Embed/ErrDimMismatch/EmbedDim`。

## 本计划产出的接口（PR-5e 前端按此消费）

- 端点与 JSON 契约（全部 `{error}` 错误体）：
  - `POST /api/knowledge/docs` req `{title, scope, task_id?, content}` → `{id, created}`
  - `POST /api/knowledge/docs/upload` multipart field `file`（+ form 值 `scope`/`task_id`/`title` 可选）→ `{id, created}`
  - `POST /api/knowledge/seed` → `{added, skipped}`
  - `GET /api/knowledge/docs?scope=&limit=&offset=` → `{total, docs:[{id,scope,task_id,title,source,status,content_hash,chunk_count,embedded_count,created_at,updated_at}]}`
  - `DELETE /api/knowledge/docs/{id}` → `{ok:true}`（404 on not found）
  - `POST /api/knowledge/search-test` req `{query, top_k?, task_id?}` → `{mode, hits:[{chunk_id,doc_id,title,scope,score,content}]}`（content 已净化）
  - `POST /api/tasks/{id}/project-docs/{docId}/to-knowledge` → `{knowledge_doc_id}`
- `knowledgebase.Ingest(ctx, IngestStore, *db.KnowledgeDoc, text) (id int64, created bool, err error)`。
- `(*db.DB) SetProjectDocKnowledgeLink(ctx, projectDocID, knowledgeDocID int64) error`。

## File Structure

| 文件 | 动作 | 职责 |
|---|---|---|
| `knowledgebase/ingest.go` / `ingest_test.go` | Create | 唯一写入路径编排 |
| `knowledgebase/search.go` / `search_test.go` | Modify | PR-5c 系内修正：taskID==0 → 仅全局层 |
| `db/knowledge.go` / `db/knowledge_test.go` | Modify | claim RETURNING 补 attempts；`KnowledgeChunk.Attempts`；`SetProjectDocKnowledgeLink` |
| `server/knowledge.go` / `knowledge_test.go` | Create | 7 端点 handler + DTO + 路由注册 |
| `server/server.go` | Modify | apiRoutes 注册 7 行；启动区 +1 行 `go s.startKnowledgeEmbedder()` |
| `server/knowledge_seed.go` / `knowledge_seed_test.go` | Create | seed 语料组装（skills markdown + knowledge 摊平） |
| `server/knowledge_embedder.go` / `knowledge_embedder_test.go` | Create | 补向量后台循环 + 可测轮次函数 |

---

### Task 1: `knowledgebase.Ingest` + Search taskID 契约修正

**Files:**
- Create: `knowledgebase/ingest.go`
- Create: `knowledgebase/ingest_test.go`
- Modify: `knowledgebase/search.go`（拒绝语义一处）
- Modify: `knowledgebase/search_test.go`（对应断言两处）

**Interfaces:**
- Consumes: `ChunkText`、`db.HashKnowledgeContent/InsertKnowledgeDoc/GlobalKnowledgeDocUnchanged`。
- Produces: `Ingest`、`IngestStore`。

- [ ] **Step 1: 写失败测试 `knowledgebase/ingest_test.go`**

```go
package knowledgebase

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeIngestStore struct {
	inserted []string // titles inserted
	existing map[string]int64
	last     *db.KnowledgeDoc
	lastCh   []string
}

func (f *fakeIngestStore) InsertKnowledgeDoc(_ context.Context, doc *db.KnowledgeDoc, chunks []string) (int64, error) {
	f.inserted = append(f.inserted, doc.Title)
	f.last, f.lastCh = doc, chunks
	return 42, nil
}
func (f *fakeIngestStore) GlobalKnowledgeDocUnchanged(_ context.Context, title, hash string) (int64, bool, error) {
	if id, ok := f.existing[title+"\x00"+hash]; ok {
		return id, true, nil
	}
	return 0, false, nil
}

func TestIngestHappyPath(t *testing.T) {
	st := &fakeIngestStore{}
	doc := &db.KnowledgeDoc{Scope: "global", Title: "T"}
	id, created, err := Ingest(context.Background(), st, doc, "hello 世界\nmore")
	if err != nil || !created || id != 42 {
		t.Fatalf("id=%d created=%v err=%v", id, created, err)
	}
	if doc.ContentHash == "" || len(doc.ContentHash) != 64 {
		t.Fatalf("hash not computed: %q", doc.ContentHash)
	}
	if len(st.lastCh) != 1 || st.lastCh[0] != "hello 世界\nmore" {
		t.Fatalf("chunks=%q", st.lastCh)
	}
}

func TestIngestSlicesOversize(t *testing.T) {
	st := &fakeIngestStore{}
	doc := &db.KnowledgeDoc{Scope: "task", TaskID: 7, Title: "T"}
	if _, _, err := Ingest(context.Background(), st, doc, strings.Repeat("字", MaxChunkRunes+1)); err != nil {
		t.Fatal(err)
	}
	if len(st.lastCh) < 2 {
		t.Fatalf("want multi-chunk, got %d", len(st.lastCh))
	}
	for _, c := range st.lastCh {
		if len([]rune(c)) > MaxChunkRunes {
			t.Fatal("ingest produced oversized chunk")
		}
	}
}

func TestIngestRejectsGarbage(t *testing.T) {
	st := &fakeIngestStore{}
	if _, _, err := Ingest(context.Background(), st, &db.KnowledgeDoc{Scope: "global", Title: "T"}, "\xff\xfe not utf8"); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, _, err := Ingest(context.Background(), st, &db.KnowledgeDoc{Scope: "global", Title: "T"}, "   \n "); err == nil {
		t.Fatal("blank content accepted")
	}
	if _, _, err := Ingest(context.Background(), st, &db.KnowledgeDoc{Scope: "global", Title: ""}, "x"); err == nil {
		t.Fatal("blank title accepted")
	}
	if _, _, err := Ingest(context.Background(), st, &db.KnowledgeDoc{Scope: "wat", Title: "T"}, "x"); err == nil {
		t.Fatal("bad scope accepted")
	}
}

func TestIngestGlobalUnchangedSkips(t *testing.T) {
	body := "same body"
	hash := db.HashKnowledgeContent(body)
	st := &fakeIngestStore{existing: map[string]int64{"T\x00" + hash: 99}}
	id, created, err := Ingest(context.Background(), st, &db.KnowledgeDoc{Scope: "global", Title: "T"}, body)
	if err != nil || created || id != 99 {
		t.Fatalf("id=%d created=%v err=%v", id, created, err)
	}
	if len(st.inserted) != 0 {
		t.Fatal("unchanged global doc re-inserted")
	}
	// task tier never dedups
	st2 := &fakeIngestStore{}
	doc := &db.KnowledgeDoc{Scope: "task", TaskID: 5, Title: "T"}
	if _, created, err := Ingest(context.Background(), st2, doc, body); err != nil || !created {
		t.Fatalf("task tier deduped: created=%v err=%v", created, err)
	}
}
```

- [ ] **Step 2: 实现 `knowledgebase/ingest.go`**

```go
package knowledgebase

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// IngestStore is the persistence surface Ingest needs; *db.DB satisfies it.
type IngestStore interface {
	InsertKnowledgeDoc(ctx context.Context, doc *db.KnowledgeDoc, chunks []string) (int64, error)
	GlobalKnowledgeDocUnchanged(ctx context.Context, title, hash string) (int64, bool, error)
}

// Ingest is the single write path for all four entrances (spec §7): validate
// → hash → chunk → store. Global-tier rows with an identical (title, hash)
// skip re-insert (seed idempotence; manual edits change the hash and land as
// new rows instead of overwriting). Content is stored verbatim; sanitizing
// happens at the retrieval edge only.
func Ingest(ctx context.Context, st IngestStore, doc *db.KnowledgeDoc, text string) (int64, bool, error) {
	if doc == nil || strings.TrimSpace(doc.Title) == "" {
		return 0, false, errors.New("knowledge doc needs a title")
	}
	if doc.Scope != "global" && doc.Scope != "task" {
		return 0, false, errors.New("knowledge doc scope must be global or task")
	}
	if doc.Scope == "task" && doc.TaskID <= 0 {
		return 0, false, errors.New("task scope requires a task id")
	}
	if !utf8.ValidString(text) {
		return 0, false, errors.New("knowledge content is not valid UTF-8")
	}
	body := strings.TrimSpace(text)
	if body == "" {
		return 0, false, errors.New("knowledge content is empty")
	}
	doc.Title = strings.TrimSpace(doc.Title)
	if doc.ContentHash == "" {
		doc.ContentHash = db.HashKnowledgeContent(body)
	}
	chunks := ChunkText(body, MaxChunkRunes, DefaultOverlap)
	if len(chunks) == 0 {
		return 0, false, errors.New("knowledge content chunked to nothing")
	}
	if doc.Scope == "global" {
		if id, ok, err := st.GlobalKnowledgeDocUnchanged(ctx, doc.Title, doc.ContentHash); err != nil {
			return 0, false, err
		} else if ok {
			return id, false, nil
		}
	}
	id, err := st.InsertKnowledgeDoc(ctx, doc, chunks)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}
```

- [ ] **Step 3: Search taskID 契约修正（PR-5c 系内、未发布）**

`knowledgebase/search.go`：把

```go
	if taskID <= 0 {
		return Result{}, errors.New("knowledge search requires a positive task id")
	}
```

改为：

```go
	if taskID < 0 {
		return Result{}, errors.New("knowledge search task id must not be negative")
	}
```

并在 `KnowledgeKeywordSearch`/`KnowledgeSemanticSearch` 谓词处**不加任何改动**——`k.task_id = $1` 传 0 时任务层天然只剩无主行（CHECK 已保证 task 层 task_id 非空非 0 值匹配不上不存在的任务），taskID==0 语义=仅全局层。函数注释补一行 `// taskID 0 restricts the query to the global tier (console debug surface).`

`knowledgebase/search_test.go`：
- `TestSearchRejectsBadTaskID` 断言改为 `Search(..., -1, ...)` 报错；
- 新增用例：

```go
func TestSearchZeroTaskMeansGlobalOnly(t *testing.T) {
	st := kwStore()
	st.keyword = func([]string) ([]db.KnowledgeHit, error) {
		return []db.KnowledgeHit{{ChunkID: 7, Content: "log4j", DocID: 1}}, nil
	}
	res, err := Search(context.Background(), SearchDeps{Store: st}, 0, "log4j", 5, "console")
	if err != nil || res.Mode != "keyword" || len(res.Hits) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if st.logs[0].taskID != 0 {
		t.Fatalf("log task id=%d", st.logs[0].taskID)
	}
}
```

注意 agent 工具层（PR-5c T5）的 `t.taskID <= 0` 硬拒绝保持不变——模型面与 console 面语义不同是刻意的。

- [ ] **Step 4: 转绿（含 5c 全量回归）+ Commit**

```bash
go test ./knowledgebase -v
gofmt -l knowledgebase && go vet ./knowledgebase && go build ./...
git add knowledgebase/ingest.go knowledgebase/ingest_test.go knowledgebase/search.go knowledgebase/search_test.go
git commit -m "feat(knowledge): add the single ingest path and a global-only console search contract"
```

---

### Task 2: db 追加（attempts 列位 + 转入回链）

**Files:**
- Modify: `db/knowledge.go`
- Test: `db/knowledge_test.go`（追加）

**Interfaces:**
- Produces: `KnowledgeChunk.Attempts int`（claim 返回）、`SetProjectDocKnowledgeLink`。

- [ ] **Step 1: 追加失败测试**

```go
func TestClaimReportsAttempts(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	id := newKnowledgeTestDoc(t, d, "global", 0)
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, id) }()
	chunks, err := d.ClaimUnembeddedChunks(ctx, 64, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks {
		if c.DocID == id && c.Attempts >= 1 {
			return // claim bumps then reports the new count
		}
	}
	t.Fatal("claimed doc chunks missing attempts>=1")
}

func TestSetProjectDocKnowledgeLink(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	var taskID int64
	if err := d.pool.QueryRow(ctx, `INSERT INTO tasks(description, goal) VALUES ('kn-link','g') RETURNING id`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM tasks WHERE id=$1`, taskID) }()
	var pdID int64
	if err := d.pool.QueryRow(ctx, `INSERT INTO task_project_docs(task_id, name, ext, content_text) VALUES ($1,'a.md','.md','body') RETURNING id`).Scan(&pdID); err != nil {
		t.Fatal(err)
	}
	kdoc := &KnowledgeDoc{Scope: "task", TaskID: taskID, Title: "linked", ContentHash: "h1"}
	kid, err := d.InsertKnowledgeDoc(ctx, kdoc, []string{"body"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.pool.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, kid) }()
	if err := d.SetProjectDocKnowledgeLink(ctx, pdID, kid); err != nil {
		t.Fatal(err)
	}
	var got int64
	if err := d.pool.QueryRow(ctx, `SELECT knowledge_doc_id FROM task_project_docs WHERE id=$1`, pdID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != kid {
		t.Fatalf("link=%d want %d", got, kid)
	}
	if err := d.SetProjectDocKnowledgeLink(ctx, pdID+999999, kid); !errors.Is(err, ErrProjectDocNotFound) {
		t.Fatalf("missing doc err=%v", err)
	}
}
```

（`tasks`/`task_project_docs` 的最小列集合以 schema 现场为准修正 INSERT 列名；`ErrProjectDocNotFound` 在 db 包已存在 `task_project_docs.go:10`。）

- [ ] **Step 2: 实现**

`db/knowledge.go`：
- `KnowledgeChunk` 结构体加字段 `Attempts int`；
- `ClaimUnembeddedChunks` 的 `RETURNING` 改 `RETURNING k.id, k.doc_id, k.ord, k.content, k.embed_attempts`，Scan 补 `&c.Attempts`；
- 追加：

```go
// SetProjectDocKnowledgeLink records the "转入知识库" pointer (§5.4). Idempotent
// rewrite is fine: the newest promotion wins the traceability column.
func (d *DB) SetProjectDocKnowledgeLink(ctx context.Context, projectDocID, knowledgeDocID int64) error {
	tag, err := d.pool.Exec(ctx,
		`UPDATE task_project_docs SET knowledge_doc_id = $2 WHERE id = $1`, projectDocID, knowledgeDocID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrProjectDocNotFound
	}
	return nil
}
```

- [ ] **Step 3: 转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./db -run 'TestClaim|TestSetProjectDocKnowledgeLink|TestEmbedQueue' -v
gofmt -l db && go vet ./db && go build ./...
git add db/knowledge.go db/knowledge_test.go
git commit -m "feat(db): surface claim attempts and the project-doc knowledge link"
```

---

### Task 3: docs CRUD + 检索调试端点

**Files:**
- Create: `server/knowledge.go`
- Create: `server/knowledge_test.go`
- Modify: `server/server.go`（apiRoutes 注册 4 行）

**Interfaces:**
- Consumes: `Ingest`、`ListKnowledgeDocs/DeleteKnowledgeDoc`、`knowledgeSearcher()`（PR-5c T6）、`RenderHits` 的净化面（search-test 出参逐条 `SanitizeUntrustedText`）。
- Produces: 契约表前 4 行端点（POST/GET/DELETE docs + search-test）。

- [ ] **Step 1: 写失败测试 `server/knowledge_test.go`**（手搭 Manager/Server 照 `asset_intercept_domain_pg_test.go:17-105`；先读该文件把 `testDBServer(t)` 式助手真名与 `signJWT`/`send` 抄成同形——下面用 `newKTest(t)`/`sendK` 代指，执行时替换为抄来的真助手）

```go
package server

func TestKnowledgeDocsCRUD(t *testing.T) {
	s, send := newKTest(t) // PG 门 + Manager{pg} + Server{m, jwtKey} + Handler + Bearer 闭包
	// create
	st, body := send("POST", "/api/knowledge/docs", map[string]any{
		"title": "CRUD doc", "scope": "global", "content": strings.Repeat("知识", 500),
	})
	if st != 200 {
		t.Fatalf("create %d: %s", st, body)
	}
	var created struct {
		ID      int64 `json:"id"`
		Created bool  `json:"created"`
	}
	decodeJSON(t, body, &created)
	if !created.Created || created.ID == 0 {
		t.Fatalf("resp %+v", created)
	}
	// same body again → same id, created=false (hash dedup)
	st, body = send("POST", "/api/knowledge/docs", map[string]any{
		"title": "CRUD doc", "scope": "global", "content": strings.Repeat("知识", 500),
	})
	decodeJSON(t, body, &created)
	if st != 200 || !created.Created {
		t.Fatalf("global upsert must flip created=false eventually: st=%d %+v", st, created)
	}
	// NOTE the two-step: first call inserted (created=true), second sees the
	// unchanged row → created=false. Assert the SECOND response has
	// Created==false and the SAME ID; adjust literals after first green run.

	// validation rejects
	if st, _ := send("POST", "/api/knowledge/docs", map[string]any{"title": "", "scope": "global", "content": "x"}); st != 400 {
		t.Fatalf("blank title %d", st)
	}
	if st, _ := send("POST", "/api/knowledge/docs", map[string]any{"title": "t", "scope": "task", "content": "x"}); st != 400 {
		t.Fatalf("task scope without id %d", st)
	}

	// list
	st, body = send("GET", "/api/knowledge/docs?scope=global&limit=500", nil)
	if st != 200 || !strings.Contains(body, "CRUD doc") {
		t.Fatalf("list %d: %s", st, body)
	}

	// delete + 404
	st, _ = send("DELETE", "/api/knowledge/docs/"+strconv.FormatInt(created.ID, 10), nil)
	if st != 200 {
		t.Fatalf("delete %d", st)
	}
	if st, _ = send("DELETE", "/api/knowledge/docs/"+strconv.FormatInt(created.ID, 10), nil); st != 404 {
		t.Fatalf("second delete %d", st)
	}
}

func TestKnowledgeSearchTest(t *testing.T) {
	s, send := newKTest(t)
	send("POST", "/api/knowledge/docs", map[string]any{"title": "st", "scope": "global", "content": "zzzq-unique-marker"})
	st, body := send("POST", "/api/knowledge/search-test", map[string]any{"query": "zzzq unique marker"})
	if st != 200 {
		t.Fatalf("search-test %d: %s", st, body)
	}
	if !strings.Contains(body, `"mode":"keyword"`) || !strings.Contains(body, "zzzq-unique-marker") {
		t.Fatalf("body=%s", body)
	}
	// audit row landed with console trigger kind
	var kind string
	if err := s.m.pg.QueryRow(context.Background(), `SELECT trigger_kind FROM knowledge_retrieval_logs WHERE query LIKE 'zzzq%' ORDER BY id DESC LIMIT 1`).Scan(&kind); err != nil {
		t.Fatalf("log missing: %v", err)
	}
	if kind != "console" {
		t.Fatalf("trigger_kind=%q", kind)
	}
	if st, _ := send("POST", "/api/knowledge/search-test", map[string]any{"query": "   "}); st != 400 {
		t.Fatalf("blank query %d", st)
	}
}
```

（`send` 助手返回 `(int, string)`、`decodeJSON` 若无现成助手则文件内小写一个；`s.m.pg.QueryRow` 若 Manager 字段名不同按现场改——`asset_intercept_domain_pg_test.go` 里直读 SQL 的写法就是先例。用例尾部清理自建文档，防跨用例串扰；401 面由 `routes_test.go` 自动覆盖，本文件不重复。）

- [ ] **Step 2: 实现 `server/knowledge.go`（CRUD + search-test 部分）**

```go
package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dataenvelope"
	"github.com/Autumn-27/artex/knowledgebase"
)

// knowledge base ingest/debug console surface (spec §7). Handlers validate and
// respond only; the write path is knowledgebase.Ingest, retrieval is the same
// Searcher the agent tool uses (kind="console").

const maxKnowledgeTitleRunes = 200

type knowledgeDocCreate struct {
	Title   string `json:"title"`
	Scope   string `json:"scope"`
	TaskID  int64  `json:"task_id"`
	Content string `json:"content"`
}

type knowledgeDocDTO struct {
	ID            int64     `json:"id"`
	Scope         string    `json:"scope"`
	TaskID        int64     `json:"task_id"`
	Title         string    `json:"title"`
	Source        string    `json:"source"`
	Status        string    `json:"status"`
	ContentHash   string    `json:"content_hash"`
	ChunkCount    int       `json:"chunk_count"`
	EmbeddedCount int       `json:"embedded_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (s *Server) createKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	var in knowledgeDocCreate
	if !decode(w, r, &in) {
		return // limitRequestBody+decode 先例返回 false 已写错误
	}
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len([]rune(in.Title)) > maxKnowledgeTitleRunes {
		writeErr(w, 400, "title must be 1-200 characters")
		return
	}
	if in.Scope != "global" && in.Scope != "task" {
		writeErr(w, 400, "scope must be global or task")
		return
	}
	doc := &db.KnowledgeDoc{Scope: in.Scope, TaskID: in.TaskID, Title: in.Title, Source: "manual"}
	id, created, err := knowledgebase.Ingest(r.Context(), s.m.pg, doc, in.Content)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "created": created})
}

func (s *Server) listKnowledgeDocs(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	if scope != "" && scope != "global" && scope != "task" {
		writeErr(w, 400, "scope must be global or task")
		return
	}
	limit := intQuery(r, "limit", 100)
	offset := intQuery(r, "offset", 0)
	docs, total, err := s.m.pg.ListKnowledgeDocs(r.Context(), scope, limit, offset)
	if err != nil {
		writeErr(w, 500, "list knowledge docs failed")
		return
	}
	out := make([]knowledgeDocDTO, 0, len(docs))
	for _, v := range docs {
		out = append(out, knowledgeDocDTO{
			ID: v.ID, Scope: v.Scope, TaskID: v.TaskID, Title: v.Title, Source: v.Source,
			Status: v.Status, ContentHash: v.ContentHash, ChunkCount: v.ChunkCount,
			EmbeddedCount: v.EmbeddedCount, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"total": total, "docs": out})
}

func (s *Server) deleteKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad doc id")
		return
	}
	if err := s.m.pg.DeleteKnowledgeDoc(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrKnowledgeDocNotFound) {
			writeErr(w, 404, "knowledge doc not found")
			return
		}
		writeErr(w, 500, "delete knowledge doc failed")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

type knowledgeSearchTestIn struct {
	Query  string `json:"query"`
	TopK   int    `json:"top_k"`
	TaskID int64  `json:"task_id"`
}

type knowledgeSearchHitDTO struct {
	ChunkID int64   `json:"chunk_id"`
	DocID   int64   `json:"doc_id"`
	Title   string  `json:"title"`
	Scope   string  `json:"scope"`
	Score   float64 `json:"score"`
	Content string  `json:"content"`
}

func (s *Server) knowledgeSearchTest(w http.ResponseWriter, r *http.Request) {
	var in knowledgeSearchTestIn
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Query) == "" {
		writeErr(w, 400, "query is required")
		return
	}
	if in.TaskID < 0 {
		writeErr(w, 400, "task_id must not be negative")
		return
	}
	res, err := s.knowledgeSearcher().SearchKnowledge(r.Context(), in.TaskID, in.Query, in.TopK, "console")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hits := make([]knowledgeSearchHitDTO, 0, len(res.Hits))
	for _, h := range res.Hits {
		hits = append(hits, knowledgeSearchHitDTO{
			ChunkID: h.ChunkID, DocID: h.DocID, Title: h.Title, Scope: h.Scope,
			Score: h.Score, Content: dataenvelope.SanitizeUntrustedText(h.Content),
		})
	}
	writeJSON(w, 200, map[string]any{"mode": res.Mode, "hits": hits})
}
```

（`decode`/`intQuery`/`errors` import 以现场为准：`decode` 真名与返回语义读 `server_mgmt.go:176`；若无 `intQuery` 助手则内联 `strconv`+默认值三行。路由注册进 `apiRoutes()`：

```go
	s.handle(mux, "POST /api/knowledge/docs", perm.Authenticated, s.createKnowledgeDoc)
	s.handle(mux, "GET /api/knowledge/docs", perm.Authenticated, s.listKnowledgeDocs)
	s.handle(mux, "DELETE /api/knowledge/docs/{id}", perm.Authenticated, s.deleteKnowledgeDoc)
	s.handle(mux, "POST /api/knowledge/search-test", perm.Authenticated, s.knowledgeSearchTest)
```
）

- [ ] **Step 3: 转绿 + routes 自动覆盖确认 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestKnowledgeDocsCRUD|TestKnowledgeSearchTest|TestRoutes' -v
gofmt -l server && go vet ./server && go build ./...
git add server/knowledge.go server/knowledge_test.go server/server.go
git commit -m "feat(server): open the knowledge docs console and the search-test endpoint"
```

---

### Task 4: 上传端点（multipart，复用 docextract）

**Files:**
- Modify: `server/knowledge.go`（追加 `uploadKnowledgeDoc`）
- Modify: `server/server.go`（+1 行注册）
- Test: `server/knowledge_test.go`（追加）

**Interfaces:**
- Consumes: `extractProjectDoc`（server 包私有）、`projectDocMultipartOverhead`/`maxProjectDocUpload`、`dataenvelope.SanitizeUntrustedText`。
- Produces: `POST /api/knowledge/docs/upload`。

- [ ] **Step 1: 追加失败测试**（multipart 构造用 `mime/multipart` 手工 CreateFormFile；先例 grep `project_docs_test.go`）

```go
func TestKnowledgeUpload(t *testing.T) {
	_, send := newKTest(t)
	upload := func(name string, content []byte, form map[string]string) (int, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(content)
		for k, v := range form {
			_ = mw.WriteField(k, v)
		}
		mw.Close()
		return sendRaw("POST", "/api/knowledge/docs/upload", mw.FormDataContentType(), buf.Bytes()) // sendRaw=手搭裸 body 版助手
	}
	if st, _ := upload("note.txt", []byte("plain 知识 body"), nil); st != 200 {
		t.Fatalf("txt upload %d", st)
	}
	if st, body := upload("note.pdf", []byte("%PDF- fake"), nil); st != 400 || !strings.Contains(body, "unsupported document type") {
		t.Fatalf("pdf must be rejected: %d %s", st, body)
	}
	if st, _ := upload("bad.docx", []byte("not a zip"), nil); st != 400 {
		t.Fatalf("fake docx %d", st)
	}
	if st, _ := upload("bin.txt", []byte{0xff, 0xfe, 0x00}, nil); st != 400 {
		t.Fatalf("invalid utf8 must be rejected: %d", st)
	}
	// task scope needs a live task id; a bogus one fails closed (400)
	if st, _ := upload("t.txt", []byte("body"), map[string]string{"scope": "task", "task_id": "999999999"}); st != 400 {
		t.Fatalf("bogus task %d", st)
	}
}
```

- [ ] **Step 2: 实现 `uploadKnowledgeDoc`**（追加到 `server/knowledge.go`）

```go
// knowledgeUploadExts is the ingest whitelist (spec §2: 文本 + .docx，不收 PDF).
var knowledgeUploadExts = map[string]bool{".md": true, ".txt": true, ".docx": true}

func (s *Server) uploadKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxProjectDocUpload+projectDocMultipartOverhead)
	if err := r.ParseMultipartForm(maxProjectDocUpload); err != nil {
		writeErr(w, 400, "upload too large or malformed")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file field is required")
		return
	}
	defer func() { _ = file.Close() }()
	ext := strings.ToLower(path.Ext(hdr.Filename))
	if !knowledgeUploadExts[ext] {
		writeErr(w, 400, "unsupported document type")
		return
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, 400, "read upload failed")
		return
	}
	var text string
	if ext == ".docx" {
		text, err = extractProjectDoc(ext, raw) // docextract 已含净化链
		if err != nil {
			writeErr(w, 400, "docx extraction failed")
			return
		}
	} else {
		text = string(raw) // Ingest validates UTF-8 strictly
	}
	scope := r.FormValue("scope")
	if scope == "" {
		scope = "global"
	}
	var taskID int64
	if v := r.FormValue("task_id"); v != "" {
		taskID, err = strconv.ParseInt(v, 10, 64)
		if err != nil || taskID <= 0 {
			writeErr(w, 400, "task_id must be a positive integer")
			return
		}
	}
	title := strings.TrimSpace(r.FormValue("title"))
	if title == "" {
		title = dataenvelope.SanitizeUntrustedText(strings.TrimSuffix(path.Base(hdr.Filename), ext))
	}
	doc := &db.KnowledgeDoc{Scope: scope, TaskID: taskID, Title: title, Source: "upload"}
	id, created, err := knowledgebase.Ingest(r.Context(), s.m.pg, doc, text)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "created": created})
}
```

（scope=task 且 task 不存在时 `InsertKnowledgeDoc` 因 FK 报错——把该错误映射为 400 已覆盖；若 pgx 错误串直出违反 `{error}` 泛化惯例，判 `errors.Is` 或字符串含 `foreign key` 时改文案 `"task not found"`，与 project_docs 现场处理对齐。注册：`s.handle(mux, "POST /api/knowledge/docs/upload", perm.Authenticated, s.uploadKnowledgeDoc)`。）

- [ ] **Step 3: 转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestKnowledgeUpload' -v
gofmt -l server && go vet ./server && go build ./...
git add server/knowledge.go server/knowledge_test.go server/server.go
git commit -m "feat(server): accept md/txt/docx uploads into the knowledge base"
```

---

### Task 5: 内置语料 seed 端点

**Files:**
- Create: `server/knowledge_seed.go`
- Create: `server/knowledge_seed_test.go`
- Modify: `server/server.go`（+1 行注册）

**Interfaces:**
- Consumes: `s.skillDir`、`knowledge.Default()`、`Ingest`（source='seed'）。
- Produces: `POST /api/knowledge/seed` → `{added, skipped}`。

- [ ] **Step 1: 实现 `server/knowledge_seed.go`**

```go
package server

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
	"github.com/Autumn-27/artex/knowledgebase"
)

// maxSeedSkillBytes bounds one SKILL.md corpus unit; oversized skills are
// skipped, not truncated (a torn skill doc is worse than a missing one).
const maxSeedSkillBytes = 1 << 20

// seedKnowledge flattens two built-in corpora into global-tier docs (spec §7.3):
// every skill_dir */SKILL.md becomes one document, and every built-in
// taxonomy pack (ATT&CK/WSTG/CWE) becomes one document of per-entry lines.
// Idempotence rides on global (title, content_hash): second click returns
// added=0; manually edited rows (different hash) insert as new documents.
func (s *Server) seedKnowledge(w http.ResponseWriter, r *http.Request) {
	added, skipped := 0, 0
	ing := func(title, body string) {
		if strings.TrimSpace(body) == "" {
			skipped++
			return
		}
		doc := &db.KnowledgeDoc{Scope: "global", Title: title, Source: "seed"}
		_, created, err := knowledgebase.Ingest(r.Context(), s.m.pg, doc, body)
		if err != nil {
			skipped++
			return
		}
		if created {
			added++
		} else {
			skipped++
		}
	}
	if entries, err := os.ReadDir(s.skillDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(s.skillDir, e.Name(), "SKILL.md")
			st, err := os.Stat(p)
			if err != nil || st.Size() > maxSeedSkillBytes {
				continue
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			ing("skill:"+e.Name(), string(raw))
		}
	}
	for _, pack := range knowledge.Default() { // 返回形状执行时核对：单包结构/Pack 切片
		var b strings.Builder
		b.WriteString("# " + pack.Title + "\n")
		for _, ent := range pack.Entries {
			b.WriteString("- " + ent.Name)
			if ent.ID != "" {
				b.WriteString(" (" + ent.ID + ")")
			}
			if ent.Description != "" {
				b.WriteString(": " + ent.Description)
			}
			if ent.URL != "" {
				b.WriteString(" [" + ent.URL + "]")
			}
			b.WriteString("\n")
		}
		ing("taxonomy:"+pack.Source, b.String())
	}
	writeJSON(w, 200, map[string]any{"added": added, "skipped": skipped})
}
```

（`knowledge.Default()` 的真实返回类型/字段名先读 `knowledge/knowledge.go:60-90` 再落形——`Pack`/`Entry` 字段以现场为准；若 `Source/Title` 字段名不同按现场修正。无 skillDir（空串）时 `os.ReadDir("")` 报错静默跳过，只灌 taxonomy 包。注册 `POST /api/knowledge/seed`。）

- [ ] **Step 2: 写测试 `server/knowledge_seed_test.go`**（不依赖真实 skills 目录内容——手搭 Server 时把 `s.skillDir` 指到 `t.TempDir()` 下造一个假 skill）

```go
func TestSeedKnowledgeIdempotent(t *testing.T) {
	s, send := newKTest(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "demo-skill"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo-skill", "SKILL.md"), []byte("# demo\nseed body zzz-seed"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.skillDir = dir
	st, body := send("POST", "/api/knowledge/seed", nil)
	if st != 200 {
		t.Fatalf("seed %d: %s", st, body)
	}
	var first struct {
		Added, Skipped int `json:"added"`
	}
	decodeJSON(t, body, &first)
	if first.Added < 1 {
		t.Fatalf("nothing seeded: %s", body)
	}
	st, body = send("POST", "/api/knowledge/seed", nil)
	decodeJSON(t, body, &first)
	if st != 200 || first.Added != 0 {
		t.Fatalf("second click inflated: %s", body)
	}
	// rows are marked source='seed' at the global tier
	var n int
	if err := s.m.pg.QueryRow(context.Background(),
		`SELECT count(*) FROM knowledge_docs WHERE scope='global' AND source='seed' AND title='skill:demo-skill'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("seed row n=%d err=%v", n, err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE source='seed'`)
	})
}
```

（匿名结构体字段解 `Skipped` 若不用可删；taxonomy 包随行数不定，只断言 `added>=1` 与二次幂等——勿钉全表计数。）

- [ ] **Step 3: 转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestSeedKnowledge' -v
gofmt -l server && go vet ./server && go build ./...
git add server/knowledge_seed.go server/knowledge_seed_test.go server/server.go
git commit -m "feat(server): seed the built-in skill and taxonomy corpora into the global tier"
```

---

### Task 6: 项目文档转入端点

**Files:**
- Modify: `server/knowledge.go`（追加 `projectDocToKnowledge`）
- Modify: `server/server.go`（+1 行注册）
- Test: `server/knowledge_test.go`（追加）

**Interfaces:**
- Consumes: `GetTaskProjectDoc`、`Ingest`、`SetProjectDocKnowledgeLink`；`to_context` 通道零接触。

- [ ] **Step 1: 追加失败测试**

```go
func TestProjectDocToKnowledge(t *testing.T) {
	s, send := newKTest(t)
	var taskID int64
	if err := s.m.pg.QueryRow(context.Background(),
		`INSERT INTO tasks(description, goal) VALUES ('k2k','g') RETURNING id`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = s.m.pg.Exec(context.Background(), `DELETE FROM tasks WHERE id=$1`, taskID) }()
	pdID, err := s.m.pg.AddTaskProjectDoc(context.Background(), taskID, "promo.md", ".md", "promoted body zzz-k2k")
	if err != nil {
		t.Fatal(err)
	}
	st, body := send("POST", "/api/tasks/"+strconv.FormatInt(taskID, 10)+
		"/project-docs/"+strconv.FormatInt(pdID, 10)+"/to-knowledge", nil)
	if st != 200 {
		t.Fatalf("to-knowledge %d: %s", st, body)
	}
	var out struct {
		KnowledgeDocID int64 `json:"knowledge_doc_id"`
	}
	decodeJSON(t, body, &out)
	if out.KnowledgeDocID <= 0 {
		t.Fatalf("resp %+v", out)
	}
	defer func() {
		_, _ = s.m.pg.Exec(context.Background(), `DELETE FROM knowledge_docs WHERE id=$1`, out.KnowledgeDocID)
	}()
	// traceability link + task-tier document, to_context channel untouched
	var scope string
	var linkTaskID int64
	if err := s.m.pg.QueryRow(context.Background(),
		`SELECT k.scope, k.task_id FROM knowledge_docs k JOIN task_project_docs p ON p.knowledge_doc_id=k.id WHERE p.id=$1`, pdID).Scan(&scope, &linkTaskID); err != nil {
		t.Fatal(err)
	}
	if scope != "task" || linkTaskID != taskID {
		t.Fatalf("scope=%s task=%d", scope, linkTaskID)
	}
	// cross-task promotion must be rejected (doc of another task → 404/400, not 200)
	st, _ = send("POST", "/api/tasks/999999999/project-docs/"+strconv.FormatInt(pdID, 10)+"/to-knowledge", nil)
	if st == 200 {
		t.Fatal("cross-task promotion accepted")
	}
}
```

（`AddTaskProjectDoc` 真实签名先 grep `db/task_project_docs.go:26`——参数序/返回以现场为准修正调用。）

- [ ] **Step 2: 实现 handler（追加到 `server/knowledge.go`）**

```go
// projectDocToKnowledge promotes one task project doc into the task tier
// (spec §5.4): it copies content into a knowledge doc and writes the
// traceability column. The batch-2 hard-injection (to_context) channel stays
// exactly as is — promotion is additive, not a move.
func (s *Server) projectDocToKnowledge(w http.ResponseWriter, r *http.Request) {
	taskID, err1 := strconv.ParseInt(r.PathValue("id"), 10, 64)
	docID, err2 := strconv.ParseInt(r.PathValue("docId"), 10, 64)
	if err1 != nil || err2 != nil || taskID <= 0 || docID <= 0 {
		writeErr(w, 400, "bad task or doc id")
		return
	}
	pd, err := s.m.pg.GetTaskProjectDoc(docID)
	if err != nil {
		if errors.Is(err, db.ErrProjectDocNotFound) {
			writeErr(w, 404, "project doc not found")
			return
		}
		writeErr(w, 500, "read project doc failed")
		return
	}
	if pd.TaskID != taskID { // cross-task promotion is a scope violation, not a feature
		writeErr(w, 404, "project doc not found")
		return
	}
	doc := &db.KnowledgeDoc{Scope: "task", TaskID: taskID, Title: pd.Name, Source: "project_doc"}
	id, _, err := knowledgebase.Ingest(r.Context(), s.m.pg, doc, pd.ContentText)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.pg.SetProjectDocKnowledgeLink(r.Context(), docID, id); err != nil {
		writeErr(w, 500, "link project doc failed")
		return
	}
	writeJSON(w, 200, map[string]any{"knowledge_doc_id": id})
}
```

（`pd.Name/ContentText/TaskID` 字段真名以 `db/task_project_docs.go:15-24` 现场为准。注册 `POST /api/tasks/{id}/project-docs/{docId}/to-knowledge`。转入空文档被 Ingest 拒绝映射 400——`created` 返回被忽略，重复点击因 task 层不去重会再插一行并覆盖回链，属 spec「回写指针、最新者胜」语义，PR 草稿 Notes 点名。）

- [ ] **Step 3: 转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestProjectDocToKnowledge' -v
gofmt -l server && go vet ./server && go build ./...
git add server/knowledge.go server/knowledge_test.go server/server.go
git commit -m "feat(server): promote task project docs into the task knowledge tier"
```

---

### Task 7: 补向量后台队列

**Files:**
- Create: `server/knowledge_embedder.go`
- Create: `server/knowledge_embedder_test.go`
- Modify: `server/server.go`（启动区 `go s.startKnowledgeEmbedder()`）

**Interfaces:**
- Consumes: `ClaimUnembeddedChunks`（含 Attempts）、`ResolveTarget/LoadEmbedConfig/Embed/ErrDimMismatch`、`SetChunkEmbedding/RetryChunkEmbed/SkipChunkEmbedForever`、`llmpool.Registry`（profile 模式）。
- Produces: `runKnowledgeEmbedRound(ctx) roundStats`（可测纯装配外函数）。

- [ ] **Step 1: 写测试 `server/knowledge_embedder_test.go`**（httptest 假 TEI + settings 直连模式，PG 门）

```go
package server

// TestEmbedRoundBackfillWithFakeSidecar 步骤：
//   1. 建 doc（3 chunks，走 newKnowledgeTestDoc 同形：直接 knowledgebase.Ingest）；
//   2. httptest 服务端点校验 path=="/embeddings"，返回 1024 维合法向量（每 input 一条）；
//   3. PUT settings（或直接 SetSetting）: knowledge_embed_mode=direct,
//      knowledge_embed_base_url=<srv.URL>, knowledge_embed_model=bge-m3；
//   4. 本机无 pgvector 时 SetChunkEmbedding 走 ErrVectorUnavailable 分支——
//      该环境队列必须把块退回重试而非死循环：断言 round 返回 attempted>0 且
//      embedded==0 且块 next_attempt_at>now()；有 vector 的 CI 环境断言
//      embedded==3 且 embedded_at 非空。用 to_regtype 现场自适应分支（5b T3 同款）。
func TestEmbedRoundBackfillWithFakeSidecar(t *testing.T) { /* 按上述五步落全码 */ }

// TestEmbedRoundDimMismatchParksAndTrips：假端点返回 3 维向量 →
// 三块全部 next_attempt_at='infinity'（SkipChunkEmbedForever），
// direct 模式无 profile id，不触熔断注册表（断言注册表未被写入：IsOpen(0)==false 或现场等价）。
func TestEmbedRoundDimMismatchParksAndTrips(t *testing.T) { /* 落全码 */ }

// TestEmbedRoundTransportBackoff：假端点 500 → attempted>0, embedded==0，
// 每块 embed_attempts 递增、next_attempt_at≈now()+退避表值（±5s 容差）。
func TestEmbedRoundTransportBackoff(t *testing.T) { /* 落全码 */ }
```

（三个用例必须写成完整 Go 代码——上面是断言清单与结构；助手沿用 `newKTest(t)`。测试结束清 settings 键与文档，防串扰。假端点向量构造 `make([]float32, 1024)`。）

- [ ] **Step 2: 实现 `server/knowledge_embedder.go`**

```go
package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledgebase"
)

// Knowledge back-fill queue (spec §7): one claim-batch per round, exponential
// retry, permanent park on dimension mismatch, profile-mode fuse through the
// shared llmpool registry. Silent idle while the feature is unconfigured or
// the vector column is unavailable — availability never depends on network.

const (
	knowledgeEmbedBatch     = 16
	knowledgeEmbedLeaseSecs = 120
	knowledgeEmbedIdleEvery = 15 * time.Second
	knowledgeEmbedRunEvery  = 5 * time.Second
	knowledgeEmbedCallTO    = 60 * time.Second
)

// embedRoundStats feeds the log line and the tests.
type embedRoundStats struct {
	Attempted int
	Embedded  int
	Skipped   int
	Retried   int
}

// runKnowledgeEmbedRound executes one queue pass. Cheap and side-effect-free
// when unconfigured: it resolves config first, claims only when embeddable.
func (s *Server) runKnowledgeEmbedRound(ctx context.Context) embedRoundStats {
	var stats embedRoundStats
	cfg, err := knowledgebase.LoadEmbedConfig(s.m.pg)
	if err != nil || !cfg.Ready() {
		return stats
	}
	if ok, err := s.m.pg.KnowledgeVectorAvailable(ctx); err != nil || !ok {
		return stats
	}
	if cfg.Mode == knowledgebase.ModeProfile {
		if llmHealthRegistry().IsOpen(cfg.ProfileID) { // 进程级注册表访问名 grep server/llmpool.go:22-51
			return stats
		}
	}
	target, err := knowledgebase.ResolveTarget(cfg, s.m.pg)
	if err != nil {
		log.Printf("[knowledge] embedder target unavailable: %v", err)
		return stats
	}
	chunks, err := s.m.pg.ClaimUnembeddedChunks(ctx, knowledgeEmbedBatch, knowledgeEmbedLeaseSecs)
	if err != nil || len(chunks) == 0 {
		return stats
	}
	texts := make([]string, len(chunks))
	for i, c := range chunks {
		texts[i] = c.Content
	}
	stats.Attempted = len(chunks)
	cctx, cancel := context.WithTimeout(ctx, knowledgeEmbedCallTO)
	vecs, err := knowledgebase.Embed(cctx, target, texts)
	cancel()
	model := target.Model
	switch {
	case errors.Is(err, knowledgebase.ErrDimMismatch):
		// column/config drift is fatal per chunk: park them, trip the fuse,
		// fix is re-ingest after reconfiguring (spec §5: 拒写并记因由).
		for _, c := range chunks {
			if serr := s.m.pg.SkipChunkEmbedForever(ctx, c.ID); serr != nil {
				log.Printf("[knowledge] park chunk %d: %v", c.ID, serr)
			}
		}
		stats.Skipped = len(chunks)
		if cfg.Mode == knowledgebase.ModeProfile {
			llmHealthRegistry().Trip(cfg.ProfileID, err.Error(), true)
		}
		log.Printf("[knowledge] embed round parked %d chunks: dimension mismatch", stats.Skipped)
	case err != nil:
		for _, c := range chunks {
			backoff := embedBackoffSecs(c.Attempts)
			if rerr := s.m.pg.RetryChunkEmbed(ctx, c.ID, backoff); rerr != nil {
				log.Printf("[knowledge] retry chunk %d: %v", c.ID, rerr)
			}
		}
		stats.Retried = len(chunks)
		if cfg.Mode == knowledgebase.ModeProfile {
			llmHealthRegistry().Trip(cfg.ProfileID, err.Error(), false)
		}
		log.Printf("[knowledge] embed round failed for %d chunks: %v", stats.Retried, err)
	default:
		for i, c := range chunks {
			if i >= len(vecs) {
				break
			}
			if werr := s.m.pg.SetChunkEmbedding(ctx, c.ID, model, vecs[i]); werr != nil {
				if errors.Is(werr, db.ErrVectorUnavailable) {
					// flag flipped off mid-round (extension dropped): retry
					_ = s.m.pg.RetryChunkEmbed(ctx, c.ID, embedBackoffSecs(c.Attempts))
					stats.Retried++
					continue
				}
				log.Printf("[knowledge] store chunk %d: %v", c.ID, werr)
				stats.Retried++
				continue
			}
			stats.Embedded++
		}
		if cfg.Mode == knowledgebase.ModeProfile && stats.Embedded > 0 {
			llmHealthRegistry().Pass(cfg.ProfileID)
		}
	}
	return stats
}

// embedBackoffSecs is the exponential retry ladder 5s << attempts, capped at
// 10 minutes; attempts comes from the claim itself.
func embedBackoffSecs(attempts int) int {
	if attempts < 0 {
		attempts = 0
	}
	if attempts > 7 {
		attempts = 7
	}
	secs := 5 << attempts
	if secs > 600 {
		secs = 600
	}
	return secs
}

// startKnowledgeEmbedder is the ticker goroutine launched at startup next to
// the notifier. Unconfigured rounds return immediately; the loop sleeps longer
// while idle to keep settings reads cheap.
func (s *Server) startKnowledgeEmbedder() {
	for {
		stats := s.runKnowledgeEmbedRound(s.ctx)
		period := knowledgeEmbedRunEvery
		if stats.Attempted == 0 {
			period = knowledgeEmbedIdleEvery
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(period):
		}
	}
}
```

（`llmHealthRegistry()` 是占位名——grep `server/llmpool.go` 的进程级 `llmpool.Registry` 实例真名替换（三处）；`db.ErrVectorUnavailable` 分支中「扩展中途丢失」理论上探针后不再发生，保留重试映射是防旗标被 5b 探针之外路径改写，注释已说明。启动接线：`server.go:471` 旁加 `go s.startKnowledgeEmbedder()`。）

- [ ] **Step 3: 全测试转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestEmbedRound' -v
gofmt -l server && go vet ./server && go build ./... && GOOS=windows GOARCH=amd64 go build ./...
git add server/knowledge_embedder.go server/knowledge_embedder_test.go server/server.go
git commit -m "feat(server): back-fill chunk embeddings through a leased queue with fuse and park"
```

---

### Task 8: 全量门禁 + PR 草稿

**Files:**
- Create: `docs/superpowers/prs/2027-01-02-rag-ingest-queue-pr5d.md`

- [ ] **Step 1: 全量门禁**

```bash
cd "E:/goproduct/secure/ARTEX"
bash scripts/verify.sh --go-only
set -a && . ./.env.testpg && set +a && go test ./db ./knowledgebase ./agent ./intercept ./server
GOOS=windows GOARCH=amd64 go build ./... && GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./...
```

`-race` 本机不可用记 CI 兜底。

- [ ] **Step 2: PR 草稿要点**（套 `docs/superpowers/prs/` 模板，人工成文）：
  - 标题 `feat(knowledge): ingest entrances and the embedding back-fill queue (PR-5d)`
  - Public surface：7 端点（perms 表全 `Authenticated`，routes_test 自动 401 覆盖）、`task_project_docs.knowledge_doc_id` 写入方开始启用、补向量 goroutine。
  - 行为变化：seed 二次点击零膨胀；转入最新者胜（task 层不去重的裁定）；Search taskID==0 契约修正（系内）；direct 模式无 profile 熔断仅退避（裁定，PR 注明）。
  - Test plan：全部命令与结果、向量层 vector 分支待 PR-5a 镜像环境/CI 覆盖的声明。
  - 发布前清单：逐 commit `git show --stat`、泄密过检（示例端点/合成 title/合成 task id）、禁 `--fill`。

- [ ] **Step 3: Commit**

```bash
git add docs/superpowers/prs/2027-01-02-rag-ingest-queue-pr5d.md
git commit -m "docs(knowledge): draft the PR-5d ingest body"
```

---

## Self-Review（写后自查记录）

- **Spec 覆盖**：§7 四入口——手工/上传/seed/转入（T3/T4/T5/T6），唯一路径 Ingest（T1）；chunk≤700 应用层硬校验（5b db 帽 + ChunkText）；队列批 16 + SKIP LOCKED 领取 + 指数退避 + 模型不符熔断（T7）；semanticReady 不满足静默空转（T7 首两段）；§6.4 console 触发日志（T3 search-test）；§10 端点清单 6+1（retrieve-test 实施为无文档依赖的全局 `search-test` 端点——勘误记 PR 草稿）。ingest 校验非法 UTF-8/伪装箱 docx（T1/T4 用例）；seed 二次幂等断言（T5）。§8 系统页归 5e；§9 部署归 5a。
- **占位符**：T7 Step 1 三用例为「断言清单+结构」形式（同 PR-5b T6 样式，先例助手 newKTest 在 T3 已建立并要求照抄现场），执行者落全码——保留该形式，无 TBD。
- **类型一致性**：`Ingest` 返回 `(id, created, err)` 在 T3/T4/T5/T6 消费一致；`embedRoundStats` 字段名与用例断言一致；端点 JSON 契约表与 DTO/handler 字面逐一对齐（`{id,created}` / `{total,docs}` / `{added,skipped}` / `{mode,hits}` / `{knowledge_doc_id}` / `{ok:true}`）；`SetProjectDocKnowledgeLink`/`KnowledgeChunk.Attempts` 与 T2 产出名一致；`llmHealthRegistry()` 占位名有三处替换点且已给 grep 锚。
