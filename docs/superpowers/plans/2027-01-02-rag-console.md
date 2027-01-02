# PR-5e 双层 RAG：系统管理页 + 任务侧转入按钮 + i18n — Implementation Plan

> **For agentic workers:** 每任务派新实现代理、任务评审收口后再进下一任务（superpowers:subagent-driven-development）；`dev` 本地 commit，禁止 push。前端无 TDD 红绿强制，但纯逻辑（reducer/格式化函数）先写测试。

**Goal:** 落地知识库系统管理页（五区块：文档列表 / 录入区 / embedder 配置 / 检索调试 / 向量可用性徽标）、任务详情项目文档面板的「转入知识库」行内按钮，配齐 `types.ts`/`api.ts`/`keys.ts`/`mock/handler.ts` 关卡与 9 字典 i18n；并补一个 `POST /api/knowledge/embed-test` 连通测试端点（spec §8 区块 3 的「测试连通按钮」，spec §10 端点清单勘误项）。

**Architecture:** 前端全部沿用 notify 系统页范式（React Query + `api.setSettings` patch + sonner toast）与 docs-tab 行内按钮范式；server 侧仅新增一个薄 handler（复用 PR-5b 的 `LoadEmbedConfig/ResolveTarget/Embed` 与 PR-5c 的 `Searcher`），零新依赖、零新 Go 包。

**Tech Stack:** Next.js（`web/`，静态导出）、TypeScript、Tailwind v4 + shadcn/ui 原语、sonner、React Query、Node 22 测试脚本（`scripts/run-tests.mjs` 解析 `package.json` 全部 `test:*`）。

**Spec:** `docs/superpowers/specs/2027-01-02-knowledge-rag-design.md` §8（五区块+转入按钮+前端关卡）、§10（清单）。

**Depends:** PR-5b（settings 键与 GET 回显六键）、PR-5c（Searcher/knowledgeSearcher 装配）、PR-5d（7 端点契约表）已落地。端点 JSON 契约以 PR-5d 计划「本计划产出的接口」一节为准。

## Global Constraints

- Node 22；`(cd web && npm ci)` 后跑门禁；静态导出约束不变（无 Server Actions、无运行时 API route）。
- api.ts 新路径必须同步 `lib/mock/handler.ts` 分支（MOCK 模式页面可渲染，按钮级门控隐藏写操作照 notify/docs-tab 先例）。
- i18n：英文原文即 key；新键必须 9 字典（de/es/fr/id/pt-BR/tr/vi/zh-CN/zh-TW）同键齐补，`npm run test:i18n` 是硬门；插值用 `{x}` 形态。
- types.ts 字段镜像后端 JSON（snake_case），枚举=字符串字面量联合。
- Handler 层零业务逻辑；embed-test 端点 `perm.Authenticated`；错误体 `{error}` 契约；诊断类别（错误 kind、维度、耗时）不得被二次掩码吃掉（AGENTS 十八节），但**不回显 api_key**、不打印完整响应体。
- 检索调试/命中内容展示前经服务端净化（PR-5d 已做），前端不再二次加工语义。
- 解释简体中文；代码/标识符/注释/commit message 英文；UTF-8 无 BOM；换行符按 `.gitattributes`，biome 门禁在 Windows 用批次4「仓内真实路径 LF 临时转换」法跑。
- `dev` 逐任务本地 commit、禁止 push；PG 注入 `cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ...`。
- 禁改 `web/package-lock.json`（npm 命令生成）、`.github/**`、`CHANGELOG.md`。

## 已核实事实（batch5-notes-web.md 探针 2027-01-02；执行时以文件现场为准）

- 系统页：`web/src/app/(main)/system/<feature>/page.tsx`；最接近先例 `system/notify/page.tsx`（L58 组件、useReducer+同级 `_state/*.reducer.ts`、React Query L101-104、`useFreshRead/useReadState` 取自 `@/lib/query/use-fresh-read`、保存 L280-281 `mutationFn:(patch)=>api.setSettings(patch)`、缓存补写 L274 `writeQueryData(queryClient, queryKeys.notifyMeta(), …)`、toast=sonner）。
- api.ts：`http<T>:173`；`setSettings: (patch)=>put<Settings>("/settings",patch) :1324`；`settings():1321`；multipart 先例 `projectDocs.upload(taskId,file):546-555`（FormData 不设 Content-Type）；底层 `apiFetch` `lib/api-fetch.ts:50`。
- types.ts：`Settings :1117-1181`；snake_case 镜像模板 `TaskProjectDoc :1642-1649`；枚举字面量联合 `:4`。
- keys.ts：箭头工厂 `as const` 元组（L56/L74 风格）。
- mock：`lib/mock/handler.ts` 分段 `if`；GET list+DELETE 先例 L1711-1720（project-docs）、GET+POST L1316-1333。
- i18n：9 字典 `web/src/i18n/locales/*.json`；校验 `npm run test:i18n`（web/package.json:21）；插值键先例 `"{count} documents uploaded"` zh-CN.json:3122。
- docs-tab：`web/src/app/(main)/function/tasks/detail/_tabs/docs-tab.tsx` 行渲染 L147-169、行内 Trash2 按钮 L158-167、AlertDialog L174-200、api 调用 L45/L63/L82、reducer `../_state/docs-tab.reducer`。
- 组件原语 import 先例：select（`system/llm/page.tsx:28`）、dialog（`system/intercept/page.tsx:13`）、badge+switch（`system/notify/page.tsx:9,16`）、card/empty/skeleton/spinner/alert-dialog（docs-tab.tsx:8-24）。
- 侧边导航：系统分组条目登记点执行时 `grep -rn "notify" web/src/navigation/` 找真名照加。
- PR-5b/5c/5d 后端事实：settings GET 回显六键 `knowledge_embed_mode` / `knowledge_embed_profile_id` / `knowledge_embed_base_url` / `knowledge_embed_model` / `knowledge_embed_key_set` / `knowledge_vector_available`（PUT 另含 `knowledge_embed_api_key`，掩码回传保留旧值）；PUT 非法 mode 400 文案 `"knowledge_embed_mode must be off, profile or direct"`；端点契约见 PR-5d（`{id,created}` / `{total,docs}` / `{added,skipped}` / `{mode,hits}` / `{knowledge_doc_id}` / `{ok:true}`）。

## 本计划产出的接口（收口后批次5对外全貌）

- 新端点：`POST /api/knowledge/embed-test` → 成功 `200 {ok:true, dim, elapsed_ms, model}`；失败 `200 {ok:false, kind, message}`（kind ∈ `config|transport|status|decode|dim_mismatch`；连通测试是面板诊断行为，失败也走 200 结构化回显而非 `{error}`——UI 要分类渲染）。配置缺失 → `400 {error:"embedder is not configured"}`。
- 前端类型：`Settings` 追加六字段；`KnowledgeDocRow`、`KnowledgeSearchTestResult`、`KnowledgeEmbedTest` 等镜像类型；`api.knowledge.*` 命名空间方法八枚（list/create/upload/remove/seed/searchTest/embedTest + `projectDocs.toKnowledge`）。

## File Structure

| 文件 | 动作 | 职责 |
|---|---|---|
| `server/knowledge.go` / `knowledge_test.go` | Modify | +`embedTestKnowledge` handler + 1 路由 |
| `web/src/lib/types.ts` | Modify | Settings 六字段 + 知识库镜像类型 |
| `web/src/lib/api.ts` | Modify | `api.knowledge` 命名空间 + `projectDocs.toKnowledge` |
| `web/src/lib/query/keys.ts` | Modify | `knowledgeDocs` 查询键工厂 |
| `web/src/lib/mock/handler.ts` | Modify | `/api/knowledge*` 分支（列表/增删/seed/调试桩） |
| `web/src/app/(main)/system/knowledge/page.tsx` | Create | 系统页五区块 |
| `web/src/app/(main)/system/knowledge/_state/knowledge-page.reducer.ts` / `.test.mjs` | Create | 录入表单/配置草稿的本地状态纯 reducer + 单测 |
| `web/src/navigation/*`（现场文件） | Modify | 系统分组新增「Knowledge」入口 + 图标 |
| `web/src/app/(main)/function/tasks/detail/_tabs/docs-tab.tsx` | Modify | 行内「转入知识库」按钮 |
| `web/src/i18n/locales/*.json` ×9 | Modify | 新词条九语齐补 |

---

### Task 1: server 端 embed-test 连通测试端点

**Files:**
- Modify: `server/knowledge.go`（追加 handler + 路由注册注释锚）
- Modify: `server/server.go`（apiRoutes +1 行）
- Test: `server/knowledge_test.go`（追加）

**Interfaces:**
- Consumes: `knowledgebase.LoadEmbedConfig/ResolveTarget/Embed/EmbedError/ErrDimMismatch/EmbedDim`、`db.SettingKnowledgeEmbed*`（PR-5b 常量真名现场 grep `db/settings.go`）。
- Produces: `POST /api/knowledge/embed-test` 契约（上表）。

- [ ] **Step 1: 追加失败测试**（复用 PR-5d 的 `newKTest(t)`/`send` 助手）

```go
func TestKnowledgeEmbedTest(t *testing.T) {
	s, send := newKTest(t)
	// unconfigured → 400 {error}
	st, body := send("POST", "/api/knowledge/embed-test", map[string]any{})
	if st != 400 || !strings.Contains(body, "not configured") {
		t.Fatalf("unconfigured %d: %s", st, body)
	}
	// direct mode against an httptest fake TEI returning wrong dims → ok:false dim_mismatch
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"index": 0, "embedding": []float64{1, 2, 3}}},
		})
	}))
	defer bad.Close()
	for k, v := range map[string]string{
		"knowledge_embed_mode": "direct", "knowledge_embed_base_url": bad.URL, "knowledge_embed_model": "fake-1024",
	} {
		if err := s.m.pg.SetSetting(context.Background(), k, v); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for k := range map[string]string{"knowledge_embed_mode": "", "knowledge_embed_base_url": "", "knowledge_embed_model": ""} {
			_, _ = s.m.pg.Exec(context.Background(), `DELETE FROM settings WHERE key=$1`, k)
		}
	})
	st, body = send("POST", "/api/knowledge/embed-test", map[string]any{})
	if st != 200 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "dim_mismatch") {
		t.Fatalf("mismatch %d: %s", st, body)
	}
	// right dims → ok:true with echo
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"index": 0, "embedding": make([]float64, knowledgebase.EmbedDim)}},
		})
	}))
	defer good.Close()
	if err := s.m.pg.SetSetting(context.Background(), "knowledge_embed_base_url", good.URL); err != nil {
		t.Fatal(err)
	}
	st, body = send("POST", "/api/knowledge/embed-test", map[string]any{})
	if st != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"dim":1024`) {
		t.Fatalf("ok %d: %s", st, body)
	}
}
```

（`SetSetting` 真名/事务语义 grep `db/settings.go`；`settings` 表名与清理写法照 PR-5b T6 测试现场。EmbedError kind 字符串以 `knowledgebase` 实际 Kind 常量为准对齐断言字面量——`dim_mismatch` 若是 sentinel 非 kind 值，映射逻辑见 Step 2 并同步测试。）

- [ ] **Step 2: 实现 handler（追加到 `server/knowledge.go`）**

```go
// embedTestKnowledge answers the console "测试连通" button (spec §8 block 3):
// one synthetic embed, structured verdict — error class, dimension and latency
// are load-bearing diagnostics and must not be masked (AGENTS §18), while the
// API key never appears anywhere in the response. Failure is a 200 with
// ok:false so the UI can render the class, not a bare {error}.
func (s *Server) embedTestKnowledge(w http.ResponseWriter, r *http.Request) {
	cfg, err := knowledgebase.LoadEmbedConfig(s.m.pg)
	if err != nil || !cfg.Ready() {
		writeErr(w, 400, "embedder is not configured")
		return
	}
	target, err := knowledgebase.ResolveTarget(cfg, s.m.pg)
	if err != nil {
		writeErr(w, 400, "embedder is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	vecs, err := knowledgebase.Embed(ctx, target, []string{"artex connectivity probe"})
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		kind := "transport"
		var ee *knowledgebase.EmbedError
		switch {
		case errors.Is(err, knowledgebase.ErrDimMismatch):
			kind = "dim_mismatch"
		case errors.As(err, &ee):
			kind = ee.Kind
		}
		writeJSON(w, 200, map[string]any{"ok": false, "kind": kind, "message": err.Error(), "elapsed_ms": elapsed})
		return
	}
	dim := 0
	if len(vecs) > 0 {
		dim = len(vecs[0])
	}
	writeJSON(w, 200, map[string]any{"ok": true, "dim": dim, "elapsed_ms": elapsed, "model": target.Model})
}
```

（`EmbedError.Kind` 字段真名以 `knowledgebase` PR-5b 落地为准（`"config|transport|status|decode"`）；`ErrDimMismatch` 是否被包进 `EmbedError` 现场核对——若是，`errors.As` 分支先判 kind 再判 sentinel，保证测试字面量与实现一致。注册：`s.handle(mux, "POST /api/knowledge/embed-test", perm.Authenticated, s.embedTestKnowledge)`。）

- [ ] **Step 3: 转绿 + Commit**

```bash
set -a && . ./.env.testpg && set +a && go test ./server -run 'TestKnowledgeEmbedTest|TestRoutes' -v
gofmt -l server && go vet ./server && go build ./...
git add server/knowledge.go server/knowledge_test.go server/server.go
git commit -m "feat(server): add the embedder connectivity probe endpoint"
```

---

### Task 2: 前端数据访问层（types / api / keys / mock）

**Files:**
- Modify: `web/src/lib/types.ts`
- Modify: `web/src/lib/api.ts`
- Modify: `web/src/lib/query/keys.ts`
- Modify: `web/src/lib/mock/handler.ts`

**Interfaces:**
- Consumes: Task 1 契约 + PR-5d 七端点契约。
- Produces: `api.knowledge.*`、`KnowledgeDocRow` 等类型（T3/T4/T5 消费名以本任务为准）。

- [ ] **Step 1: types.ts 追加**（先读 `:1117-1181` 与 `TaskProjectDoc` 模板；Settings 字段名逐字镜像 GET 回显键，全部可选）

```ts
// in interface Settings:
  knowledge_embed_mode?: "off" | "profile" | "direct";
  knowledge_embed_profile_id?: number;
  knowledge_embed_base_url?: string;
  knowledge_embed_model?: string;
  knowledge_embed_key_set?: boolean;
  knowledge_vector_available?: boolean;

export type KnowledgeScope = "global" | "task";
export type KnowledgeSource = "manual" | "upload" | "seed" | "project_doc";

export interface KnowledgeDocRow {
  id: number;
  scope: KnowledgeScope;
  task_id: number;
  title: string;
  source: KnowledgeSource;
  status: string;
  content_hash: string;
  chunk_count: number;
  embedded_count: number;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeSearchHit {
  chunk_id: number;
  doc_id: number;
  title: string;
  scope: KnowledgeScope;
  score: number;
  content: string;
}

export interface KnowledgeSearchTestResult {
  mode: "semantic" | "keyword" | "keyword_fallback";
  hits: KnowledgeSearchHit[];
}

export interface KnowledgeEmbedTest {
  ok: boolean;
  dim?: number;
  elapsed_ms?: number;
  model?: string;
  kind?: string;
  message?: string;
}
```

- [ ] **Step 2: api.ts 追加 `knowledge` 命名空间**（放在 `projectDocs` 附近；`post/get/del` 局部助手名以现场为准；upload 抄 `projectDocs.upload:546-555` 的 FormData 形制）

```ts
export const api = {
  // …existing members…
  knowledge: {
    list: (scope?: string, limit = 100, offset = 0) =>
      get<{ total: number; docs: KnowledgeDocRow[] }>(
        `/knowledge/docs?scope=${scope ?? ""}&limit=${limit}&offset=${offset}`,
      ),
    create: (body: { title: string; scope: string; task_id?: number; content: string }) =>
      post<{ id: number; created: boolean }>("/knowledge/docs", body),
    remove: (id: number) => del<{ ok: boolean }>(`/knowledge/docs/${id}`),
    upload: (file: File, opts: { scope?: string; taskId?: number; title?: string } = {}) => {
      const form = new FormData();
      form.append("file", file);
      if (opts.scope) form.append("scope", opts.scope);
      if (opts.taskId) form.append("task_id", String(opts.taskId));
      if (opts.title) form.append("title", opts.title);
      return post<{ id: number; created: boolean }>("/knowledge/docs/upload", form); // multipart: 不设 Content-Type，照 projectDocs.upload 先例
    },
    seed: () => post<{ added: number; skipped: number }>("/knowledge/seed", {}),
    searchTest: (body: { query: string; top_k?: number; task_id?: number }) =>
      post<KnowledgeSearchTestResult>("/knowledge/search-test", body),
    embedTest: () => post<KnowledgeEmbedTest>("/knowledge/embed-test", {}),
  },
  // projectDocs 命名空间内追加：
  //   toKnowledge: (taskId: number, docId: number) =>
  //     post<{ knowledge_doc_id: number }>(`/tasks/${taskId}/project-docs/${docId}/to-knowledge`, {}),
};
```

- [ ] **Step 3: keys.ts 追加工厂**（照 L56/L74 风格）

```ts
  knowledgeDocs: (scope: string, limit: number, offset: number) =>
    ["knowledge-docs", scope, limit, offset] as const,
```

- [ ] **Step 4: mock/handler.ts 追加分段**（照 L1711-1720 的 GET list+DELETE 形制；返回合成行，零真实靶标/客户数据——AGENTS 十九节）

```ts
// 逻辑要点（落码时照现场 URL 匹配风格写全 if 分支）：
// GET  /api/knowledge/docs        → { total: 1, docs: [合成 global/manual 行] }
// POST /api/knowledge/docs        → { id: 9001, created: true }
// POST /api/knowledge/docs/upload → { id: 9002, created: true }
// POST /api/knowledge/seed        → { added: 2, skipped: 0 }
// DELETE /api/knowledge/docs/:id  → { ok: true }
// POST /api/knowledge/search-test → { mode: "keyword", hits: [合成命中行] }
// POST /api/knowledge/embed-test  → { ok: true, dim: 1024, elapsed_ms: 42, model: "bge-m3" }
// POST /api/tasks/:id/project-docs/:docId/to-knowledge → { knowledge_doc_id: 9003 }
```

（合成行的 title/content 用 `demo`/合成词，禁用真实 URL。）

- [ ] **Step 5: 编译门 + Commit**

```bash
cd web && npx tsc --noEmit
git add src/lib/types.ts src/lib/api.ts src/lib/query/keys.ts src/lib/mock/handler.ts
git commit -m "feat(web): add the knowledge api surface types and mock branches"
```

（tsc 此时应绿——页面文件尚未引用未导出名。biome 在 T7 统一跑，Windows 用仓内 LF 转换法。）

---

### Task 3: 系统页骨架——文档列表 + 录入区 + 可用性徽标（区块 1/2/5）

**Files:**
- Create: `web/src/app/(main)/system/knowledge/page.tsx`
- Modify: 导航现场文件（`grep -rn "notify" web/src/navigation/` 定位系统分组条目，照形加 Knowledge 入口，lucide 图标选 `BookOpen`）

**Interfaces:**
- Consumes: `api.knowledge.list/create/remove/upload/seed`、`queryKeys.knowledgeDocs`、`Settings.knowledge_vector_available`（经 `api.settings()` 查询）。
- Produces: 页面骨架（区块 3/4 在 T4 填入同文件）。

- [ ] **Step 1: 先读模式源**——`system/notify/page.tsx` 全文 + `docs-tab.tsx:1-90`（表格/删除/toast 形制），组件按同仓库风格写；下面是完整参考实现，import 名以现场先例为准修正：

```tsx
"use client";

import { useEffect, useMemo, useReducer, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";
import type { KnowledgeDocRow, KnowledgeScope } from "@/lib/types";
// Card/Badge/Button/Input/Select/Table 等原语 import 照 notify 页与 docs-tab 现场。
// MOCK 门控（写操作按钮隐藏）照 notify 页对 MOCK 的判定方式现场对齐。

const PAGE_LIMIT = 100;

export default function KnowledgePage() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [scope, setScope] = useState<"" | KnowledgeScope>("");
  const [offset, setOffset] = useState(0);
  const [form, setForm] = useState({ title: "", content: "" });

  const docs = useQuery({
    queryKey: queryKeys.knowledgeDocs(scope, PAGE_LIMIT, offset),
    queryFn: () => api.knowledge.list(scope || undefined, PAGE_LIMIT, offset),
  });
  const settings = useQuery({ queryKey: queryKeys.settings(), queryFn: () => api.settings() });

  const refresh = () => qc.invalidateQueries({ queryKey: ["knowledge-docs"] });

  const create = useMutation({
    mutationFn: () => api.knowledge.create({ title: form.title, scope: "global", content: form.content }),
    onSuccess: (r) => {
      toast.success(r.created ? t("Document added.") : t("Document unchanged, skipped."));
      setForm({ title: "", content: "" });
      refresh();
    },
    onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const upload = useMutation({
    mutationFn: (file: File) => api.knowledge.upload(file, { scope: "global" }),
    onSuccess: () => {
      toast.success(t("Document uploaded."));
      refresh();
    },
    onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const seed = useMutation({
    mutationFn: () => api.knowledge.seed(),
    onSuccess: (r) => {
      toast.success(t("{added} documents added, {skipped} skipped.", { added: r.added, skipped: r.skipped }));
      refresh();
    },
    onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const remove = useMutation({
    mutationFn: (id: number) => api.knowledge.remove(id),
    onSuccess: () => {
      toast.success(t("Document deleted."));
      refresh();
    },
    onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const rows = docs.data?.docs ?? [];
  const total = docs.data?.total ?? 0;

  return (
    <main className="flex flex-col gap-4 p-6">
      <header className="flex items-center justify-between">
        <h1 className="text-lg font-semibold">{t("Knowledge Base")}</h1>
        {/* 区块 5：向量可用性徽标（spec §8 block 5） */}
        <Badge variant={settings.data?.knowledge_vector_available ? "default" : "secondary"}>
          {settings.data?.knowledge_vector_available ? t("Vector search ready") : t("Keyword-only mode")}
        </Badge>
      </header>

      {/* 区块 2：录入区 —— 手工表单 + 上传 + 导入内置语料 */}
      <Card>
        <CardContent className="flex flex-col gap-3">
          <Input
            value={form.title}
            onChange={(e) => setForm((f) => ({ ...f, title: e.target.value }))}
            placeholder={t("Document title")}
          />
          <textarea
            className="min-h-28 w-full rounded-md border bg-background p-2 text-sm"
            value={form.content}
            onChange={(e) => setForm((f) => ({ ...f, content: e.target.value }))}
            placeholder={t("Paste knowledge content (Markdown or plain text)…")}
          />
          <div className="flex items-center gap-2">
            <Button onClick={() => create.mutate()} disabled={!form.title.trim() || !form.content.trim() || create.isPending}>
              {t("Add document")}
            </Button>
            <label className="inline-flex">
              <input
                type="file"
                accept=".md,.txt,.docx"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) upload.mutate(f);
                  e.target.value = "";
                }}
              />
              <Button variant="outline" asChild disabled={upload.isPending}>
                <span>{t("Upload .md / .txt / .docx")}</span>
              </Button>
            </label>
            <Button variant="outline" onClick={() => seed.mutate()} disabled={seed.isPending}>
              {t("Import built-in corpora")}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* 区块 1：文档列表 —— scope 筛选、来源徽标、分块数、向量化进度、删除 */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>{t("Documents")}</CardTitle>
          <select className="h-9 rounded-md border bg-background px-2 text-sm" value={scope} onChange={(e) => { setScope(e.target.value as "" | KnowledgeScope); setOffset(0); }}>
            <option value="">{t("All scopes")}</option>
            <option value="global">{t("Global")}</option>
            <option value="task">{t("Task")}</option>
          </select>
        </CardHeader>
        <CardContent>
          {docs.isPending ? (
            <p className="text-sm text-muted-foreground">{t("Loading…")}</p>
          ) : rows.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("No documents yet.")}</p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2">{t("Title")}</th>
                  <th>{t("Scope")}</th>
                  <th>{t("Source")}</th>
                  <th>{t("Chunks")}</th>
                  <th>{t("Embedded")}</th>
                  <th className="text-right">{t("Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row: KnowledgeDocRow) => (
                  <tr key={row.id} className="border-b last:border-0">
                    <td className="py-2">{row.title}</td>
                    <td><Badge variant="outline">{row.scope}</Badge></td>
                    <td><Badge variant="secondary">{row.source}</Badge></td>
                    <td>{row.chunk_count}</td>
                    <td>{row.embedded_count}/{row.chunk_count}</td>
                    <td className="text-right">
                      <Button variant="ghost" size="sm" onClick={() => remove.mutate(row.id)} disabled={remove.isPending}>
                        {t("Delete")}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="mt-2 flex items-center justify-end gap-2 text-sm">
            <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE_LIMIT))}>
              {t("Previous")}
            </Button>
            <span className="text-muted-foreground">{offset + 1}–{offset + rows.length} / {total}</span>
            <Button variant="outline" size="sm" disabled={rows.length < PAGE_LIMIT} onClick={() => setOffset((o) => o + PAGE_LIMIT)}>
              {t("Next")}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* T4 在此追加区块 3（embedder 配置）与区块 4（检索调试） */}
    </main>
  );
}
```

（原语名/`queryKeys.settings()` 工厂真名现场 grep 对齐；MOCK 环境下 Add/Upload/Import/Delete 按钮隐藏判定照 notify 页对 MOCK 门控写法；若 notify 用 `useFreshRead` 包装查询则同形接入。表格若仓库有共享 DataTable 原语优先换用——grep docs-tab 的表形制保持一致。）

- [ ] **Step 2: 导航条目 + 编译验证 + Commit**

```bash
grep -rn "notify" web/src/navigation/   # 找系统分组条目真名后照加
cd web && npx tsc --noEmit
git add "web/src/app/(main)/system/knowledge/page.tsx" web/src/navigation
git commit -m "feat(web): add the knowledge system page shell with docs table and intake"
```

---

### Task 4: 系统页区块 3+4——embedder 配置块与检索调试区

**Files:**
- Modify: `web/src/app/(main)/system/knowledge/page.tsx`（替换 T3 注释锚）
- Test: `web/src/app/(main)/system/knowledge/_state/knowledge-page.test.mjs`（纯函数：退避预览/耗时格式化等本页小工具，如无纯逻辑则该文件仅测 `chunkProgress` 一个导出的纯函数——见 Step 2）

**Interfaces:**
- Consumes: `api.settings/setSettings/embedTest/searchTest`、`api.llmProfiles()`（profile 选择器数据源，真名 grep `api.ts` LLM 档位面）。
- Produces: 完整系统页。

- [ ] **Step 1: 页内追加区块 3（embedder 配置块）**

配置草稿本地态 + 保存：

```tsx
// —— 区块 3：embedder 配置（mode 下拉、profile 选择器、direct 三字段、测试连通）——
const [draft, setDraft] = useState({
  knowledge_embed_mode: "off" as "off" | "profile" | "direct",
  knowledge_embed_profile_id: 0,
  knowledge_embed_base_url: "",
  knowledge_embed_model: "",
  knowledge_embed_api_key: "", // 仅在用户重新输入时随 patch 提交；掩码回传留空即可保留旧值（PR-5b 语义）
});

// settings 数据到达后同步草稿（一次性 hydration，避免覆盖编辑中内容）：
const [hydrated, setHydrated] = useState(false);
useEffect(() => {
  if (!hydrated && settings.data) {
    setDraft((d) => ({
      ...d,
      knowledge_embed_mode: settings.data?.knowledge_embed_mode ?? "off",
      knowledge_embed_profile_id: settings.data?.knowledge_embed_profile_id ?? 0,
      knowledge_embed_base_url: settings.data?.knowledge_embed_base_url ?? "",
      knowledge_embed_model: settings.data?.knowledge_embed_model ?? "",
    }));
    setHydrated(true);
  }
}, [hydrated, settings.data]);

const saveCfg = useMutation({
  mutationFn: () => {
    const patch: Record<string, unknown> = {
      knowledge_embed_mode: draft.knowledge_embed_mode,
      knowledge_embed_profile_id: draft.knowledge_embed_profile_id || 0,
      knowledge_embed_base_url: draft.knowledge_embed_base_url,
      knowledge_embed_model: draft.knowledge_embed_model,
    };
    if (draft.knowledge_embed_api_key) {
      patch.knowledge_embed_api_key = draft.knowledge_embed_api_key;
    }
    return api.setSettings(patch);
  },
  onSuccess: () => {
    toast.success(t("Saved"));
    setDraft((d) => ({ ...d, knowledge_embed_api_key: "" }));
    qc.invalidateQueries({ queryKey: queryKeys.settings() });
  },
  onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
});

const probe = useMutation({
  mutationFn: () => api.knowledge.embedTest(),
  onSuccess: (r) => setProbeResult(r),
  onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
});
const [probeResult, setProbeResult] = useState<KnowledgeEmbedTest | null>(null);
```

渲染（mode 非 off 才显示模式相关字段；`direct` 显示三字段、`profile` 显示选择器；key 输入框占位提示已设置态 `knowledge_embed_key_set`）：

```tsx
<Card>
  <CardHeader><CardTitle>{t("Embedding Backend")}</CardTitle></CardHeader>
  <CardContent className="flex flex-col gap-3">
    <div className="flex items-center gap-2">
      <span className="w-40 text-sm">{t("Mode")}</span>
      <select className="h-9 rounded-md border bg-background px-2 text-sm"
        value={draft.knowledge_embed_mode}
        onChange={(e) => setDraft((d) => ({ ...d, knowledge_embed_mode: e.target.value as typeof d.knowledge_embed_mode }))}>
        <option value="off">{t("Off (keyword only)")}</option>
        <option value="profile">{t("Reuse LLM profile")}</option>
        <option value="direct">{t("Direct endpoint")}</option>
      </select>
    </div>
    {draft.knowledge_embed_mode === "profile" && (
      <div className="flex items-center gap-2">
        <span className="w-40 text-sm">{t("Embedding profile")}</span>
        <select className="h-9 flex-1 rounded-md border bg-background px-2 text-sm"
          value={draft.knowledge_embed_profile_id || ""}
          onChange={(e) => setDraft((d) => ({ ...d, knowledge_embed_profile_id: Number(e.target.value) }))}>
          <option value="" disabled>{t("Select a profile")}</option>
          {(profiles.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </div>
    )}
    {draft.knowledge_embed_mode === "direct" && (
      <>
        <Input placeholder={t("Base URL, e.g. http://127.0.0.1:8080")}
          value={draft.knowledge_embed_base_url}
          onChange={(e) => setDraft((d) => ({ ...d, knowledge_embed_base_url: e.target.value }))} />
        <Input type="password" autoComplete="off"
          placeholder={settings.data?.knowledge_embed_key_set ? t("API key (unchanged if left empty)") : t("API key (optional for local sidecar)")}
          value={draft.knowledge_embed_api_key}
          onChange={(e) => setDraft((d) => ({ ...d, knowledge_embed_api_key: e.target.value }))} />
        <Input placeholder={t("Model name, e.g. BAAI/bge-m3")}
          value={draft.knowledge_embed_model}
          onChange={(e) => setDraft((d) => ({ ...d, knowledge_embed_model: e.target.value }))} />
      </>
    )}
    <div className="flex items-center gap-2">
      <Button onClick={() => saveCfg.mutate()} disabled={saveCfg.isPending}>{t("Save settings")}</Button>
      <Button variant="outline" onClick={() => probe.mutate()} disabled={probe.isPending || draft.knowledge_embed_mode === "off"}>
        {t("Test connectivity")}
      </Button>
      {probeResult && (
        <span className="text-sm text-muted-foreground">
          {probeResult.ok
            ? t("Embedding OK: {dim} dims in {ms} ms", { dim: probeResult.dim, ms: probeResult.elapsed_ms })
            : t("Embedding failed: {kind}", { kind: probeResult.kind })}
        </span>
      )}
    </div>
  </CardContent>
</Card>
```

（`profiles` 查询：LLM 档位列表端点真名 grep `api.ts` 中 llm profile 面（`api.llmProfiles()` 或等价），queryFn 照 notify 页 useQuery 形制；`t("Saved")` 键已存在（notify 用），复用。）

- [ ] **Step 2: 页内追加区块 4（检索调试）+ 本页唯一纯函数导出**

```tsx
// —— 区块 4：检索调试（调同一检索函数，展示命中层别/分数/降级模式，kind=console 后端已写日志）——
const [q, setQ] = useState("");
const dbg = useMutation({ mutationFn: () => api.knowledge.searchTest({ query: q, top_k: 8 }) });
```

```tsx
<Card>
  <CardHeader><CardTitle>{t("Retrieval Debugger")}</CardTitle></CardHeader>
  <CardContent className="flex flex-col gap-3">
    <div className="flex items-center gap-2">
      <Input className="flex-1" placeholder={t("Query")} value={q} onChange={(e) => setQ(e.target.value)} />
      <Button onClick={() => dbg.mutate()} disabled={!q.trim() || dbg.isPending}>{t("Search")}</Button>
    </div>
    {dbg.data && (
      <>
        <p className="text-sm text-muted-foreground">{t("Mode")}: {dbg.data.mode}</p>
        {dbg.data.hits.length === 0 && <p className="text-sm text-muted-foreground">{t("No hits.")}</p>}
        {dbg.data.hits.map((h) => (
          <div key={h.chunk_id} className="rounded-md border p-2 text-sm">
            <div className="font-medium">{`[${h.scope}] ${h.title}`} <span className="text-muted-foreground">({h.score.toFixed(2)})</span></div>
            <p className="mt-1 line-clamp-4 whitespace-pre-wrap">{h.content}</p>
          </div>
        ))}
      </>
    )}
    {dbg.isError && <p className="text-sm text-destructive">{(dbg.error as Error).message}</p>}
  </CardContent>
</Card>
```

本页新增导出纯函数（reducer 目录无既有形态可套时，测这一个即可）：

```ts
// 进度字符串收敛：embedded>total 或后端异常时的防御展示（区块 1 表格换用 {embedProgress(row)}）。
export function embedProgress(row: { embedded_count: number; chunk_count: number }): string {
  const done = Math.min(Math.max(row.embedded_count, 0), row.chunk_count);
  return `${done}/${row.chunk_count}`;
}
```

测试 `_state/knowledge-page.test.mjs`（Node test runner，glob 自动收录）：

```js
import test from "node:test";
import assert from "node:assert/strict";
// import 路径以测试运行器现场解析规则为准（先 grep 任一既有 _state/*.test.mjs 的 import 形制照抄）。
import { embedProgress } from "./knowledge-page.tsx";

test("embedProgress clamps to chunk count", () => {
  assert.equal(embedProgress({ embedded_count: 3, chunk_count: 5 }), "3/5");
  assert.equal(embedProgress({ embedded_count: 9, chunk_count: 5 }), "5/5");
  assert.equal(embedProgress({ embedded_count: -1, chunk_count: 5 }), "0/5");
  assert.equal(embedProgress({ embedded_count: 0, chunk_count: 0 }), "0/0");
});
```

（页面文件直导出纯函数 + test.mjs 直接 import .tsx 若运行器不编译 TSX——先 grep `_state` 既有测试确认它们 import 的是 `.ts` reducer；若是，则把 `embedProgress` 挪到 `_state/knowledge-page.utils.ts`，页面与测试各引该文件，测试 import `.ts` 的相对路径照既有形制。两种落法选既有 glob 能编译的那种，禁止改 run-tests.mjs。）

- [ ] **Step 3: 验证 + Commit**

```bash
cd web && npx tsc --noEmit && node scripts/run-tests.mjs
git add "web/src/app/(main)/system/knowledge"
git commit -m "feat(web): wire the embedder settings block and the retrieval debugger"
```

---

### Task 5: docs-tab 行内「转入知识库」按钮

**Files:**
- Modify: `web/src/app/(main)/function/tasks/detail/_tabs/docs-tab.tsx`
- Test: `node scripts/run-tests.mjs` 既有 docs-tab reducer 用例回归（本任务零 reducer 改动，按钮走 mutation）

**Interfaces:**
- Consumes: `api.projectDocs.toKnowledge(taskId, docId)`（T2 产出）。

- [ ] **Step 1: 实现**——先读 `docs-tab.tsx:147-200` 行渲染与 Trash2 按钮形制；在 Trash2 同级并排加一个 `BookUp`/`Upload` 图标按钮（lucide 图标名以仓内已用图标集为准，先 grep `from "lucide-react"` 行确认可用集）：

```tsx
// mutation 定义放组件顶部既有 mutation 群旁（api 调用形制照 L45/L63/L82）：
const promote = useMutation({
  mutationFn: (docId: number) => api.projectDocs.toKnowledge(taskId, docId),
  onSuccess: () => {
    toast.success(t("Promoted to the task knowledge base."));
    qc.invalidateQueries({ queryKey: ["knowledge-docs"] });
  },
  onError: (e: Error) => toast.error(t("Save failed: {error}", { error: e.message })),
});

// 行内按钮（Tooltip 形制照 Trash2 按钮）：
<Button
  variant="ghost"
  size="icon"
  aria-label={t("Promote to knowledge base")}
  disabled={promote.isPending}
  onClick={() => promote.mutate(doc.id)}
>
  <BookOpen className="size-4" />
</Button>
```

（`taskId` 变量名、`toast`/`qc` 是否已在该组件作用域——现场核对补齐 import；MOCK 门若 docs-tab 的删除按钮有 MOCK 隐藏形制则同形，无则不加。）

- [ ] **Step 2: 验证 + Commit**

```bash
cd web && npx tsc --noEmit && node scripts/run-tests.mjs
git add "web/src/app/(main)/function/tasks/detail/_tabs/docs-tab.tsx"
git commit -m "feat(web): promote project docs into the task knowledge tier from the docs tab"
```

---

### Task 6: i18n 九字典词条补齐

**Files:**
- Modify: `web/src/i18n/locales/{de,es,fr,id,pt-BR,tr,vi,zh-CN,zh-TW}.json`

- [ ] **Step 1: 收集新键**（T3/T4/T5 全部 `t("…")` 字面量 + 本页既有复用键确认）

```bash
grep -oE 't\("[^"]+"' "web/src/app/(main)/system/knowledge/page.tsx" docs-tab 新增行 | sort -u
npm run test:i18n   # 先跑出缺失键清单为准绳（check-i18n 报告即权威列表）
```

预期新键集（以 test:i18n 实际输出为准修正，勿只信此表）：`Knowledge Base`、`Vector search ready`、`Keyword-only mode`、`Document title`、`Paste knowledge content (Markdown or plain text)…`、`Add document`、`Document added.`、`Document unchanged, skipped.`、`Upload .md / .txt / .docx`、`Document uploaded.`、`Import built-in corpora`、`{added} documents added, {skipped} skipped.`、`Documents`、`All scopes`、`Global`、`Task`、`No documents yet.`、`Title`、`Scope`、`Source`、`Chunks`、`Embedded`、`Actions`、`Delete`、`Previous`、`Next`、`Loading…`、`Embedding Backend`、`Mode`、`Off (keyword only)`、`Reuse LLM profile`、`Direct endpoint`、`Embedding profile`、`Select a profile`、`Base URL, e.g. http://127.0.0.1:8080`、`API key (unchanged if left empty)`、`API key (optional for local sidecar)`、`Model name, e.g. BAAI/bge-m3`、`Save settings`、`Test connectivity`、`Embedding OK: {dim} dims in {ms} ms`、`Embedding failed: {kind}`、`Retrieval Debugger`、`Query`、`Search`、`No hits.`、`Promoted to the task knowledge base.`、`Promote to knowledge base`（复用键：`Saved`、`Save failed: {error}` 及通用词——已存在则跳过）。

- [ ] **Step 2: 九字典同键补译**（zh-CN 例：`"Knowledge Base": "知识库"`、`"Vector search ready": "向量检索就绪"`、`"Keyword-only mode": "仅关键词模式"`、`"Import built-in corpora": "导入内置语料"`、`"Test connectivity": "测试连通"`、`"Promote to knowledge base": "转入知识库"` 等；其余八语按各字典既有语言补，插值变量名逐字保留）。

- [ ] **Step 3: 门禁 + Commit**

```bash
cd web && npm run test:i18n
git add web/src/i18n/locales
git commit -m "feat(web): translate the knowledge console strings across nine locales"
```

---

### Task 7: 全量门禁 + PR 草稿

**Files:**
- Create: `docs/superpowers/prs/2027-01-02-rag-console-pr5e.md`

- [ ] **Step 1: web 四连 + Go 门禁**

```bash
cd "E:/goproduct/secure/ARTEX"
bash scripts/verify.sh --go-only
set -a && . ./.env.testpg && set +a && go test ./db ./knowledgebase ./agent ./intercept ./server
(cd web && npm ci && npx tsc --noEmit && node scripts/run-tests.mjs && npm run test:i18n)
```

biome：仓内真实路径 LF 临时转换法（批次4 先例），0 诊断为准。`-race` 本机无 gcc → CI 兜底先例。三平台交叉编译收口。人工冒烟（起 dev、开系统页点五区块）无环境席位则在 PR 清单标「待人工复核」。

- [ ] **Step 2: PR 草稿**（套 `docs/superpowers/prs/` 模板）：
  - 标题 `feat(knowledge): the console page, promotion button and locales (PR-5e)`
  - Public surface：`POST /api/knowledge/embed-test`（第 8 个知识端点，spec §10「6 端点」的系内勘误，连同 5d 的 `search-test` 一并记录）；前端 1 系统页 + 1 行内按钮 + 导航条目；9 字典词条。
  - Behavior changes：embed-test 失败走 200 结构化回显（诊断不被掩码吃掉的裁定）；MOCK 模式桩数据全合成。
  - Test plan：Step 1 命令与结果、待人工冒烟项点名。
  - 发布前清单：逐 commit `git show --stat`、`git diff main...dev --stat` 泄密过检（夹具仅 demo/合成端点占位 `http://127.0.0.1:8080`）、禁 `--fill`。

- [ ] **Step 3: Commit**

```bash
git add docs/superpowers/prs/2027-01-02-rag-console-pr5e.md
git commit -m "docs(knowledge): draft the PR-5e console body"
```

---

## Self-Review（写后自查记录）

1. **Spec 覆盖**：§8 区块 1（T3 列表/筛选/来源徽标/进度/删除）、区块 2（T3 手工+上传+seed 按钮，toast 新增/跳过计数）、区块 3（T4 mode/profile/direct 三字段/测试连通回显维度耗时错误类别）、区块 4（T4 search-test 展示层别/分数/mode，console 日志在 5d 后端已锁）、区块 5（T3 徽标读 settings `knowledge_vector_available`）；任务侧转入按钮（T5）；前端关卡 types/api/keys/mock/9 字典（T2/T6）。§10 前端行全落。测试门禁行 11 的 web 四连（T7）。embed-test 端点为 spec 隐含公开面显式化，勘误记 PR 草稿。
2. **占位符**：mock 分支以「逻辑要点+返回字面量」形式给出（handler.ts 分段风格必须现场对齐，字面量已全给）；其余步骤含完整代码。无 TBD。
3. **类型一致性**：`api.knowledge.*` 方法名与 T3/T4/T5 消费点逐一对应（`list/create/upload/remove/seed/searchTest/embedTest`、`projectDocs.toKnowledge`）；`KnowledgeEmbedTest/KnowledgeSearchTestResult/KnowledgeDocRow` 字段与 Task 1 契约和 PR-5d DTO 键一致；`queryKeys.knowledgeDocs(scope,limit,offset)` 工厂签名与 T3 调用一致；Settings 六键名与 PR-5b GET 回显逐字一致（snake_case 镜像）。`embedProgress` 落点（page.tsx 直导出 vs `_state/*.utils.ts`）给了现场判据二选一，非留白。
