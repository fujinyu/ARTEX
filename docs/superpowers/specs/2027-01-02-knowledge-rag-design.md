# antifox → ARTEX 迁移批次5设计：双层 RAG 知识库

日期：2027-01-02
状态：已与操作者确认（方案 A「ARTEX 原生化收敛移植」及全部八项澄清决策，见 §2）
来源：antifox（E:\goproduct\secure\antifox）知识库能力盘点；批次顺序与预定约定见
docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md §6 第 5 项

## 1. 背景与目标

ARTEX 现有的"知识"只有两路：内置只读分类库（`knowledge/`，go:embed
ATT&CK/WSTG/CWE，纯关键词 `Search`）与批次2 的项目文档硬注入通道
（`task_project_docs` + `to_context`）。两者都没有跨任务沉淀、没有语义检索。
antifox 侧有一套双层 RAG 知识库（约 1700 行 Go、耦合浅）：scope 两层
（global 全局库 + task 任务库）× 检索两级（pgvector 余弦语义层 + ILIKE
关键词降级层）。本批次把这套能力按 ARTEX 惯例重写落地：同一文档既能按任务
隔离检索，也能进全局库复用；embedding 缺位时全链路自动降级为关键词检索，
启动与运行永不被知识库外发拖死。

## 2. 已确认的设计决策

| 决策点 | 结论 | 拍板 |
|---|---|---|
| 移植深度 | 方案 A：ARTEX 原生化收敛移植（非 1:1 搬运，非无向量极简版） | 操作者（2027-01-02） |
| "双层"语义 | 存储分两层：`scope='global'` 全局库 + `scope='task'` 任务库，检索 SQL 天然跨两层 | 同 antifox 事实 |
| 检索触发 | 仅按需工具 `search_knowledge`（LLM 自调）；不做开局/轮级自动注入，不碰系统提示与提示缓存 | 操作者确认 |
| 向量基建 | PostgreSQL 基座镜像换用 `pgvector/pgvector:1.0.0-pg17`（已核实 tag 存在、amd64+arm64 双架构、2026-12-08 推送；pgvector 为 trusted extension，PG16+ 非超级用户可装） | 操作者点名 |
| 前端配套 | 系统管理页全套：文档列表/录入/上传/种子导入/embedder 配置/检索调试 | 操作者确认 |
| 种子语料 | 「导入内置语料」按钮触发 + 后台异步补向量；开机零外发 | 操作者确认 |
| embedder 配置 | 双路并存：settings 键值面（direct，本地 sidecar）+ 复用 LLM 档位（profile，远程）；无新环境变量 | 操作者指令 |
| 本地模型形态 | OpenAI 兼容 `/embeddings` 旁路容器（compose 可选服务，默认不启动）；不做 Go 进程内推理（cgo/ONNX 击穿三平台交叉编译门） | 操作者确认（MaxKB-3 形态等价落地） |
| sidecar 选型 | HuggingFace text-embeddings-router（TEI CPU 路线）为首选，实施时按 §14 流程核实 cpu tag 并按 digest 钉定；不可得则 Ollama 备选 | 操作者确认 |
| 上传格式 | `.md` / `.txt` / `.docx`（docx 复用 server 既有 docextract 反解，零新依赖）；不收 PDF | 操作者确认 |

## 3. 非目标

- 不做每轮自动预检索注入、不做开局预检注入（触发只有工具自调一种）。
- 不动批次2 项目文档硬注入通道（`to_context` 语义原样，转入知识库是并存的第二通道）。
- 不动 `knowledge/` 内置分类库与 `knowledge_lookup` 工具（本批知识域另立包与工具）。
- 不做多向量列/多维度假抽象：向量列钉 `vector(1024)`，换维度模型=重灌。
- 不做 PDF 解析（无纯 Go 能力，引依赖属高危且非必需）。
- 不自建烘模型权重的发布镜像（供应链责任不划算，用上游官方镜像）。
- 不做跨任务知识自动提升（task→global 由操作员经系统页人工决定）。

## 4. 架构与数据流

```
系统管理页 / 任务详情面板 / seed 按钮
        │ POST /api/knowledge/...（server/，perms 表登记）
        ▼
knowledgebase.Ingest ── chunkText(≤700) ──▶ db: knowledge_docs + knowledge_chunks(embedding NULL)
        │                                        │
        │                       补向量队列（FOR UPDATE SKIP LOCKED，批 16）
        │                                        ▼
        │                          embedder 客户端（纯 net/http，OpenAI 兼容 /embeddings）
        │                          mode=direct → settings base_url（本地 sidecar，compose profiles:rag）
        │                          mode=profile → llm_profiles（key 走 secret.key 加密面）
        ▼
agent 工具 search_knowledge ──▶ Retrieve（纯函数判定 + db 查询）
        ├─ 语义层：score = 1-(embedding <=> $1::vector)，按 embed_model 过滤
        ├─ 降级层：ILIKE 打分 1.0/0.8/0.5
        └─ 每次检索写 knowledge_retrieval_logs（trigger=agent|console）
```

包边界：`knowledgebase/`（chunk、embed 客户端、检索纯函数、ingest 编排）+
`db/`（持久化与 SQL，沿用单一连接池与咨询锁序）+ `server/`（HTTP 入口、
docx 反解、补向量后台循环）+ `agent/`（工具挂接）。`knowledgebase` 不 import
`server`；docx→文本转换发生在 server 侧，ingest 只见文本。

## 5. 数据模型与迁移

追加式命名迁移（0049 后小写下划线文件名约定，`-- depends-on:` 只在顶部连续
注释块生效），只新增、不触碰历史文件：

1. **`knowledge_docs`**：`id`、`scope TEXT CHECK ('global'|'task')`、
   `task_id BIGINT NULL REFERENCES tasks(id) ON DELETE CASCADE`、`title`、
   `source TEXT ('manual'|'upload'|'seed'|'project_doc')`、`content_hash`、
   `status`、时间戳走 `set_updated_at()` 触发器惯例。CHECK 强制：
   task 层必带 task_id、global 层必为 NULL；global 层按
   `(title, content_hash)` 部分唯一索引幂等 upsert。
2. **`knowledge_chunks`**：`doc_id` FK 级联、`ord`（`UNIQUE(doc_id,ord)`）、
   `content TEXT`（应用层 ≤700 字符硬校验）、`embed_model`、`embedded_at`。
   向量列由迁移内 DO 块守卫产生两种形态：
   - `vector` 类型可用（自带或 trusted extension 装成）→
     `embedding vector(1024)` + HNSW 部分索引（仅非空行）；
   - 不可用 → `embedding JSONB` 影子列，置 settings 标志
     `knowledge.vector_available=false`，语义层整体关闭，只剩 ILIKE；
     库中补装扩展后启动自检翻正、后台补嵌。
   维度锁 1024；`embed_model` 与当前配置不符时拒写并记因由（熔断级，
   不做多列向量）。
3. **`knowledge_retrieval_logs`**：`query`（入库前走净化链）、`mode
   ('semantic'|'keyword'|'keyword_fallback')`、`top_k`、命中
   `(chunk_id, score)` JSONB、`task_id NULL`、`trigger ('agent'|'console')`、
   时间戳。
4. **`task_project_docs` 加列**（批次1 §6 预定）：
   `knowledge_doc_id BIGINT NULL REFERENCES knowledge_docs(id)`。
   「转入知识库」生成 scope='task' 文档并回写指针；`to_context` 硬注入通道
   完全不动，两通道并存互不替代。

SQL 全部收 `db/` 包；跨表写入经既有事务与咨询锁约定。

## 6. 检索与降级

- 工具 `search_knowledge`，入参 `query`（必填）+ `top_k`（默认 5）；
  `task_id` 取自会话上下文，禁止模型自报；非正 taskID 直接拒绝，
  不依赖过滤构造器兜底（findings 导出同款约束）。
- 挂接清单按批次1 §5.4 一件不落：tools_insert（planner+worker）、
  toolcatalog `BuiltinToolSeeds`、`intercept/target_extract.go`
  `noTargetTools`、不进 toolRAGCore、不进 deferrable_builtin、
  guard 预评分只读零风险、`_seed_test.go` 固定用例。
- 判定写成纯函数并独立测试（`semanticReady`、关键词打分、降级触发），
  由 gate 文件组合：
  1. `semanticReady` = `knowledge.vector_available` ∧ embedder 配置齐 ∧
     启动期 `to_regtype('vector')` 实测可解析；
  2. 语义层：query 过一次 embedder → `score = 1-(embedding <=> $1::vector)`，
     按 `embed_model` 过滤，跨层谓词
     `(scope='global' OR (scope='task' AND task_id=$2))`，LIMIT top_k；
  3. 降级触发（semanticReady=false / embedding 调用失败或超时 / 语义 SQL
     报错）→ 当次落 ILIKE 层（精确短语 1.0 / 高频词 0.8 / 单词 0.5），
     日志 `mode='keyword_fallback'` 区分真关与临时退化；
  4. 无论命中与否写 `knowledge_retrieval_logs`。
- 结果出口：每个 chunk 正文过既有不可信文本净化链，按
  `## [global|task] 标题 (score)` + 动态长度围栏包裹（外层围栏长于正文
  反引号游程，批次3 教训继承）。无阈值、无 token 预算，天然上限
  700 字 × top_k。store nil 或库空 → 固定"知识库未启用"文案，不报错。

## 7. Ingest 与补向量队列

四入口汇到唯一写入路径 `knowledgebase.Ingest(ctx, doc, text)`：

1. 手工录入：系统页表单 → `POST /api/knowledge/docs`；
2. 文件上传：`.md`/`.txt` UTF-8 严格解码（非法字节拒绝）；`.docx` 在
   server 侧经既有 `docextract` 解出纯文本再进 ingest；单文件字节上限
   常量（对齐 findings 导入量级，实现时钉值）；
3. 导入内置语料：`POST /api/knowledge/seed`——语料 = skill_dir 下
   skills 的 Markdown 正文（每技能一文档）+ `knowledge/*.json` 分类条目
   按类目摊平文本；幂等靠 `source='seed'` + `content_hash` upsert，
   重复点击零膨胀，人工改过的行不被覆盖；
4. 任务文档转入：见 §5 第 4 项。

主流程：校验 → `chunkText(text, 700, overlap)` 纯函数分块 → doc+chunks
同事务落库（`embedding` 留空）。内容原样入库（参数化 SQL），净化与围栏
统一在检索出口做。

补向量队列：`embedded_at IS NULL` 即待嵌；后台循环沿用通知投递的
`FOR UPDATE SKIP LOCKED` 领取先例，每轮一批 16 条调 embedder，成功写
`embedding/embed_model/embedded_at`；失败指数退避；模型不符熔断。
semanticReady 不满足时静默空转。未向量化期间块只被 ILIKE 层命中——
可用性不依赖网络。

公开面增量：docs 列表/新建/删除、upload、seed、转入共 6 个端点，进
`apiMux` + `perms` 表，写入面按 admin 档登记（实施时以 routes.go 现状核对）。

## 8. 配置面板与系统管理页

embedder 配置全部 settings 键（`SetSettingsAtomic` 原子保存；枚举显式列值，
非法值拒绝，JEPA_MODE 同风格）：

- `knowledge.embed.mode` = `off | profile | direct`，默认 `off`；
- `profile`：`knowledge.embed.profile_id` → 既有 LLM 档位（key/proxy/熔断
  全复用档位面）；
- `direct`：`knowledge.embed.base_url` + `knowledge.embed.api_key` +
  `knowledge.embed.model`；api_key 键名加入 `secretSettingKeys` 白名单
  密文落库（真凭证不落明文）；本地 sidecar 场景 key 留空；
- 无 dim 键：列钉 `vector(1024)`，首次 embedding 实测维度不符即熔断记因由。

系统管理页（与 LLM 配置/拦截管控同级）：

1. 文档列表：scope 筛选、来源徽标、分块数、向量化进度、删除（级联
   chunks，日志留档）；
2. 录入区：手工表单 + 拖拽上传（`.md/.txt/.docx` 白名单）+
   「导入内置语料」按钮（toast：新增/跳过/更新计数）；
3. embedder 配置块：mode 下拉、profile 选择器、direct 三字段、
   测试连通按钮（试嵌合成文本，回显维度/耗时/错误类别——诊断信息
   不被二次掩码吃掉）；
4. 检索调试区：调同一检索函数，展示命中层别/分数/降级模式，
   日志 `trigger='console'`；
5. 向量可用性徽标（`vector_available`）。

任务详情侧：项目文档面板每行「转入知识库」按钮。

前端配套关卡照单全收：`types.ts`/`api.ts`/`keys.ts`/`mock/handler.ts`
分支/9 字典同键词条。

## 9. 部署面

- **DB 镜像**：`postgres:16-alpine@sha256:e7642…` →
  `pgvector/pgvector:1.0.0-pg17@sha256:<新 digest>`，钉定点 5 处：
  `docker-compose.yml`、`docker-compose.ghcr.yml`、
  `docker-compose.orbstack.yml`、`deploy/helm/artex/values.yaml`、
  `install.sh`。digest 按 AGENTS.md 第十四节流程取顶层 index、确认
  amd64+arm64、PR 记录新旧值。
- **Helm**：`postgres.yaml` 的 `runAsUser/runAsGroup/fsGroup: 70` 与
  alpine 注释 → Debian 基座 `999`；其余结构不动。
- **CI**：workflow 的 postgres service 镜像同步换 `pgvector/pgvector`
  （`.github/**` 高危面，digest 同流程记录）。
- **sidecar**：compose 可选服务（`profiles: ["rag"]`，默认不启动），
  首选 HuggingFace text-embeddings-inference 的 CPU 路线镜像
  （router 暴露 OpenAI 兼容 `/embeddings`），默认模型 `BAAI/bge-m3`
  （dim 1024）；实施时核实 cpu tag 可用性并按 digest 钉定，不可得则
  Ollama 备选并在本 spec 追加勘误。首启从 HuggingFace 拉权重，离线部署
  预取指引写 `docs/OPS.md`。仅 panel 网络内可达，sandbox/egress 面零改动
  （embedder 出站是面板进程行为，沿用 llm_profiles 先例）。
- **存量升级**：alpine→Debian 卷不可原位挂载（官方镜像明示 collation
  不兼容）；`docs/OPS.md` 加 dump/restore 升级小节（`pg_dumpall` 管道，
  沿用 `scripts/` 备份先例）；helm README 同步。
- **零新环境变量**：embedder 配置全走 settings + UI；`.env.example` 与
  `config.example.json` 不动。

> **勘误（PR-5a 实施核实，2027-01-02）**
> 1. CI 面无 service 镜像可换：ci.yml 用的是 GitHub runner 预装 PostgreSQL
>    （`&start-postgres`，注释明示为避免匿名 registry 限流）。CI 零改动；
>    向量路径在本机 compose + pgvector 验证，CI 恒走 spec §6 的降级形态。
> 2. TEI CPU 路线钉定为 `cpu-1.9@sha256:2538ea1c…`（index 仅含
>    linux/amd64；cpu-2.x 系已停发 CPU 镜像）。arm64 走 remote direct
>    模式，不引入 Ollama 备选。
> 3. deploy/helm/artex/README.md 确实存在：其 Back up and restore 章节与镜像
>    无关，仍然有效；捆绑库换像后卷不可原位挂载这一升级注意事项落在
>    docs/OPS.md 的升级小节（PR-5a 已落），README 本身是否追加一句指引
>    留作操作者决定。

## 10. 公开面增量清单

- 6 个 HTTP 端点（perms 表登记，admin 档）；
- 1 个 agent 内建工具 `search_knowledge`（种子 + noTargetTools + 风险预评分）；
- 4 个追加式迁移 + `task_project_docs` 加列；
- settings 键若干（`knowledge.embed.*`、`knowledge.vector_available`）；
- 前端 1 个系统页 + 任务侧 1 个按钮 + 9 字典词条；
- 部署面：DB 镜像 5 钉定点替换、CI service 镜像、helm uid、compose 可选
  sidecar 服务、OPS 升级小节；
- **零新 Go/npm 依赖**（embedder 纯 net/http；docx 反解复用既有代码）。

## 11. 测试与门禁

- 纯函数单测：`chunkText`（边界：空/恰好 700/overlap）、关键词打分、
  `semanticReady` 判定、ingest 校验（超尺寸/非法 UTF-8/伪装箱 docx）；
  seed 二次幂等断言。
- embedder 客户端：httptest 合成响应（零真实端点/密钥入夹具）。
- 挂接面：guard/intercept 种子用例（风险评分 + noTargetTools 断言）。
- PG 集成：向量层用例在扩展缺失环境自动 skip（`SkipPGUnavailable` 同款
  守卫）；`knowledge.vector_available` 翻正/降级路径各有固定用例。
- 门禁：`bash scripts/verify.sh` 全套 + 三平台交叉编译 +
  `go test -race ./db ./knowledgebase ./server ./intercept ./guard`
  （需 `ARTEX_PG_DSN`）+ web 四连（tsc/biome/run-tests/i18n）。
- Windows 本机 CRLF 假阳性甄别沿用批次3/4 既定方法。

## 12. PR 切分（按依赖序）

1. **PR-5a 部署面先行**：DB 镜像 5 钉定点 + helm uid + CI service 镜像 +
   OPS 升级小节 + compose rag sidecar 服务。纯 infra，扩展缺失时
   §5 守卫保证功能未上也可独立合入。
2. PR-5b 迁移 + `knowledgebase` 包骨架 + embedder 双路配置（含 settings
   白名单加密键）。
3. PR-5c 检索纯函数 + `search_knowledge` 工具挂接（§5.4 清单）。
4. PR-5d ingest 四入口 API + 补向量后台队列。
5. PR-5e 系统管理页 + 任务侧转入按钮 + i18n ×9 字典。

## 13. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 外部客户库无 pgvector 扩展 | trusted extension 非超级用户可装；装不上 → §5 守卫自动降级 ILIKE，boot 永不失败；系统页徽标明示状态 |
| alpine→Debian 卷不兼容 | OPS dump/restore 升级小节；发布说明点名；无原地挂载路径 |
| TEI CPU 镜像路线时效（CPU 支持曾被收缩） | 实施时核实 cpu tag + digest 钉定；不可得则 Ollama 备选；PR-5a 单列可先行评审 |
| 知识语料与 skill 检索路径重复曝光 | 操作者已知悉并选择纳入；seed 幂等 upsert 控制膨胀；后续可经删除面回收 |
| 补向量队列拖垮面板 | 批 16 + 指数退避 + 熔断；与通知投递同一领取原语，无新并发模型 |
| 检索结果注入面 | 出口统一净化 + 动态加长围栏 + 工具返回文本框定；查询词与命中内容均不拼 SQL（占位符） |
| 跨任务数据串台 | task_id 会话上下文注入禁自报；scope CHECK + 谓词双层隔离；非正 taskID 硬拒绝 |

## 14. 与既有设施的关系

- `knowledge/`（内置分类库）与 `knowledge_lookup`：不动、不合并——结构化
  分类查询与自由文本 RAG 是两个域；seed 导入把 knowledge JSON 摊平成
  全局层文档属"语料复用"，原工具不受影响。
- 批次2 项目文档硬注入：`to_context` 通道原样；「转入知识库」是并存的
  第二通道，回写 `knowledge_doc_id` 仅为溯源。
- BM25 Tool RAG（deferred tools）：不相干，`search_knowledge` 不进
  toolRAGCore 也不进 deferrable_builtin。
- 报告层：本批不改 report/；检索日志与漏洞证据体系无耦合。
