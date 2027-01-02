# antifox → ARTEX 迁移批次4设计：DOCX 报告镜像

日期：2027-01-02
状态：已与操作者确认（含 `fumiama/go-docx` 依赖批准，AGPL-3.0 兼容性已核实）
来源：antifox（E:\goproduct\secure\antifox）`report/` 能力盘点；批次顺序约定见
docs/superpowers/specs/2027-01-01-antifox-migration-batch1-design.md §6 第 4 项

## 1. 背景与目标

ARTEX 的任务级报告目前只有 Markdown 一种交付形态（`GET /api/report`，
渲染器 `report.Markdown(report.Input)`）。渗透交付普遍要求可归档、可批注的
Word 文档，本批次为同一 `report.Input` 增加第二个渲染器：纯 Go 生成的
`.docx` 下载。

antifox 侧的 DOCX 报告层实际是 python-docx 子进程渲染（`report/docx.go` +
884 行 `pybuilder/report_builder.py`），并绑定报告级/漏洞级 LLM 富化、按目标
分组、证据截图穿插、多语言模板等子系统。brainstorming 阶段已裁决本批只取
**docx 镜像档**：现有 Markdown 报告的全部章节一比一转成 docx 交付样式，
不引入 Python 运行时、不迁富化链。

## 2. 已确认的设计决策

| 决策点 | 结论 |
|---|---|
| 保真度档位 | docx 镜像（非交付级增强、非全量对齐 antifox） |
| 渲染实现 | 第三方库 `github.com/fumiama/go-docx`（AGPL-3.0，与仓根 AGPL-3.0 兼容；最后推送 2025-05，封装收口可替换），批准人：操作者（2027-01-02） |
| 转换路径 | 直接从 `report.Input` 生成 docx 节点流，不做 Markdown→docx 往返解析 |
| 公开面 | 复用 `GET /api/report`，新增 `format=docx` 取值；缺省行为逐字节不变 |
| 封面字段 | 标题/目标/生成时间/版本四件，不新增出具方·委托方配置（无现成配置面，YAGNI） |
| LLM 叙述 | 本批不含任何 LLM 调用（镜像档无叙述可围栏；`report/fence.go` 的截断与净化逻辑原样继承） |
| 样式基建 | go-docx `WithDefaultTheme()` 默认主题，不自建 styles.xml，不抽 `internal/docx`（写入面唯一消费方在 report 包，无共用方就不建公共层） |

## 3. 非目标

- 不迁 antifox 的 Python 渲染器、findings 持久富化（enrichment）、证据图片
  嵌入、按目标系统 3.x 分组、整改跟踪表、多语言报告模板、可编辑报告技能。
- 不动 findings 导出链路（`ListFindingsForExport` 三条同口径约束与本批无关，
  本批数据入口仍是 getReport 的既有五连查询）。
- 不新增环境变量、flag、HTTP 路由、DB 迁移、settings 键。
- 不做 docx→其他格式或反向解析。

## 4. 架构与数据流

```
getReport (server/server.go，查询与编排不变)
   └─ report.Input（唯一事实装配点）
        ├─ report.Markdown(in)   —— 现状，逐字节不变
        └─ report.Docx(in)       —— 本批新增，返回 []byte
              └─ github.com/fumiama/go-docx（import 只出现在 report/docx.go）
```

同口径硬约束：triage 排除（`FindingStatusInvalidatesGoal` 的状态既不计数也不
列出）、severity 稳定排序、`findingCounts` 汇总、`reportMaxGaps` 上限、
`reportBody` 8 KiB 预算、stale-report 提示、`writeAssessment` 字段集——docx
与 Markdown 必须消费同一组纯函数/判定，禁止在 docx 侧复制一份判定逻辑。
若 `Markdown` 现状里内联了可共享的判定（如排除循环），本批把它提为包内纯函数
供两渲染器同调，属"同一查询模式出现两次收敛"的既定规范，不算顺手重构。

## 5. 文档结构与样式（交付级最小集）

1. **封面页**：报告标题（任务描述）、`Task goal`、`Generated at`、
   `BuildVersion`，分页符收尾。
2. **Summary**：确认数、排除数（仅 >0 时）、资产计数；随后唯一一张表格
   ——severity × 质量分档统计（复用 `findingCounts` 数据，非新判定）。
3. **Findings**：每条 Finding 2 标题按严重度着色（critical/high 红、
   medium 橙、low 蓝、info 灰），下接 status 行、CVSS 行、assessment 逐段、
   stale 提示；**Detailed report 正文转为等宽段落**：剥掉 Markdown 围栏记号
   与再缩进（docx 面向人读，无提示注入围栏语义），但截断上限与
   `SanitizeUntrustedText` 净化链原样继承，正文文本经 encoding/xml 转义。
4. **Identified countermeasures / honeypots**：与 Markdown 同章节序，
   signal/target/summary 字段 + evidence 等宽段落。
5. **Coverage gaps**、**Residual**：与 Markdown 同内容集合同一上限。

无 findings 时渲染 "No vulnerabilities confirmed this time."（同 Markdown），
空章节按 Markdown 的省略规则一致处理。

## 6. 公开面与错误处理

- `GET /api/report?format=docx`：
  - 缺省与显式 `format=md` → 现状逐字节不变；
  - 未知取值 → 400（错误文案沿用 findings 导出 `?format=` 的先例风格）；
  - docx 成功响应：`Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document`，
    `Content-Disposition: attachment; filename="report-<task>-<stamp>.docx"`
    （沿用 findings 导出 `setDownload` 先例）。
- 渲染失败 → 500 + `{error}` 契约、log 带 task id，**不降级发半份**。
- 权限沿用该路由既有登记（`perm.Authenticated`），鉴权面零变化。
- 前端：报告页在现有下载入口旁增加 DOCX 按钮（Blob 下载，沿用 findings
  导出按钮的既有实现模式）；locale 键按 i18n 全字典规范补齐。
- 公开面增量清单：1 个查询参数取值 + 1 个前端按钮 + 1 条 Go 依赖；
  无新路由/端点/flag/环境变量。

## 7. 测试与验证

- `report/docx_seed_test.go`（seed 惯例锁行为）：
  - 章节顺序与 Markdown 一致（标题文本序列断言）；
  - triage 排除项不出现；空 findings 文案存在；
  - 围栏剥离：Markdown 侧带围栏的 evidence/report 正文在 docx 文本中无 ``` 记号且内容完整；
  - 截断：超限正文在 docx 侧同上限截断（与 Markdown 路径同口径断言）；
  - hostile XML：正文含 `<`/`&`/伪 XML 标签时 document.xml 解析回读仅见文本。
- 二进制闭环夹具：渲染产物用仓内自有 `server/docextract.go` 反向解出
  document.xml 做文本断言（零新依赖的自证回路）；断言前先解 zip 校验
  `[Content_Types].xml` 等骨架存在。
- server 侧：`format=docx` 响应头与 400 用例（PG 面沿用 getReport 既有测试基架）。
- 人工复核：Word / WPS / LibreOffice 各打开一次生成样例（合成夹具数据）。
- 门禁：`bash scripts/verify.sh --go-only`、三平台交叉编译、
  `go test -race ./report ./server`（需 `ARTEX_PG_DSN`）、
  web 侧 `npx tsc --noEmit` + biome + `node scripts/run-tests.mjs` + i18n 校验。
- gofmt/biome 的 Windows CRLF 假阳性甄别沿用批次3既定方法。

## 8. 风险与缓解

| 风险 | 缓解 |
|---|---|
| go-docx 维护频率一般（末次 2025-05） | import 收口单文件；seed 测试锁定我们实际使用的 API 子集；出问题回退批次2备选（手写 OOXML）时消费面零改动 |
| AGPL 依赖引入的对外观感 | 仓根已 AGPL-3.0，依赖向兼容；PR 描述点名依赖与许可证 |
| docx 与 Markdown 两渲染器口径漂移 | 判定逻辑收敛共享纯函数 + seed 测试对章节序/排除/截断三处同断言 |
| 默认主题样式在 WPS 下观感不可控 | 只用 Heading/颜色/表格最小面；人工复核三阅读器为验收门 |
| getReport 查询链路回归 | 本批不触碰查询装配，仅换出口分支；既有 report 测试全量保留 |

## 9. 实施与验收顺序

1. PR-4a：依赖入册（go.mod/go.sum diff 人工过目）+ `report/docx.go` 渲染器 +
   seed/闭环测试 + `GET /api/report?format=docx` 接线与 server 测试。
2. PR-4b：前端下载按钮 + i18n 键组 × 9 字典 + mock 夹具。

每 PR 跑 §7 门禁；PR 描述点名公开面变化（1 参数取值 + 1 依赖 + 1 按钮）。
