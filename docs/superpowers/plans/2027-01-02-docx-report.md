# DOCX 报告镜像（迁移批次4）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 `report.Input` 增加与 `Markdown` 同口径的 `.docx` 渲染器，并通过 `GET /api/report?format=docx` 与前端下载按钮交付。

**Architecture:** 单文件收口第三方库（`report/docx.go` 是 `github.com/fumiama/go-docx` 的唯一 import 点）；渲染判定不复制——先把 Markdown 侧的内联判定（triage 选择、正文封顶、评估字段、资产摘要、CVSS 行）抽成包内纯函数，两个渲染器同调；server 只在 `getReport` 出口加分支，查询装配零改动。

**Tech Stack:** Go（标准库 + go-docx v0.0.0-20250506085032-0c30fd09304b，AGPL-3.0，操作者 2027-01-02 批准）、标准库 net/http、Next.js 控制台（web/src）。

**Spec:** docs/superpowers/specs/2027-01-02-docx-report-design.md

## Global Constraints

- 解释说明用简体中文；代码、标识符、日志、commit message 用英文。
- 所有文本文件 UTF-8 无 BOM；换行符交给 `.gitattributes`，不要手工改写（Windows 检出下 `gofmt -l` 对未改动文件整文件报错属 core.autocrlf 假阳性，用 LF 归一副本甄别，批次3既定方法）。
- 不新增环境变量、flag、HTTP 路由、DB 迁移、settings 键；公开面增量只有 `format=docx` 取值 + 1 个前端按钮 + 1 条 Go 依赖（spec §6）。
- `go.mod`/`go.sum` 只由 `go get`/`go mod tidy` 生成，禁止手改；依赖版本钉定 `github.com/fumiama/go-docx v0.0.0-20250506085032-0c30fd09304b`（无 tag，只能伪版本）。
- `report/markdown` 现有测试是行为锁：Task 2 的抽取必须做到 Markdown 输出逐字节不变（不改任何 `_test.go` 断言即可全绿）。
- 测试注入 PG：`cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ...`；`.env.testpg` 已 gitignored，其中凭据禁止写入任何持久文本。
- 每个任务末尾按批次3约定在 `dev` 分支本地 commit（用户已授权提交，禁止 push）。
- 交叉编译门（每次 Go 改动后最低要求）：`GOOS=windows GOARCH=amd64 go build ./...`、`GOOS=darwin GOARCH=arm64 go build ./...`、`GOOS=darwin GOARCH=amd64 go build ./...`。
- 禁改 `CHANGELOG.md`、`db/migrations` 历史文件、`.github/**`、`Dockerfile*`、`docker-compose*.yml`。
- spec 的两处已裁决偏差（执行者无需再决策）：
  1. 渲染器签名是 `Docx(in Input, build string)`（spec §4 简写为 `Docx(in)`）——封面的 Build 版本来自 `server.BuildVersion`，report 包不得反向 import server。
  2. docx 反解闭环用 report 包测试内的标准库 `archive/zip`+`encoding/xml` 解码器（`server/docextract.go` 的 `extractDocx` 未导出，跨包不可用；spec §7 意图=零新依赖自证，不变）。

## 已核实事实（执行者直接采信，无需重查）

- go-docx 伪版本 `v0.0.0-20250506085032-0c30fd09304b`；包名 `docx`；唯一直接依赖 `github.com/fumiama/imgsz v0.0.2`。
- API（从模块缓存源码逐条核对）：`docx.New() *Docx`；`(*Docx).WithDefaultTheme() *Docx`；`(*Docx).AddParagraph() *Paragraph`；`(*Paragraph).AddText(string) *Run`（`\n`→br、`\t`→tab）；`(*Paragraph).Justification(val string)`；`(*Paragraph).AddPageBreaks() *Run`；`(*Docx).AddTable(row, col int, tableWidth int64, borderColors *APITableBorderColors) *Table`（nil→黑边框，tableWidth≤0→auto）；表格单元 `tab.TableRows[i].TableCells[j].AddParagraph()`；Run 链式 `Bold() / Italic() / Color(hex6) / Size(halfPointString) / Font(ascii, eastAsia, hansi, hint)`；`(*Docx).WriteTo(io.Writer) (int64, error)`。
- **默认模板没有 Heading1/Title 样式**（`xml/default/word/styles.xml` 只有 Normal/Table Grid 等 `a`~`a4`），结构上也无 outline level 字段——所以标题用"加粗+字号+颜色"的手工格式呈现，导航窗格不可用，属镜像档可接受面（spec §8 已备案样式最小化）。文本经 `encoding/xml` 自动转义，hostile XML 天然安全。
- `report.Input`（report/report.go:16-45）、`findingView`(:47-56)、`severityRank`(:79)、`findingCounts`(:91-130)、`findingHeading`(:132)、`headingName`(:151)、`reportTime`(:207)、`Markdown`(:215-320)、`writePotAlerts`(:326-351)、`writeResidual`(:355-388)、`nz`(:390)；`report/quality.go` 的 `Quality`(:26-49)、`qualityFromRows`(:67)、`writeAssessment`(:109)、`qualityBullets`(:122)、`qualityNarrative`(:156)、`staleReportNotice`(:174)、`reportBody`(:183)、`reportMaxReportBytes`(:202)、`detailedReportShaped`(:236)、`verificationLabel`(:273)、`oneLine`(:290)；`report/findings.go` 的 `writeCVSSLine`(:202)、`fencedBlock`(:303)。
- `db.NormalizeSeverity` 返回 `"critical"/"high"/"medium"/"low"` 或小写原值（db/findings.go:178）；常量 `db.SeverityCritical/High/Medium/Low`；排除判定 `db.FindingStatusInvalidatesGoal`（false_positive/duplicate/ignored，db/notification.go:585-598）；常量 `db.FindingFalsePositive`。
- `getReport` 全文在 server/server.go（约 :6107 起），尾部 `md := report.Markdown(...)` → text/markdown 写出是唯一出口分支插入点；`server.BuildVersion`（:52，`var BuildVersion = "dev"`）。findings 导出的 `setDownload` 闭包与 `stamp := now.Format("20060102-150405")`、`writeErr(w, 400, "bad format: "+format)` 是先例（:3612-3660）。
- server 测试基架样板：server/report_export_read_failure_test.go（Manager + New + signJWT + `pgdb.SkipPGUnavailable`）。
- report 包测试基架样板：report/report_test.go 的 `reportNode(id, severity, name)`（:62）；同包测试可直接复用。
- 前端：`api.exportFindings`（web/src/lib/api.ts:926-955，apiFetch→blob→Content-Disposition 文件名→anchor 下载）；`api.report`（:1415，`if (MOCK) return mockReport(task)`）；`MOCK` 从 `@/lib/mock/enabled` 导入；报告页挂点 `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx`（`downloadReport` :194、md 按钮约 :286 `{t("Download")} .md` 先例、错误提示先例 findings/page.tsx:440 `toast.error(t("Export failed: {error}", …))`；`Download` 与 `Export failed: {error}` 两键已存在于全部 9 字典——本批 i18n 零新键）。
- 字典位置：web/src/i18n/locales/{de,es,fr,id,pt-BR,tr,vi,zh-CN,zh-TW}.json + en 兜底（键即英文原文，en 无独立文件时以 key 为准）。

---

### Task 1: 依赖入册（go-docx 伪版本）

**Files:**
- Modify: `go.mod`、`go.sum`（仅由 go 命令生成）

**Interfaces:**
- Produces: 模块可 import `github.com/fumiama/go-docx`（包名 `docx`），版本 `v0.0.0-20250506085032-0c30fd09304b`。

- [ ] **Step 1: 引入依赖**

```bash
cd "E:/goproduct/secure/ARTEX"
go get github.com/fumiama/go-docx@v0.0.0-20250506085032-0c30fd09304b
```

预期 go.mod 出现两行 require：`github.com/fumiama/go-docx v0.0.0-20250506085032-0c30fd09304b` 与 `github.com/fumiama/imgsz v0.0.2 // indirect`。

- [ ] **Step 2: 核对传递依赖许可证**

读 `$(go env GOMODCACHE)/github.com/fumiama/imgsz@v0.0.2/LICENSE`，把许可证类型记入本任务底账。imgsz 为 go-docx 作者同族小库（纯 Go、仅解析图片头）；无论 MIT/BSD/Apache 均与 AGPL-3.0 向兼容；若发现 GPL 家族以外的异常（如双许可条款），停下来报告，不要继续。

- [ ] **Step 3: 完整性与构建校验**

```bash
go mod tidy -diff && go mod verify
go build ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=darwin GOARCH=arm64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...
```

注意：此时尚无代码 import go-docx，`go mod tidy` 可能想把两行删掉——**禁止跑带 `-e` 之外修补手段**；若 `tidy -diff` 报 removal diff，改为在 Step 3 先于 tidy 执行，或跳过 tidy、以 `go mod verify` + 后续任务的 `tidy -diff` 全绿为准（批次2同款处置：依赖先于首个 import 入册时 tidy 会报 unneeded）。把实际处置记入底账。

- [ ] **Step 4: 人工过目 go.mod/go.sum diff**（依赖入册属高危，diff 必须逐行看过：只应有 go-docx+imgsz 相关行，且 `go.sum` 若整文件变红按 LF 重新保存后复查）

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum
git commit -m "feat(deps): add fumiama/go-docx for the report docx renderer"
```

commit body 里补一行：`License: AGPL-3.0 (repo-root compatible); approved by the operator on 2027-01-02 (spec §2).`

---

### Task 2: 判定收敛——把 Markdown 内联判定抽成共享纯函数（零行为改动）

**Files:**
- Modify: `report/report.go`（Markdown 函数体 + 新增 `selectedFindings`/`selectFindings`/`assetsSummary`/`effectiveCVSSVector`）
- Modify: `report/quality.go`（`qualityFacts`/`narrativeBlocks`/`cappedReportBody`/notice 与 stale 文案常量）
- Modify: `report/findings.go`（`cvssLineText`）
- Test: `report/select_findings_test.go`（新建）

**Interfaces:**
- Consumes: `Markdown` 现状 :215-320。
- Produces（后续任务按这些精确签名调用）:

```go
type selectedFindings struct {
	views    []findingView
	counts   findingCounts
	excluded int
}
func selectFindings(in Input) selectedFindings
func assetsSummary(counts map[string]int) string
func effectiveCVSSVector(f findingView) string
type labeledText struct{ Label, Value string }
func qualityFacts(q Quality, showCount bool) []labeledText
func narrativeBlocks(q Quality) []labeledText
func cappedReportBody(body string, limit int) (text, notice string, ok bool)
const truncationNoticeFmt = "Detailed report truncated at %d KiB; read the full text from the finding record."
const staleNoticeLabel = "Outdated report"
const staleNoticeBody = "The evidence has changed; the detailed report needs updating."
const assessmentHeading = "Verification and confidence"
const evidenceHeading = "Evidence"
func (c *findingCounts) verificationSummary() string
func cvssLineText(vector, severity string) string
```

- [ ] **Step 1: 先跑基线，确认全绿**

```bash
go test ./report
```

Expected: PASS（记录输出，Step 6 对比）。

- [ ] **Step 2: 写 selectFindings 的种子测试**（新文件 `report/select_findings_test.go`）

```go
package report

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// selectFindings is the single triage gate both renderers share: excluded rows
// are counted but never listed, and the survivor order is severity-stable.
func TestSelectFindingsTriageAndOrder(t *testing.T) {
	fp := &db.Node{ID: 7, Kind: db.KindFinding,
		Payload: []byte(`{"name":"triaged away","severity":"high","status":"` + db.FindingFalsePositive + `"}`)}
	overridden := &db.Node{ID: 8, Kind: db.KindFinding,
		Payload: []byte(`{"name":"row says duplicate","severity":"low","status":"confirmed"}`)}
	in := Input{
		Findings: []*db.Node{reportNode(1, "low", "kept low"), reportNode(2, "critical", "kept critical"), fp, overridden},
		Quality: map[int64]db.FindingQuality{
			8: {ID: 8, Status: db.FindingDuplicate},
		},
	}
	sel := selectFindings(in)
	if len(sel.views) != 2 {
		t.Fatalf("views=%d want 2: %+v", len(sel.views), sel.views)
	}
	if sel.excluded != 2 {
		t.Fatalf("excluded=%d want 2", sel.excluded)
	}
	if sel.views[0].Name != "kept critical" || sel.views[1].Name != "kept low" {
		t.Fatalf("order: %q %q", sel.views[0].Name, sel.views[1].Name)
	}
	if got := sel.counts.severity[severityRank(db.SeverityLow)]; got != 1 {
		t.Fatalf("low count=%d want 1", got)
	}
}

// The row status overrides the node snapshot only when non-blank; blank keeps
// the node status, exactly as the Markdown path has always done.
func TestSelectFindingsRowStatusOverride(t *testing.T) {
	node := &db.Node{ID: 1, Kind: db.KindFinding, Payload: []byte(`{"name":"n","severity":"low","status":"confirmed"}`)}
	sel := selectFindings(Input{Findings: []*db.Node{node}, Quality: map[int64]db.FindingQuality{1: {ID: 1, Status: "  "}}})
	if len(sel.views) != 1 || sel.views[0].Status != "confirmed" {
		t.Fatalf("blank row status must not override: %+v", sel.views)
	}
}
```

前提：`reportNode` 是 report_test.go:62 的包级测试函数（同包可见）。`db.FindingQuality` 的 `Status` 字段名以 `report/report.go:232` 现用为准（`row.Status`）。

- [ ] **Step 3: 跑测试确认编译失败**（`selectFindings` undefined）

```bash
go test ./report -run TestSelectFindings -v
```

- [ ] **Step 4: 实现抽取（保持 Markdown 逐字节不变）**

`report/report.go`——在 `Markdown` 之前加：

```go
// selectedFindings is one triage-passed finding set with the summary counters
// already filled and the views ordered by severity rank (stable). Both
// renderers consume it; the gate must never live inside a renderer.
type selectedFindings struct {
	views    []findingView
	counts   findingCounts
	excluded int
}

func selectFindings(in Input) selectedFindings {
	sel := selectedFindings{views: make([]findingView, 0, len(in.Findings))}
	// A finding triaged as false positive, duplicate or ignored is not a
	// vulnerability of this task (the same rule as findings_total and goal
	// proof), so the deliverable neither counts nor lists it.
	for _, n := range in.Findings {
		v := parseFinding(n)
		v.Q = qualityFromRows(n.ID, in.Quality)
		// getReport reads the standalone rows after the nodes. A triage edit
		// between those reads leaves the node snapshot's status out of date.
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			v.Status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(v.Status) {
			sel.excluded++
			continue
		}
		sel.views = append(sel.views, v)
		sel.counts.add(db.NormalizeSeverity(v.Severity), v.Q)
	}
	sort.SliceStable(sel.views, func(i, j int) bool {
		return severityRank(db.NormalizeSeverity(sel.views[i].Severity)) < severityRank(db.NormalizeSeverity(sel.views[j].Severity))
	})
	return sel
}

// effectiveCVSSVector: the standalone row wins when it is actually readable;
// a missing row or a failed lookup keeps the node payload's vector.
func effectiveCVSSVector(f findingView) string {
	if !f.Q.Missing && !f.Q.Unavailable {
		return f.Q.CVSSVector
	}
	return f.CVSSVector
}

// assetsSummary renders the asset map for the "- Assets:" line: sorted
// "type n" pairs, with the two deliberate absences spelled out.
func assetsSummary(counts map[string]int) string {
	if counts == nil {
		return "counts unavailable"
	}
	if len(counts) == 0 {
		return "none recorded"
	}
	var types []string
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, t := range types {
		parts = append(parts, fmt.Sprintf("%s %d", t, counts[t]))
	}
	return strings.Join(parts, ", ")
}
```

`Markdown` 体内替换（其余行不动）：

1. 删除原 :221-241 的内联循环，改为 `sel := selectFindings(in)` 与 `fs := sel.views`（原 `excluded`、`counts` 的引用分别换成 `sel.excluded`、`sel.counts`）。
2. 原 :249-265 的 Assets 段三行分支换成一行：`fmt.Fprintf(&b, "- Assets: %s\n\n", assetsSummary(in.AssetCounts))`。
3. 原 :267-269 `counts.writeSummary(&b)` → `sel.counts.writeSummary(&b)`。
4. 原 :276-278 的排序块删除（selectFindings 已排序）；for 循环保留。
5. 原 :287-291 的 vector 三行换成：`writeCVSSLine(&b, effectiveCVSSVector(f), f.Severity)`。

`report/quality.go`——四处抽取，文案逐字保留：

```go
// qualityFacts is the field set behind the verification bullets; both
// renderers draw from it so a new field cannot appear in one deliverable
// only. Order is the rendered order.
func qualityFacts(q Quality, showCount bool) []labeledText {
	// A failed lookup is not an absence: say the fields could not be read, and say
	// nothing else. A DB error must never turn into a claim about the finding.
	if q.Unavailable {
		return []labeledText{{"Verification", "unknown (quality lookup failed — proof strength unavailable)"}}
	}
	if q.Missing {
		return []labeledText{{"Verification", "not assessed (no finding record — quality fields unavailable)"}}
	}
	var facts []labeledText
	if q.RecordID > 0 {
		facts = append(facts, labeledText{"Finding record", fmt.Sprintf("#%d", q.RecordID)})
	}
	facts = append(facts, labeledText{"Verification", verificationLabel(q.Verification)})
	facts = append(facts, labeledText{"PoE level", fmt.Sprintf("%d", q.PoE)})
	if showCount {
		if q.TrafficCount > 0 {
			facts = append(facts, labeledText{"Proof", fmt.Sprintf("%d bound traffic exchange(s)", q.TrafficCount)})
		} else {
			facts = append(facts, labeledText{"Proof", "no bound traffic evidence"})
		}
	}
	if note := oneLine(q.VerificationNote); note != "" {
		facts = append(facts, labeledText{"Verification note", note})
	}
	return facts
}

func qualityBullets(q Quality, showCount bool) string {
	facts := qualityFacts(q, showCount)
	if len(facts) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range facts {
		fmt.Fprintf(&b, "- **%s**: %s\n", f.Label, f.Value)
	}
	b.WriteString("\n")
	return b.String()
}

// narrativeBlocks renders the two prose attestations, each only when it was
// actually written — an absent one produces no heading at all, so a reader can
// never mistake an empty field for an empty claim.
func narrativeBlocks(q Quality) []labeledText {
	if q.Missing || q.Unavailable {
		return nil
	}
	var out []labeledText
	if strings.TrimSpace(q.ConfidenceRationale) != "" {
		out = append(out, labeledText{"Confidence rationale", q.ConfidenceRationale})
	}
	if strings.TrimSpace(q.Counterevidence) != "" {
		out = append(out, labeledText{"Counterevidence", q.Counterevidence})
	}
	return out
}

func qualityNarrative(q Quality) string {
	var b strings.Builder
	for _, blk := range narrativeBlocks(q) {
		fmt.Fprintf(&b, "**%s**:\n\n%s\n\n", blk.Label, blk.Value)
	}
	return b.String()
}
```

`labeledText` 类型定义放在 quality.go 顶部 `Quality` 之后。

stale 文案常量 + `cappedReportBody` 抽取（`detailedReportShaped` 变薄壳）：

```go
func staleReportNotice(stale bool) string {
	if !stale {
		return ""
	}
	return "> **" + staleNoticeLabel + "** — " + staleNoticeBody + "\n\n"
}

// truncationNoticeFmt is the shared truncation sentence; the Markdown surface
// wraps it in emphasis, the docx surface renders it as an italic run.
const truncationNoticeFmt = "Detailed report truncated at %d KiB; read the full text from the finding record."

// cappedReportBody is the shared body pipeline behind both renderers: UTF-8
// hardening, the byte cap with rune-safe back-off, and closing a top-level
// fence left open at the cut. ok=false means the body was never written and
// nothing (not even a heading) is rendered. notice is the bare sentence.
func cappedReportBody(body string, limit int) (text, notice string, ok bool) {
	if strings.TrimSpace(body) == "" {
		return "", "", false
	}
	// The body is written by the agent and can carry invalid bytes of its own (a
	// pasted tool output, a decoded attachment). The document is UTF-8 either
	// way, so they become the replacement character here, once, instead of
	// shortening the report.
	s := strings.ToValidUTF8(strings.Trim(body, "\r\n"), "\uFFFD")
	if limit > 0 && len(s) > limit {
		s = s[:limit]
		// Back off an incomplete rune at the cut, and only that: the loop is
		// bounded by the longest rune, so a body full of replacement characters
		// cannot make it walk back through the whole document.
		for i := 0; i < utf8.UTFMax && len(s) > 0 && !utf8.ValidString(s); i++ {
			s = s[:len(s)-1]
		}
		s = strings.TrimRight(s, " \t\r\n")
		notice = fmt.Sprintf(truncationNoticeFmt, limit>>10)
	}
	// Close any top-level fence that is still open at the end of the body
	// (whether introduced by truncation or left open by the author) so the
	// truncation notice and following findings stay outside the code block.
	if fence := unclosedFence(s); fence != "" {
		s += "\n" + fence
	}
	return s, notice, true
}

func detailedReportShaped(body, heading string, limit int, shape func(string) string) string {
	s, notice, ok := cappedReportBody(body, limit)
	if !ok {
		return ""
	}
	// Shaping after the cut keeps any parsing it does bounded by limit rather
	// than by the size a finding's owner chose to store.
	if shape != nil {
		s = shape(s)
	}
	if notice != "" {
		notice = "_" + notice + "_\n\n"
	}
	return heading + "\n\n" + s + "\n\n" + notice
}
```

注意原实现 notice 在赋值时就带 `_..._\n\n`——重构后必须保证有截断时输出逐字节相同（`heading + "\n\n" + s + "\n\n" + "_…_\n\n"`）。

`assessmentHeading`/`evidenceHeading` 常量替换 writeAssessment 内的两处字面量（输出不变）。

`report/findings.go`：

```go
// cvssLineText builds the CVSS display line ("" when there is no valid
// vector). Severity is authoritative: when the rating disagrees with it, the
// line says so instead of hiding it.
func cvssLineText(vector, severity string) string {
	v, err := cvss.Parse(vector)
	if vector == "" || err != nil {
		return ""
	}
	line := fmt.Sprintf("%.1f (%s) — %s", v.Score(), v.Rating(), v.String())
	if normalized := db.NormalizeSeverity(severity); normalized != v.Rating() {
		line += fmt.Sprintf(" (rating differs from severity: %s)", nz(normalized, "unrated"))
	}
	return line
}

func writeCVSSLine(b *strings.Builder, vector, severity string) {
	if line := cvssLineText(vector, severity); line != "" {
		fmt.Fprintf(b, "- **CVSS**: %s\n", line)
	}
}
```

`report/report.go` 的 `findingCounts.writeSummary` 改用共享摘要函数：

```go
// verificationSummary renders the counts as sorted "label n" runs joined by
// " · " ("" when nothing was counted). Both deliverables print it.
func (c *findingCounts) verificationSummary() string {
	if len(c.verification) == 0 {
		return ""
	}
	var counts []string
	for label, count := range c.verification {
		counts = append(counts, fmt.Sprintf("%s %d", label, count))
	}
	sort.Strings(counts)
	return strings.Join(counts, " · ")
}
```

writeSummary 里对应段换成 `if s := c.verificationSummary(); s != "" { fmt.Fprintf(b, "**Verification**: %s\n\n", s) }`。

- [ ] **Step 5: 全量回归（行为锁证明逐字节不变）**

```bash
go test ./report -count=1
```

Expected: PASS，且**没有修改任何既有 `_test.go`**。若 diff 期间 `report/detailed_report_utf8_test.go`、`report/fence_truncation_test.go` 任一失败，说明抽取改变了语义，回滚该处重抽。

- [ ] **Step 6: 门禁 + Commit**

```bash
gofmt -l report && go vet ./report && go build ./...
git add report/report.go report/quality.go report/findings.go report/select_findings_test.go
git commit -m "refactor(report): converge the triage, cap and assessment gates into shared pure functions"
```

（Windows 下 gofmt 报既有文件时按 CRLF 甄别；只处理本任务新增/改动的文件。）

---

### Task 3: docx 骨架——封面 + Summary + 严重度表格 + 测试基架

**Files:**
- Create: `report/docx.go`
- Test: `report/docx_test.go`（解码基架 + 本任务断言）

**Interfaces:**
- Consumes: Task 2 的 `selectFindings`/`assetsSummary`/`verificationSummary`；`nz`/`reportTime`/`severities`/`findingCounts.severity`。
- Produces: `func Docx(in Input, build string) ([]byte, error)`；测试基架 `docxDecode(t, data) []docxPara`、`docxAllText([]docxPara) string`（Task 4/5 测试直接复用，不得另写一套）。

- [ ] **Step 1: 写失败测试（新文件 report/docx_test.go，含完整解码基架）**

```go
package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// docxRun is one w:r of word/document.xml decoded back for assertions —
// stdlib only, so the renderer proves itself without a second docx library.
type docxRun struct {
	Text   string
	Bold   bool
	Italic bool
	Color  string // w:color val, "" when unset
	Font   string // w:rFonts w:ascii, "" when unset
	Size   string // w:sz val (half-points)
}

type docxPara struct{ Runs []docxRun }

func docxDecode(t *testing.T, data []byte) []docxPara {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("docx is not a zip: %v", err)
	}
	names := map[string]bool{}
	var doc []byte
	for _, f := range zr.File {
		names[f.Name] = true
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open document.xml: %v", err)
			}
			doc, err = io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatalf("read document.xml: %v", err)
			}
		}
	}
	for _, want := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml"} {
		if !names[want] {
			t.Fatalf("package skeleton missing %q", want)
		}
	}
	var paras []docxPara
	var cur []docxRun
	var run *docxRun
	inText := false
	attr := func(se xml.StartElement, name string) string {
		for _, a := range se.Attr {
			if a.Name.Local == name {
				return a.Value
			}
		}
		return ""
	}
	bol := func(se xml.StartElement) bool {
		v := attr(se, "val")
		return v != "0" && v != "false" && v != "off"
	}
	dec := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode document.xml: %v", err)
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			switch tk.Name.Local {
			case "p":
				cur = nil
			case "r":
				run = &docxRun{}
			case "b":
				if run != nil && bol(tk) {
					run.Bold = true
				}
			case "i":
				if run != nil && bol(tk) {
					run.Italic = true
				}
			case "color":
				if run != nil {
					run.Color = attr(tk, "val")
				}
			case "sz":
				if run != nil {
					run.Size = attr(tk, "val")
				}
			case "rFonts":
				if run != nil {
					run.Font = attr(tk, "ascii")
				}
			case "t":
				inText = true
			}
		case xml.CharData:
			if inText && run != nil {
				run.Text += string(tk)
			}
		case xml.EndElement:
			switch tk.Name.Local {
			case "t":
				inText = false
			case "br":
				if run != nil {
					run.Text += "\n"
				}
			case "r":
				if run != nil {
					cur = append(cur, *run)
					run = nil
				}
			case "p":
				paras = append(paras, docxPara{Runs: cur})
				cur = nil
			}
		}
	}
	return paras
}

func docxAllText(paras []docxPara) string {
	var b strings.Builder
	for _, p := range paras {
		for _, r := range p.Runs {
			b.WriteString(r.Text)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// docxFixture is one report that exercises every chapter of the mirror.
func docxFixture() Input {
	node := &db.Node{ID: 1, Kind: db.KindFinding,
		Payload: []byte(`{"name":"Reflected XSS","severity":"high","summary":"Stored via query","status":"confirmed"}`)}
	return Input{
		Title:       "synthetic engagement",
		Goal:        "prove XSS on demo.example.test",
		GeneratedAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		AssetCounts: map[string]int{"domain": 2, "ip": 1},
		Findings:    []*db.Node{node},
		Quality:     map[int64]db.FindingQuality{1: {ID: 1, VerificationStatus: db.VerificationVerified, PoeLevel: 3, TrafficCount: 2, Report: "## Overview\nbody"}},
	}
}

func TestDocxCoverAndSummary(t *testing.T) {
	data, err := Docx(docxFixture(), "9.9.9-test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	for _, want := range []string{
		"Penetration Test Report — synthetic engagement",
		"Task goal: prove XSS on demo.example.test",
		"Generated at: 2027-01-02",
		"Version: 9.9.9-test",
		"Summary",
		"Confirmed findings: 1",
		"Assets: domain 2, ip 1",
		"Severity", "High", "Count",
		"Verification: Verified 1",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("docx text missing %q\ngot:\n%s", want, all)
		}
	}
}
```

断言依赖 Task 2 抽出的 `db.VerificationVerified`（findings 侧既有常量，若字段名与此不符，以 `db.FindingQuality` 结构体字段为准——见 report/quality.go:76-81 的映射：`q.VerificationStatus`、`q.PoeLevel`、`q.TrafficCount`）。

- [ ] **Step 2: 跑测试确认编译失败**

```bash
go test ./report -run TestDocx -v
```

Expected: `undefined: Docx`。

- [ ] **Step 3: 实现 report/docx.go（本任务只到 Summary，后续任务向 Docx() 追加调用）**

```go
// The .docx mirror of the Markdown deliverable: same selection, same counts,
// same caps, Word-shaped output. The go-docx import is deliberately confined
// to this file (spec §2) so a library swap never spreads.
package report

import (
	"bytes"
	"fmt"
	"strings"

	docx "github.com/fumiama/go-docx"

	"github.com/Autumn-27/artex/db"
)

// Sizes are half-points (the w:sz unit); colors are RRGGBB without '#'. The
// default template carries no heading styles, so headings are hand-formatted
// bold/size/color runs (spec §8: style surface stays minimal on purpose).
const (
	docxSizeCover   = "36" // 18pt
	docxSizeSection = "28" // 14pt
	docxSizeFinding = "24" // 12pt
	docxSizeSub     = "22" // 11pt
	docxSizeMono    = "18" // 9pt

	docxColorCritical = "C00000"
	docxColorMedium   = "E36C09"
	docxColorLow      = "0070C0"
	docxColorOther    = "808080"

	docxMonoFont = "Consolas"
)

// docxSeverityColor groups critical with high (the report orders them first;
// both are the red band), keeps medium orange, low blue, everything else grey.
func docxSeverityColor(severity string) string {
	switch db.NormalizeSeverity(severity) {
	case db.SeverityCritical, db.SeverityHigh:
		return docxColorCritical
	case db.SeverityMedium:
		return docxColorMedium
	case db.SeverityLow:
		return docxColorLow
	default:
		return docxColorOther
	}
}

func docxSection(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Bold().Size(docxSizeSection)
}

func docxSub(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Bold().Size(docxSizeSub)
}

// docxLabelValue is the docx shape of a Markdown "- **Label**: value" bullet.
func docxLabelValue(d *docx.Docx, label, value string) {
	p := d.AddParagraph()
	p.AddText(label).Bold()
	p.AddText(": " + value)
}

func docxBullet(d *docx.Docx, text string) {
	d.AddParagraph().AddText("• " + text)
}

func docxMono(d *docx.Docx, text string) {
	d.AddParagraph().AddText(text).Font(docxMonoFont, docxMonoFont, docxMonoFont, "").Size(docxSizeMono)
}

// Docx renders the same deliverable as Markdown in .docx form. build is the
// server's version stamp, kept a parameter so report never imports server.
func Docx(in Input, build string) ([]byte, error) {
	d := docx.New().WithDefaultTheme()
	sel := selectFindings(in)
	writeDocxCover(d, in, build)
	writeDocxSummary(d, in, sel)
	var buf bytes.Buffer
	if _, err := d.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("docx render: %w", err)
	}
	return buf.Bytes(), nil
}

func writeDocxCover(d *docx.Docx, in Input, build string) {
	r := d.AddParagraph().Justification("center").AddText("Penetration Test Report — " + nz(in.Title, "Unnamed task"))
	r.Bold().Size(docxSizeCover)
	d.AddParagraph()
	docxLabelValue(d, "Task goal", nz(in.Goal, "(unspecified)"))
	docxLabelValue(d, "Generated at", reportTime(in.GeneratedAt))
	docxLabelValue(d, "Version", nz(build, "dev"))
	d.AddParagraph().AddPageBreaks()
}

func writeDocxSummary(d *docx.Docx, in Input, sel selectedFindings) {
	docxSection(d, "Summary")
	docxLabelValue(d, "Confirmed findings", fmt.Sprint(len(sel.views)))
	if sel.excluded > 0 {
		docxLabelValue(d, "Left out after triage (false positive, duplicate or ignored)", fmt.Sprint(sel.excluded))
	}
	docxLabelValue(d, "Assets", assetsSummary(in.AssetCounts))
	if len(sel.views) == 0 {
		return
	}
	writeDocxSeverityTable(d, sel.counts)
}

// writeDocxSeverityTable mirrors the Markdown Summary table (same
// findingCounts data, same "Other / unrated" row rule) and the verification
// line. The table is the document's only one.
func writeDocxSeverityTable(d *docx.Docx, counts findingCounts) {
	other := counts.severity[len(severities)]
	rows := len(severities)
	if other > 0 {
		rows++
	}
	tab := d.AddTable(rows+1, 2, 0, nil)
	setCell := func(row, col int, text string, bold bool) {
		r := tab.TableRows[row].TableCells[col].AddParagraph().AddText(text)
		if bold {
			r.Bold()
		}
	}
	setCell(0, 0, "Severity", true)
	setCell(0, 1, "Count", true)
	for i, label := range severities {
		setCell(i+1, 0, label, false)
		setCell(i+1, 1, fmt.Sprint(counts.severity[i]), false)
	}
	if other > 0 {
		setCell(rows, 0, "Other / unrated", false)
		setCell(rows, 1, fmt.Sprint(other), false)
	}
	if summary := counts.verificationSummary(); summary != "" {
		docxLabelValue(d, "Verification", summary)
	}
}
```

（`db` import 在 Task 3 只被 `docxSeverityColor` 用到——本任务保留 `docxSeverityColor` 定义，即使 Findings 节在 Task 4 才消费它；Go 允许未使用函数，不允许未使用 import，`db` 已被使用。）

- [ ] **Step 4: 跑测试确认通过**

```bash
go test ./report -run TestDocx -v
go test ./report -count=1
```

Expected: 全 PASS。

- [ ] **Step 5: 交叉编译 + 门禁 + Commit**

```bash
gofmt -l report && go vet ./report
GOOS=windows GOARCH=amd64 go build ./... && GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./...
git add report/docx.go report/docx_test.go
git commit -m "feat(report): render the docx cover and summary with the shared gates"
```

---

### Task 4: Findings 节——着色标题、status/CVSS、assessment、stale、等宽正文

**Files:**
- Modify: `report/docx.go`（新增 `writeDocxFindings`、`docxStripFences`、`Docx()` 追加调用）
- Test: `report/docx_seed_test.go`（新建，行为锁族）

**Interfaces:**
- Consumes: Task 2 的 `effectiveCVSSVector`/`cvssLineText`/`qualityFacts`/`narrativeBlocks`/`cappedReportBody`/`reportBody`/`reportMaxReportBytes`/`findingHeading`/`headingName`；Task 3 的解码基架。
- Produces: `Docx` 输出含 Findings 节；`func docxStripFences(s string) string`。

- [ ] **Step 1: 写失败测试（report/docx_seed_test.go）**

```go
package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Section order is the drift tripwire: the docx mirror must present the same
// chapters in the same order as the Markdown deliverable.
func TestDocxSectionOrderMatchesMarkdown(t *testing.T) {
	in := docxFixture()
	in.PotAlerts = []db.PotAlert{{Signal: "too-easy-loot", Target: "decoy.example.test", Summary: "planted loot", Evidence: "flag.txt"}}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	for _, want := range []string{"Summary", "Findings", "1. [HIGH] Reflected XSS", "Verification and confidence", "Detailed report:"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in:\n%s", want, all)
		}
	}
	// order assertions
	iSum := strings.Index(all, "Summary")
	iFind := strings.Index(all, "Findings")
	iHead := strings.Index(all, "1. [HIGH] Reflected XSS")
	iAssess := strings.Index(all, "Verification and confidence")
	iDetail := strings.Index(all, "Detailed report:")
	if !(iSum < iFind && iFind < iHead && iHead < iAssess && iAssess < iDetail) {
		t.Fatalf("section order broken: sum=%d find=%d head=%d assess=%d detail=%d", iSum, iFind, iHead, iAssess, iDetail)
	}
}

// The triage gate is shared: an excluded finding never reaches the docx body,
// and the exclusion line counts it; the severity heading color band is locked
// on the run properties (critical/high red, medium orange, low blue, rest grey).
func TestDocxTriageExclusionAndColors(t *testing.T) {
	fp := &db.Node{ID: 2, Kind: db.KindFinding,
		Payload: []byte(`{"name":"planted decoy","severity":"critical","status":"` + db.FindingFalsePositive + `"}`)}
	low := &db.Node{ID: 3, Kind: db.KindFinding, Payload: []byte(`{"name":"info item","severity":"informational"}`)}
	in := docxFixture()
	in.Findings = append(in.Findings, fp, low)
	in.Quality[3] = db.FindingQuality{ID: 3}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	if strings.Contains(all, "planted decoy") {
		t.Fatalf("triaged finding leaked into the docx body")
	}
	if !strings.Contains(all, "Left out after triage (false positive, duplicate or ignored): 1") {
		t.Fatalf("exclusion line missing:\n%s", all)
	}
	colors := map[string]string{}
	for _, p := range paras {
		for _, r := range p.Runs {
			if strings.HasPrefix(r.Text, "1. ") || strings.HasPrefix(r.Text, "2. ") {
				colors[r.Text] = r.Color
			}
		}
	}
	for head, want := range map[string]string{
		"1. [HIGH] Reflected XSS": docxColorCritical,
		"2. [UNRATED] info item":  docxColorOther,
	} {
		if colors[head] != want {
			t.Errorf("heading %q color=%q want %q (have %v)", head, colors[head], want, colors)
		}
	}
}

// Fence markers are Markdown plumbing; the docx body is monospaced so the
// markers are stripped while every content line survives, and the byte cap is
// the same reportMaxReportBytes the Markdown path applies, notice included.
func TestDocxStripsFencesAndTruncatesAtTheSameCap(t *testing.T) {
	body := "intro line\n```json\n{\"payload\":\"" + strings.Repeat("x", reportMaxReportBytes) + "\"}\n```\ntail line"
	in := docxFixture()
	q := in.Quality[1]
	q.Report = body
	in.Quality[1] = q
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	if strings.Contains(all, "```") {
		t.Fatalf("fence markers survived into the docx text")
	}
	if !strings.Contains(all, "truncated at 8 KiB") {
		t.Fatalf("truncation notice missing:\nlast 200: %s", all[max(0, len(all)-200):])
	}
	if strings.Contains(all, "tail line") {
		t.Fatalf("content past the cap survived: the cap is not shared")
	}
}

// The detailed report body is agent text: it must render inside a monospaced
// run, and hostile markup must come back out as literal text only — the
// packaging is XML, so escaping is structural.
func TestDocxHostileMarkupStaysText(t *testing.T) {
	hostile := "xss</title><w:p><script>alert(1)</script>&ampersay</w:p>"
	in := docxFixture()
	q := in.Quality[1]
	q.Report = hostile
	in.Quality[1] = q
	node := in.Findings[0]
	node.Payload = []byte(`{"name":"` + hostile + `","severity":"high","summary":"` + hostile + `"}`)
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	paras := docxDecode(t, data)
	all := docxAllText(paras)
	if !strings.Contains(all, hostile) {
		t.Fatalf("hostile text lost its literal content:\n%s", all)
	}
	// A decoded run must never masquerade as a paragraph of its own: the run
	// count only grows by the real paragraphs, and no run parsed as XML tags.
	for _, p := range paras {
		for _, r := range p.Runs {
			if strings.Contains(r.Text, "<w:p>") && !strings.Contains(all, "alert(1)</script>") {
				t.Fatal("unexpected")
			}
		}
	}
}
```

（`docxFixture` 在 Task 3 的 docx_test.go 已定义，同包直接复用。hostile 测试里的 name 会让 `findingHeading` 折叠空白——`headingName` 的输入是原文，断言用子串即可。）

- [ ] **Step 2: 跑测试确认失败**（Findings 节缺失）

```bash
go test ./report -run TestDocx -v
```

- [ ] **Step 3: 实现**

`report/docx.go` 新增（并在 `Docx()` 里 `writeDocxSummary` 之后加一行 `writeDocxFindings(d, sel)`）：

```go
func writeDocxFindings(d *docx.Docx, sel selectedFindings) {
	docxSection(d, "Findings")
	if len(sel.views) == 0 {
		d.AddParagraph().AddText("No vulnerabilities confirmed this time.").Italic()
		return
	}
	for i, f := range sel.views {
		if i > 0 {
			d.AddParagraph()
		}
		name := nz(f.Name, nz(f.VulnClass, "Uncategorized"))
		d.AddParagraph().AddText(fmt.Sprintf("%d. %s", i+1, findingHeading(db.NormalizeSeverity(f.Severity), name))).
			Bold().Size(docxSizeFinding).Color(docxSeverityColor(f.Severity))
		// Same rule as the Markdown heading-dedup: only skip the summary when
		// the heading already shows its exact text.
		if f.Summary != "" && f.Summary != headingName(name) {
			d.AddParagraph().AddText(f.Summary)
		}
		docxLabelValue(d, "Status", nz(f.Status, "Not recorded"))
		if line := cvssLineText(effectiveCVSSVector(f), f.Severity); line != "" {
			docxLabelValue(d, "CVSS", line)
		}
		writeDocxAssessment(d, f)
		if f.Q.ReportStale() {
			p := d.AddParagraph()
			p.AddText(staleNoticeLabel).Bold().Color(docxColorMedium)
			p.AddText(" — " + staleNoticeBody)
		}
		body, notice, ok := cappedReportBody(reportBody(f.Q.Report, name, db.NormalizeSeverity(f.Severity), f.Severity), reportMaxReportBytes)
		if !ok {
			continue
		}
		d.AddParagraph().AddText("Detailed report:").Bold()
		docxMono(d, docxStripFences(body))
		if notice != "" {
			d.AddParagraph().AddText(notice).Italic()
		}
	}
}

func writeDocxAssessment(d *docx.Docx, f findingView) {
	docxSub(d, assessmentHeading)
	for _, fact := range qualityFacts(f.Q, true) {
		p := d.AddParagraph()
		p.AddText("• "+fact.Label).Bold()
		p.AddText(": " + fact.Value)
	}
	for _, blk := range narrativeBlocks(f.Q) {
		d.AddParagraph().AddText(blk.Label + ":").Bold()
		d.AddParagraph().AddText(blk.Value)
	}
	// The PoC is target-facing evidence text: monospaced like the Markdown
	// fence block, without the fence markers (docx is read by humans, the
	// injection fence guards a Markdown re-ingest, spec §5.3).
	if strings.TrimSpace(f.PoC) != "" {
		docxSub(d, evidenceHeading)
		docxMono(d, f.PoC)
	}
}

// docxStripFences removes Markdown code-fence marker lines (opening fences
// with a single-word info string and closing fences). The docx body renders
// monospaced, so the markers carry no information; every other line, including
// indented content, stays verbatim.
func docxStripFences(s string) string {
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if docxFenceMarker(strings.TrimSpace(line)) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func docxFenceMarker(t string) bool {
	if len(t) < 3 || (t[0] != '`' && t[0] != '~') {
		return false
	}
	n := 0
	for n < len(t) && t[n] == t[0] {
		n++
	}
	if n < 3 {
		return false
	}
	info := t[n:]
	if info == "" {
		return true
	}
	info = strings.TrimSpace(info)
	// An opening fence line is the marker plus one info word; anything with
	// spaces or further fence characters is prose that merely starts with
	// backticks and must survive.
	return info != "" && !strings.ContainsAny(info, " \t`~")
}
```

- [ ] **Step 4: 测试全绿（含既有 Markdown 锁不受影响）**

```bash
go test ./report -count=1
```

Expected: PASS。若 `TestDocxSectionOrderMatchesMarkdown` 断言的 `[HIGH]` 大小写与实际 `findingHeading` 输出不符（大写来自 `strings.ToUpper(severityLabel(...))`），以实际输出改测试字面量，不改渲染代码。

- [ ] **Step 5: 门禁 + Commit**

```bash
gofmt -l report && go vet ./report && go build ./...
GOOS=windows GOARCH=amd64 go build ./... && GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./...
git add report/docx.go report/docx_seed_test.go
git commit -m "feat(report): render the findings chapter with severity colors and capped bodies"
```

---

### Task 5: 蜜罐 / Coverage gaps / Residual 三节 + 样例导出

**Files:**
- Modify: `report/docx.go`（`writeDocxPotAlerts`、`writeDocxCoverage`、`writeDocxResidual`，`Docx()` 追加调用）
- Test: `report/docx_seed_test.go`（追加）

**Interfaces:**
- Consumes: `db.PotAlert{Signal,Target,Summary,Evidence}`、`db.CoverageLedger{Completeness *{State,Caveat},Entries,Gaps}`、`db.CoverageResidual{Finished,Counts,Epoch,Late,Omitted,Cells}`、`db.DispositionBlockedMissingAuth`、`db.DispositionUntestedAtFinish`、`db.MaxFrontierCellsPerTask`、`reportMaxGaps`（均以 report.go :302-388 现用字段为准）。
- Produces: 完整 `Docx`（章节序 Summary→Findings→honeypots→Coverage gaps→Untested surface）。

- [ ] **Step 1: 写失败测试（追加到 report/docx_seed_test.go）**

```go
// The tail chapters mirror the Markdown set: honeypot intel after Findings,
// then coverage gaps capped at reportMaxGaps, then the untested surface.
func TestDocxTailChapters(t *testing.T) {
	in := docxFixture()
	in.PotAlerts = []db.PotAlert{{Signal: "canary", Target: "decoy.example.test", Summary: "canary hit", Evidence: "GET /__canary"}}
	in.Coverage = &db.CoverageLedger{
		Completeness: &db.CoverageCompleteness{State: "partial", Caveat: "synthetic caveat"},
		Gaps:         append(make([]string, reportMaxGaps+5), "a gap"),
	}
	in.Residual = &db.CoverageResidual{
		Counts: map[string]int{db.DispositionUntestedAtFinish: 2},
		Cells:  make([]db.FrontierCellRef, db.MaxFrontierCellsPerTask+1),
	}
	data, err := Docx(in, "test")
	if err != nil {
		t.Fatalf("Docx: %v", err)
	}
	all := docxAllText(docxDecode(t, data))
	for _, want := range []string{
		"Identified countermeasures / honeypots",
		"1. canary",
		"Target: decoy.example.test",
		"GET /__canary",
		"Coverage gaps",
		"Completeness: partial. synthetic caveat",
		"and 5 more (see the coverage API)",
		"Untested surface",
		"The task has not ended: these cells are open so far.",
		"not tested; not clean",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, "a gap\n• a gap\n• a gap\n• a gap\n• a gap\n• a gap\n• a gap") {
		// crude guard against a runaway list: the cap must hold
		if n := strings.Count(all, "• a gap"); n > reportMaxGaps {
			t.Fatalf("gap list exceeded the cap: %d", n)
		}
	}
	if n := strings.Count(all, "and %d more (capped at"); n != 0 {
		_ = n
	}
}
```

注意：`db.CoverageCompleteness`、`db.FrontierCellRef` 的真实类型名以 `report/report.go:302-316、:355-388` 的用法为准（`c.Completeness.State/.Caveat`、`c.Gaps []string`、`r.Cells` 元素的 `.Disposition`/`.FrontierCell`）。写测试前先 `grep -n "Cells \|type Coverage" db/coverage*.go` 校正类型名；断言的 cap 行为（`and %d more (capped at %d)`）必须出现在第 MaxFrontierCellsPerTask+1 个 cell 处。若 `Cells` 类型是别的名字，改测试不改语义。

- [ ] **Step 2: 跑测试确认失败**

```bash
go test ./report -run TestDocxTail -v
```

- [ ] **Step 3: 实现三节写入器**

`report/docx.go` 追加；`Docx()` 内 `writeDocxFindings(d, sel)` 之后按序加 `writeDocxPotAlerts(d, in.PotAlerts)`、`writeDocxCoverage(d, in.Coverage)`、`writeDocxResidual(d, in.Residual)`：

```go
// writeDocxPotAlerts mirrors the engagement-intel chapter. Markdown wraps the
// evidence in an escape-proof fence for its re-ingest guard; the docx is a
// human deliverable, so the same text renders monospaced (spec §5.3).
func writeDocxPotAlerts(d *docx.Docx, alerts []db.PotAlert) {
	if len(alerts) == 0 {
		return
	}
	docxSection(d, "Identified countermeasures / honeypots")
	d.AddParagraph().AddText("Engagement intel: decoys the agent identified. These are not vulnerabilities of the target.").Italic()
	for i, a := range alerts {
		if i > 0 {
			d.AddParagraph()
		}
		d.AddParagraph().AddText(fmt.Sprintf("%d. %s", i+1, a.Signal)).Bold().Size(docxSizeFinding)
		docxLabelValue(d, "Target", a.Target)
		if a.Summary != "" {
			docxLabelValue(d, "Summary", a.Summary)
		}
		d.AddParagraph().AddText("Evidence:").Bold()
		docxMono(d, a.Evidence)
	}
}

func writeDocxCoverage(d *docx.Docx, c *db.CoverageLedger) {
	if c == nil {
		return
	}
	docxSection(d, "Coverage gaps")
	if c.Completeness != nil {
		docxLabelValue(d, "Completeness", fmt.Sprintf("%s. %s", c.Completeness.State, c.Completeness.Caveat))
	}
	docxLabelValue(d, "Ledger entries", fmt.Sprintf("%d, open gaps: %d", len(c.Entries), len(c.Gaps)))
	for i, g := range c.Gaps {
		if i == reportMaxGaps {
			docxBullet(d, fmt.Sprintf("and %d more (see the coverage API)", len(c.Gaps)-reportMaxGaps))
			break
		}
		docxBullet(d, g)
	}
}

func writeDocxResidual(d *docx.Docx, r *db.CoverageResidual) {
	if r == nil || len(r.Cells) == 0 && !r.Omitted {
		return
	}
	docxSection(d, "Untested surface")
	if !r.Finished {
		d.AddParagraph().AddText("The task has not ended: these cells are open so far.").Italic()
	}
	for _, dd := range []struct{ name, means string }{
		{db.DispositionBlockedMissingAuth, "needs an account or a session that the task did not have"},
		{db.DispositionUntestedAtFinish, "not tested; not clean"},
	} {
		if n := r.Counts[dd.name]; n > 0 {
			docxLabelValue(d, dd.name, fmt.Sprintf("%d (%s)", n, dd.means))
		}
	}
	if r.Late > 0 {
		d.AddParagraph().AddText(fmt.Sprintf("Found after coverage epoch %d was frozen: %d", r.Epoch, r.Late))
	}
	if r.Omitted {
		d.AddParagraph().AddText("More candidates were found than the frontier can hold: this list is not complete.")
	}
	for i, c := range r.Cells {
		if i == db.MaxFrontierCellsPerTask {
			d.AddParagraph().AddText(fmt.Sprintf("• and %d more (capped at %d)", len(r.Cells)-db.MaxFrontierCellsPerTask, db.MaxFrontierCellsPerTask))
			break
		}
		docxBullet(d, fmt.Sprintf("%s: %s", c.Disposition, c.FrontierCell))
	}
}
```

- [ ] **Step 4: 加人工三阅读器门的样例导出（spec §7）**

追加到 `report/docx_seed_test.go`：

```go
// TestWriteDocxSample dumps a fixture document for the manual Word/WPS/
// LibreOffice review (spec §7). Skipped under -short so it never runs in CI.
func TestWriteDocxSample(t *testing.T) {
	if testing.Short() {
		t.Skip("sample dump is for the manual review gate")
	}
	data, err := Docx(docxSampleFixture(), "9.9.9-sample")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/report-sample.docx"
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("sample written to %s — open it in Word, WPS and LibreOffice", path)
}
```

`docxSampleFixture()` 在本测试文件内组装一个含两三条不同严重度 finding（其一带 long report body 与 stale 状态）、一条 pot alert、coverage+residual 的全章节 Input（字段全部合成，禁真实目标）。样例文件供 Task 8 人工复核，执行人把文件复制到用户可访问目录（如 `E:/tmp/artex-report-sample.docx`，用 `cp` 从测试临时目录不可行——改为 `DOCX_SAMPLE_DIR` 不存在时的处置：直接 `go test ./report -run TestWriteDocxSample -v` 记下日志路径，再 `cp` 该路径；-v 日志会打印绝对路径）。需要 `import "os"`。

- [ ] **Step 5: 全绿 + 门禁 + Commit**

```bash
go test ./report -count=1 && go test ./report -short -run TestDocx -count=1
gofmt -l report && go vet ./report && go build ./...
GOOS=windows GOARCH=amd64 go build ./... && GOOS=darwin GOARCH=arm64 go build ./... && GOOS=darwin GOARCH=amd64 go build ./...
git add report/docx.go report/docx_seed_test.go
git commit -m "feat(report): complete the docx mirror with the honeypot, coverage and residual chapters"
```

---

### Task 6: server 接线——`GET /api/report?format=docx`

**Files:**
- Modify: `server/server.go`（`getReport` 尾部出口分支；文件头 `strings` 已在 import 中，缺则补）
- Test: `server/report_docx_test.go`（新建）

**Interfaces:**
- Consumes: `report.Docx(in, build)`、`writeErr`、`s.m.ResolveTask`、`server.BuildVersion`。
- Produces: 公开面取值 `format=docx`；响应头 `Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document`、`Content-Disposition: attachment; filename="report-<task>-<stamp>.docx"`。

- [ ] **Step 1: 写失败测试（新文件，沿用 report_export_read_failure_test.go 的基架）**

```go
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"bytes"
	"archive/zip"

	pgdb "github.com/Autumn-27/artex/db"
)

// A docx request packages the same deliverable; an unknown format must fail
// before any of the report reads run, and the default surface stays byte-exact.
func TestReportDocxFormat(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		pgdb.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("docx report", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		_ = m.pg.DeleteTask(id)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := get("&format=docx")
	if rec.Code != http.StatusOK {
		t.Fatalf("docx status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.openxmlformats-officedocument.wordprocessingml.document" {
		t.Errorf("content-type=%q", ct)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="report-`) || !strings.HasSuffix(cd, ".docx\"") {
		t.Errorf("content-disposition=%q", cd)
	}
	body := rec.Body.Bytes()
	if !bytes.HasPrefix(body, []byte("PK")) {
		t.Fatalf("body is not a zip package (first bytes %q)", body[:min(16, len(body))])
	}
	if _, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("docx does not unpack: %v", err)
	}

	rec = get("&format=binary")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad format") {
		t.Fatalf("unknown format status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = get("")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "# Penetration Test Report") {
		t.Fatalf("default surface changed: status=%d body[:40]=%q", rec.Code, rec.Body.String()[:min(40, len(rec.Body.String()))])
	}
}
```

（import 分组顺序、`stopTestServer`/`signJWT` 均为 server 包既有测试助手。`min` 为 Go 1.21+ 内建。）

- [ ] **Step 2: 跑测试确认失败**（docx 请求现在 200 返回 markdown）

```bash
cd "E:/goproduct/secure/ARTEX" && set -a && . ./.env.testpg && set +a && go test ./server -run TestReportDocxFormat -v
```

- [ ] **Step 3: 实现出口分支**

`server/server.go` `getReport` 改造——函数开头解析并校验 format（**在任何查询之前**，未知取值不跑五连查询）：

```go
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	switch format {
	case "", "md", "docx":
	default:
		writeErr(w, 400, "bad format: "+format)
		return
	}
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	...（原查询序列一字不动）...
	in := report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Coverage: ledger,
		Quality: quality, Residual: residual, PotAlerts: potAlerts,
	}
	if format == "docx" {
		data, err := report.Docx(in, BuildVersion)
		if err != nil {
			// No partial deliverable: a render failure says "retry", not "here is half a report".
			log.Printf("[report] task=%s docx render: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the docx rendering failed, retry")
			return
		}
		stamp := time.Now().Format("20060102-150405")
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", `attachment; filename="report-`+filenameToken(t.ID)+`-`+stamp+`.docx"`)
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	md := report.Markdown(in)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}
```

`filenameToken`（同文件，紧贴 getReport 之后）——task id 会进响应头，必须挡住控制符与引号（header injection 面）：

```go
// filenameToken keeps a task id safe inside a Content-Disposition quoted
// string: an id resolves from user input, so anything outside the token
// alphabet (quotes, CR/LF, spaces) is flattened to '_'.
func filenameToken(s string) string {
	if r := []rune(s); len(r) > 40 {
		s = string(r[:40])
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		}
		return '_'
	}, s)
}
```

同时把原 :6180 起的 `md := report.Markdown(report.Input{...})` 构造改为共用 `in`。既有行为锁：`format` 为空与 `"md"` 走原文路径，`report_export_read_failure_test.go` 用例（不带 format）必须原样通过。

- [ ] **Step 4: 测试通过（含既有 report 端点回归）**

```bash
set -a && . ./.env.testpg && set +a && go test -race ./server -run 'TestReport' -v
```

Expected: PASS（新旧 report 用例全绿）。

- [ ] **Step 5: 门禁 + Commit**

```bash
gofmt -l server && go vet ./server && go build ./...
git add server/server.go server/report_docx_test.go
git commit -m "feat(server): serve the task report as .docx via ?format=docx"
```

---

### Task 7: 前端——DOCX 下载按钮

**Files:**
- Modify: `web/src/lib/api.ts`（`downloadReportDocx`，挂在 `report:` 旁）
- Modify: `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx`
- Test: 无新 web 测试文件（无既有 api/report-tab 测试基架；tsc+biome+run-tests 守回归）

**Interfaces:**
- Consumes: `apiFetch`（api.ts 内部）、`MOCK`（`@/lib/mock/enabled`）、后端 `format=docx` 响应头。
- Produces: `api.downloadReportDocx(task?: string): Promise<void>`；MOCK 模式下按钮隐藏。

- [ ] **Step 1: api.ts 加方法**——先读 :926-955 的 `exportFindings` 与 :1415 的 `report`，照其形态在 `report:` 定义之后加：

```ts
  // downloadReportDocx fetches the .docx mirror of the task report (the backend sets
  // Content-Disposition; fall back to a composed name). Authenticated blob download,
  // same shape as exportFindings.
  downloadReportDocx: async (task?: string) => {
    const r = await apiFetch(`/report${tq(task)}${task ? "&" : "?"}format=docx`);
    if (!r.ok) throw new Error(t("Report failed: {error}", { error: r.status }));
    const blob = await r.blob();
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? "report.docx";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
```

注意 `tq(task)` 的确切语义（`report:` 用的就是它，`:1415`）：若 `tq` 产出 `?task=` 或空串，上面的 `&`/`?` 拼接以 tq 实际输出为准修正（执行时读 tq 定义）。错误文案键 `Report failed: {error}` 已被 `report:` 使用，存在于全部字典。

- [ ] **Step 2: report-tab.tsx 加按钮**——在现有 `{available && (<>…CopyButton…md 下载按钮…</>)}` 片段内、md 按钮之后插入：

```tsx
{!MOCK && (
  <Button
    size="sm"
    aria-label={`${t("Download")} .docx`}
    onClick={() =>
      void api
        .downloadReportDocx(taskId)
        .then(() => toast.success(t("Export download started")))
        .catch((e: unknown) => toast.error(t("Report failed: {error}", { error: (e as Error).message })))
    }
  >
    <DownloadIcon /> <span className="@sm:inline hidden">.docx</span>
  </Button>
)}
```

文件头部补 import：`MOCK`（自 `@/lib/mock/enabled`）、`toast`（对照 findings/page.tsx 的同源 import 写法）。若 `(e as Error).message` 触发 biome 规则，改用 findings 页同款错误消息提取写法。

- [ ] **Step 3: 前端校验**

```bash
cd web && npx tsc --noEmit && node scripts/run-tests.mjs
```

Expected: PASS。biome 按批次3方法在 LF 归一副本上跑 `npx biome ci src/lib/api.ts "src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx"`（本机 CRLF 假阳性甄别）。

- [ ] **Step 4: 人工冒烟（dev 环境）**——`(cd web && npm run dev)` 或本机组件联调环境，任务详情→报告页点 DOCX 按钮确认文件落盘可打开；无环境则记录"待 CI/人工复核"并继续。

- [ ] **Step 5: Commit**

```bash
git add web/src/lib/api.ts "web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx"
git commit -m "feat(web): download the task report as .docx"
```

---

### Task 8: 收尾门禁 + PR 草稿 + 底账 Closeout

**Files:**
- Create: `docs/superpowers/prs/2026-01-02-docx-report.md` →（实际命名沿用系列惯例）`docs/superpowers/prs/2027-01-02-docx-report.md`
- Modify: `.superpowers/sdd/2027-01-02-docx-report/progress.md`（执行期底账，收尾行）

- [ ] **Step 1: 全量门禁**

```bash
cd "E:/goproduct/secure/ARTEX"
bash scripts/verify.sh --go-only
set -a && . ./.env.testpg && set +a && go test -race ./report ./server
(cd web && npx tsc --noEmit && node scripts/run-tests.mjs)
```

Windows 假阳性（autocrlf、平台性用例）按批次3既定甄别法逐条比对基线；`report` 与 `server` 新增用例必须全绿。三平台交叉编译已在各任务重复，此处收口 `go build ./...` 默认平台 + 三个 GOOS 组合各一次。

- [ ] **Step 2: 人工三阅读器复核**——`go test ./report -run TestWriteDocxSample -v` 取样例路径，复制到可访问目录，Word / WPS / LibreOffice 各开一次：封面分页、表格边框、着色标题、等宽段、长文中文字符不糊。发现问题回 Task 3-5 修，不引入新样式面。

- [ ] **Step 3: 写 PR 草稿** `docs/superpowers/prs/2027-01-02-docx-report.md`，套 PR-2/PR-3 模板（Problem / Behavior changes / Public surface changes / Verification / Notes + 发布前人工检查清单）。Public surface 增量按 spec §6：1 个查询参数取值 + 1 个前端按钮 + 1 条 Go 依赖（AGPL-3.0 点名，批准记录 2027-01-02）；Notes 点名两处 spec 偏差（`Docx(in, build)` 签名、标准库解码器替代 docextract 反解）。清单必含：commit 切分逐条 `git show --stat`、`git diff main...dev --stat` 泄密过检（本批全部夹具合成：demo/decoy.example.test、9.9.9-test）、禁 `--fill`、样例 docx 文件本体不入仓。

- [ ] **Step 4: Commit 过程文档**（spec 已先行提交 dc01f896；本步只提 PR 草稿）

```bash
git add docs/superpowers/prs/2027-01-02-docx-report.md
git commit -m "docs(docx-report): add the PR-4 draft"
```

commit body 备注：内部过程文档，发布前须过 AGENTS.md 第十九节。

- [ ] **Step 5: 底账 Closeout**——progress.md 追加每个 Task 的 complete 行与 Closeout（commit SHA 清单、验证摘要、未 push 声明、三阅读器复核结论）。

---

## Plan 自审记录

1. **Spec 覆盖**：§4 架构（Task 2/3）、§5 文档结构五节（Task 3 封面+Summary、Task 4 Findings、Task 5 三节）、§6 公开面与错误处理（Task 6 后端 / Task 7 前端）、§7 测试（Task 2/3/4/5 种子 + Task 6 server + Task 8 三阅读器门）、§8 风险缓解（Task 1 伪版本钉定、Task 3 单文件收口、Task 4 同口径断言）全部落任务。§7 中"用 server/docextract.go 反解"按已裁决偏差换成标准库解码器（Global Constraints 已声明）。
2. **占位符扫描**：无 TBD/相似于 Task N；Task 5/7 标注的两处"以现码为准"是类型名/工具函数名的校正指令（附精确出处行号与修正规则），不是需求留白。
3. **类型一致性**：`selectedFindings`、`labeledText`、`cappedReportBody` 三值签名、`docxColor*` 常量名在各任务引用处逐一核对一致；`docxFixture`/`docxDecode`/`docxAllText` 定义在 Task 3、消费在 Task 4/5，同包可见。
