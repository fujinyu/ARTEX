# 声明式 PoC 模板层设计（移植 Lscan pkg/expr + pkg/poc，worker 侧执行）

状态：待评审
日期：2027-01-01
范围：搬运清单第 3 项
决策人输入：执行面 = worker 侧 `cmd/artex-poc`；语料 = 全量入仓；命中 = 走 ingest 落图谱线索；危险类 = 分层默认关。
已确认（2027-01-01 评审）：**§8 语料全量入仓**（不做构建期拉取）；**§7.1 `write` 取 W-narrow**，因此**不设 `-allow-post` 中间档**；**§7.4 `artex-poc` 进 always-allow 拒绝表**；**§9.2 `POCS_DIR` 保留且 `/opt/pocs` 写死为 CLI 默认值**（dev 需要覆盖入口）；**§5.2 `cmd/artex-fingerprint` 本轮不动**；**§9.1 就地重写 `nuclei-scan` 技能**。

---

## 1. 目标与非目标

### 目标

让 agent 能用**确定性模板**而不是凭记忆拼 curl，在任务授权面内验证一个具体漏洞假设，并把命中作为**未复核线索**写进探索图。三条可验证的验收标准：

1. 一条 xray v2 兼容模板（`set_var` / `rules` / 布尔表达式）能在 worker 内被执行并产出可判定的命中结果。
2. 命中经现有 `ingest_scan_output` 落成 fact + asset，**不产生 finding**。
3. 爆破类与写副作用类模板在没有显式开关时**一个字节都不发出**，且该行为被固定用例锁定。

### 非目标（明确不做）

- 不搬 Lscan `internal/pocengine`（4745 行，绑死 `internal/netx`）。它的 `respcache`、`shortcircuit`、287 行 `notfound` 基线这轮都不要。
- 不做 OOB/反连模板执行（89 条，见 §7.4）。
- 不做按 `technologies` 自动选模板子集（下一轮，指纹层已具备）。
- 不新增 HTTP 端点、不新增数据库迁移、不改前端。
- 不做 nuclei 官方模板全语法兼容，只做 `pkg/poc/nuclei.go` 已覆盖的那部分转换。

---

## 2. 依赖事实（实测，非推断）

| 项 | 实测值 |
|---|---|
| `Lscan/pkg/expr` | 3313 行（lexer 482 / parser 476 / eval 787 / funcs 855 / crypto 264）+ 测试 449 行；无第三方依赖，但 `funcs.go:20` import `Lscan/pkg/mmh3`（`faviconHash` 函数）——落地时改指 `fingerprint/mmh3`，见第 3 节 |
| `Lscan/pkg/poc` | 2890 行（loader 837 / poc 629 / nuclei 573）+ 测试 1151 行；唯一外部依赖 `gopkg.in/yaml.v3` |
| `pkg/poc` 是否 import `pkg/expr` | **否**（grep 无命中）。两者是可独立落地的兄弟包 |
| ARTEX `gopkg.in/yaml.v3` | [go.mod:95](../../go.mod) 已直接依赖 `v3.0.1`，不触发新增依赖审批 |
| Lscan 语料 | `pocs/` **1698** 个模板（1697 `.yaml` + 1 `.yml`）/ 8.4 MB，来源 `afrog-pocs` + 本地手写；**89** 条依赖反连；loader 实际跳过 **0** 条（本语料不含 gopoc / javascript 模板） |
| 语料结构实测 | 下列数字由 `poc/classify.go` 解析出的模型算出并落进 `pocs/CLASSES.json`，**不是 grep 估计**：含非 GET 方法的模板 730 个；含上传形态标记 209 个；声明 multipart 且带 `filename=` 文件段 121 个；`brute` 块 75 个；依赖反连 89 个。分类结果 `probe=1376 / write=164 / brute=75 / oob=83`（早先 grep 口径的 1697 / 231 / 719 / 89 已由模型口径数字替换） |
| afrog 许可证 | pkg.go.dev 与 LICENSE 均为 MIT（Copyright 2022 zan8in） |
| Lscan 许可证 | 仓库根 LICENSE 为 MIT |
| ARTEX 现有核 | `wire/rawhttp.go` 提供 `DoRawHTTP(ctx, RawHTTPRequest, DialContext)`；`RawWire` 逐字节上线、`SendCheck` 上线前二次授权、头/体上限 64KB/16MB |
| ARTEX 现有摄取 | `agent/scan_ingest.go` 的 `nucleiResult` + `addNuclei`：一行 nuclei JSONL → 1 fact + 1 asset，注释明写 "No finding: a scanner match is unverified until the planner checks it" |
| 仓库体积 | `.git` 49 MB / size-pack 43.47 MiB；+8 MB 语料约为 18% 增长 |

结论：`ingest_scan_output` 的 `format` 枚举里已经有 `nuclei-jsonl`（[agent/scan_ingest_tool.go:153](../../agent/scan_ingest_tool.go)）。**本轮不需要新 format**，也就不触发第 17 节那套公开面同步义务。

---

## 3. 包结构与依赖方向

```
poc/
  expr/          ← 移植 Lscan/pkg/expr（原样，仅本地化）
    lexer.go parser.go eval.go funcs.go crypto.go
  model.go       ← 移植 pkg/poc/poc.go 的类型
  loader.go      ← 移植 pkg/poc/loader.go（LoadPath/Parse/ParseFile/SplitRequire）
  nuclei.go      ← 移植 pkg/poc/nuclei.go（nuclei yaml → Poc）
  classify.go    ← 新增：确定性危险类判定
  render.go      ← 新增：Poc + 目标 base URL → 可发送请求序列
  send.go        ← 新增：DialContext 注入的 HTTP/raw/tcp 执行
  match.go       ← 新增：rules/表达式求值、extractor 落值
  result.go      ← 新增：nuclei 兼容 JSONL + 证据文件
  run.go         ← 新增：单模板生命周期与预算
cmd/artex-poc/main.go   ← CLI 叶子命令
internal/socksconn/     ← 新叶子包：SOCKS5 CONNECT dialer（仅 stdlib）
pocs/            ← 语料（1698 条）+ PROVENANCE.md + SHA256SUMS + CLASSES.json
```

依赖方向严格单向，且**可被 `go list -deps` 机器验证**：

```
cmd/artex-poc → { poc, internal/socksconn }
poc           → { poc/expr, wire, gopkg.in/yaml.v3 }
poc/expr      → { fingerprint/mmh3 } + stdlib
internal/socksconn → (stdlib)
```

`poc/expr` 不是纯 stdlib：上游 `pkg/expr/funcs.go:728` 的 `murmurhash()` 表达式函数调 `mmh3.FaviconHash`。这里不重复实现，直接指向上两轮已入库的 [fingerprint/mmh3](../../../fingerprint/mmh3/mmh3.go)（第 8 节"禁止重复造轮子"）。`mmh3` 是纯哈希叶子包，不反带 `fingerprint` 的其余部分；`Dockerfile.worker` 已有 `COPY fingerprint/ ./fingerprint/`，所以这条边不新增镜像拷贝项。实测语料中 `murmurhash` 命中 0 条，但它是 DSL 公开面的一部分，删掉会让"模板语法兼容"这个口径出现洞。

硬约束：

- `poc/` 与 `poc/expr/` 不得 import `db`、`server`、`agent`、`sandbox`、`egress`、`oob`。理由：worker 二进制要小，且模型层要能在无数据库、无网络下测试。
- `poc/` 不 `go:embed` 语料。语料是运行期数据，从 `-poc <path|dir>` 或 `$POCS_DIR` 读。符号链接逃逸在 `LoadPath` 遍历阶段挡掉：`filepath.WalkDir` 报出的 `d.Type()&fs.ModeSymlink` 条目计入 `Skipped`（理由 `symbolic link refused`）而不是打开，目录链接 WalkDir 本就不跟随。**实现修订**：原计划走 `os.Root`（同 `internal/vedascatalog`），实测它要把 loader 的文件读取整体换成句柄式 API，而这里的暴露面只是「读到一个调用者没点名的 YAML」，遍历期拒绝链接闭合同一风险，按第 2 节简洁优先取小方案。
- `poc` 单向 import `poc/expr`（求值必须经 DSL），`poc/expr` 不反向认识 `poc`，因此 `poc/expr` 仍能单独演进或被 `fingerprint/webtech` 将来复用。上游两侧互不依赖；本仓库的 `expr` 是纯求值层，被模型层消费是它的用途而非耦合。
- `internal/socksconn` 是本轮新建的叶子包，只被 `cmd/*` import。`cmd/artex-fingerprint` **保持它自己的实现不动**（评审决定），所以短期内仓库里有两份 SOCKS5 CONNECT 语义——这是一笔明确记下的债，去重留给后续独立小 PR，不进本轮改动面。

---

## 4. 移植内容与本地化改造

移植不是 `cp`。四项必须改：

1. **中文运行时字符串 → 英文。** `pkg/expr/lexer.go` 的错误文案（`位置 %d: %s`、`非法 \u 转义`）会经工具输出进入模型上下文和日志，按第 4 节"日志一律英文"必须改写。判定类逻辑与注释保留信息量，注释改英文。
2. **标识符与文件归属。** 上游 `pkg/poc/poc.go` 一个文件里混了类型、severity 解析、require 解析。按本仓库"一个能力一个文件 + 同名 `_test.go`"惯例拆成 `model.go` / `loader.go` / `requires.go`。
3. **哨兵错误风格。** 上游用中文错误串 + 局部 sentinel；改成 ARTEX 范式（`Err` + 大驼峰、`fmt.Errorf("...: %w")`、判定侧 `errors.Is`）。
4. **测试夹具全部合成。** 上游测试里有真实产品名与真实 URL 形态的样例（`weblogic`、`/fileserver/afrog-poc.txt` 之类）。测试与夹具一律换成 `203.0.113.x` / `app.example.com` / `198.51.100.x`（RFC 5737），符合第 19 节公开仓库要求。**语料本身例外**——见 §8.4。

不移植的东西：`pkg/poc` 里任何只服务于 Lscan 控制台/台账的分支，`cmd/pocimport`（导入是一次性动作，结果由 §8 的清单文件承担可复核职责）。

---

## 5. 执行器设计

### 5.1 传输矩阵

模板 `Request.Type` 有 `""/http/https/tcp/udp/raw` 五种。worker 的出站面只有"经任务 SOCKS5 代理的 TCP CONNECT"，所以：

| Type | 本轮支持 | 路径 |
|---|---|---|
| `""` / `http` / `https` | 是 | 渲染成 `wire.RawHTTPRequest{URL, Method, Headers, Body}` → `wire.DoRawHTTP` |
| `raw` | 是 | 模板原始报文 → `RawHTTPRequest{RawWire, URL}`；模糊 framing 走 `AllowAmbiguousFraming`，URL 只用于选定与授权 host |
| `tcp` | 是（子集） | 直接用注入 dialer 拨号，按 `Steps` 做 write/read；`Data`/`DataType: hex` 支持 |
| `ssl` | 是（子集） | 同一 dialer 拨号后套 TLS 客户端握手，再按 `Steps`/`Data` 收发。实测语料 9 条用它（隐式 TLS 服务探测）。**实现修订**：本表原本漏了该行，被排除的只有 `udp` |
| `udp` | **否** | 记 `skipped: "no-udp-egress"`，不发送。任务代理无 UDP 隧道 |

### 5.2 出站约束（这是本设计的核心安全点）

worker 容器没有默认路由，唯一出站是 `ALL_PROXY=socks5h://…:1080`。因此：

- 出站方式沿用 `cmd/artex-fingerprint` 已经验证过的 SOCKS5 CONNECT 语义（greeting → CONNECT → 按回复码判定），但**不去改那个已上线工具**：实现落在新叶子包 `internal/socksconn`，只有 `cmd/artex-poc` 引用它。评审已确认本轮不做共用改造，重复项记在 §3 的债清单里。
- 分层不破：`internal/socksconn` 只被 `cmd/*` 引用，`poc/` 包**不 import 它**，只接一个 `wire.DialContext` 形参。这保证 §3 的依赖图成立，也让 `poc` 的执行器测试可以用任意 `net.Dialer` 直接跑，不强制起代理。
- dialer 返回的 `net.Conn` 是唯一出口，`poc` 包不自己 `net.Dial`。`poc.Send` 的签名强制注入：

  ```go
  type SendFunc func(ctx context.Context, req SendRequest, dial wire.DialContext) (*SendResult, error)
  ```

- SOCKS5 回复码携带授权决定：`0x02` 连接被拒是**作用域判定**，不得记成目标不可达。沿用 artex-fingerprint 的三态口径 `open / closed / inconclusive`，PoC 侧对应 `hit / no-hit / inconclusive`，`inconclusive` 永远不等于 `no-hit`。这是误报方向上唯一的硬线。

### 5.3 渲染与多步

`render.go` 负责：`base URL` 拼接（保留模板里绝对 URL 的优先权）、`set_var` 顺序求值、步骤间变量传递（上一步 extractor 的产出喂给下一步）、`{{var}}` 替换。求值全部经 `poc/expr`，不允许模板直接拼字符串进 shell。

`run.go` 给每条模板一条独立预算链，任何一环失败都只影响该模板：

```
load → classify gate → render step i → send → match → extractor → next step / rule eval → verdict
```

### 5.4 资源预算

与 `cmd/artex-fingerprint` 同一风格，写死在常量里、help 里说明、测试断言（第 17 节：不因实现方便新增开关）：

| 常量 | 值 | 理由 |
|---|---|---|
| `maxTargets` | 64 | 单次调用 |
| `maxTemplates` | 400 | 全量语料 1698，需显式分批 |
| `inFlight` | 8 | 与 fingerprint 一致 |
| `perRequestTimeout` | 8 s | |
| `perTemplateTimeout` | 20 s | 多步模板 |
| `runBudget` | 10 min | 到点保留已完成结果并置 `truncated: true` |
| `maxResponseBytes` | 1 MiB | 匹配与证据面的上限：`wire` 抓取之后截断并置 `truncated`；传输面自己的硬上限是 `rawhttp` 的 16 MB，所以这一行低于它 |
| `maxExtractedValues` | 32，每值 256 B | 进 fact 的内容必须有界 |
| `noRetryOnSideEffect` | 常量行为 | `write` 类请求禁止重试，哪怕超时 |

---

## 6. 输出契约

### 6.1 命中文件（给 ingest 吃）

`-o <file>` 输出 nuclei 兼容 JSONL，字段严格对齐 `agent/scan_ingest.go` 的 `nucleiResult`：

```json
{"template-id":"...","info":{"name":"...","severity":"high"},"host":"...","matched-at":"...","matcher-name":"...","extracted-results":["..."]}
```

允许追加字段（`artex-class`、`artex-transport`、`artex-run-id`、`matched-line`）——`encoding/json` 忽略未知键，现有解析器不受影响；这些额外字段只存在于文件里供 agent 自查，不进 fact。

跑完后 agent 的既定动作是既有那句：

```
ingest_scan_output(format="nuclei-jsonl", path="poc-hits.jsonl")
```

**不改 `addNuclei`**。命中落 fact 的描述仍写 "unverified scanner result"，与本仓库对扫描器结论的一致口径。

`host` 与 `matched-at` 的形状由 **transport 标记**决定，不由字符串里有没有 `://` 决定（`agent/scan_ingest.go` 把 `host` 里能解析成 URL 的值记为 service 资产）：HTTP 形态写目标 URL，`tcp`/`ssl`/`udp` 这类原始探测写 `host:port`。否则一条 redis 探测会在图谱里凭空多出一个"6379 端口上的 HTTP 服务"。落记录的 URL 一律先剥掉 userinfo，带凭证认证的模板不能把 `user:pass@` 回显进这个会被 ingest、会被引用的产物。

### 6.2 证据目录

`-evidence <dir>` 为每条命中留请求与响应的原始字节（脱敏后），供 agent 在把线索提升为 finding 时按 §15 绑定真实证据。目录布局是 **`<dir>/<slug(host:port)>/<n>-<rule>-<slug(template-id)>.req|.resp`**，一个目标一个子目录，否则同一模板命中二十个主机时后写的会盖掉前写的。文件名只由命中记录本身可推导，拿着 hit 文件就能定位到字节。目录 `0700`、文件 `0600`：这些内容里可能含认证信息。不做自动绑定——自动绑就把"扫描器命中"升级成了"平台已证明"，正是这条链要避免的。

### 6.3 未命中与跳过

stdout 上给人类可读汇总：命中 N、未命中 M、不确定 I、跳过 K。跳过必须显式可见，不得静默消失——否则 agent 会把"没跑"读成"没漏洞"。两类分开带原因码分桶：跳过侧 `brute-unimplemented`（原 `class-brute`，2027-01-01 随开关取消一并改名，见 §7.3）、`class-write`、`unclassified`、`oob-required`、`no-udp-egress`、`budget`；不确定侧带上 **egress 的原因码**（`proxy-denied`、`net-unreach`、`host-unreach`、`proxy-timeout`、`budget` 等，来自 `internal/socksconn` 对 SOCKS5 应答码与故障的分类），这样运维能区分"这个靶标被出口策略挡了"和"探测超时了"。`conn-refused`（应答 0x05）是唯一不进取向不确定桶的应答码：那是目标自己的拒绝，记为未命中。**实现补充**：`no-udp-egress` 落在跳过桶而不是不确定桶——UDP 在选路前就被类闸门拦下，从未对目标发出任何东西；发送层那个 `ErrUnsupportedTransport` 因此只对未覆盖的 transport 生效，不复用这个码，因为那会是报告一个错误本身没有携带的事实。

**404 证据分级（2027-01-01 追加，见 §14）**：命中数之外还要区分"签名字符不在"与"签名在但证明不了"。落在 404 上的 body 签名若其表达式本身不刻意谈状态码，则不计为命中——**verdict 仍是 `no-hit`，但命中抑制单独记账**：`Result.Suppressed` 带 `soft-404` 前缀的原因，CLI 汇总里自己成一桶（`N no-hit came from a match graded away as soft-404`），`-vv` 打 `GRADED` 明细。被分级的命中不进 JSONL、不进证据目录，`Hit` 记录也不新增字段——抑制只存在于运行汇总里，因为对外契约是"这行断言匹配过"，而它没有断言的权利。

**回显例外**：分级的前提是"这张 404 页可能本来就有那个串"。对**本次运行自己造出来的值**这个前提不成立——错误页不可能预先含有一个刚生成的随机数的 md5。所以 `poc/notfound.go` 在把一条规则判死之前，再看一次这轮的真实报文：请求线上出现过的、且不是目标自身地址的变量值，若其原文（≥16 字符，或执行器自采的 `randstr` 这类 ≥8 字符）或其 md5/sha1 十六进制前缀出现在响应原文里，这条匹配只能是本次请求造成的，判 `hitTrusted` 放行。这条追踪只读已有字节，不发请求、不碰 egress；方向单向——只把"已判死"抬回"可上报"，永不制造匹配，判不准时一律退回抑制。已知缺口：标记直接烧进编码 payload、没有 `set:` 变量可追的模板（`CVE-2017-5638`、`CVE-2017-1000486`）仍被抑制。

---

## 7. 危险类判定与闸门

### 7.1 分类是结构事实，不是猜测

`poc/classify.go` 只看模板的**结构事实**，不看 tags / severity / 名称语义。`brute` 与 `oob` 的判定没有歧义：

| class | 判定 | 实测命中文件数 |
|---|---|---|
| `brute` | 存在 `brute:` 块 | 75 |
| `oob` | 复用模型自带的 `Poc.NeedsOOB()`（`{{oob` / `oobCheck(` / `oobCheckToken(` / `oobEvidence(`）或加载器置位的 `RequiresOOB` | 83 |
| `write` | **W-narrow，见下** | 164 |
| `probe` | 其余 | 1376 |

OOB 判定原打算按 interactsh 变量名扫，实测否掉了：全语料只有 `CVE-2021-40822.yaml` 出现 `Interactsh` 字样，且它在 `response.body.bcontains(b'<b>Interactsh</b>')` 里，是**响应内容特征**而不是反连引用。改用模型自己的 `NeedsOOB()`（89 条命中，其中 6 条被更高优先级吸收）。

优先级 `brute > write > oob > probe`（一条既是爆破又含写，按爆破处理）。

**`write` 边界已定为 W-narrow**（2027-01-01 评审）：`write` = 存在非 GET 方法 **且**带落地/上传形态标记（`multipart/form-data`、`filename=`、`file[]`、上传型路径关键词）。实测挡 **164 个模板**，默认面 1376 个。

例外一条：**声明 multipart Content-Type 且报文里真有文件段**的模板，无论 method 一律归 `write`。理由是 GET 搬运上传在语料里真实存在，方法记号否决不了"文件落到靶机上"这件事——`vulnerability/zheda-...-fileupload.yaml` 直接 `method: GET` 传 jsp webshell，`CVE/2023/CVE-2023-1800.yaml` 把路径写进 method 字段、被 `poc/loader.go:626` 归一成 GET。这两条正是靠该例外进 `write` 的。锚定是必须的：`CVE/2017/CVE-2017-5638.yaml` 的 OGNL 注入载荷以字面量 `.multipart/form-data` 结尾（无 body），`CNVD/2017/CNVD-2017-20077.yaml` 只在说明文字里出现上传表单——两条都留在 `probe`。判定分两半（声明 + 文件段），缺一不算。

这个选择的已知代价必须写在这里，不要事后当成 bug：**判定只看结构标记，不看名称与 severity**。一个 `POST /api/exec;id` 型 RCE 模板若无上传标记会被归成 `probe`，默认就会发出去。接受它的理由是另一侧的代价更大——宽口径（任一步骤 method ∈ {POST, PUT, PATCH, DELETE}）会把 730 个含非 GET 方法的模板全部挡到开关后面，让大量 `POST /jsonrpc` 回显探测、SOAP 探测这类无副作用请求必须靠 `-allow-exploit` 才能跑，而那个开关同时会放开真正落文件的模板。窄口径下"无害 POST"与"上传 webshell"天然分在两类，因此**不设 `-allow-post` 中间档**（§13 原第 1 项的两个后续问题一并作废）。

一条保留的保险：`classify.go` 除 `class` 外，同时把判定依据（`has-write-method` / `has-upload-form` / `has-multipart-upload` / `has-brute` / `needs-oob`）记进 `CLASSES.json`。改口径只需改一行判定 + 重跑 `ARTEX_POC_MANIFEST_UPDATE=1 go test ./poc -run TestManifestIsCurrent`，影响面直接以清单 diff 呈现；集合不严格嵌套（存在未显式写 method 的上传模板），所以"730 − 164"这类换算只能当估计值看，精确数以清单为准。

### 7.2 清单入仓，运行时 fail closed

分类结果落成 `pocs/CLASSES.json`，1698 条全覆盖。清单不只存一个 class 串，同时存判定依据，否则日后改口径无法 diff 出"哪条因为什么变的"：

```json
{
  "version": 1,
  "templates": {
    "vulnerability/example/app-rce.yaml": {
      "class": "probe",
      "has-brute": false,
      "has-write-method": true,
      "has-upload-form": false,
      "has-multipart-upload": false,
      "needs-oob": false
    }
  }
}
```

- 生成方式：**不新增构建 CLI**（§14）。由 `go test ./poc -run TestManifestIsCurrent` 就地重算并与入仓清单比对，不一致即失败并打印差异条目。改分类规则必然显式改变清单 diff，评审可见。
- 重算需要一个写入口，否则 1698 条没人能手工改。落法：同一 `_test.go` 内一段仅测试路径可见的写出逻辑，`ARTEX_POC_MANIFEST_UPDATE=1` 时重写文件、否则只比对。它不是公开面（§17）：既不进 `cmd/artex-poc` 的 flag 表，也不被任何非测试代码读取，只在该常量文件与 `classify.go` 同时需要变更时由开发者手动跑一次；用法写进 `pocs/PROVENANCE.md`。

- 运行侧：`cmd/artex-poc` 读不到 `CLASSES.json` 或目标模板不在清单里 → **拒绝执行该模板**并记 `skipped: "unclassified"`。默认拒绝而不是默认放行，新导入的模板不会因为漏跑清单就变成"静默可执行"。

### 7.3 开关语义

| 开关 | 放开 | 默认 |
|---|---|---|
| 无 | `probe` | 这是默认面 |
| `-allow-exploit` | `write` | 关 |

唯一的开关只放宽**本地闸门**，不放宽任务 egress；目标授权仍由 SOCKS5 CONNECT 的回复码裁决。`oob` 类这轮**没有开关**——没有可用后端就不提供"看起来能开"的旗子（§2 简洁优先）；命中该类的模板记 `skipped: "oob-required"`。

**（2027-01-01 修订）`brute` 类取消开关**，理由与 `oob` 同一条：执行器没有兑现它的能力。`Brute` 块被解析也被分类，但 `run.go` / `send.go` / `render.go` 从不读取它——`-allow-brute` 打开的实际后果是**只发一次基础请求、不迭代口令、然后以完整置信度报 `no-hit`**：目标付了一次登录尝试，换一个从未执行的验证。这属于没人会追回来的假阴性，而它已被三个入口承诺过（CLI `dangerNote`、`skills/nuclei-scan/SKILL.md`、`docs/SANDBOX.md`）。按 §2 与 §17 一步到位收掉：闸门对 `ClassBrute` 无条件返回 `brute-unimplemented`，`-allow-brute` 从 flag、help、`dangerNote`、两处文案与测试断言里一并删除，旧 flag 走 `unsupported option` 硬失败而不是静默忽略。爆破执行体随搬运清单第 4 项（`internal/pocengine/brute.go` 111 行加 `pkg` 侧爆破引擎）落地时再连着开关一起加回来。

未同步项（已在本轮之后清掉）：`intercept/risk.go:75-76` 的 `+20` 信号原本仍匹配 `-allow-(brute|exploit)`。收窄它属于改动命令判定面（§15 需单独批准），已获批后落地为只匹配 `-allow-exploit`，reason 文案同步去掉 "brute-force"；`intercept/poc_risk_seed_test.go` 不再只测抬档，而是反用一条 `-allow-brute` **不**抬档的断言把这个已打不出的参数钉住。爆破执行体随搬运清单第 4 项落地时，flag 与这条信号一起加回。

同一轮里，上段"`oob` 类这轮没有开关"也被 `-oob <callback-url>` 取代：它**不是放宽闸门的开关**，只是把面板 `oob_probe` 分配的回调交给模板，类判定仍按 manifest；缺回调或缺录制腿记 `skipped: oob-required`，发出后未关联记 `inconclusive: oob-pending`，引用 DNS 通道的模板恒记 `oob-dns-unsupported`（本 build 可达的收集器只讲 HTTP）。

### 7.4 与 `intercept` / `guard` 的接合（**高危，需你单独批准**）

按第 15 节，改动治理面前必须说明影响。本设计要动三处：

1. `intercept/risk.go` 新增独立信号，不复用 `artex-fingerprint` 的 "network scanner(30)"：`poc template runner`，基线分高于 scanner；命令行含 `-allow-exploit` 或 `-allow-brute` 时再抬一档。判定写成纯函数 + `intercept/poc_risk_seed_test.go` 固定用例，锁住"提到 fingerprint 字样不算、真正调用算、带危险开关分数更高"三条。
2. `intercept/alwaysallow_denylist.go`：把 `artex-poc` 加入 always-allow 拒绝表。理由与该表口径一致——它的载荷由外部模板内容决定，不该被自动放行。**注意**：这与上一轮我明确**没有**把 `artex-fingerprint` 加进去是相反的结论，差别在于 PoC 模板会携带写副作用载荷而指纹探针不会。
3. `guard/` 侧不需要改判定链，但按 §15 新增 `cmd/artex-*` 必须同批补风险判定与 `_seed_test.go`，即上面两条。

---

## 8. 语料入库与供应链

### 8.1 布局

```
pocs/
  CVE/ CNVD/ vulnerability/ fingerprinting/ default-pwd/ unauthorized/ disclosure/ unverified/
  template.yaml      ← 带注释的写法样例
  PROVENANCE.md      ← 来源、上游仓库、导入口径、许可证、条数
  SHA256SUMS         ← 1698 行 "<sha256>  <relpath>"
  CLASSES.json       ← §7.2 分类清单
```

### 8.2 供应链口径按第 14 节

- 摘要写进仓库，**不引用上游自带的 checksums 文件**（同源可自证）。
- `PROVENANCE.md` 记录：上游 `zan8in/afrog` 的 `afrog-pocs`、`MIT License Copyright (c) 2022 zan8in` 原文声明、复制范围与排除项、跳过口径、实测数字与复算命令，以及"本目录是原样复制、未改写内容"这一口径。**导入时的上游 commit 未记录**（复制时本机没有可用克隆，也没有留下修订号），这一点在文件里明写成已知缺口，不做事后补号——正因如此信任锚点是仓内 `SHA256SUMS`，而不是一个可对得上的上游引用。上游 `IMPORT.md` 报的 30 条不可用模板（21 gopoc + 9 javascript）实测不在本语料内，加载器跳过数为 0。
- `SHA256SUMS` 由 `go test ./poc -run TestCorpusDigestsAreCurrent` 校验，漂移即失败。
- 许可证叠加结论：Lscan 根 LICENSE = MIT，afrog = MIT，两者并入 AGPL-3.0 仓库方向合法，**条件是保留原版权声明**——因此 MIT 声明原文写入 `PROVENANCE.md`，且不移除任何模板内已有的 author 字段。

### 8.3 worker 镜像携带

`Dockerfile.worker` 增加（照 `/opt/wordlists` 先例）：

```dockerfile
COPY pocs/ /opt/pocs/
RUN chmod -R a+rX /opt/pocs
ENV POCS_DIR=/opt/pocs
```

8 MB 进镜像层，不进二进制（无 `go:embed`）。`sandbox/dockerfile_copy_test.go` 与 `dockerfile_arch_test.go` 各加一条断言（COPY 覆盖 + 二进制架构清单）。

### 8.4 语料里的中文与非合成名

语料正文（中文漏洞名、上游探活标识串）**保持原样**，理由：翻译等于二次编辑上游内容，会让 `SHA256SUMS` 与上游对不上、且重导不可幂等。它们属"数据"，不受第 4 节"代码/日志用英文"约束；进模型上下文前按不可信第三方内容处理，走 `internal/dataenvelope` 既有净化链，并在 `docs/injection-probes.md` 口径下确认模板正文不会把指令带进 prompt。这是第 0 节"数据 ≠ 权限"的具体落点。

---

## 9. worker 工具挂接面（照抄 artex-fingerprint 全套，一处不漏）

- [x] `Dockerfile.worker`：源码 `COPY poc/ poc/` + `COPY cmd/artex-poc/ cmd/artex-poc/` + **`COPY wire/ ./wire/` + `COPY jepa/ ./jepa/`**（实测：`Dockerfile.worker` 目前两者都不拷，而 `poc → wire → jepa`，`wire/attack_v2.go:16` 引 `jepa`；`sandbox/dockerfile_copy_test.go` 沿 import 闭包遍历，少一条就红），`go build -o /out/artex-poc`、加入 `go version -m` 架构循环、运行时 `COPY --from=wrap-build /out/artex-poc /usr/local/bin/artex-poc` + `chmod 0755`、加入 ELF-machine 循环。**按自身名字安装，不做任何替身**（区别于 artex-nmap 伪装成 nmap）。

- [x] `sandbox/dockerfile_copy_test.go`：Dockerfile.worker 的 COPY 根清单加 `cmd/artex-poc`、`poc`。**实现修订**：`pocs` 不进根清单——该测试的 `moduleImports` 辅助对无 `.go` 文件的目录直接 `t.Fatalf`，而语料目录正是纯 YAML；`COPY pocs/ /opt/pocs/` 的断言改放在 `cmd/artex-poc/main_test.go` 的 `TestWorkerImageInstallsPocTool` 里。
- [x] `sandbox/dockerfile_arch_test.go`：worker 二进制清单加 `/usr/local/bin/artex-poc`。
- [x] `cmd/artex-poc/main_test.go`：`TestWorkerImageInstallsPocTool` 锁构建行与安装行，并断言没有被装成别的名字。
- [x] `cmd/artex-poc/main.go`：`-poc` > `POCS_DIR` > `/opt/pocs` 三级解析，缺语料时报错给出两条出路（§9.2）。
- [x] `agent/tool_availability.go` 的 `recognizedTools` 加 `artex-poc`。
- [x] `intercept/risk.go` 新信号 + `intercept/poc_risk_seed_test.go`（§7.4）。
- [x] `intercept/alwaysallow_denylist.go`（§7.4）。
- [x] `docs/SANDBOX.md`：新工具段落，写清默认只跑 `probe`、危险类需显式开关、udp/oob 会跳过、输出走 `ingest_scan_output`。
- [x] `skills/nuclei-scan/SKILL.md`：按 §9.1 改写为 `artex-poc` 的用法，幽灵工具缺陷已修（frontmatter description 同步缩到 500 字节预算内）。
- [x] `internal/clihelp`：**无需改动**（已核实）。该包只导出 `Locale()` 与 `T(en, indo)` 两个文案原语，`artex-nmap` 也不在其中登记；它是面板 flag 的本地化助手，不是工具登记表。
- [x] 语料不进面板 `Dockerfile`，面板二进制不携带 8 MB。（已核实：`pocs` 只在 `Dockerfile.worker` 出现，`poc/` 与 `cmd/artex-poc/` 无 `go:embed`。）

### 9.1 用法说明走哪条路（实测出一个既有缺陷）

`nuclei-scan` 技能已绑定 `{"pentest", "worker"}`（[db/db.go:901](../../db/db.go)），正文却指示 agent 跑 `/usr/local/bin/nuclei`、`-proxy "${HTTP_PROXY:?}"`、读 `/opt/nuclei-templates`——而 `Dockerfile.worker` 里 `nuclei` 命中数为 **0**（面板 `Dockerfile` 命中 22）。也就是说这条技能现在让 worker 里的 agent 去调一个它镜像里不存在的二进制，属上一轮我给 `cve-research-fingerprint` 修掉的同一类"幽灵工具"缺陷。

处理方式，按对模型上下文的影响排序：

1. **不新增技能。** 技能列表有 8000 字节总预算、单条 500 字节截断；我上一轮实测现有 20 条已占约 7.1k，余量不足 900 字节，再加一条会把字母序靠后的技能挤成"仅名字"降级。
2. **就地重写 `skills/nuclei-scan/SKILL.md`**：把正文从"调 nuclei 二进制"改成"调 `artex-poc -poc /opt/pocs -o hits.jsonl`，再用 `ingest_scan_output(format=nuclei-jsonl)`"，并明确 nuclei 本体只在面板镜像里。零预算增量，同时修掉幽灵工具。
3. 顺带一处独立缺陷（不属本设计，但同批改动可带上）：该技能 description 实测约 510 字节，**超过 500 上限正在被截断**，而被切掉的尾部恰好是最关键的那句 "A nuclei match is a lead, not a finding until it is independently reproduced"。已确认随本轮一并修短。

### 9.2 语料路径解析（默认值 + 环境变量 + dev）

三级解析，优先级从高到低：

```
-poc <path|dir>   →   $POCS_DIR   →   常量 defaultPocDir = "/opt/pocs"
```

- 常量写死在 `cmd/artex-poc` 里，镜像 `Dockerfile.worker` 仍设 `ENV POCS_DIR=/opt/pocs`——两者当前指向同一位置，所以环境变量不是"改行为"的开关，而是**给容器外的调用者留的入口**。
- dev 场景是它存在的唯一理由：本机 `go run ./cmd/artex-poc` 时 `/opt/pocs` 不存在，指向仓库根的 `pocs/` 才有语料可跑。仓库 checkout 里 `/opt/pocs` 不存在时，报错文案要直接给出两条出路（`-poc pocs/` 或设 `POCS_DIR`），不要只说 "no such directory"。
- `POCS_DIR` 接受相对路径，按当前工作目录解析；符号链接逃逸照 §3 的约束（遍历期拒绝链接）挡掉。
- 按第 17 节，这是公开面新增，需要同步 `docs/SANDBOX.md`。**它不进 `.env.example`、不进 `config.Load`**：`.env` 那条路径只服务面板与 compose，本变量只在沙箱容器内被一个叶子命令读取。**命名不带 `ARTEX_` 前缀是有意为之**：第 17 节的前缀要求针对面板配置面，而语料路径变量在本仓库已有同族先例——`Dockerfile.worker` 的 `WORDLISTS_DIR` / `FFUF_WORDLISTS_DIR` 与面板 `Dockerfile` 的 `NUCLEI_TEMPLATES_DIR`，全部不带前缀。新变量跟这一族保持一致，不去跟 `ARTEX_*` 那族保持一致。

---

## 10. 测试策略

按第 16 节：每能力文件配同名 `_test.go`，判定类逻辑额外配 `_seed_test.go`。

1. **`poc/expr`**：整体搬上游 449 行测试（`expr_test.go` / `crypto_test.go` / `regress_test.go` / `fuzz_test.go`），含 `FuzzEval` 语料。移植前先在上游跑一遍记录预期，移植后逐条对齐。
2. **`poc` 模型/加载**：搬上游 loader 测试并脱敏夹具；保留 `TestCompileCorpus` 等价物——把入仓 1698 条**全部编译一遍**，任何模板语法失效在 CI 就暴露。这是语料这轮最大的质量兜底。
3. **分类**：`poc/classify_seed_test.go` 锁判定规则（爆破/写/oob/probe 各若干正负例），`TestManifestIsCurrent` 锁清单与规则一致。其中一条固定用例专门锁 W-narrow 的已知代价：一个 method=POST、无上传形态标记的模板**必须**归 `probe`，且 `has-write-method=true`——把决策 1 的取舍钉成断言，将来有人改宽口径会在这里撞车，而不是悄悄改变默认面。
4. **执行器与 CLI 分层测**：`poc` 包只接 `wire.DialContext`，所以库层测试用回环 `net.Listener` + 普通 `net.Dialer` 即可，不需要代理；"闸门在发包前"这类断言必须在真正装了 SOCKS5 dialer 的 `cmd/artex-poc` 层测，做法照 `cmd/artex-fingerprint/main_test.go` 里那个**真·假 SOCKS5 代理**（`net.Listen` 回环 + 计数写入字节）在本包内复刻一份——它现在写在该包的 `_test.go` 里，跨包不可导入，我不为它新建公共测试包（§2 最小化）。三条硬断言：
   - 默认调用下，对 `brute` / `write` 类模板，代理侧**写入字节数为 0**（证明闸门在发包前，不是发完再丢弃）。
   - `0x02` 拒绝 → `inconclusive`，绝不出现 `no-hit`。
   - 预算耗尽 → 已完成结果保留 + `truncated: true`。
   全部目标使用 RFC 5737 与 `example.com`，不触真实网络。
5. **CLI**：`-o` 输出的 JSONL 能被 `agent` 包现有 `parseScan(t, "nuclei-jsonl", ...)` 直接吃下——加一条跨包夹具一致性测试（同上一轮 `agent/scan_ingest_fingerprint_test.go` 的做法，用工具自己生成的真实输出做 fixture）。
6. **交叉编译**：五平台全过。纯 Go、无 syscall、无平台文件，风险集中在新增 `internal/socksconn`。

---

## 11. PR 切片（第 16 节：小颗粒，一个 PR 一件事）

按依赖顺序，每个 PR 独立可验证、可回滚：

| PR | 内容 | 风险面 |
|---|---|---|
| 1 | `poc/expr` 移植 + 测试 | 无行为变化，无出站，纯新增库 |
| 2 | `poc` 模型层（model/loader/nuclei/requires）+ 上游测试脱敏移植 | 无出站；依赖 yaml.v3（已在 go.mod） |
| 3 | 语料入仓 + `PROVENANCE.md` + `SHA256SUMS` + `classify.go` + `CLASSES.json` + 两个"清单是否最新"门禁 | 8 MB 仓库增长；供应链口径 |
| 4 | `internal/socksconn` 新建（`cmd/artex-fingerprint` 不动）+ `poc` 执行器 + `cmd/artex-poc` CLI + §9 全部挂接面 + §9.1 技能重写 + §7.4 两处治理改动 | **出站面 + guard/intercept** |

PR 4 明显比前三个重，但拆开会让"CLI 已存在但闸门未接"这种半成品状态进入 main。若你认为治理改动该单独评审，可以把 PR 4 再切成"执行器 + CLI（不装进镜像）"和"镜像与治理接入"两个——代价是中间那个 PR 的工具在 worker 里不存在，测试台要留在库层。

---

## 12. 验证矩阵（每个 PR 都要跑）

```bash
bash scripts/verify.sh --go-only                 # gofmt / vet / build / 单测聚合
go build ./... && go vet ./poc/... ./cmd/artex-poc/ ./internal/socksconn/ ./agent/ ./intercept/ ./sandbox/
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64 go build ./...
GOOS=darwin  GOARCH=amd64 go build ./...
GOOS=darwin  GOARCH=arm64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
go test -race ./poc/... ./cmd/artex-poc/ ./intercept/ ./agent/ -count=1   # 需 ARTEX_PG_DSN 的除外
go test ./sandbox/ -run 'Dockerfile' -count=1
go test ./server/ -run TestShippedSkillsParseCleanly -count=1
shellcheck -S warning <改动的 .sh>   # 若有
```

Windows 本机注意：`core.autocrlf=true` 会让 `gofmt -l .` 全线误报，判断以单文件 `tr -d '\r'` 后再跑为准；`sandbox`/`agent` 有几项已知的本机失败（CA 权限位、符号链接特权），与本设计无关。

---

## 13. 决策记录（2027-01-01 评审，全部已确认）

| # | 决策 | 落点 | 留下的后果 |
|---|---|---|---|
| 1 | `write` 取 **W-narrow** | §7.1 | 无上传标记的 POST 型 RCE 会归 `probe` 默认发出；`has-write-method` 入 `CLASSES.json` 以便日后改宽；**不加** `-allow-post` |
| 2 | 语料**全量入仓** | §8 | `.git` 约 +18%；换来离线可构建、CI 全量编译、清单与语料同版本 |
| 3 | `artex-poc` 进 always-allow 拒绝表 | §7.4 | 该工具每次调用都要人工审批，无自动放行 |
| 4 | `/opt/pocs` 写死为 CLI 默认值，**同时保留 `POCS_DIR`** | §9.2 | 两个入口当前同值；环境变量的存在理由只有一个——容器外 dev 调用；命名不带 `ARTEX_` 前缀，跟 `WORDLISTS_DIR` 那一族对齐 |
| 5 | `cmd/artex-fingerprint` **本轮不动** | §3 / §5.2 | 仓库因此短期存在两份 SOCKS5 CONNECT 语义，记为已知债。**债已于同日偿还**（fingerprint 与 nmap 都迁到 `internal/socksconn`，见 §14 末条），所以"本轮不动"只对本轮成立，不是长期格局 |
| 6 | 就地重写 `skills/nuclei-scan/SKILL.md` | §9.1 | 修掉 worker 侧幽灵工具；description 压回 500 字节以内，不再截断那句 "lead, not a finding" |

三项设计输入（执行面 = worker 侧 `cmd/artex-poc`、命中 = 走 ingest 落线索、危险类 = 分层默认关）在评审前已定，见文档开头。

---

## 14. 下一轮候选（本轮明确排除，避免顺手做）

- ~~OOB 接入：缺的是三件。~~ **主体已于 2027-01-01 接通**，先前那句里有一处前提是错的、三件缺了两件半。错的前提是方向：曾记为"需先解决 worker→面板路由与 egress 允许清单"，实测回调是 **目标→面板监听器**，worker 只需把 URL 发出去，不需要面板反向连进容器，阻塞点从来不是路由。面板侧的 `oob.Store`（`Allocate`/`ValidToken`/`RecordCallback`/`Interactions`）、HTTP-only 的 `oob.Listener`（绑 `ARTEX_OOB_HTTP_ADDR`）、agent 侧的 `oob_probe` 工具与 `traffic/oob.go` 自动确认链一直就在。已补的两件：**分配通道** = `oob_probe` 返回的 `callback_url` 由 agent 原样传给 `cmd/artex-poc -oob`，只在录制腿在场时才被 honour，否则整条模板记 `oob-required`——发出无人可归因的回调比不发更糟，因为它会报出一个从未做过的否定；**DSL 面** = `poc/render.go` 的 `applyOOB`，不在 `poc/expr/funcs.go`（那是与目标无关的全局函数表，反连变量随目标变，属渲染态），只播种 `oob.HTTP` / `oob.ProtocolHTTP` / `oobCheck`，`oobCheck` 记录"问过"并返回 false，`finish` 把由此得到的 no-hit 改判 `inconclusive: oob-pending`。第三件 DNS 型模板的判法定成"**不判**"：`run.go` 见到 `OOBRefs()` 的 DNS 引用直接 `oob-dns-unsupported`，本 build 可达的收集器只讲 HTTP。`oobCheckToken` / `oobEvidence` 只在模型层当识别 needle（`NeedsOOB` 用它们兜住"用了反连却没被 class 抓到"），DSL 未注册——实测语料零命中，93 处反连引用全写 `oobCheck`，所以这不是待补的洞，是留着不误报的识别面。剩下的候选两条：给面板加 DNS 监听器（连带播种 `oob.DNS`/`oob.ProtocolDNS` 与 `ClassOOB` 的 DNS 分支），以及把 `oob-pending` 收敛成结论——现在只有 `cmd/artex-poc` 的汇总行会把它数出来，判定得靠 agent 回看 `traffic_signals` 里的 `OOB_INTERACTION_CONFIRMED`，执行器不跨工具调用等待（等待属于 agent 的轮次，不属于一条模板的超时）。
- 按 `fingerprint.webtech` 命中的 `technologies` 选模板子集，把 1698 条压成每目标几十条。
- ~~误报基线：移植 `notfound.go` 的 287 行"目标不存在页面"指纹。~~ **已完成（2027-01-01）**：落点 `poc/notfound.go`。先前把它记成" captured 404 页面基线比对"是错的——它是**规则文本分级器**（把状态码换成 200 反事实重算，判断这条表达式是否真的在乎状态码），因此零外部依赖。两处刻意不移植：上游那份程序级响应缓存（本层不发请求，无缓存可省），以及 OOB 证明分支（`runTemplate` 在发出规则前就拒发回调模板，该分支到不了，随 OOB 后端一起回来）。实测暴露面：1966 条 body 签名规则里 1659 条本就约束状态码（零影响），307 条状态码盲。这 307 条按"匹配串是不是模板自己cause 出来的"再分，落在约 **187 回显 / 120 banner**（`TestCorpusSoft404Exposure` 现测），而非首版报的 54/253——首版按"needle 是否字面出现在请求里"判回显，而标记发出去和收回来拼写不同（`addHeader('X-Hacker','Bounty Plz Test')` vs `X-Hacker: Bounty Plz Test`）、URL 编码后更是完全看不见，所以那个 1:4.7 是把代价低估了约 3.5 倍。**代价由运行时回显例外承担（见 §6.3），不由可见性承担**：语料侧确实没有任何字段说明"这条规则测的是目标会不会求值我们的输入"，按请求形状猜一条例外只会造出双方都漏的分区；但执行器在运行时知道的比语料多——`st.applyVars(p.Set)` 把 `set:` 的值渲染进 `s.vars`，`res.RequestRaw`/`res.ResponseRaw` 是真实报文，所以"匹配串能否追到本轮造出的值"是可判定的事实而非猜测。按请求形状估的 187 条回显里，`TestCorpusSoft404Exposure` 数出 **59 条**表达式直接点名了模板自己 `set:` 的变量（含 `randstr` 这类执行器自采随机数），是运行时追踪必救的下界；剩下的把证明烧在编码 payload 里、无变量可追，继续抑制。`GRADED` 明细仍全部保留：例外只抬回它确证的，其余照旧可见。
- 爆破引擎与 `pkg/smb` / `pkg/gosnmp` / `pkg/exploit`（清单第 4-5 项，仍待风险判定）。范围已收窄为 **只做 PoC 模板的 `brute:` 块**：上游 `brute.go` 本体只有 111 行纯组合逻辑（`bruteLimit = 2000`，等长按短表对齐、否则笛卡尔积截断），真实成本在预算计量、guard 风险判定与 payload 来源，不在这段移植。
- SOCKS5 去重（**2027-01-01 完成 nmap 这一笔**）：`cmd/artex-fingerprint` 与 `cmd/artex-nmap` 都已迁到 `internal/socksconn`，两份本地 CONNECT 客户端删除，仓库里面向 worker 的 SOCKS5 回复码表只剩一份；两次迁移都连着原有真·假代理固定用例一起走，回复码逐码断言未减。nmap 那处措辞分歧的裁决是**以共享表为准**：其它回复码从 `proxy-error` 改为 `proxy-failure`（`proxy-connect` 是本扫描自己造的，不在共享表里，因为它是成功而非失败）。状态口径留在 nmap 本地（只有 0x00 读 open、只有 0x05 读 closed 是端口扫描的判断，不是拨号层的），失败原因则本地只保留两种共享表没有的：运行被停止 `time-limit` 与本轮探测边界内没答案 `proxy-timeout`——后者是调用方自己设定边界才知道的事实，拨号层看 stall 的代理和坏掉的代理是同一个样子。迁移顺带把"上下文被取消时立刻掐掉正在等的连接"这条挪进 `socksconn.DialContext`（nmap 原来自带，fingerprint/poc 缺）：臂只在 CONNECT 交换期间有效，隧道交给调用方后即解除，不会反过来砍掉已建立的隧道。剩余各自实现的：`cmd/artex-adb-relay` 的 `ALL_PROXY` 解析（拨号走 ADB 专用的 `sandbox.ADBDialSOCKS5`），以及 `cmd/artex-egress-proxy`——它是 SOCKS5 的服务端，不是第三份客户端。
