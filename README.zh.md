<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

**保留完整凭据的自主渗透测试。**


自托管的多 Agent 攻击性安全。planner（规划器）负责探索，worker（工作器）运行真实工具，
每一条 finding（发现）都始终绑定在能证明它的资产与 HTTP 流量上。

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Downloads](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[快速开始](#快速开始) · [安装指南](INSTALL.md) · [截图](#截图) · [工作原理](#工作原理) · [安装](#安装) · [配置](#配置) · [安全](SECURITY.md)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

> 本文件为 [README.md](README.md) 的简体中文翻译；如有出入，以英文原文为准。

ARTEX 是一个自托管、由 LLM 驱动的渗透测试平台。它不是套在扫描器外面的聊天壳：planner 把一个
目标拆解成若干 intent（意图），worker 用真实工具执行它们，结果被写回**两张相互链接的图**：
一张记录你对目标的了解，一张记录测试的推进过程。每一条 finding 都可以携带证明它的请求与响应
抓取记录，而每一次自主动作都要经过 scope（范围）规则、审批门和预算。

- **它在探索，而不是在聊天。** 目标分解、intent 派发、worker 执行与结果写回构成一个闭环，
  持续推进直到目标被证明。
- **两张图，一条审计链。** 共享的资产图说明*存在什么*；每个任务的探索图说明*尝试了什么、
  产出了什么、以及为什么*。锚点（anchor）把两者连接起来。
- **带证据的发现。** 记录型 MITM 代理与浏览器扩展抓取真实流量；finding、证据引文与复测
  都绑定到确切的请求/响应。
- **有刹车的自主性。** 人在回路（human-in-the-loop）审批、argv 前缀规则、scope/拒绝门、
  token 与轮次预算、目标噪声调节器，以及对工具输出的提示注入防护封装。
- **自托管且模型无关。** 单个 Go 二进制内嵌 Next.js UI，依赖 PostgreSQL，可接入你自己的
  Anthropic/OpenAI 兼容端点，或本地 Ollama。

---

> **第一次安装 ARTEX？** [INSTALL.md](INSTALL.md) 提供了三条命令的 Docker 安装步骤、
> 用 setup token 完成首次登录，以及最常见安装错误的修复方法。

## 快速开始

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (and optionally an LLM key)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel and the runner
```

`artex-worker` 与 `artex-egress-proxy` 镜像是仅用于构建（build-only）的服务：runner
会通过 Docker socket 按任务实例化它们，而单纯的 `docker compose up -d --build` 不会构建它们，
因此全新安装后的第一个任务会失败并报错
`No such image: artex-egress-proxy:local`（#900）。

打开 **http://localhost:8787**。首次访问时 `/setup` 会要求输入启动时打印的一次性 setup token：

```bash
docker compose logs artex | grep "Setup token"
```

> **在 Windows 或 macOS 的 Docker Desktop 上**，请叠加 Desktop overlay 以保证 Agent 隔离生效：
> 先执行上面两条构建命令，再用
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d` 启动。缺少它时
> `artex` 容器会在隔离自检处反复崩溃重启。参见
> [Windows 与 macOS 上的 Docker Desktop](#windows-与-macos-上的-docker-desktop)。

> 多架构发布镜像（`linux/amd64`、`linux/arm64`）发布在 GitHub Container Registry 的
> `ghcr.io/baarai/artex`；`0.7.1` 及之后的版本可匿名拉取。关于拉取预构建镜像以及
> 所有其他安装路径（脚本、二进制、源码、发布压缩包），
> 参见[安装](#安装)。

---

## 多 Provider Worker

在 **System → LLM** 中配置你要使用的 profile。在 **System → Settings** 中，
在启动任务之前把并发 worker 数量设置为至少 **2**（该数量作用于之后启动的任务）。
在 **System → Agents → Worker** 中，保持模型设置为跟随任务；固定的 Worker 模型
会优先于轮转。

创建任务时，在 **LLM config chain** 中同时选中两个 profile，安排好顺序，并启用
**Enable multi-LLM worker rotation**。对已有任务，打开它的 LLM 配置控件，
改开关或 profile 顺序后保存。

轮转按 A、B、A、B 依次给后续的 worker intent 分配 provider，与完成顺序无关。相互独立的
intent 可以在不同 provider 上并发执行；每个 intent 保持其选定的 provider，除非发生故障转移
（failover）。Planner 及其他未绑定的角色继续使用任务当前的 profile。关闭轮转即恢复
按顺序的任务级 failover。被排除的 provider 会被跳过，因此绑定到已耗尽 profile 的 intent
会回退到任务当前的 profile，而不是重试它；轮转会持续循环整个列表，不会绕开已失效的
provider 重新均衡。保存这条链会重置它们的失败状态。更改不会打断正在进行的
调用。服务器重启后轮转游标会重新开始，保存链不会重置它；profile 顺序和开关
仍会保持持久化。

任务创建接口和 `PUT /api/tasks/{id}/llm` 接口接受 `llm_rotate: true`，与有序的
`llm_profile_ids` 一起传入。更新时省略 `llm_rotate` 会保留其原值。

## 截图

| 任务 | 发现 |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| 任务执行：会话与工具调用 | 探索图 |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| 资产覆盖图 | 流量录制 |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| 人在回路聊天 | 拦截审批 |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

<details>
<summary>更多截图（资产、Agent、LLM、日志）</summary>

| 资产 | Agent 管理 |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Agent](screenshots/agents.png) |

| LLM 配置 | 后端日志 |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Logs](screenshots/logs.png) |

</details>

---

## 工作原理

### 双图架构：探索图 + 资产图

ARTEX 把*目标是什么*与*测试推进到哪*分离到两张由锚点连接的独立图中：

- **资产图（跨任务共享）。** `root_domain / subdomain / ip /
  service / app / endpoint` 的唯一事实来源，归属于公司（company）。父子关系和去重键
  由程序计算；Agent 只提交原始观察结果。
- **探索图（每任务一张）。** 任务的推理与进度：`goal / intent / fact /
  finding / hint` 节点通过 `spawns / derived_from / yields / proves` 边连成
  一条谱系链。
- **锚点把两者连接起来。** `exploration_anchors(node_id, asset_id)` 将 intent、fact 和 finding
  绑定到具体资产：某个方向触及了哪些资产，某个 asset 被哪些 intent 测过。
  这也支撑了**资产测试覆盖度**和覆盖图。

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

**planner** 读取探索图、评判目标，只在存在未覆盖的方向时才派发 intent；一个 **worker**
领取一个 intent、执行它、把资产/fact/finding 写回两张图，然后停止。

### 引擎循环

引擎是事件驱动的：任何图变更都会唤醒 planner，worker 领取并执行 intent，
写回又触发下一轮，直到 `prove_goal` 结束任务。

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### 持久攻击链，共享 worker 记忆

真实的攻击链是多步且有序的（找到注入点 → 拿到凭据 → 横向移动）。planner 维护一份
**跨唤醒周期按任务保留的 todolist**：它把攻击链记录一次，之后只在某个步骤的前置条件
被 fact 满足时才派发下一步。

worker 还可以**互相检索彼此的执行轨迹**（`search_all_worker_traces`、
`list_worker_traces`、`get_worker_trace`）。那些从未成为正式 fact 的观察（一条错误信息、
一段响应片段、一个隐藏参数）依然可以被下一个 worker 复用，而每个 worker 仍被限制在
它领取的 intent 之内。

---

## 功能特性

### 是证据，不是聊天记录

- **记录型 MITM 代理**（`:8788`）配合自生成的 CA：每一次 Bash/HTTP 工具调用都被追踪，
  请求/响应证据可以绑定到某条 finding。在沙箱模式下，worker 经代理转发的 HTTP(S)
  流量同样会被录制：任务的 egress 代理先按任务 scope 校验每个请求，再把它交给
  记录代理（[docs/SANDBOX.md](docs/SANDBOX.md#traffic-capture-of-worker-commands)）。
- **浏览器扩展**（`extension/`）面向需要登录的目标：登录一次（含验证码、邮件 OTP、
  2FA），捕获会话，请求/响应随后落入同一个流量存储。

  <details>
  <summary>使用流量抓取扩展</summary>

  - 从 `extension/` 加载未打包扩展（Chrome/Edge：开发者模式 → 加载已解压的扩展程序）；
  - 在弹窗中填写你的 ARTEX URL 和 token，然后在你正在浏览的标签页上按下 **Start capture**；
  - 正常使用网站；文本类请求/响应会被批量发送到所配置 ARTEX 服务器的
    `POST /api/traffic/ingest`（需鉴权）；二进制响应体（图片、字体）会被跳过，
    响应体在 256 KiB 处截断，每批最多 50 条；
  - 抓取的请求可能包含会话数据。只抓取目标标签页，完成后即使已在 System 设置里关闭
    Traffic capture，也要按下 **Stop**。

  </details>
- **可选的共享浏览器，支持实时查看与接管**（Function → Browser）：默认关闭
  （每次 Agent 运行都会启动自己私有的无头浏览器）。用 `-shared-browser` 或
  `ARTEX_SHARED_BROWSER=true` 开启后，可以实时查看浏览器并在验证码、邮件/短信验证码、2FA
  或登录时人工介入。不会应用任何反机器人隐身标记（`AutomationControlled` 或
  `HeadlessChrome` 的 user-agent 改写）：出现人机验证挑战时，动作类工具会被拒绝，Agent 通过
  `ask_operator` 移交；按下 **Take over**，在视图中完成验证，再 **Hand back**，Agent 便会
  在同一标签页继续（空闲的操作员锁或 `ask_operator` 挂起会在
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT`（默认 `15m`）后自动过期）。
  默认情况下共享浏览器以无头模式运行。若要允许操作员完成需要真实浏览器窗口的交互式登录
  （MFA、SSO、WebAuthn、反自动化控件），请用 `-shared-browser-headed` 或
  `ARTEX_BROWSER_HEADED=true` 启动 ARTEX，并在服务器主机上提供 `DISPLAY`
  （挂载 X socket，或 Xvfb + VNC/noVNC 边车）。有头模式下若 `DISPLAY` 为空，启动即失败，
  而不是退回无头模式。原生窗口不在 ARTEX 的接管挂起范围内：在该窗口中的输入不会续期挂起，
  Hand back 也不会关闭窗口。当 Agent 必须在原生交互期间保持暂停时，请使用网页上的
  Take over 控件。配置文件按任务或聊天会话隔离在 `<data>/browser-profiles/<scope>` 下，
  CDP 通过 `--remote-debugging-pipe`（Unix）隔离，位于带每次运行 token 鉴权的服务器代理之后，
  因此 Agent 的 `Bash` 无法直接驱动 Chromium；流量抓取只信任 ARTEX 记录 CA 的 SPKI pin，
  而不是关闭证书校验。残余风险：由于 Playwright MCP 与 Agent 的 `Bash` 运行在同一执行器 UID 下，
  Playwright MCP `--cdp-endpoint` argv 中的每次运行 token 在运行期间可被同 UID 的 Agent 进程读取；
  该 token 在运行结束时立即吊销，Chromium 在 Unix 上不绑定任何 TCP 端口，且服务器 CDP 代理
  在每个 HTTP 请求和 WebSocket 消息上强制校验操作员挂起与有效租约，因此操作员接管无法被绕过。
  已知限制：在 Linux 上，共享浏览器与 Playwright MCP、`playwright-cli` 一样，以
  `--no-sandbox` 运行 Chromium。镜像没有 setuid 沙箱助手（setuid 位被剥离，面板以
  `no-new-privileges` 运行），且 Docker 默认 seccomp profile 不给执行器用户命名空间。
  因此渲染器漏洞只能靠容器和执行器 uid 兜底，而该 uid 可以读取所有任务的转录与工作区：
  只打开你愿意承受此风险的页面，并让镜像跟随 Chromium 安全更新保持最新。
- **经过验证的发现**：finding 带有 POE 等级、验证状态和备注；只有当绑定的证明/响应和
  逐字证据引文支持时，finding 才是 `verified`。引文校验前会先解码 Gzip/deflate 响应体。
  findings 表格支持批量更新状态，报告和导出会在每条 finding 的状态旁展示其证明强度。
- **流量重放**：打开一条已抓取的交换记录，即可从流量详情页重放录制下来的请求
  （方法、URL、头部和存储的响应体）；在仅加载了响应体预览时，重放保持禁用。
- **漏洞复测闭环**：专门的 `retester` Agent 会以可选的固定版本/条件重跑某条 finding，
  记录 `Still reproducible / Fixed / Cannot confirm`，并可自动把 finding 移到
  `Fixed`。原始证据与报告均会保留。
- **报告与导出**：finding、证据和任务归档，流量快照在静态存储时保持加密。

### 不拖慢速度的控制

- **拦截门**：每次工具调用都可以要求人工审批，规则可按 `string`、
  `regex` 或 **argv 前缀** 匹配。一条 argv 规则是 1 到 8 个 token 组成的 JSON 数组（仅
  Bash，例如 `["git","push"]`）；它只匹配解析后前缀与模式完全相等的单条简单命令。
  管道、命令列表、重定向、前缀赋值、子 shell、后台任务、包装程序以及命令/参数替换
  都不匹配；构造上即忽略 flags（`["git","push"]` 覆盖 `git push --force`，但
  `git -C /repo push` 不匹配任何规则）。每次审批都记录决策者：`human`、`rule`、
  `model`、`system` 或 `turbo`。
- **Scope 与目标门**：scope 行定义了覆盖度分母；声明范围之外的资产不会被探索。
  目标门（任务关联了公司或资产规则时默认开启，否则关闭；可在创建时或从任务概览页设置）
  可以拒绝未经批准的目标。它管控的是工具调用声明的目标，而不是沙箱内 worker 的 socket——
  后者由沙箱 egress 列表决定。每次开关切换都会连同操作员、客户端地址、切换前后的设置
  一起记录到任务的活动历史中。
- **Turbo 模式**：按任务的开关，可在创建时或任务概览页设置。通过 Web UI 或
  `POST /api/tasks` 创建的任务默认开启；想自己审查请求，请在表单里关掉它或传入
  `"turbo": false`。内置 MCP 服务器是例外：除非调用传入 `turbo: true`，
  `artex_create_task` 默认保持关闭。开启期间，该任务的审批请求（目标审批与拦截审批）
  会自动通过，而不再等待操作员。每一次都走操作员点击所走的决策流程，并以
  `decided_by: turbo` 记录；目标审批会像点击一样为任务钉住地址，但不创建任何规则或豁免。
  Turbo 不是目标门开关：门保持开启，被 block 或 deny 规则拒绝的目标或调用仍会被拒绝，
  沙箱 egress、平台豁免及其他所有网络控制均不变。Turbo 只在某条 Task Scope 条目落在
  操作员已批准的范围内时才批准它：已批准域名的子域名、已批准范围内的地址或网段、
  操作员已授予的公司。其他任何 Agent 提出的请求都会等待操作员，因为 Agent 读取的是
  目标控制的内容，不应自行扩大测试委托的范围。两类请求始终等待操作员：命中或可能命中
  deny 规则的命令审批（这次询问是为 deny 规则而发，或优先于它），以及持久变更的
  内置审批（自定义工具、MCP 服务器、技能）。关闭 Turbo 只是停止后续自动决策；
  已记录的决策及其钉住的地址会保留到被撤销为止。每次切换都会像门的开关一样记录在
  任务的活动历史中。
- **预算**：`ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` 限制整个任务
  （planner 和 worker）；`ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS`
  限制单次 worker 运行。接近上限时任务进入强制收尾；剩余预算不足以覆盖一个 worker 时
  就不再启动它。只有当剩余预算能同时覆盖 planner 预估和下一个 worker 时才会启动正常的
  planner 轮次；开销超过任务预算加预留量后，最终的目标判定会被跳过，因此超预算的任务
  无法继续消耗。重启后，已记录在 `llm_usage` 中的消耗会被恢复计入。已经处于收尾预留区间内的
  任务只剩那份预留，因此复活后的运行会直接收尾，而不是再启动新的 worker。
  每个 worker 的成本预估在本进程中第一个 worker 完成前都从默认值（50,000 tokens 和
  10 turns）重新开始。
- **噪声调节器**：`ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` 调节 ARTEX 发往
  目标的请求节奏（每主机速率、突发、在途上限、抖动、429/503 退避、短 TTL 的 GET 缓存）。
  设置 profile 后，Agent 还会收到针对已安装扫描器的低慢（low-and-slow）参数说明。
- **不可信输出边界（默认开启）**：工具结果被包裹在带 nonce 标记的分隔符之间，
  让模型把它们当作数据而非指令。用 `ARTEX_UNTRUSTED_BOUNDARY=0` 关闭。

### 资产与覆盖度

- **覆盖台账与力导向覆盖图**：范围内的资产按已测/未测高亮，每个节点上关联
  intent、fact 与 finding。
- **公司级资产图**：跨任务共享、由程序去重，按
  域名 → 子域名 → 服务 → 端点的包含关系组织。
- **ScopeSentry 同步**：按项目或任务从
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 实例拉取资产数据，按公司范围合并进
  资产图供 Agent 探索。

  <details>
  <summary>从 ScopeSentry 同步</summary>

  - 在 **Asset Sync** 页面填写 ScopeSentry 地址和 API key；
  - 按**项目**或**任务**选择目标与资产类型（域名 / 子域名 / IP /
    端口 / 站点 / 端点……）；
  - 导入：行数据按公司资产范围合并，成为资产图的一部分。

  </details>
- **任务分类、模板、关联与归档**，支撑可重复的测试委托。

### 平台

- **带 failover 的 LLM profile**：Anthropic、OpenAI、OpenAI 兼容中转以及免 key 的 Ollama；
  每个任务可配多个 profile 并自动故障转移。
- **token 计量**：按任务、按会话的用量，缓存读/写，以及每次调用的 LLM 记录视图。
- **MCP 服务器、技能、记忆与工作区**：用远程工具和可复用的提示/剧本材料扩展 Agent。
- **可选的 Ghidra 静态分析**：自托管边车为 Agent 提供 `ghidra_*` 工具，用于反编译函数、
  提取字符串并对原生二进制的攻击面排序；见
  [`docs/ghidra.md`](docs/ghidra.md)。
- **Web 搜索**：Agent 的搜索工具使用 Brave、Tavily 或可选启用的 Keenable 后端，
  在 **System → Settings** 中配置，key 静态加密；搜索也可以走自己的代理出口。
- **单一二进制**：Next.js UI 通过 `go:embed` 内嵌；PostgreSQL 是唯一的外部
  依赖。

---

## 安装

> 需要 **PostgreSQL**；探索功能需要 **LLM**（`ANTHROPIC_API_KEY` 或
> `OPENAI_API_KEY`，也可在 UI 中配置）。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

脚本会检测或安装 Docker，然后提供两个选项：**① 全 Docker**（写入 `.env`，构建面板、
runner 和沙箱镜像，启动整个栈）或 **② 本地构建运行**（生成 `config.json`，构建内嵌
二进制并启动）。

打开 **http://localhost:8787**；`/setup` 会要求输入启动时打印的一次性 setup token
（`docker compose logs artex | grep "Setup token"`）。

UI 默认监听 `127.0.0.1`。想从其他机器访问（或在 ARTEX 运行于 WSL 内时从 Windows 访问），
在 `.env` 中设置 `ARTEX_BIND_ADDR=0.0.0.0`（首次认领仍受 setup token 保护），
或保持回环地址并配合反向代理或 SSH 隧道。

### 方式二：Docker（Compose 检出构建或预构建 GHCR 镜像）

用 Docker Compose 从代码检出构建：

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32), optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

两条构建命令都必要：`artex-worker` 和 `artex-egress-proxy` 是由 runner 按任务实例化的
仅构建服务，单纯的 `docker compose up -d --build` 会跳过它们
（随后第一个任务会报 `No such image: artex-egress-proxy:local`，#900）。

检出构建需要 Docker 的 **buildx** 插件（BuildKit）。Docker Desktop 和
get.docker.com 自带；发行版软件包和 Homebrew 的 docker CLI（Colima）可能没有。如果
`docker buildx version` 失败，请安装 `docker-buildx-plugin` 或 `docker-buildx`，macOS 上
可 `brew install docker-buildx`。缺少它时构建会在第一个阶段报
`failed to parse platform` 而停止。

发布工作流会在每个 `v*` tag 上向 GitHub Container Registry 发布多架构镜像
（`linux/amd64`、`linux/arm64`），带 `:latest`、`:v<version>` 和 `:<version>` 标签。
`0.7.1` 已发布，下面的 `docker pull` 无需 GHCR 凭据即可工作；发布工作流会校验
每个已发布镜像都能匿名拉取，否则任务失败。

独立容器需要一个可从容器内访问的既有 PostgreSQL 数据库。
设置下面的 `ARTEX_PG_*` 变量。示例使用 Docker Desktop 的
`host.docker.internal` 访问宿主机上的 PostgreSQL。在原生 Linux Docker Engine 上，
为访问宿主机数据库需在 `docker run` 中加
`--add-host=host.docker.internal:host-gateway`，或使用你数据库服务器可达的主机名。

```bash
docker pull ghcr.io/baarai/artex:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/baarai/artex:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

在 `docker-compose.yml` 和 `docker-compose.ghcr.yml` 中，`POSTGRES_PASSWORD` 会作为
ARTEX 自己的变量传入。服务器会把它百分号编码进连接 URL，因此密码可以包含
`/`、`?`、`%`、`@`、`:` 或空格。在 `.env` 中，含 `#` 的值要加引号，字面 `$`
写作 `$$`。`ARTEX_PG_*` 变量接收原始密码；在 shell 中要加引号。

镜像内置了扫描器工具链（`nmap`、`nuclei`、`httpx`、`katana`、`ffuf`、`dalfox`、
`sqlmap`、`ripgrep`、`curl`、`npm`……）、烘焙进去的 nuclei 模板
（`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`）、随包的 ffuf 字典
（`$WORDLISTS_DIR=/opt/wordlists`：`common.txt`、`api.txt`、`subdomains.txt`、
`params.txt` —— 见 `wordlists/README.md`；更大的上游集合可用
`wordlists/fetch-seclists.sh` 获取）以及内置的 `/app/skills`。下面的 GHCR Compose 文件
会持久化 `./keys` 和 `./data`；它不挂载宿主机 `skills/` 目录，因此使用
镜像内置的技能。

#### 使用预构建镜像的 Compose 栈

`docker-compose.ghcr.yml` 直接以发布镜像运行同一套 ARTEX + PostgreSQL 栈，无需
检出构建。除非用 `ARTEX_IMAGE_TAG` 覆盖，它固定使用 `0.7.2`。首次安装请下载该文件和
`.env.example`：

```bash
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also pulls artex-worker and artex-egress-proxy. The runner
# starts them per task; without them the stack looks healthy but the first task fails.
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

升级镜像前，把目标版本 `docker-compose.ghcr.yml` 中的变更合并进你的本地副本。
保留你的 `.env` 和本地覆盖配置。关于 Landlock，`artex-runner` 环境需要
`ARTEX_LANDLOCK: ${ARTEX_LANDLOCK:-enforce}`。只拉取镜像不会更新旧版
Compose 文件。runner 的启动日志会显示所配置的模式。当 worker 报告
强制降级时，[交互式结果](docs/LANDLOCK.md#interactive-sessions)中会包含
`landlock_warning`。若 worker 在没有 Landlock 时必须拒跑，请设置
`ARTEX_LANDLOCK=required`。

更换模式会在每个任务的下一次命令时替换现有 worker。
要想立即生效强制，请在升级期间停止并移除受影响的 worker。否则它们的
后台进程和交互式会话会继续沿用旧策略。参见
[Landlock 升级步骤](docs/LANDLOCK.md#upgrading)。

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.ghcr.yml` 中 `ARTEX_IMAGE_TAG` 默认为 `0.7.2`；把它设为某个已发布的 tag
（例如 `ARTEX_IMAGE_TAG=0.7.2`）可显式固定版本，或设为 `latest` 跟随浮动。要使用
自定义技能，把它们复制到宿主机目录，并在 `artex` 的 volumes 中加入
`- ./skills:/app/skills`（覆盖内置的 `/app/skills`），同时在 `artex-runner` 的
volumes 中加入 `- ./skills:/app/skills:ro`，让沙箱内命令读到同样的技能。

#### Windows 与 macOS 上的 Docker Desktop

Docker Desktop 在 Linux 虚拟机内运行容器，并把项目的 `./data`、`./keys` 和
`./skills` 宿主机目录以服务器无法加固的 bind mount 形式挂进容器。于是
Agent 隔离自检（fail-closed 降权）会拒绝启动，`artex` 容器在启动时以
`self-test failed ... Bash can create files in /app/data` 反复崩溃重启。启动时服务器
以 root 运行，会对这些路径执行 `chown`/`chmod`，使 uid-10001 的 Agent 执行器无法写入；
但在 Docker Desktop 上做不到：Windows/WSL 强制 bind mount 全局可写
（`0777`）并忽略 `chown`/`chmod`；macOS 则以 `fakeowner` 文件系统提供服务，容器内
报告 `root:root 0755` 却不实际强制，因此 uid 10001 仍能创建文件。
（这也是 `chmod -R go-w` 变通办法在 WSL 上有效、在 Mac 上毫无作用的原因。）

在基础文件之上叠加 `docker-compose.desktop.yml`，把这三个宿主机 bind mount 换成
Docker 管理的命名卷——它们位于虚拟机自己的文件系统内，服务器的权限加固在那里生效，
因此隔离保持**启用**（无需 `-dev-insecure-no-isolation`）：

如果你正在迁移一个**既有 bind-mount 部署**，其 Postgres 数据库中已存有加密的密钥，
请在**首次 `up` 之前**为命名 `keys` 和 `data` 卷注入内容（或设置
`ARTEX_SECRET_KEY`），否则当数据库中有封存密钥而 `keys` 卷为空时，ARTEX 会拒绝启动：

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

然后启动整个栈：

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

后续每一条 `docker compose` 命令（`logs`、`up -d artex`、`down`、
`cp`）都要保持同一对 `-f`：本地构建用
`-f docker-compose.yml -f docker-compose.desktop.yml`，运行预构建 GHCR 镜像时用
`-f docker-compose.ghcr.yml -f docker-compose.desktop.yml`。命名卷在重建后仍然保留，
但 `data` 和 `keys` 不再能在项目路径直接浏览——用
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
检查或备份（`/app/keys` 同理，GHCR 场景把 `-f docker-compose.ghcr.yml` 替换进去）。
`/app/skills` 在卷首次创建时从镜像烘焙的技能注入；有本地检出时可用
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills`
刷新；没有检出的纯 GHCR 安装则可以先停栈（`down`）并删除 `skills`
卷，让下次启动从新镜像重新注入内置技能，或者 bind-mount 一个存放自定义技能的
宿主机目录。**在 Linux 文件系统上的原生 Linux 安装不需要这个叠加层**
——那里宿主机 bind mount 会强制 POSIX 所有权和权限位，因此默认的 `docker-compose.yml`
本就能通过自检并把 `./data`、`./keys` 和 `./skills` 留在宿主机上。（注意：WSL2 内的
Docker Engine 若仓库位于 `/mnt/c` 下，会与 Docker Desktop 一样受 `0777`
bind mount 限制——要么使用这个叠加层，要么把仓库移到 WSL2 原生的 Linux ext4
文件系统上。）

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。
旧版 SSE 服务器通常通过 `GET /sse` 建立事件流，并经
`/message?sessionId=...` 接收 JSON-RPC；把 URL 配置为 `/sse` 并发送
`Authorization: Bearer <token>`。

### 可选：Ghidra 静态二进制分析

一个可选边车在内置的 `ghidra_*` 工具和 `ghidra` 技能后面接入 Ghidra 的
`analyzeHeadless`：从运行目录上传二进制，轮询分析进度，然后反编译函数、
列出字符串并对攻击面排序。二进制只被分析，绝不执行。

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

这个可选叠加层在一个隔离的 `internal: true` Compose 网络（无宿主端口、无出站出口、
`read_only`、`cap_drop: ALL`、`no-new-privileges`、
`pids_limit`/`mem_limit`/`cpus`）上启动按摘要（digest）固定的 `ghidra-headless-rest`
镜像，并把 `artex` 同时接入 `default` 和 `ghidra-internal`
（`ARTEX_GHIDRA_URL=http://ghidra:9090`）。不加叠加层则一切不变，
任何 Agent 都不会获得这些工具。信任边界、工具清单、资源占用与故障排查见
[`docs/ghidra.md`](docs/ghidra.md)。

### 方式三：预构建二进制（Releases）

从 [Releases](https://github.com/BaaRai/ARTEX/releases) 下载对应平台的 zip。其中包含
`artex`、`start.sh`（Windows 上是 `start.bat`）、`skills/` 和
`config.example.json`：

```bash
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

请用 `start.sh` / `start.bat` 启动，而不是 `./artex`：它是守护脚本，会在退避后重启进程。
要放到后台运行：`nohup ./start.sh >artex.log 2>&1 &`。

#### 校验发布产物

每个发布在 zip 旁边附带 `SHA256SUMS` 和 CycloneDX SBOM，
`artex-<tag>.cdx.json`（linux/amd64 二进制中的 Go 模块、前端 `package-lock.json`、
`go.mod`/`go.sum`）。zip 还带有 GitHub 构建溯源（provenance）认证。加入该机制之前发布的版本
两者都没有。

```bash
sha256sum -c SHA256SUMS                           # add --ignore-missing if you downloaded only some zips
gh attestation verify <zip> --repo BaaRai/ARTEX   # built by this repository's release workflow
```

要在 Windows 上校验一个可检查的发布 ZIP，在存放 ZIP 和 `SHA256SUMS` 的目录中
打开 PowerShell：

```powershell
$zip = 'artex-<version>-windows-amd64.zip' # replace with the exact downloaded asset filename
Get-FileHash -LiteralPath $zip -Algorithm SHA256
Get-Content -LiteralPath 'SHA256SUMS'
```

把 `Hash` 值与 `SHA256SUMS` 中该确切文件名旁的校验和比较
（十六进制字母大小写不影响）。如果条目缺失、哈希不一致，或认证校验失败，
在查明原因之前请将该压缩包视为未验证。

[发布工作流](.github/workflows/release.yml)产出的校验和与认证只覆盖其构建的 ZIP 产物。
GitHub 会另行生成 `ARTEX-main.zip` 以及发布页的 "Source code (zip)" 和
"Source code (tar.gz)" 源码压缩包。分支快照会随分支推进而变化，即便是固定
commit 的压缩包，其压缩后的字节也可能随时间不同。参见
[GitHub 源码压缩包说明](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)。

**如果杀毒软件标记了下载文件**，请停止使用被标记的文件，让已隔离或删除的文件保持
该状态，并保持杀毒防护开启。校验和比较只能确认压缩包与发布清单一致，认证的
溯源校验只能确立构建来源。该检出本身仍需单独评估。
在 Windows 上，[保护历史记录](https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app)
页面可提供告警详情。若怀疑已失陷，请按
[SECURITY.md](SECURITY.md#reporting-a-vulnerability) 私下报告。附上确切的下载 URL、
已知的发布 tag 或 commit、检出名称、时间、安全软件及其病毒库版本，以及已获得且不
需要恢复文件的 SHA-256。报告前请隐去敏感信息。

### 方式四：从源码构建单二进制

需要 Node.js >= 20.9（推荐 Node 22 LTS；前端使用 Next.js 16）和 Go。`./build.sh`
会先检查 Node 版本。

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

只有 `-tags embedui` 才会把前端嵌入二进制。

### 方式五：跨平台发布压缩包

`build.sh` 会构建并嵌入前端、剥离调试信息，默认输出 Linux
amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 zip：

```bash
./build.sh --release
# output: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX 默认关闭：自解压二进制可能与某些内核、虚拟化环境或安全策略不兼容。
只有在确认目标运行时支持后才传 `--upx`。

---

## 配置

**数据库**（`config.json`、`ARTEX_PG_DSN` 或 `ARTEX_PG_*` 环境变量——见
[外部 PostgreSQL](#外部-postgresql)）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），或在 UI 的
"LLM Configuration" 页面配置，该页面也可以把本地 Ollama 服务器添加为免 key 的 provider
（格式选 "Ollama"，默认 base URL `http://127.0.0.1:11434/v1`）。可选：
`ARTEX_LLM_PROVIDER`（`anthropic | openai | openai-responses | ollama | bedrock-gateway`）、`ARTEX_LLM_MODEL`、
`ARTEX_LLM_BASE_URL`、`ARTEX_LLM_PROXY`。模型列表与连接测试只会访问公网地址；要测试本地服务器，
把其确切的 `host:port` 加入 `ARTEX_LLM_PRIVATE_ENDPOINTS`（逗号分隔，例如
`host.docker.internal:11434`）。使用自建模型时，关于决定任务能否靠证明完成的四项设置，
参见 [docs/local-models.md](docs/local-models.md)。

关于 ARTEX 存储哪些数据以及如何删除，参见 [LLM 数据留存](docs/llm-data-retention.md)。

**Base URL 陷阱**：Anthropic 格式请填入**不含** `/v1` 的主机地址（例如
`https://api.anthropic.com`）；ARTEX 会自动追加 `/v1/messages`。OpenAI 格式的 provider 会追加
`/chat/completions`（`openai-responses` 则追加 `/responses`），因此其 base **需要**以 `/v1`
结尾（例如 `https://api.openai.com/v1`）。

**Responses 额外参数**：对于 **OpenAI (Responses API)** profile，在 **Extra arguments (JSON)**
中输入一个 JSON 对象，可向每个请求添加顶层字段。ARTEX 会拒绝它已经控制的字段，
包括 `store` 和 `prompt_cache_key`。例如，使用 `gpt-5.6-sol` 的、已获批准的
[Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak) 项目
可以输入 `{"access_programs":{"cyber":"daybreak_blue"}}`。
模型与 access-program 取值请从链接的指南中选择；UI 不会从模型名推断
program。使用前请先测试连接。

**OpenAI 兼容网关**：任何提供 OpenAI 风格
`/v1/chat/completions` 端点的 provider 都可以通过 **OpenAI** 格式使用——无需专门的
格式。创建一个格式为 **OpenAI** 的 profile，把 **Base URL** 设为网关的 `/v1`
根路径，粘贴 key，然后点击 *Model* 旁的 **↻** 按钮加载 provider 的
模型目录（`GET /v1/models`）并选择模型；provider 之后新增的模型会在
下次刷新时出现。例如，位于 `https://api.example.com/v1` 的网关使用其控制台中的
API key。

**Bedrock 网关**：对于暴露 Bedrock `InvokeModel` 和 `InvokeModelWithResponseStream`
路径且接受 bearer token 鉴权的网关，在 System → LLM 中选择 **Bedrock gateway**。
填入网关的 base URL（例如
`https://gateway.example.com/bedrock`）、完整的 Bedrock 模型 ID，并把 token 填在
**Bearer token** 中。如有需要，在 **Custom gateway headers** 中按每行一个
`Name: Value` 填写静态头部。ARTEX 会追加 `/model/{model}/invoke`（或
`/invoke-with-response-stream`），发送 `anthropic_version: bedrock-2023-05-31`，
并解码 Bedrock 的二进制事件流。InvokeModel 可能返回 Anthropic 消息，也可能返回
OpenAI chat completion（`choices[].message.content`，推理内容在
`message.reasoning`）；ARTEX 会把 chat completion 适配成同样的消息形态，
包括它以 `chat.completion.chunk` 帧到达的情况。如果网关以 HTTP 400 拒绝
Anthropic 请求体，ARTEX 会用 OpenAI chat-completion 请求体重试一次，并在后续
请求中保持该格式。模型 ID 需手动输入；该网关
格式没有模型列表操作。token 与自定义头部取值在数据库中加密，且在 UI 中只写不读。
修改网关 URL 需要重新输入 token，因此无法通过改 URL 把已保存的凭据
发送到另一台主机。此格式面向 bearer 鉴权网关；不支持使用 SigV4 凭据直连
AWS Bedrock。

若用环境变量配置，设置 `ARTEX_LLM_PROVIDER=bedrock-gateway`、
`ARTEX_LLM_BASE_URL`、`ARTEX_LLM_MODEL` 和 `ARTEX_LLM_API_KEY`。可选的
`ARTEX_LLM_CUSTOM_HEADERS` 使用同样的按行分隔 `Name: Value` 格式。

**任务归档存储**：默认存本地磁盘。设置 `ARTEX_ARCHIVE_STORAGE=s3` 可把冷任务包
存入 S3 兼容桶，并在校验后释放其本地包空间。已有的本地归档仍可使用。配置、权限、
完整性检查、临时磁盘要求与恢复，参见
[任务归档存储](docs/task-archive-storage.md)。

**并发**：每个任务的工作 Agent 数量，在 "System Settings" 中（默认 3）。

**不可信输出边界（默认开启）**：worker、planner、chat 和主 Agent 的工具结果被包裹在
带 nonce 标记的分隔符之间，让模型把它们当作数据而非指令。未设置或为空时边界开启；
设置 `ARTEX_UNTRUSTED_BOUNDARY=0`（或 `false` / `off` / `no`）关闭。开销：每条
工具结果约 154 字节外加一条系统说明。

**轮询与失败循环**：worker 若重复同一次只读的 Bash 或 WebFetch 调用、两次调用之间
有 sleep、且拿到相同响应，就会暂停等待操作员输入。同样的守护覆盖
`ExecuteExtraTool`（每个延迟的自定义工具和每个 MCP 工具）以及直接的 `mcp__…`
调用。签名由工具名加上其参数的规范化 JSON 指纹构成，因此键顺序和空白无法掩盖重复，
而被包裹的 Bash 或 WebFetch 调用沿用该工具已有的规则。默认情况下，响应变化会开启新的
连击计数，浏览器读取也不例外。自动分类只使用 `mcp__<server>__<tool>` 中的工具部分来识别
等待与写入。多出一个 `__` 会让边界含义模糊并重置连击。
写入（如 `click`、`type`、`fill`、`submit`，或 HTTP
`POST` / `PUT` / `PATCH` / `DELETE`）会中断连击。`SearchExtraTools`、`ask_operator`、
`record_fact` 及其他平台工具始终重置连击。默认是三次重复
（`ARTEX_ANTIPOLL_REPEAT`，整数 2–100；未设置或非法则保持 3）。
设置 `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0`（或 `false` / `off` / `no`）后，额外工具的读取
只按调用签名计数。否则响应必须一致。
`ARTEX_ANTIPOLL_EXTRA_TOOLS` 是逗号分隔的列表，包含额外的精确工具名或以
`*` 结尾的前缀（`browser_*`），针对在 `ExecuteExtraTool` 和 `mcp__…` 之外运行的工具。
要覆盖自动分类，用逗号分隔列出完整工具名。这些列表默认
为空、忽略大小写且不接受通配符。直接调用与 `ExecuteExtraTool` 内的工具请使用同一名称。
不需要单独的 `ARTEX_ANTIPOLL_EXTRA_TOOLS` 条目。

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

读取使用常规响应检查。等待的表现类似 `Sleep`：其结果即使是 `OK` 或空串，
也不会替换上一次读取。写入会重置连击。若一个名称出现在多个列表中，写入优先于等待，
等待优先于读取。`Bash`、`WebFetch`、`Sleep` 以及 `record_fact`、
`knowledge_lookup` 等保留名的固定规则仍然适用。

另有独立的失败循环：同一调用以相同错误失败三次后暂停 worker
（`ARTEX_FAILLOOP_REPEAT`，默认值与取值范围相同），`ExecuteExtraTool` 或 MCP 的失败
按内层工具名计数。两个开关都不改变 Bash 或 WebFetch 的匹配方式。

**噪声 profile（默认关闭）**：`ARTEX_NOISE_PROFILE` 调节 ARTEX 发往目标的请求
（WebFetch、HTTP 自定义工具、enrich 探测）。未设置或 `off` 保持现有行为：不限速、
不缓存。`quiet` = 每主机 2 req/s（突发 4、在途 1），`balanced` = 5 req/s（突发 10、在途 2），
`aggressive` = 20 req/s（突发 40、在途 4）。选定 profile 后会加入抖动、对
429/503 退避（遵循 `Retry-After`、有限重试、仅限 GET/HEAD/OPTIONS）、对相同的在途
GET 去重并短时缓存（60/30/10 秒；绝不缓存
POST/PUT/PATCH/DELETE），并每分钟打印一条每主机噪声日志。`ARTEX_TARGET_USER_AGENT`
为不带 User-Agent 的目标请求设置一个。开启流量抓取后，使用代理的 Bash 命令（curl、wget、
python-requests）也会按同样的速率和抖动逐主机调节，并计入同样的每主机日志。
在途上限、重试与缓存只适用于 ARTEX 自身发出的请求。这是尽力而为，不是安全边界。
nmap 等原始扫描器不被调节，绕过代理的命令（`--noproxy`、删掉代理变量的命令）也不被调节。
关闭抓取时，从 Bash 启动的任何东西都不被调节。低慢提示块在所有情况下都会提供
速率参数说明。
System 设置中的 **Target noise** 卡片可在运行时设置 profile（无需重启）并展示每主机
计数；一经保存，该设置优先于 `ARTEX_NOISE_PROFILE`。

**目标退避与无效扫荡（默认开启，随流量抓取）**：无论噪声 profile 如何，若某主机对
经代理的请求以限流响应（429、带 `Retry-After` 的 503、机器人检查），会得到一段暂停
（`Retry-After`，最多 30 秒），随后一次只发一个请求，随着它恢复正常响应再恢复全速。
`ARTEX_TARGET_BACKOFF=off` 关闭此机制。当 worker 在某主机的多样化路径上连续得到 400
"not found" 且没有一条新路由时，其 Bash 结果会说明这一点；到 1600 时命令会被停止。
出现一条新路由就重新计数。对每个未知路径都以同一页面响应的主机按
"not found" 计数。`ARTEX_NOT_FOUND_STORM` 设置 400 的阈值，`off` 关闭该检测。

**CTF / 实验模式（按任务可选启用）**：`"task_mode": "ctf"`，或任务表单中的
**CTF / lab**，会针对你自己拥有的隔离目标关闭单个任务面向生产目标的节奏规则。Scope、
网络策略、凭据处理和沙箱保持不变。参见 [docs/ctf-mode.md](docs/ctf-mode.md)。

**工具提示（默认开启，随流量抓取）**：当 worker 在 Bash 里手工做出编译工具能精确完成的
事情时，命令结果会点名该工具。同一端点上被 WAF 拒绝（403/406）的三个不同请求指向
RawHTTP 的 `waf_differential`；对一个变化请求的并行副本，或对 `/redeem` 或
`/transfer` 这类路由的三个变化请求，指向 RaceHTTP；一个请求里手工写出的相互冲突的
分帧（`Transfer-Encoding` 与 `Content-Length` 并存，或其中任一出现两次）指向
RawHTTP 的 `desync_probe`。每条提示每个 intent 只给出一次（WAF 类按端点），且绝不中断命令。
`ARTEX_BASH_PREEMPT_REPEAT=off` 会连同循环检测一起关闭这些提示。

**DNS 富化出口（独立边界）**：异步富化引擎直接查询 DNS，不经记录代理，因此配置的
HTTP 代理既不承载也不掩盖这些查询。`ARTEX_DNS_RESOLVERS` 选择解析器：未设置时使用
部署环境的 `/etc/resolv.conf`，`off` 关闭 DNS 富化，逗号分隔的 `IP`、`IP:port` 或
`host:port` 列表则把富化限制在这些解析器内。没有可用解析器时，富化保持禁用，
而不是回退到公共解析器。

**扫描器 User-Agent（按任务可选启用）** 为受支持的目标请求加上稳定的 ARTEX
User-Agent，便于防守方将其与已批准的评估相关联。参见
[配置与 WAF 分诊指南](docs/scanner-user-agent.md)。

**低慢 Agent 指引（默认关闭）**：设置了噪声 profile 后，planner、worker、
主 Agent 和 chat Agent 会收到一段由代码持有的提示块，包含该 profile 的每主机限制和
已安装扫描器的精确速率/延迟参数。它要求它们一次只测一台主机、遇 429/503 退避，
并且绝不为了赶截止时间提高速率。

**运行预算（默认关闭）**：`ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` 限制
一个任务的总消耗（planner 轮次和 worker）；`ARTEX_INTENT_BUDGET_TOKENS` /
`ARTEX_INTENT_BUDGET_TURNS` 限制单次 worker 运行。未设置或 `0` 表示不限。当剩余任务预算
无法覆盖某个 worker 的预估成本（已完成 worker 的平均值，无则 50,000 tokens 和
10 turns）时不启动它。接近收尾预留（5% 与 20,000 tokens 中的较大者，以及 2 turns）时，
任务进入强制收尾：planner 写出总结和最终目标判定，worker 只能做写回。随后若目标达成任务
以 `done` 结束，否则以 `timeout` 结束。只有当剩余预算能覆盖 planner 预估和下一个
worker 的预估时才会启动正常的 planner 轮次；一旦消耗超过任务预算加预留量，最后一轮
planner 会被跳过，任务在没有最终目标判定的情况下落定（`timeout`）。
经验下限：低于 50,000 tokens 时不会启动任何 worker；50,000-70,000 通常只能跑一个
worker 然后收尾；真正的探索要选远高于 70,000 的值。创建账本时，`llm_usage` 中的
planner、worker、judge 和 compactor 行都会被计回上限，包括重启后、以及复活运行
丢掉账本之后。已处于收尾预留区间内被恢复的任务不会再得到新 worker：只剩那份
预留，运行直接收尾。来自 Agent 工具（`set_goals`、`add_intent`）的自动复活会拒绝
已超时、正在落定和预算耗尽的任务；只要没有运行预算耗尽，操作员从控制台或聊天
发起的恢复仍然可用。聊天、目标分解和旁路提问存储在同一任务上，不计入预算。
每 worker 平均值不会被恢复（usage 行没有运行边界），因此在本进程第一个 worker
完成前，预估从默认值重新开始。

**世界模型边车（默认关闭）**：`ARTEX_JEPA_MODE`（`off | shadow | active`）让面板
请可选的 `artex-jepa` 边车对任务记录代理抓到的流量打分，输入是不含机密的
结构化描述。它从不扩大 scope 也不禁止任何请求，缓慢或宕机的边车绝不会阻塞任务。
模型初始未训练：用 `ARTEX_JEPA_RECORD=true` 记录状态转移并先训练它，或下载
已发布的 checkpoint。用 `docker-compose.jepa.yml` 叠加层启动（或 Helm 中的
`jepa.enabled`）；参见 [docs/jepa.md](docs/jepa.md)。

**常用参数**：`./start.sh -addr :8787 -proxy :8788`（`-addr` 前端/API，
`-proxy` 流量记录代理）。

### 外部 PostgreSQL

ARTEX 本就支持外部 PostgreSQL 16+ 实例——`docker-compose.yml` 中的
`postgres` 服务只是随包的默认配置。由于数据库属于启动配置且是系统的唯一事实来源，
UI 中没有运行时数据库切换器：修改环境变量并重启服务器即可指向另一实例。

用完整连接串或单独的字段配置连接：

- **`ARTEX_PG_DSN`**：完整的 PostgreSQL 连接 URL（例如
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`）。设置后它优先于
  `ARTEX_PG_*` 变量，用户名或密码中的 URL 特殊字符由你负责百分号编码。
- **`ARTEX_PG_*` 分字段**（密码包含 `/`、`?`、`%`、`@`、`:` 或空格时推荐——
  ARTEX 会对用户名和密码做百分号编码，并在启动时从环境中移除 `ARTEX_PG_PASSWORD`）：
  - `ARTEX_PG_HOST` — PostgreSQL 主机
  - `ARTEX_PG_PORT` — PostgreSQL 端口（默认 `5432`）
  - `ARTEX_PG_USER` — 数据库用户
  - `ARTEX_PG_PASSWORD` — 数据库密码（原始值，非 URL 编码）
  - `ARTEX_PG_DBNAME` — 数据库名
  - `ARTEX_PG_SSLMODE` — TLS 模式（`disable`、`require`、`verify-ca`、`verify-full`）

#### 不使用内置 `postgres` 服务的 Compose

要在 Docker Compose 下让 ARTEX 连接外部 PostgreSQL 服务器，从 `docker-compose.yml` 中移除
`postgres` 服务、`depends_on` 块和 `pgdata` 卷，并把
`artex` 指向你的数据库：

```yaml
services:
  artex:
    image: ghcr.io/baarai/artex:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # Option A: individual parts (recommended; percent-encodes special characters)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # Option B: full DSN (overrides ARTEX_PG_* when set)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### 本地磁盘占用（`data/`）

把 PostgreSQL 挪到外部主机**不会**把运行时 `data/` 目录移出本地磁盘。
`data/` 仍然存储溢出的 HTTP/TCP 流量块（`data/traffic/_blobs`）、LLM
转录、任务工作文件和本地任务归档，因此若 `data/` 位于小卷上，重负载仍可能填满
宿主磁盘。请把 `data/` 挂载在容量足够的卷上，并考虑设置
`ARTEX_ARCHIVE_STORAGE=s3`（见[任务归档存储](docs/task-archive-storage.md)）
把冷任务归档转移到对象存储。

### 反向代理部署（HTTPS / 仅暴露 443）

前端、API 和 SSE 流共用 8787 端口（二进制默认监听 `127.0.0.1:8787`；Docker
容器发布在 `127.0.0.1`），且活动流默认同源，因此**不需要
`NEXT_PUBLIC_SSE_BASE`**：只暴露 443，把 8787 留在内网。

SSE 保持长时间连接并持续推送，因此代理**必须关闭缓冲**；
否则浏览器能连上却永远收不到事件。

先做明文 HTTP 重定向，让收藏的 `http://` URL 永远不会以未加密方式到达应用：

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

然后是 TLS server：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # 512 MiB combined file limit plus 1 MiB of multipart metadata.
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE essentials: buffering off, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**代理后的登录限流**：登录按客户端 IP 每分钟允许 10 次尝试。经代理后每个请求都来自
代理地址，若不进一步配置，所有用户共享同一配额，攻击者失败 10 次登录就会把包括管理员
在内的所有人封锁最多 15 分钟。保留 `X-Forwarded-For` 这一行，并把
`ARTEX_TRUSTED_PROXIES`（逗号分隔的 CIDR 列表，默认为空）设置为 ARTEX 看到的
代理连接来源地址：

- **nginx 和 ARTEX 都在宿主机上**（二进制、`./start.sh`）：对端是 `127.0.0.1`；启动 ARTEX 时设
  `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`。
- **nginx 在宿主机、ARTEX 在 Docker**（`docker-compose.yml`）：连接从 Docker 网桥网关
  （`172.x` 地址）到达容器，而不是 `127.0.0.1`。用
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'`
  找到它（网络名为 `<项目目录>_default`），把 `ARTEX_TRUSTED_PROXIES=<gateway>/32` 写入
  `.env`，再 `docker compose up -d`。

对位于该列表中的对端，ARTEX 从右往左读取 `X-Forwarded-For`，取第一个不是可信代理的地址；
来自其他对端时该头部被忽略。只信任你自己运行的代理：可信对端可以声称任意客户端地址。

**安全响应头**：每个响应都带 `X-Content-Type-Options: nosniff`、同源
referrer 策略和 `frame-ancestors 'self'` 的 CSP；控制台文档还会附加
`Permissions-Policy` 与 COOP/CORP。`Strict-Transport-Security` 仅在请求被确认为
HTTPS 时发送：直接走 TLS，或来自可信代理的 `X-Forwarded-Proto: https`。上面
同一份列表即可启用它，因此前置 nginx 时，设置 `ARTEX_TRUSTED_PROXIES` 后
443 端口的 server 就会应答 HSTS。

**内嵌控制台**：把 `ARTEX_FRAME_ANCESTORS` 设为逗号分隔的 HTTPS 父级来源列表
（例如 `https://console.example.com`），可让控制平面在 iframe 中展示控制台。
列表非空时，CSP 的 `frame-ancestors` 携带这些来源且省略
`X-Frame-Options`。为空（默认）则保持 `frame-ancestors 'self'` 和
`X-Frame-Options: SAMEORIGIN`。只列出你自己控制的来源：这些来源上的页面可以用
已登录操作员的会话框住控制台。不接受明文 HTTP（CSP 也会匹配其 HTTPS 升级）。

> 只有当 SSE 需要与页面不同的来源（例如专门的子域名）时，才应在**构建时**设置
> `NEXT_PUBLIC_SSE_BASE`（它在 `next build` 期间被烘焙进静态包；在容器运行时
> 设置无效）。

---

## 运维

### 排查空工具调用

在任务的会话转录中，展开受影响的工具调用，对照 **Command** 和
**Output**。`UNTRUSTED_OUTPUT` 标记标示了工具输出的边界。它们是预期存在的，
排查问题期间应保持启用。

- **Command 显示 `{}`。** 记录的工具输入是一个空 JSON 对象。对需要命令参数的工具来说，
  这意味着它的命令参数缺失。确认是哪个模型及版本产生了这次调用。
- **Command 显示 `(empty)` 或 `(failed to load)`。** 转录中没有可展示的输入详情，
  或无法获取。如果会话记录里确实包含命令，请在报告中说明这一不一致。
- **Output 显示 `[]`。** 这是记录的结果正文。在下结论判断实际运行了什么之前，
  先分别检查该行的成功/失败标识及其输入。

对于反复出现的问题，请分享 ARTEX 版本或 commit、模型及版本，以及受影响输入和结果的
脱敏摘录。分享前请移除凭据、目标数据及其他敏感内容。

### 审阅已发布的漏洞公告

CVE 与 GHSA 的审阅流程参见
[审阅已发布的漏洞公告](docs/operator-advisory-review.md)。

### 备份

`scripts/backup.sh` 导出 Postgres 数据库（可选连同数据目录），输出带时间戳并支持轮转：

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **使用 `docker-compose.desktop.yml`（命名卷）时：** `--with-data` 归档的是宿主机
> `./data` 目录，而不是 Docker 管理的 `data` 卷。请直接备份命名卷：
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> （GHCR 场景改用 `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml`），或用
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> 归档（`<project>_data` 是 Compose 项目的 `data` 卷——用
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` 和
> `docker volume ls` 查看卷名；项目的 `keys` 卷同样备份）。

在 `postgres` 服务运行且目标数据库为空的情况下，恢复导出文件：

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

存储的机密（LLM API key、代理与网关自定义头部、MCP 环境变量、任务凭据、通知渠道配置、
聊天 bot token、Brave/Tavily 搜索 key、Web 搜索与全局代理、自定义工具的执行规格、
抓取代理的改写规则）使用 `keys/secret.key` 中的密钥在数据库中加密
（首次启动时生成，权限 0600，与 `jwt.key` 同目录）。**没有该密钥的数据库备份无法恢复这些机密**：
请与导出文件一起单独备份 `keys/`。没有持久磁盘的部署请设置
`ARTEX_SECRET_KEY`（32 字节，base64 或 hex，例如 `openssl rand -base64 32`）。当数据库中
存有加密机密而又没有可用密钥时，ARTEX 拒绝启动。

每日 cron 示例（03:20，操作员 crontab）：

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### 更新与升级

> 升级只更换程序，绝不触碰数据：Postgres 卷 `pgdata`、`./data`
> （流量索引、任务文件、转录）、`./keys`（`jwt.key`、`secret.key`）和 `./skills`
> 都会保留。**无需手动执行数据库步骤**：每次启动时 ARTEX 会先应用其内嵌的
> `schema.sql` 基线，再按依赖顺序应用[待执行迁移](docs/ARCHITECTURE.md#database-migrations)，
> 每个迁移各在一个事务中。重启新二进制即为升级。升级前请备份
> `./data`、`keys/` 和数据库。

> **使用 [Docker Desktop 叠加层](#windows-与-macos-上的-docker-desktop)（Windows/macOS）时**，
> `data`、`keys` 和 `skills` 是命名卷而非宿主机目录。`data` 和 `keys` 以同样的方式跨升级保留，
> 但 `skills` 卷只在首次创建时从镜像注入内容，因此新镜像中更新的内置技能不会进入已有的卷。
> 升级后，要么从本地检出用 `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills` 刷新它，要么——对于没有检出的
> GHCR 安装——先停栈（`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`，本地构建用 `-f docker-compose.yml`），再删除该卷
> （`docker volume rm <project>_skills`，项目卷名通过 `docker compose ... config --volumes` /
> `docker volume ls` 确认），让下次启动从新镜像重新注入内置技能
> （也可以 bind-mount 一个存放自定义技能的宿主机目录）。

**更新横幅（可选启用，默认关闭）**：以 `ARTEX_UPDATE_CHECK=1` 启动 ARTEX，会向
公共 GitHub releases API 查询最新 tag，最多每 24 小时一次（内存缓存；失败的检查
在该窗口内不重试）。当发布的版本更新时，Web UI 显示一条可关闭的横条并链接到 Releases。
该请求只发送 `User-Agent: artex-update-check`。
未设置时，ARTEX 不发起更新请求，也不显示横幅。

#### 从 2026-10-23 之前做的克隆升级

仓库历史在那一天被重写，以从 commit 元数据中去除一个个人邮箱地址。在此之前做的克隆
无法 fast-forward，`./update.sh` 现在会停止，而不是悄悄重新构建过期的代码。
一次性恢复，之后正常升级：

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

你的数据不受影响：`./data`、`pgdata` 卷和 `./skills` 不属于 git 历史。

#### 方式一：一键更新脚本

```bash
cd ARTEX
./update.sh
```

脚本可选执行 `git pull`，然后提供 **① Docker 更新**（重建面板、runner 和
沙箱镜像，再重建 `artex` 和 `artex-runner`）或 **② 本地构建更新**（重建
前端静态资源，再重新编译 `./artex`；重启进程后生效）。

#### 方式二：Docker（Compose 或 GHCR 镜像）

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

`--profile build-only` 构建让按任务的沙箱镜像与检出的代码保持同步，与
`./update.sh` 的行为一致；缺少这一步时，若 pull 改动了 `Dockerfile.worker` 或
`Dockerfile.egress-proxy`，运行中的栈会继续使用旧镜像（#900）。

若直接运行预构建的 `ghcr.io/baarai/artex` 容器，拉取新 tag（`docker pull
ghcr.io/baarai/artex:latest` 或固定的 `:v<version>`），然后用相同的
`/app/data` 和 `/app/keys` 挂载重建容器。若运行的是预构建 Compose 栈，更新命令是：

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### 方式三：预构建二进制

下载新 zip，停止旧进程，覆盖 `artex` 和 `skills/`（保留 `config.json` 和
`data/`），然后重启：

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### 方式四：从源码构建

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# restart ./start.sh
```

---

## 开发

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui`，前端不会被嵌入）
- 前端：`cd web && npm run dev`（`/api` 反向代理到后端，支持热更新）
- 测试：`go test ./...`
- 在本地复现快速 CI 检查：`./scripts/verify.sh`（加 `--full` 跑 `-race` 和静态 Web 构建；
  加 `--security` 跑 `govulncheck`）
- 安全扫描：安装 `govulncheck` 并运行 `./scripts/verify.sh --security`
  （CI 在每次 push 和 pull request 上都会运行它）
- Mock 预览（无后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## 架构

ARTEX 是一个**由 LLM 多 Agent 驱动的自主渗透测试系统**：Go 单体后端
（内嵌 Next.js UI）+ PostgreSQL。Agent 能力来自
[`norma`](https://github.com/Autumn-27/norma) SDK（`agentcore` / `tool` / `permission` /
`harness` / `memory` / `transcript`）。其核心是**双图架构**，外加两种自主性机制：
**worker 之间的过程级信息交换**和 **planner 跨多轮共享的 todolist**。

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出经 `go:embed` 内嵌；任务、资产、探索与覆盖图、流量、人在回路聊天 |
| **server** | `net/http` 路由、JWT 鉴权、SSE；`Manager` 掌管任务、引擎与数据库 store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker 协程；intent 领取、超时/暂停/排空 |
| **agent** | goals / planner / worker / mainagent；`ToolSet` 把双图暴露为 LLM 工具 |
| **db** | PostgreSQL 持久化（pgx）；内嵌 schema 与迁移在启动时应用 |
| **支撑** | 记录型 MITM 代理、审批门、异步富化、MCP/技能/记忆/报告 |

代码级地图（执行流、信任边界、决策）见
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)；启动、配置优先级、
备份与密钥轮换见 [docs/OPS.md](docs/OPS.md)。

---

## 安全

请通过 GitHub Security Advisories 私下报告漏洞；参见
[SECURITY.md](SECURITY.md)。

运行层面的安全特性：

- **静态加密的机密**：LLM key/代理/网关头部、MCP 环境变量、任务凭据、通知配置、
  聊天 bot token、
  搜索 key、代理、自定义工具执行规格、抓取代理改写规则以及流量证据快照，
  都使用 `keys/secret.key`（或 `ARTEX_SECRET_KEY`）以 AES-256-GCM 加密。
  当存在加密数据而又无可用密钥时，ARTEX 拒绝启动。
- **首次认领**：`/setup` 需要启动时打印的一次性 token；UI 默认绑定
  `127.0.0.1`。
- **登录保护**：每客户端 IP 每分钟 10 次尝试，配合 `ARTEX_TRUSTED_PROXIES`
  在反向代理后正确归属客户端。
- **不可信工具输出**：默认对每个 Agent 都封装为数据（提示注入边界）。
- **发布完整性**：发布压缩包带 SHA-256 校验和、CycloneDX SBOM 和 GitHub 构建溯源认证。

---

## 关于本项目

本仓库是 ARTEX 积极维护的社区续作，原作者为 [Autumn-27](https://github.com/Autumn-27)。
它与原项目分道发展，有自己的功能和修复，记录在 [CHANGELOG.md](CHANGELOG.md)，
并沿用相同的 AGPL-3.0 许可证。原仓库已不再公开，因此链接指向作者主页。

---

## 参考与先行工作

- [Cairn](https://github.com/oritera/Cairn)
- 审批详情 UI 借鉴自 [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## 许可证与免责声明

### 开源许可证

本项目基于 **GNU Affero General Public License v3.0 (AGPL-3.0)** 授权；完整条款见
[LICENSE](LICENSE) 文件。

任何人都可以使用、修改和分发本项目，但**衍生作品也必须以 AGPL-3.0 开源**；
特别是，**如果你修改了本项目并通过网络向用户提供（例如作为在线服务），你必须向这些用户
提供相应的完整源代码**。

> **重要**：开源许可证不限制软件的使用方式。下面的使用限制与免责声明是维护者附加的
> 额外条款。

**ARTEX 是一款攻击性安全工具。只能在你拥有或明确授权测试的系统上使用（你自己的实验室、
你组织的资产，或漏洞赏金 / 漏洞披露项目在公告范围和交战规则内的目标）。
任何未经授权的使用都违反本条款。**

### 允许的使用

- 阅读、学习和研究本项目的源代码；
- 在你拥有的系统或隔离的实验环境中运行；
- 在已获授权的漏洞赏金 / 漏洞披露目标上运行，且遵守其公告的范围与交战规则；
- 学术研究与代码审查。

### 禁止的行为

- 未经所有者明确授权，对任何网站、在线服务或联网系统进行扫描、探测、利用或攻击；
- 超出项目公告范围的测试，或违反其交战规则的测试；
- 非法入侵、数据窃取、敲诈勒索、拒绝服务，或任何破坏性或犯罪活动；
- 任何违反你所在国家或地区法律法规的用途。

### 合规责任

用户必须遵守其所在国家或地区关于网络安全、数据保护与计算机犯罪的所有法律法规。
**因使用本工具产生的一切法律责任与后果由用户承担。**

### 免责声明

本项目按"原样"提供，不含任何明示或默示的保证。作者与贡献者对因使用本工具
（无论使用是否得当）造成的任何直接或间接损失、数据丢失、系统损坏或法律纠纷
不承担责任。**下载、安装或使用本项目即表示你已阅读、理解并同意以上全部条款。**

## 容器沙箱（默认 `ARTEX_SANDBOX=required`）

> **破坏性变更：** `ARTEX_SANDBOX` 默认为 `required`。Agent 命令
> （`Bash`、shell、自定义命令/脚本工具）经由 `artex-runner` 在按任务一次性的
> `artex-worker` 容器内执行，而不是在面板容器内。若 `artex-runner` 不可用，
> ARTEX 会拒绝启动任务并暂停正在运行的任务，没有本地回退。若要在本地开发中
> 显式退出，设置 `ARTEX_SANDBOX=off`（启动时记录醒目横幅，并在每个任务的
> 事件日志中写入 `sandbox=off`）。

runner、worker 和 proxy 服务是 `docker-compose.yml` 和 GHCR compose
文件的一部分。`install.sh` 和 `update.sh` 会生成 `ARTEX_RUNNER_TOKEN` 并
构建这三个镜像：

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

手动方式，从源码检出：

```bash
# Set ARTEX_RUNNER_TOKEN in .env once: paste after ARTEX_RUNNER_TOKEN= what the
# next command prints. Compose runs no command it finds in .env.
openssl rand -hex 32
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

`.env` 中形如 `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` 的一行会让这些
字符本身成为 token，每次安装都相同。面板和 `artex-runner` 在发现 token
包含 `$(` 或 `${` 时拒绝启动。

从已发布的镜像：

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` 仍作为兼容叠加层保留，供既有命令使用；
但不再必需。

runner API、按任务的内部网络、HTTP/SOCKS5 egress 白名单代理以及安全边界，
参见 [`docs/SANDBOX.md`](docs/SANDBOX.md)。

