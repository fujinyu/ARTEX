# 安全策略

[English](SECURITY.md) · [Deutsch](SECURITY.de.md) · [日本語](SECURITY.ja.md) · [Русский](SECURITY.ru.md) · [简体中文](SECURITY.zh.md)

> 本文档是 [SECURITY.md](SECURITY.md) 的简体中文译文。如内容存在差异，以英文版为准。

## 支持版本

ARTEX 是一款自主渗透测试工具。安全修复仅面向最新的官方发布线提供。`main` 分支不视为稳定发布，可能随时变更。

只有最新发布线会获得安全修复。旧版本不提供修复，请升级到最新发布版本。

注意事项：
- 报告漏洞前，请先升级到最新发布版本。
- Fork（分支仓库）、基于任意提交构建的自定义版本以及修改过的版本不在官方支持范围内。

## 报告漏洞

**请勿为安全漏洞创建公开 Issue。**

登录 GitHub 并使用[私密漏洞报告表单](https://github.com/BaaRai/ARTEX/security/advisories/new)。你也可以从仓库的 **Security and quality** 标签页，经由 **Advisories** → **Report a vulnerability** 进入。这是唯一的报告渠道。

请包含以下内容：
- 漏洞的描述及其预期影响。
- ARTEX 版本和/或提交哈希（commit hash）。
- 运行环境（操作系统、Docker/本地、PostgreSQL、LLM 提供商等）。
- 最小化复现步骤（PoC）。
- **已移除敏感数据**的日志、截图或示例流量。
- 如有，请提供修复建议。

**请勿发送**真实的第三方数据、凭据、令牌、客户数据或未脱敏的敏感内容。

## 范围与授权测试

ARTEX 是一款攻击性安全（offensive security）工具。仅可针对以下对象进行测试：
- 你在实验室或本地环境中自有的 ARTEX 部署；
- 你拥有的系统；
- 以书面形式明确授权的目标（漏洞赏金、渗透测试合同等）。

未经明确授权，严禁对第三方系统进行测试、扫描或利用。违反该原则的报告可能在不采取任何措施的情况下被关闭。

## 受信输入与范围强制

ARTEX 信任 `ingest_bbot` 读取的扫描器输出文件（`output.json`）。范围相关事件（scope-relevant events）中携带的 `scope_distance` 字段是扫描器自身的判定结果，会被原样摄取：扫描器按其自身的 `-s`/`--no-scope` 配置标记为范围内的（in scope）事件，会被视为范围内而不会针对 ARTEX 的规则集重新校验。

资产插入（asset insertion）实际强制执行的信任边界是 `insert_assets`，它会将每个候选项通过 `EvaluateAssetGate` 检查：阻断规则（block rules）始终生效，且在配置了任务允许清单（allow-list）时会强制执行该清单。被拒绝的候选项会以该资产的 `insertion forbidden` 错误形式返回，且绝不会被插入，因此无法到达任务执行环节。`ingest_bbot` 结果中的 `in_scope_not_asset` 是另一个计数：指属于范围内但不属于资产类型的事件（如发现项 findings 等）。

已接受的缺口（accepted gap）：当任务没有允许清单时，没有可应用的允许规则（阻断规则仍然生效），任何携带在未被子级阻断的范围内事件上的主机都会作为资产进入图谱。仅依赖扫描器范围规则的运维者，应为每个任务配置允许清单，或在把 `output.json` 喂给 ARTEX 之前先对其进行审查。将摄取的事件与 ARTEX 自身的规则集进行交叉核对，会改变现有扫描器配置对这些运维者的含义，因此这被视为一个有意为之的设计议题（见 #317），而非已接受的漏洞。

## 出站模型列表查询 (`POST /api/llm/models`)

`POST /api/llm/models` 会从请求中提供的提供商端点和可选 HTTP 代理获取模型列表。默认情况下，ARTEX 仅允许其主机只解析到公网 IP 地址的 `http` 和 `https` URL（阻断回环地址、RFC1918 私网、IPv6 唯一本地地址 `fc00::/7`、链路本地/云元数据地址（如 `169.254.169.254`）、未指定地址与组播地址、运营商级 NAT `100.64.0.0/10`、基准测试区间 `198.18.0.0/15`、`192.0.0.0/24` 以及保留网段 `240.0.0.0/4`；NAT64 `64:ff9b::/96` 或 6to4 `2002::/16` 地址按其内嵌的 IPv4 地址判定），并在重定向时和实际拨号（dial）时执行同样的检查。端点返回的非 200 响应只报告其状态码；不返回其响应体。内置的本地 Ollama 默认值（`http://127.0.0.1:11434/v1`）仅当请求为 `ollama` 提供商将 `base_url` 留空时才被允许。

在 LAN 或 Docker 网桥上运行自托管 LLM 网关或 Ollama 的运维者，可以通过 `ARTEX_LLM_PRIVATE_ENDPOINTS` 允许特定端点，它是一个以逗号分隔的精确 `host:port` 条目列表（例如 `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`）。`host:port` 与某个条目匹配的 URL 允许解析到回环或私网地址，或 `100.64.0.0/10`、`198.18.0.0/15` 中的地址（overlay 网络、fake-IP 解析器），同时协议（scheme）限制、链路本地/云元数据阻断、上述其他保留网段以及重定向校验仍然生效；其余一切仍被拒绝。将 `ARTEX_LLM_PRIVATE_ENDPOINTS` 保持未设置或为空，则维持严格的仅公网策略。`0.0.0.0/8` 在其他情况下同样被拒绝，但列入清单的端点允许解析到该网段中唯一的 `0.250.250.254` 地址，即 OrbStack 赋予 `host.docker.internal` 的地址。

## Agent 进程隔离

### 管理网络目标

在 `ARTEX_SANDBOX=required` 下，任务出站流量（egress）会拒绝 `100.64.0.0/10` 和
`fd7a:115c:a1e0::/48`，包括 IPv4 映射形式以及标准的 NAT64/6to4 形式。
即使是精确的任务 CIDR 或 `0.0.0.0/0` / `::/0` 也无法开放这些网段。
这适用于 worker 代理和使用 `sandbox.EgressPolicy` 的面板工具；
它不会为 sandbox-off 执行或外部浏览器/MCP 服务增加网络遏制。请将这些服务
置于其自身的网络策略之后。

通知 HTTP/SMTP 和 Telegram 聊天桥接在建立连接时拒绝相同网段。
对于自托管集成，请将 `ARTEX_NOTIFY_PRIVATE_ENDPOINTS` 设置为逗号分隔的
精确 `host:port` 条目，例如 `relay.example:443,[fd7a:115c:a1e0::42]:8443`。
增删条目后，请使用更新后的环境变量重启面板。
使用 Compose 时需重建面板容器：`docker compose restart` 会保留旧的环境变量。
例外主机名必须是 ASCII（国际化域名请使用 Punycode）且大小写不敏感；
末尾的点必须匹配，因为它会改变 DNS 搜索行为。
端口为必填项，包括默认端口。
IPv6 字面量可以包含接口 zone，例如
`[fd7a:115c:a1e0::42%eth0]:443`（使用字面量 `%`，而非 URL 编码的 `%25`）。
zone 区分大小写且必须完全匹配；带 zone 的条目不会
授予对无 zone 地址或另一接口的访问权限。
无效条目不授予任何权限。此设置只开放管理网段，
不开放回环/链路本地/元数据目标。`ARTEX_NOTIFY_ALLOW_LOCAL` 不会
开放管理网段。到已配置解析器的 DNS 解析以及
消息中包含的 dashboard 链接仍可正常工作。

LLM 集成保留其独立的 `ARTEX_LLM_PRIVATE_ENDPOINTS` 策略。
两个服务允许清单都不会授予任务工具访问权限。此前已划入范围的
管理网络目标在升级应用后将被拒绝。

进行升级时，请停止受影响的任务执行并终止其旧的 worker 与
代理容器/Pod，确认它们已经终止；保留 workspace
数据卷。请一并升级所有面板副本、runner、代理镜像和 Kubernetes
chart，并确认没有旧的面板进程残留。
仅重启 runner 是不够的：Kubernetes 可能以先前的镜像和环境
接管仍在运行的代理，且 Docker 的恢复清理可能失败。
在恢复受影响任务的命令之前，请重建并验证其沙箱：
代理必须使用更新后的镜像，且 `ARTEX_NEVER_CIDRS` 必须包含上述管理网段及
内嵌形式。在 Kubernetes 上，还需验证每个任务的 NetworkPolicy 已排除这些网段；
Helm 的准入检查只校验对象写入，不会更新已存在的 Pod。仅凭 Readiness
不足以验证这些拒绝：请针对受控的测试夹具（fixtures）进行验证。
另外还需验证：即使任务范围包含受控的管理目标，面板工具仍会拒绝它，
并验证在没有匹配端点例外时面板通知会被拒绝。
若替换或验证失败，请保持任务停止。

CGNAT 与其他网络共享；这些网段并不能识别所有 tailnet
路由。子网路由器可能暴露其他前缀。自定义受保护 CIDR 和
任务级例外不在本初始策略范围内；与此无关的 RFC1918
范围与通知行为保持不变。

### Executor 隔离

服务器以 root 运行，但 agent 启动的进程（Bash、交互式 shell、自定义工具和 stdio MCP 服务器）以 `-exec-uid` 和 `-exec-gid` 设定的非特权 uid 与 gid（默认 10001）运行。它们可写的只有各自的运行目录及其主目录（`<data>/exec-home`）。任何 agent 的工作目录都不会是另一个的祖先目录：主 agent 和 planner 在 `tasks/<id>/main` 中工作，worker 在 `tasks/<id>/i<N>` 中，会话（chat）在 `sessions/<id>` 中。它们的父目录（`tasks/`、`sessions/` 和 `tasks/<id>`）为 root:root 0755，因此 executor 无法在其中创建、重命名或删除条目，只有叶子目录与 executor 组共享（setgid，0775）；在权限降级（drop）生效时，服务器会逐级创建且不跟随符号链接。在 `ARTEX_SANDBOX=required` 下，`tasks/<id>` 同时也是任务容器的 `/workspace`，容器以 executor uid 运行：当任务的某个 agent 启动时，服务器将其设为 root、属组为 executor 组、权限 3775（setgid 且 sticky），因此容器可以在其中添加条目，但不能重命名或删除运行目录。`artex-runner` 在启动容器时仍会把该目录交给该 uid，因此在任务的下一个 agent 启动之前，其进程也可以重命名运行目录。在本布局之前任务已在 `tasks/<id>/` 下直接拥有的条目（上传文件、主 agent 写入的文件）不会被移动，并在启动时和归档恢复时再次与 executor 组共享，因而进行中的任务也是如此；而 `tasks/<id>` 本身保持 root:root 0755：主 agent 的新运行目录 `main/` 在其首轮时是空的，早期产物仍保留在 `tasks/<id>/` 下，只能通过 Bash 访问。`keys/`（`jwt.key`、`secret.key`）、配置文件和 MITM CA 密钥仅 root 可读，且服务器的环境块不再携带 `ARTEX_PG_DSN`、`ARTEX_SECRET_KEY`、LLM API 密钥或 LLM 代理与基础 URL（Linux）。agent 的文件工具（Read、Write、Edit、MultiEdit、LS、Glob、Grep）在服务器内部运行，但只能到达运行的工作目录；对 worker 而言还包括其任务的 `shared` 目录；且仅对 Read、LS 和 Grep 而言，还包括该运行自身任务或会话的溢出（spill）目录（见下文）：路径通过 `os.Root` 打开，因此指向其他位置的绝对路径、`..` 以及指向外部的符号链接都会被拒绝，经由任何符号链接到达的工作目录也会被拒绝。executor 无法替换运行目录或其任何父目录，因此仍存在的竞态是 `EvalSymlinks` 检查与打开运行目录内文件之间的窗口中的替换（swap），而 executor 只能在叶子目录内做到这一点（所有 executor 进程具有相同身份，因此这是任意叶子，绝不包括叶子本身或其父目录）。`ingest_bbot` 也通过同样的遏制机制读取其文件。自定义工具脚本只有在 executor 权限降级生效时才受保护：此时它们被写入 `<data>/exec-scripts`，这是一个 root 所有的目录，executor 可读但无法更改；降级禁用时它们仍写入运行目录下的 `.tools/`。命令输出溢出（超过大小上限的工具调用完整输出，由 Norma 在服务器内部写出）遵循同一规则：降级生效时，它们被写到运行目录之外、按任务或会话划分的 root 所有目录 `<data>/spill/tasks/<id>` 或 `<data>/spill/sessions/<id>`（root 所有、属 executor 组、0750，位于 root:root 0755 的父目录之下），该目录会随任务一并删除和归档，或随会话删除。executor 无法在其中创建、重命名或删除条目。Norma 以 0600 写出溢出文件，服务器在工具调用返回时将其改为 root 所有、属 executor 组、0640：agent 通过 Read、LS 或 Grep 以绝对路径读取它，或者在 shell 能看到数据目录的情况下用 Bash 读取。文件工具从运行（run）而非路径获取任务或会话，因此其他任务或会话的溢出会被拒绝，且 Write、Edit、MultiEdit 和 Glob 在那里也会被拒绝。同一任务的所有 agent 共享其溢出目录。降级禁用时，溢出仍写到运行目录下的 `cmd-output/`。残留风险（此处未闭环）：其他按路径进行的 root 读写仍然敞开，executor 放置的符号链接可能重定向这些操作，因此 root 可能在工作区之外读写。具体包括 `ingest_scan_output`（一次按路径进行的 root 读取）、`tasks/<id>/main/uploads/` 或 `sessions/<id>/uploads/` 目录下的会话上传、任务归档打包（先 `lstat` 再按路径 open），以及 Norma 在服务器内部写到 `os.TempDir()/norma`（`<tmp>/norma/<session>/tasks/`）下的后台任务输出——这不是 ARTEX 选择的路径：降级生效时，服务器会在启动时（在任何 agent 进程运行之前）以 root:root 0755 创建该目录，并在它是符号链接或不是目录、或已存在的 `<tmp>/norma` 是 executor 可写的目录时拒绝启动（这可能导致此前正常的启动被拒绝；运维者的处理办法是删除该目录，或将 `TMPDIR` 设为 executor 无法写入的目录；ARTEX 绝不修改或删除该目录），但如果该位置已在其他属主下存在一个目录，则会照原样使用，并在日志中给出警告。`TMPDIR` 必须是 root 控制的路径：启动检查会跟随 `TMPDIR` 并只检查 `<tmp>/norma` 及其直接父目录，因此位于 executor 可写目录之下的符号链接或祖先目录不会被检测到，POSIX ACL 也不会被检查。`ask_operator` 的镜像暂存（staging）限制得比上述更窄。它用 `Mkdir` 创建 `tasks/<id>/uploads` 并用 `Lstat` 校验（符号链接或任何非目录都会被拒绝），为副本使用以 `O_EXCL` 和模式 0640 创建的随机名称 `ask-operator-<unixnano>-<8 hex>.<ext>`，因此绝不覆盖已有文件，并且只有当路径的 `Lstat` 与已打开文件的 `Stat` 一致（`os.SameFile`）时才打开源文件。此处仍存在的风险：检查与打开之间，运行目录内部的一个目录组件可被替换为符号链接，因此 root 仍可能读取运行目录之外的文件并暂存其副本；在启动前或归档恢复前就已存在的 `uploads/` 目录会与 executor 组共享并保持组可写，因此已写出的暂存副本可能事后被替换，运维者可能看到另一张镜像；在 `fs.protected_hardlinks=0` 下，指向 executor 无法读取的文件的硬链接会被复制；以及在 `Lstat` 之后替换进来的 FIFO 会阻塞该调用。Docker 镜像中没有 setuid 程序，且 `docker-compose.yml` 设置了 `no-new-privileges`。这些是遏制层（containment layer），而不是沙箱：executor 仍然可以读取数据目录下全局可读的文件，在网络允许时可以访问回环 API 和数据库，并使用平台赋予它的任何凭据。持久化工具（自定义工具、MCP 服务器、技能）默认需要运维者批准。

### 内置破坏性命令规则

预置的 `[built-in]` 破坏性命令拦截规则（覆盖 `rm -rf`、关键系统路径、`find -delete`、`shutil.rmtree`、磁盘擦除、SQL drop 以及破坏性 HTTP 请求）是针对常见及误操作破坏性命令写法的纵深防御（defense-in-depth）触发线，并非详尽的、syscall 级别的安全边界。在不受限制的解释器中或通过任意脚本运行的命令，可以执行等效的文件系统或状态变更而不必匹配每一条模式。依赖硬性文件系统与进程遏制的运维者，必须在 `ARTEX_SANDBOX=required` 下运行（按任务隔离的 worker 容器，根文件系统只读、仅 `/workspace` 可写）。Landlock 强制在 `artex-runner` 上通过 `ARTEX_LANDLOCK` 单独配置：其默认的 `enforce` 模式在 worker 无法强制执行 Landlock 时会降级为不受限制运行并给出警告，因此要求 Landlock 必须失败即关闭（fail-closed）遏制的运维者，还必须在 runner 上设置 `ARTEX_LANDLOCK=required`，并验证 worker 内核/运行时的 Landlock 支持。

## 你可以期待什么

这是一个以尽力而为（best-effort）方式维护的开源项目。我们力争在约一周内确认收到报告并保持信息同步，但无法保证具体的响应或修复时限。

## 报告被接受后

- 我们会创建一个私密的 **GitHub Security Advisory** 用于协调。
- 包含修复的版本发布后，我们会指明该版本。
- 如果漏洞符合条件，我们可能申请 **CVE**。
- 如你愿意，我们会在公告中署名致谢你或你的组织。
- 默认披露时间：修复可用后 **90 天**，或经双方同意提前。如果该漏洞正在野（in the wild）被利用，我们可能提前披露。

## 报告被拒绝后

我们会说明原因，例如：
- 这是预期行为，而非安全漏洞。
- 超出 ARTEX 的范围（例如问题出在 LLM 提供商、PostgreSQL、Docker 或浏览器）。
- 信息不足以复现。
- 报告仅声称「该工具可被滥用」，而没有指出 ARTEX 中的具体技术缺陷。

在合适的情况下，我们可能把报告转为公开的加固（hardening）Issue 或功能请求。

## 范围之外

以下通常**不**被视为 ARTEX 的安全漏洞：
- 针对你不拥有或未获授权测试的系统进行的攻击或扫描。
- 没有实际影响的自我 XSS（Self-XSS）、垃圾信息或暴力破解。
- 大规模 DoS/DDoS 或资源耗尽攻击。
- 针对维护者或用户的社会工程学攻击。
- 仅存在于第三方依赖中、不影响 ARTEX 的问题。
- 「ARTEX 可用于攻击系统」的报告——在用户持有合法授权时，这是渗透测试工具的本性，不是漏洞。
- 没有具体安全影响的请求头缺失或加固配置缺失。

## 避风港（Safe Harbor）

我们欢迎合乎伦理的安全研究。如果你遵循本策略且仅在授权范围内测试，我们不会针对你的善意研究采取法律行动。这不免除你所在司法辖区适用的法律义务。

## 披露政策

- 在修复可用之前或协调披露期结束之前，不得公开漏洞细节。
- 未经维护者同意，不得发布公开 PoC。
- 如果在合理时间内未收到回复，请在披露前先在上述联系渠道提醒我们。

感谢你帮助让 ARTEX 更安全。

## 密钥轮换与失败即关闭启动

- **失败即关闭启动（Fail-closed startup）**：ARTEX 在启动时会收紧密钥目录权限为 `0700`
  （抵消掩盖镜像内 `0700` 的宿主机 bind mount），在
  `IsolationSelfTest` 中验证 `keys/`、`jwt.key`、`secret.key` 和 `config.json`
  对 executor UID 不可读，并在隔离检查失败时拒绝启动，
  除非显式设置了 `ARTEX_ALLOW_UNISOLATED=1`。
- **密钥轮换（Secret rotation）**：使用 `scripts/rotate-secrets.sh`（见 `docs/OPS.md`）
  原子地轮换 `jwt.key` 和 `secret.key`，在单个事务中重新加密数据库中
  所有静态密钥，并使所有活动 JWT 会话失效。
