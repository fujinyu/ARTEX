# 参与贡献

[English](CONTRIBUTING.md) · [Deutsch](CONTRIBUTING.de.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · [简体中文](CONTRIBUTING.zh.md)

> 本文档是 [CONTRIBUTING.md](CONTRIBUTING.md) 的简体中文译文。如内容存在差异，以英文原版为准。

## 首次贡献

- **分享反馈。** 先在 [开放的 issue](https://github.com/BaaRai/ARTEX/issues) 中查找是否已有相同的问题或提案，如有新的细节请在该 issue 中补充。提出新想法时，请说明你想完成什么，以及什么能让它变得更容易。
- **报告问题。** 请附上简短的复现步骤和相关的环境信息。对于 UI 问题，一张去除敏感信息的截图和浏览器版本会有帮助。发布前请删除凭证、私有 URL 和敏感的任务数据。
- **报告安全问题。** 不要为漏洞创建公开 issue；请按照 [SECURITY.md](SECURITY.md) 的说明私下报告。
- **提交一个小改动。** 文档修正或聚焦的 UI 改进是很好的起点。请先查看 [开放的 pull request](https://github.com/BaaRai/ARTEX/pulls) 以确认没有重复的工作，并在 PR 中引用相关的 issue，方便读者找到讨论。

## Pull request

- **每位贡献者最多同时保持 7 个开放的 pull request。** 仓库通过 GitHub 的 pull request 创建上限来强制执行此限制，草稿也计入其中：达到上限时，请先关闭或合并一个再开启新的。审查是人工的、一次一个变更，因此一次性提交大量变更会让队列难以管理，拖慢包括你在内的所有人。如果你还有更多变更排队，请开一个 issue 把它们列出来，并等待当前 PR 完成审查。
- **每个 PR 只做一件事。** 如果变更包含相互独立的部分，请拆分为少数几个 PR，并在每个描述中说明其余部分依赖什么。
- **让每个 PR 保持可审查。** 拆分独立的部分，并在每个描述中说明其余部分依赖什么。目标是每个 PR 一个连贯的变更，而不是任意的行数限制。大型机械性变更（本地化文件、文档、生成代码、测试夹具）在有键一致性检查、schema 检查或测试验证的情况下是可以接受的；请说明你如何验证。如果 PR 大到无法可靠地审查或审计，它会带上 `feature` 标签被搁置，我们会请你按子系统拆分。PR 是审查的单位，而不是功能的单位。
- **涉及安全、并发和数据库的改动要保持小。** 这些改动会逐行审查，并在合并前经过自动化审计；请尽早拆分，并把有风险的部分隔离出来。
- **每个 PR 都会得到首次回复。** 被搁置的 PR 会保持开放；响应拆分请求后再次请求审查。重复或被取代的 PR 会被关闭，并说明原因以及取代它的 PR 编号。
- **重叠的工作先到先得。** 当两个或更多 PR 处理同一个 issue 或同一个修复时，最早的 PR 获得优先机会。请把审查意见发表在那个 PR 上，并给作者留出处理的时间。只有在较早的 PR 被放弃或无法修复时，才合并后来的重复 PR，或由维护者提交替代 PR。替代时，请在关闭评论中说明，并为原作者署名致谢。
- **描述你的变更。** 说明问题所在、行为的变化以及你测试了什么。没有描述的 pull request 会被直接要求修改（request for changes）。
- **保持勾选 "Allow edits by maintainers"。** 从个人 fork 提交 pull request 时请保留维护者编辑复选框为勾选状态，这样维护者可以直接在你的分支上解决小冲突或做细微润色，无需来回沟通。
- **不要编辑 `CHANGELOG.md`。** 变更日志由维护者在发布时更新；`main` 分支推进很快，不动 `CHANGELOG.md` 可以避免不必要的合并冲突。
- **Provider 支持保持通用。** 任何兼容 OpenAI 或 Anthropic 的端点都可以通过模型配置（model profile）使用；针对某个 provider 的便利功能应以中立预设（名称和 base URL）或文档配方（recipe）的形式加入，不要包含厂商 logo、推广码、写死的厂商端点或厂商专属的环境变量。新增一种传输格式（wire format）需要：schema 迁移、配置保存/加载测试以及实时连接测试。

## 检查 Web 应用

使用 Node 22，并在仓库根目录运行
`bash scripts/verify.sh --web-only --keep-going`。这会检查 TypeScript
并运行 `web/package.json` 中的每一个 `test:*` 脚本。失败汇总会给出
重新运行每个失败检查的命令。省略 `--keep-going`
则会在第一个失败处停止。

加上 `--full` 可运行 Biome 和静态构建。Biome 需要使用 LF
换行的检出（checkout），静态构建需要使用 POSIX shell。要复现干净的 CI
安装，请先运行 `(cd web && npm ci)`。除非 lockfile 更新，
验证脚本会复用已有的 `web/node_modules`。

在内存受限的主机（RAM 小于 4 GiB）上，可在 `web/` 中用
`NEXT_BUILD_CPUS=1 npm run build:static` 限制构建并发数；要在本地
快速并行运行全部 Web 单元测试套件，请在 `web/` 中运行
`node scripts/run-tests.mjs`。

每新增一个 `test:*` 脚本，都要在 `.github/workflows/ci.yml` 的
`web` 任务（job）中添加对应的 `npm run test:…` 步骤。运行
`bash scripts/test-verify.sh` 可以在不安装依赖的情况下检查本地命令与
CI 命令是否一致。

## 检查 Go 依赖

主要的 CI 任务和发布构建使用 `go.mod` 中的 Go 版本。在构建之前，CI 和
`scripts/verify.sh --go-only` 会先运行 `go mod tidy -diff`
以报告过期的模块文件，再运行 `go mod verify`
检查已下载的模块缓存是否被改动。如果第一项检查出现差异，请使用项目指定的
Go 版本运行 `go mod tidy`，并把 `go.mod` 与 `go.sum`
的变更放在一起审查。如果在已有的 Windows 检出中 `go.sum`
的每一行都显示为已变更，请改用 LF 换行保存后重新检查。

在 Git Bash 或 WSL 中，如果 `PATH` 里找不到 `go`，`scripts/verify.sh`
会尝试使用 `go.exe`；如果找不到 `gofmt`，会尝试使用 `gofmt.exe`。
如需覆盖这两个选择，请把 `GO_CMD` 或 `GOFMT_CMD`
设置为可执行文件名或路径（不带参数）。例如，显式选用 Windows 版工具：

```bash
GO_CMD=go.exe GOFMT_CMD=gofmt.exe bash scripts/verify.sh --go-only
```

## 更新 Docker 镜像锁定（pin）

Dockerfile 和 `docker-compose.yml` 中的 PostgreSQL 服务使用可读的 tag
后跟摘要（digest）。请定期审查这些锁定项，关注上游的安全更新。刷新某个锁定项
时，运行 `docker buildx imagetools inspect <image>:<tag>`
并使用顶层索引（index）摘要。在提出更新之前，确认该索引包含
`linux/amd64` 和 `linux/arm64`。请在 PR 中记录旧摘要和新摘要，
方便审查者验证变更。

## Issue

- 一个 issue 只报告一个问题。请附上版本号或 commit、你执行的命令以及你预期的结果。

## 安全

- 不要为 ARTEX 自身的漏洞创建公开 issue。请遵循[私下报告说明](SECURITY.md#reporting-a-vulnerability)。
