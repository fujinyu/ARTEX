# 安装 ARTEX

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [Deutsch](INSTALL.de.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · [简体中文](INSTALL.zh.md)

> 本文档是 [INSTALL.md](INSTALL.md) 的简体中文译文。如内容存在差异，以英文版为官方参照。

ARTEX 是自托管的。官方支持的部署方式是 Docker Compose，它可以同时启动 ARTEX 和 PostgreSQL。探索（exploration）功能需要 LLM API 密钥，但控制台无需密钥即可启动，之后也可以在 UI 中添加。

| 方式 | 需要 | 适用场景 |
| --- | --- | --- |
| 一键脚本 | 带 Compose v2 的 Docker，或 Go 1.26 和 Node 22 | 希望由脚本自行选择 Docker 或本地构建 |
| Docker Compose | Docker Engine 28+ 或 Docker Desktop、Compose v2、buildx | 希望查看并控制每一个步骤 |
| 预构建二进制或源码构建 | Go 1.26、Node 22、已有的 PostgreSQL、以 root 启动的 Linux | 无法运行 Docker，或想要单个二进制文件 |

## 要求

- 带有 Compose v2 插件和 buildx 插件的 Docker Engine。Docker Desktop 已包含两者。缺少 buildx 时，从检出目录构建会在 `failed to parse platform` 处停止。
- 当其 API 套接字可以作为 Unix 套接字访问时，Rootless Podman 可以作为容器引擎使用。runner 在其容器内始终连接 `/var/run/docker.sock`，Compose 从 `ARTEX_DOCKER_SOCK` 挂载主机侧；`install.sh` 和 `update.sh` 会解析 rootless Podman 套接字（`podman info`）、校验它并写入 `.env`。对于其他引擎路径，请自行设置 `ARTEX_DOCKER_SOCK`。rootless Podman 下的任务网络、cgroup 限制、端口发布和工作区所有权尚未验证（#799，#742 的后续项），因此脚本仍只给出警告，而不声称完全支持。
- PostgreSQL 16 由 Compose 文件启动。本地二进制或独立容器需要已有的数据库。
- 用于探索功能的 Anthropic 或 OpenAI 兼容 API 密钥。可以设置在 `.env` 中，或之后在 **System, LLM** 中设置。
- 主机上端口 8787（控制台）和 8788（录制代理）空闲。

## 方式 1：一键脚本，推荐

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

选择 **1) all-Docker**。脚本会创建 `.env`、启动整套服务并打印 URL。在受支持的 Linux 发行版上，它还可以安装 Docker。

打开 <http://localhost:8787>。首次访问时，`/setup` 会要求输入启动时打印的一次性设置令牌：

```bash
docker compose logs artex | grep "Setup token"
```

## 方式 2：Docker Compose 手动安装

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # 设置 POSTGRES_PASSWORD，可选设置 LLM 密钥
# 同时设置 ARTEX_RUNNER_TOKEN：它为空时 Compose 会拒绝启动
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

`ARTEX_RUNNER_TOKEN` 在 `.env.example` 中是故意留空的：它是面板与 runner 共享的密钥，因此每次安装都需要自己的值。在第一条 `docker compose` 命令之前，把 `openssl rand -hex 32` 打印的内容粘贴到 `ARTEX_RUNNER_TOKEN=` 之后。在可能没有 `cp` 和 `openssl` 的 PowerShell 中，同样两个步骤是：

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # 保留已有的 .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # 把输出粘贴到 ARTEX_RUNNER_TOKEN= 之后
```

两条构建命令都必不可少：`artex-worker` 和 `artex-egress-proxy` 是仅供构建的服务，runner 会按任务实例化它们，而普通的 `docker compose up -d --build` 会跳过它们（导致第一个任务以 `No such image: artex-egress-proxy:local` 失败，#900）。

打开 <http://localhost:8787>，粘贴设置令牌，然后设置控制台密码。

检查整套服务：

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` 无需会话即可应答 `{"ok":true}`。`docker compose port` 应显示 `127.0.0.1:8787`。

### Windows 和 macOS 上的 Docker Desktop

Docker Desktop 提供主机 bind mount 的方式会使 agent 隔离自检失效，因此 `artex` 容器可能以 `self-test failed` 陷入重启循环。叠加具名卷配置文件：

```bash
# 在本检出目录中执行 — 仅供构建的沙箱镜像需要显式构建 (#900)：
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

后续命令（`logs`、`up -d artex`、`down`）也要使用同一组 `-f`。在 Windows 上，`./install.sh`（Git Bash）会通过在 `.env` 中设置 `COMPOSE_FILE` 自行叠加该 overlay，后续的 `docker compose` 命令和 `./update.sh` 都会读取它。如果 `./keys` 中已有 bind-mount 部署的密钥，它会保持 `COMPOSE_FILE` 未设置：先按下文 README 章节所述初始化卷，再设置它。WSL2 内的 Docker Engine 且仓库位于 `/mnt/c` 下时存在同样的问题：请使用该 overlay，或把检出目录移到 WSL2 原生文件系统上。关于迁移已有的 `keys` 和 `data` 目录，参见 README 的 [Docker Desktop on Windows and macOS](README.md#docker-desktop-on-windows-and-macos) 章节。

### 从其他机器访问

控制台默认绑定 `127.0.0.1`。当 ARTEX 运行在 WSL 中、需要从 Windows 访问，或需要从远程服务器、其他主机访问时，可以保留 loopback 绑定并使用隧道：

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

然后在你自己的机器上打开 <http://localhost:8787>；或者有意将其暴露出去：

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

只在防火墙或反向代理之后再暴露它。设置令牌保护的只是首次运行的认领（claim），而不是之后的控制台。

## 其他安装途径

- 预构建二进制和发布归档：参见 [Installation](README.md#installation) 的方式 3 和 5。
- 从源码构建二进制：参见同一章节的方式 4。
- 预构建 GHCR 镜像：`0.7.1` 及之后的版本已发布，可匿名拉取；参见
  [Compose stack from the prebuilt image](README.md#compose-stack-from-the-prebuilt-image)。
- Kubernetes：[`deploy/helm/artex`](deploy/helm/artex/README.md) 中的 Helm chart 运行面板、PostgreSQL 以及使用 Kubernetes 后端的沙箱 runner：每个任务在自己的 pod 中运行，且不会挂载容器运行时套接字。它需要 Kubernetes 1.31 或更新版本、能强制执行 NetworkPolicy 的 CNI，以及 0.7.2 或更新版本的镜像。

## 故障排查

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose 在构建或启动任何内容之前停止，因为 `.env` 缺失，或其 `ARTEX_RUNNER_TOKEN=` 行为空。`.env.example` 不带令牌，只有 `install.sh` 和 `update.sh` 会生成一个。请在检出目录中运行 Compose，若 `.env` 不存在则创建它，并按[方式 2](#方式-2docker-compose-手动安装)所示设置令牌（其中包含 Windows 用的 PowerShell 命令）。要粘贴打印出来的值本身：Compose 不会执行 `.env` 中的任何命令，因此像 `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` 这样的行会在启动时被拒绝。

如果 `.env` 中已有令牌但报错依旧，说明 shell 自身有一个空的 `ARTEX_RUNNER_TOKEN`，而 Compose 会先读取 shell 再读取 `.env`。用 `unset ARTEX_RUNNER_TOKEN` 移除它，PowerShell 中用 `Remove-Item Env:ARTEX_RUNNER_TOKEN`。

### `http://localhost:8787` 没有应答

1. `docker compose ps` 必须显示 `postgres` 和 `artex` 处于运行状态，而不是重启中。
2. `docker compose port artex 8787` 必须显示一个映射。如果什么都没打印，说明你启动的是错误的 Compose 文件，或某个 override 移除了端口。
3. 在 Docker 主机上执行 `curl -sS http://127.0.0.1:8787/api/health`。如果返回 `{"ok":true}`，说明 ARTEX 已经启动，问题出在网络或浏览器。
4. 阅读启动日志：`docker compose logs --tail=120 artex`。不要分享设置令牌。
5. 如果浏览器不在 Docker 主机上，参见[从其他机器访问](#从其他机器访问)。

### `artex` 容器陷入重启循环

在日志中查找 `self-test failed` 或 `crash`。在 Docker Desktop 上，或在 WSL2 的 `/mnt/c` 下使用 Docker Engine 时，请使用 [Desktop overlay](#windows-和-macos-上的-docker-desktop)。在原生 Linux 上，检查 `./data`、`./keys` 和 `./skills` 是否位于强制执行 POSIX 所有权的文件系统上，而不是 Windows 挂载或 9p 挂载。

### SELinux 拒绝对 `./data`、`./keys` 或 `./skills` 的访问

在 SELinux 处于 enforcing 模式的 Fedora、RHEL、Rocky 或 Alma 上，bind mount 需要标签。叠加可选启用的 overlay：它为 `./data` 和 `./keys` 应用私有的 `:Z` 标签，使只有 ARTEX 容器能读取密钥；为沙箱 worker 也要读取的 `./skills` 应用共享的 `:z` 标签：

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

不要给 `./data` 或 `./keys` 加 `:z`：共享标签会让主机上的其他容器读取加密密钥。基于同样的原因，不要把密钥放进 `./skills`。共享标签还会在其他容器的进程中、于 `./skills` 文件权限允许的范围内允许其写入。

`./skills` 中的文件仍可能带有沙箱 worker 无法读取的标签。在面板中创建的技能（新技能，或其中的新文件）可能获得面板容器的私有标签，而在主机上移动进 `./skills` 的文件会保留它原来的标签（`mv` 和 `cp -a` 会保留标签，覆盖复制到已有文件也是如此；只有在其中新建或新复制的文件才会获得共享标签）。重启容器不能可靠地解决此问题：Podman 会跳过对它已经重新标记过的卷再次重标。请在主机上对整个目录树重新打标（若 `./skills` 是符号链接，`-H` 会跟随它），然后检查文件是否显示 `container_file_t:s0`：

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### `docker buildx version` 失败

安装 buildx 插件：

- Debian/Ubuntu：`sudo apt-get install docker-buildx-plugin`
- Fedora：`sudo dnf install docker-buildx-plugin`
- 使用 Colima 的 macOS：`brew install docker-buildx`

### 本地构建以 `agent isolation self-test failed` 停止

在 Docker 之外启动的二进制（`./install.sh` 方式 2、`./start.sh`、`./artex`）会以非特权执行器（uid 10001）身份运行 agent 进程，而当该隔离无法被检查时，启动会 fail-closed（失败即关闭）：

- `the server is not root` 或 `the privilege drop is off`：以 root 身份启动 ARTEX，例如 `sudo ./start.sh`。
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`：密钥目录就是 `artex` 二进制所在的目录，而服务器会把该目录设为 0700，导致执行器无法运行该二进制。从本检出的构建默认使用二进制旁边的 `keys/`。对于较旧的构建，先把已有的 `jwt.key` 和 `secret.key` 移入 `keys/`（缺少 `secret.key` 将无法解密已存储的密钥），并对二进制所在目录执行一次 `chmod 755`，然后用 `ARTEX_JWT_KEY_DIR="$PWD/keys"` 启动它。

### `fork/exec /usr/bin/bash: no such file or directory`

agent 的 Bash 工具在执行你的命令之前会先启动 `bash`，因此你的命令从未运行过。这是主机或镜像的问题，不是命令错误。在容器内或主机上检查：

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

如果缺少 bash 请安装它（Debian/Ubuntu 上 `apt-get install -y bash`，Alpine 上 `apk add bash`）。如果只有 `/bin/bash` 存在，以 root 执行 `ln -s /bin/bash /usr/bin/bash` 创建期望的路径，或使用自带 bash 的官方 Docker 镜像。修复后重启 ARTEX。

### 右上角显示 `dev`

`dev` 表示该构建没有携带版本戳，而不是说你用了不同的分支。在当前 main 上通过 `install.sh` 或 `update.sh` 构建的检出，会用 `git describe` 盖上 `ARTEX_VERSION`、用 `git rev-parse HEAD` 盖上 `ARTEX_REVISION`。要确认一个较旧本地构建的身份，请在构建它的检出目录中运行 `git describe --tags --always --dirty` 或 `git rev-parse HEAD`。如果检出目录已经不在了，剩余的标识只有镜像 ID 和构建日期。

### 端口 8787 或 8788 已被占用

停止占用端口的进程（`ss -ltnp | grep 8787`），或在 `docker-compose.yml` 中修改映射的主机侧。容器侧保持 8787 不变。

### 我丢失了设置令牌

令牌会在启动时打印。从当前容器日志中再次读取：

```bash
docker compose logs artex | grep -i "setup token"
```

如果首次设置已经完成，请改用控制台密码。重启整套服务不会重置已有密码。

### 无法拉取 GHCR 镜像

`ghcr.io/baarai/artex:0.7.2` 无需 GHCR 凭据即可拉取。`denied` 错误意味着标签拼写有误，或早于首次发布：把 `ARTEX_IMAGE_TAG` 设为已发布的标签（`0.7.2` 或 `latest`），或使用[方式 2](#方式-2docker-compose-手动安装)中的检出构建。

## 更新与备份

检出构建用 `./update.sh` 更新；或在 `git pull` 之后，用[方式 2](#方式-2docker-compose-手动安装)中的两条 `docker compose … build` 命令重建镜像（带 `--profile build-only` 的那条也会重建按任务的沙箱镜像），再运行 `docker compose up -d`。备份 PostgreSQL、`./data` 和 `./keys`：参见 [Backups](README.md#backups)。没有 `keys/secret.key` 的数据库转储无法恢复已加密的密钥。

## 寻求帮助

提交安装问题时，请附上你的操作系统、Docker 配置、安装方式、`docker compose ps` 的输出、确切的错误信息以及最近 120 行日志。请先移除设置令牌、密码、API 密钥和目标数据。Issue 表单会要求填写这些字段。
