**简体中文** | [English](./README.en.md)

# redocker

> 自托管的 Docker 拉取加速代理：全栈 MoonBit 原生服务 + 内嵌 Rabbita 管理后台。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

redocker v2 通过一个绑定到你自己域名的 **MoonBit 原生单二进制**，代理 Docker Hub 及其它 registry（ghcr.io、quay.io、registry.k8s.io、gcr.io、mcr.microsoft.com 等）。把 Docker 指向它，即可加速 / 解锁镜像拉取 —— 一个二进制 + 一条 Caddy 反代即可跑起来，无需维护任何外部服务。同时提供多用户管理、朋友共享、流量配额与一次性临时密钥，以及零托管的私有 GHCR 透传。

## 功能特性

- **全栈 MoonBit** —— 共享 `core/` 同时编译到 **Native**（自托管单二进制）与 **JS ESM**（Vercel 适配层）；管理后台用 MoonBit `rabbita` 编写并**内嵌**进服务器二进制。
- **多用户与朋友共享** —— 每个用户独立的**事务性流量配额**（月 / 总量 / 单密钥三级），**一键临时密钥**（TTL + 配额 + 即时吊销）。
- **私有 GHCR 双模式**：
  - **模式 A（平台托管）**：每个用户存放自己的 `read:packages` 经典 PAT（用 **ChaCha20-Poly1305 带 AAD 加密落盘**，严格按用户隔离）；管理员可签发**单仓库** `share` 密钥，无需暴露自己的 PAT。
  - **模式 B（零托管透传）**：`ghcr-<slug>.<BASE_DOMAIN>` 通过 `<slug>` 完成鉴权与流量计量，把客户端 `docker login` 的 PAT **原样转发给上游、不落盘**。
- **双认证模式**（共享同一张 `*.<BASE_DOMAIN>` 通配符 TLS 证书，全部为单层子域名）：
  - **Apex（`<BASE_DOMAIN>`）**：标准 `docker login`，覆盖 Docker Hub、公开 GHCR/Quay/K8s、个人托管的私有 GHCR、以及有作用域的私有共享。
  - **镜像子域名（`<slug>.<BASE_DOMAIN>`）**：免登录公开镜像源，可直接写进 `/etc/docker/daemon.json` 的 `registry-mirrors`。
  - **管理后台（`admin.<BASE_DOMAIN>`）**：独立源，`__Host-rdk_session` Cookie + CSRF 保护。
- **流式**分发镜像层，白名单上游（不是开放中继）。

## 快速开始（自托管，推荐）

### 1. 配置 DNS

在托管你 `BASE_DOMAIN` 的 DNS 服务商处加两条记录，都指向你的服务器：

| 记录 | 类型 | 值 |
| --- | --- | --- |
| `BASE_DOMAIN`（如 `docker.mirror.example.com`） | `A`（或 `AAAA`） | 你的服务器 IP |
| `*.<BASE_DOMAIN>`（如 `*.docker.mirror.example.com`） | `A`（或 `AAAA`） | 你的服务器 IP |

> 通配符记录用于签发 `*.BASE_DOMAIN` 通配符 TLS 证书，覆盖 apex、`admin.*` 以及所有镜像 / 透传子域名。

### 2. 配置服务器环境

```bash
cp deploy/.env.server.example deploy/.env.server
openssl rand -hex 32   # 生成 REDOCKER_MASTER_KEY
```

编辑 `deploy/.env.server`，至少填好：

- `REDOCKER_BASE_DOMAIN` —— 你的 apex 域名（如 `docker.mirror.example.com`）。
- `REDOCKER_MASTER_KEY` —— 上一步 `openssl rand -hex 32` 的输出（64 位十六进制）。
- `REDOCKER_INIT_ADMIN_USER` / `REDOCKER_INIT_ADMIN_PASS` —— 首次启动时创建的初始管理员账号，登录后请尽快改密。

> [!WARNING]
> **`REDOCKER_MASTER_KEY` 一定要和 SQLite 数据库分开备份**（例如放进密码管理器）。它不在数据库里；一旦丢失，数据库里加密存储的数据（如用户 PAT）将无法恢复。`deploy/.env.server` 含有明文密钥与管理员密码，不要提交到版本库。

### 3. 配置 Caddy

```bash
cp deploy/Caddyfile.example deploy/Caddyfile
```

Caddy 通过 ACME **DNS-01** 校验签发通配符证书（`*.<BASE_DOMAIN>`）。官方 `caddy:2` 镜像不含任何 DNS 插件，因此项目用 `deploy/Caddyfile.Dockerfile` 构建了内置 Cloudflare DNS 插件的自定义镜像（需在 `deploy/Caddyfile.Dockerfile` 中换成 Aliyun 插件即可，见 `deploy/Caddyfile.example` 顶部注释）。

Caddy 只需要两个变量，放入 `deploy/.env`（已被 gitignore），不要和服务器混在一起：

```bash
# deploy/.env
REDOCKER_BASE_DOMAIN=docker.mirror.example.com
CF_API_TOKEN=你的-Cloudflare-API-Token   # Zone → DNS → Edit 权限
```

> [!NOTE]
> `REDOCKER_MASTER_KEY` 只会传给 `redocker` 容器（通过 `env_file: .env.server`），**永远不会**暴露给 Caddy 容器。

### 4. 启动

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

服务器监听内部网络 `0.0.0.0:8787`，**不发布到公网**，只能由 Caddy 访问（端口 `80`/`443` 由 Caddy 发布）。

### 5. 登录管理后台

打开 `https://admin.<BASE_DOMAIN>`，用初始管理员账号登录，然后：

1. 添加你的 GHCR PAT（`read:packages` 权限）。
2. 创建用户与密钥（personal / share / mirror / passthrough）。
3. 复制后台生成的登录与拉取命令。

## 使用示例

### Apex：登录并拉取

```bash
# 用管理后台创建的密钥登录（复制后台给出的命令）：
docker login docker.mirror.example.com

# Docker Hub（匿名或登录后按你的账号计额度）：
docker pull docker.mirror.example.com/library/alpine:latest

# 公开 GHCR / Quay / K8s（路径首段即 registry）：
docker pull docker.mirror.example.com/ghcr.io/owner/public-image:tag
docker pull docker.mirror.example.com/registry.k8s.io/pause:latest

# 私有 GHCR（模式 A：平台托管 PAT；personal 密钥或精确单仓库 share 密钥）：
docker pull docker.mirror.example.com/ghcr.io/owner/private-image:tag
```

### 公开镜像源（registry-mirrors）

在 `/etc/docker/daemon.json` 里把镜像子域名填进 `registry-mirrors`：

```json
{
  "registry-mirrors": ["https://<slug>.docker.mirror.example.com"]
}
```

然后 `sudo systemctl restart docker`，正常 `docker pull` 即可。

> [!NOTE]
> **为什么 `daemon.json` 不会带上 `docker login` 的凭据？** `registry-mirrors` 是 Docker Hub（`docker.io`）的**透传缓存**：守护进程把镜像源当作匿名上游，只把 `docker.io` 的公开命名空间重写到镜像域名，**从不**向镜像源转发你的 registry 登录凭据。因此镜像子域名出于安全考虑只提供**公开镜像**——它没有、也拿不到任何私仓凭据。

### 私有 GHCR（零托管透传）

不把 PAT 交给平台、仍要拉私有 GHCR 镜像时，用透传子域名：

```bash
echo <GHCR_PAT> | docker login ghcr-<slug>.docker.mirror.example.com -u <用户名> --password-stdin
docker pull ghcr-<slug>.docker.mirror.example.com/owner/private-image:tag
```

客户端 `docker login` 的 PAT 被**原样转发给 ghcr.io**，redocker 不存储它；`<slug>` 只用于鉴权与流量计量。

## SQLite 备份与恢复

```bash
# 在线备份（WAL 安全，无需停服）：
scripts/backup-sqlite.sh \
  --db /var/lib/docker/volumes/deploy_redocker_data/_data/redocker.db \
  --out-dir /var/backups/redocker --keep 14
```

恢复：停掉服务，把备份的 `.db` 文件覆盖回 `deploy_redocker_data` 卷里的 `redocker.db`（同时删除旧的 `redocker.db-wal` / `redocker.db-shm`），再重新启动。

> [!IMPORTANT]
> 备份脚本用 SQLite 的在线备份 API（`.backup`），可在 WAL 模式下不停服运行；但**务必把 `REDOCKER_MASTER_KEY` 单独备份**——它不在 `.db` 文件里。

## Vercel 兼容模式（次级 / 旧版）

redocker v2 仍可通过 `vercel_bridge/` 编译出 **JS ESM** 运行在 Vercel 上，但仅建议用于**测试或临时**场景。

> [!WARNING]
> **Vercel 可接受使用政策（AUP）/ 合理使用政策限制代理用途**，且免费额度按共享 IP 与带宽计。日常或生产使用请自托管上面的 Native 服务。

```bash
npm run build:vercel-core   # 编译 vercel_bridge 到 src/generated/redocker_core.js
```

Vercel 模式严格无状态，采用**失败即关闭（fail-closed）**的鉴权环境变量：

| 变量 | 说明 |
| --- | --- |
| `PROXY_AUTH_SECRET` | 只要配置了 `PROXY_TOKEN` / `PROXY_USERS` 就**必填**，至少 **32 字节**（如 `openssl rand -hex 32`）。禁止复用 `PROXY_TOKEN` 或用户密码；缺失 / 过短直接 HTTP 500。 |
| `PROXY_TOKEN` 或 `PROXY_USERS` | 二者**最多配一个**（都配则失败关闭）。`PROXY_TOKEN` 是单一共享密码（任意非空用户名均可）；`PROXY_USERS` 是 `{"用户":"密码"}` JSON 对象。 |
| `BASE_DOMAIN` | 把 host 路由钉在编译进核心的基准域名上（如 `mirror.example.com`）；未设置时保留旧式子域名启发式。 |
| `AUTH_MODE` | `public` 显式关闭鉴权并保持旧版公开透传行为；未设置且无 `PROXY_TOKEN`/`PROXY_USERS` 时也保持公开行为。 |
| `ALLOW_AUTH_REDIRECT` | `1` 时允许认证模式下 HTTPS blob 重定向。 |

> `PROXY_AUTH_SECRET` 与 `PROXY_TOKEN` / `PROXY_USERS` 一起出现时，代理进入只读鉴权模式：仅允许 `GET`/`HEAD`（外加 `POST /v2/auth`），`/v2/auth` 签发短时无状态 `rdk1.` token。其余旧版变量（如 `DOCKER_USERNAME` / `DOCKER_PASSWORD`、`EXTRA_REGISTRIES`）见 `.env.example`。

## 配置参考

**自托管服务端**（`deploy/.env.server`，见 `deploy/.env.server.example` 完整注释）：

| 变量 | 说明 |
| --- | --- |
| `REDOCKER_LISTEN` | 监听地址，容器内保持 `0.0.0.0:8787`。 |
| `REDOCKER_DB` | SQLite 文件路径（`.env.server.example` 为 `/data/redocker.db`；服务端未设置时回退 `./redocker.db`，容器 `WORKDIR /data`）。 |
| `REDOCKER_BASE_DOMAIN` | 公开基准域名，**必填**。 |
| `REDOCKER_MASTER_KEY` | 64 位十六进制主密钥，**必填**。 |
| `REDOCKER_INIT_ADMIN_USER` / `REDOCKER_INIT_ADMIN_PASS` | 首次启动初始管理员。 |
| `REDOCKER_TRUSTED_PROXIES` | 仅信任这些反代的 `X-Forwarded-*`（`.env.server.example` 为 `172.30.0.0/24`，与 compose 固定子网一致；未设置时不信任任何代理头）。 |
| `REDOCKER_SQLITE_SYNC` | `NORMAL`（默认）或 `FULL`。 |
| `REDOCKER_EXTRA_REGISTRIES` | 可选：逗号分隔的额外上游 registry 主机名（不含端口）。 |
| `DOCKER_HUB_FALLBACK_USER` / `DOCKER_HUB_FALLBACK_PAT` | 可选 Docker Hub 兜底账号，**默认关闭**。 |
| `REDOCKER_UPSTREAM_OVERRIDES` | 仅测试用：JSON 覆盖上游端点。 |
| `REDOCKER_ALLOW_PRIVATE_UPSTREAM` | 仅测试用：设为 `1` 允许私网/回环 HTTP 上游；生产保持关闭。 |

## 开发与测试

```bash
moon test --target native core server    # 原生目标测试
moon test --target js core web           # JS 目标测试
bash scripts/build-assets.sh             # 构建前端 / 桥接资源（默认同时构建 vercel + server）
npm run test:unit                        # 确定性路由 / 鉴权测试（mock 网络）
node --test test/mock-upstream.test.mjs  # mock 上游自检
node test/e2e-v2-protocol.mjs            # 端到端协议 / 安全 / 配额验收（见文件头环境变量）
```

## 工作原理

共享 `core/` 里的主机路由、仓库归一化与策略求值，同一套逻辑分别编译进 Native 服务器（自托管）与 JS ESM 适配层（Vercel）。Apex 与镜像子域名按路径首段决定上游 registry（无点号则默认 Docker Hub）；`ghcr-<slug>` 透传子域名则把 registry 钉死在 ghcr.io。上游 registry 白名单内建（`core/repo.mbt`），不可配置为开放中继。

## 限制

- **公开镜像为主** —— 镜像子域名（`registry-mirrors`）天然只能服务公开镜像，见上文说明。
- **私有 GHCR 需要上游凭据** —— 模式 A 托管 PAT 或模式 B 客户端透传，二者取其一。
- **无服务端缓存** —— 每次冷拉取都是实时回源（依赖 Docker 本地缓存缓解）。

## 许可证

[MIT](./LICENSE)
