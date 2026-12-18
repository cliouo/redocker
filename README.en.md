[简体中文](./README.md) | **English**

# redocker

> A self-hosted Docker pull-through proxy: full-stack MoonBit Native server + embedded Rabbita admin UI.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

redocker v2 mirrors Docker Hub and other registries (ghcr.io, quay.io, registry.k8s.io, gcr.io, mcr.microsoft.com, …) through a single **MoonBit Native binary** bound to your own domain. Point Docker at it to speed up or unblock image pulls — one binary plus one Caddy reverse proxy, nothing else to run. It also provides multi-user management, friend sharing, traffic quotas, one-click temporary keys, and zero-custody private GHCR passthrough.

## Features

- **Full-stack MoonBit** — a shared `core/` compiles to both **Native** (self-hosted single binary) and **JS ESM** (Vercel adapter); the admin console is written in MoonBit `rabbita` and **embedded** in the server binary.
- **Multi-user & friend sharing** — per-user **transactional traffic quotas** (monthly + total + per-key), **one-click temporary keys** (TTL + quota + instant revocation).
- **Private GHCR, two modes**:
  - **Mode A (platform-managed)**: each user stores their own `read:packages` classic PAT (**ChaCha20-Poly1305 encrypted at rest with AAD**, strictly isolated per user); admins can issue exact single-repo `share` keys without exposing their PAT.
  - **Mode B (zero-custody passthrough)**: `ghcr-<slug>.<BASE_DOMAIN>` authenticates & meters via `<slug>` and forwards the client's own `docker login` PAT **straight upstream without storing it**.
- **Dual authentication modes** (all single-level subdomains under one `*.<BASE_DOMAIN>` wildcard TLS cert):
  - **Apex (`<BASE_DOMAIN>`)**: standard `docker login` for Docker Hub, public GHCR/Quay/K8s, personal managed private GHCR, and scoped private shares.
  - **Mirror subdomain (`<slug>.<BASE_DOMAIN>`)**: login-free public mirror for `/etc/docker/daemon.json` `registry-mirrors`.
  - **Admin console (`admin.<BASE_DOMAIN>`)**: isolated origin with `__Host-rdk_session` Cookie + CSRF protection.
- **Streaming** layer distribution; whitelisted upstreams (not an open relay).

## Quick Start (self-hosted, recommended)

### 1. Set up DNS

Create two records pointing at your server, for the zone hosting your `BASE_DOMAIN`:

| Record | Type | Value |
| --- | --- | --- |
| `BASE_DOMAIN` (e.g. `docker.mirror.example.com`) | `A` (or `AAAA`) | your server IP |
| `*.<BASE_DOMAIN>` (e.g. `*.docker.mirror.example.com`) | `A` (or `AAAA`) | your server IP |

> The wildcard record backs the `*.BASE_DOMAIN` wildcard TLS certificate covering the apex, `admin.*`, and every mirror / passthrough subdomain.

### 2. Configure the server environment

```bash
cp deploy/.env.server.example deploy/.env.server
openssl rand -hex 32   # generate REDOCKER_MASTER_KEY
```

Edit `deploy/.env.server` and at minimum fill in:

- `REDOCKER_BASE_DOMAIN` — your apex domain (e.g. `docker.mirror.example.com`).
- `REDOCKER_MASTER_KEY` — the output of `openssl rand -hex 32` above (64 hex chars).
- `REDOCKER_INIT_ADMIN_USER` / `REDOCKER_INIT_ADMIN_PASS` — the initial admin created on first boot; change it after first login.

> [!WARNING]
> **Back up `REDOCKER_MASTER_KEY` separately from the SQLite database** (e.g. in a password manager). It is not stored in the DB; losing it makes encrypted data (such as user PATs) unrecoverable. `deploy/.env.server` holds plaintext secrets and the admin password — never commit it to version control.

### 3. Configure Caddy

```bash
cp deploy/Caddyfile.example deploy/Caddyfile
```

Caddy obtains the wildcard certificate (`*.<BASE_DOMAIN>`) via the ACME **DNS-01** challenge. The official `caddy:2` image ships no DNS provider, so `deploy/Caddyfile.Dockerfile` builds a custom image with the Cloudflare DNS plugin (swap in Aliyun in that Dockerfile — see the comments at the top of `deploy/Caddyfile.example`).

Caddy needs only two variables; put them in a gitignored `deploy/.env`, separate from the server secrets:

```bash
# deploy/.env
REDOCKER_BASE_DOMAIN=docker.mirror.example.com
CF_API_TOKEN=your-cloudflare-api-token   # Zone → DNS → Edit permission
```

> [!NOTE]
> `REDOCKER_MASTER_KEY` is passed only to the `redocker` container (via `env_file: .env.server`) and is **never** exposed to the Caddy container.

### 4. Start it

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

The server listens on the internal network at `0.0.0.0:8787`, is **not published** to the public internet, and is reachable only from Caddy (which publishes ports `80`/`443`).

### 5. Log into the admin console

Open `https://admin.<BASE_DOMAIN>` and sign in with the initial admin account, then:

1. Add your GHCR PAT (`read:packages` scope).
2. Create users and keys (personal / share / mirror / passthrough).
3. Copy the login and pull commands the console generates.

## Usage Examples

### Apex: log in and pull

```bash
# Log in with a key created in the admin console (copy the command it prints):
docker login docker.mirror.example.com

# Docker Hub (anonymous, or authenticated against your own account quota):
docker pull docker.mirror.example.com/library/alpine:latest

# Public GHCR / Quay / K8s (the first path segment is the registry):
docker pull docker.mirror.example.com/ghcr.io/owner/public-image:tag
docker pull docker.mirror.example.com/registry.k8s.io/pause:latest

# Private GHCR (Mode A: managed PAT; personal or exact single-repo share key):
docker pull docker.mirror.example.com/ghcr.io/owner/private-image:tag
```

### Public image mirror (registry-mirrors)

Add the mirror subdomain to `/etc/docker/daemon.json`:

```json
{
  "registry-mirrors": ["https://<slug>.docker.mirror.example.com"]
}
```

Then `sudo systemctl restart docker` and pull normally.

> [!NOTE]
> **Why `daemon.json` doesn't send your `docker login` credentials.** `registry-mirrors` is a **pull-through cache for Docker Hub (`docker.io`)**: the daemon treats the mirror as an anonymous upstream, rewrites only the public Docker Hub namespace onto the mirror host, and **never** forwards your registry login credentials to it. Mirror subdomains are therefore restricted to **public images** for security: they have no private-registry credentials and cannot receive any.

### Private GHCR (zero-custody passthrough)

To pull private GHCR images without handing your PAT to the platform, use the passthrough subdomain:

```bash
echo <GHCR_PAT> | docker login ghcr-<slug>.docker.mirror.example.com -u <username> --password-stdin
docker pull ghcr-<slug>.docker.mirror.example.com/owner/private-image:tag
```

The client's `docker login` PAT is forwarded **verbatim to ghcr.io**; redocker never stores it. `<slug>` is used only for authentication and traffic metering.

## SQLite Backup & Restore

```bash
# Online backup (WAL-safe, no need to stop the server):
scripts/backup-sqlite.sh \
  --db /var/lib/docker/volumes/deploy_redocker_data/_data/redocker.db \
  --out-dir /var/backups/redocker --keep 14
```

To restore: stop the service, overwrite `redocker.db` in the `deploy_redocker_data` volume with a backup `.db` file (also delete any stale `redocker.db-wal` / `redocker.db-shm`), and restart.

> [!IMPORTANT]
> The backup script uses SQLite's online backup API (`.backup`), so it is safe to run while the server writes in WAL mode — but **back up `REDOCKER_MASTER_KEY` separately**: it is not inside the `.db` file.

## Vercel Compatibility Mode (secondary / legacy)

redocker v2 can still compile `vercel_bridge/` to **JS ESM** and run on Vercel, but it is intended for testing or temporary use only.

> [!WARNING]
> **Vercel's Acceptable Use Policy / Fair Use policy restricts proxy usage**, and the free tier bills by shared IP and bandwidth. For regular or production use, self-host the Native server above.

```bash
npm run build:vercel-core   # compile vercel_bridge into src/generated/redocker_core.js
```

The Vercel mode is strictly stateless with **fail-closed** authentication env vars:

| Variable | Meaning |
| --- | --- |
| `PROXY_AUTH_SECRET` | **Required** whenever `PROXY_TOKEN` / `PROXY_USERS` is set; at least **32 bytes** (e.g. `openssl rand -hex 32`). Never reuse `PROXY_TOKEN` or a user password; a missing/short secret fails closed with HTTP 500. |
| `PROXY_TOKEN` or `PROXY_USERS` | Configure **at most one** (setting both fails closed). `PROXY_TOKEN` is a single shared password (any non-empty username is accepted); `PROXY_USERS` is a `{"user":"password"}` JSON object. |
| `BASE_DOMAIN` | Pins host routing to a base domain compiled into the core (e.g. `mirror.example.com`); when unset, the legacy subdomain heuristic remains. |
| `AUTH_MODE` | `public` explicitly disables authentication and keeps the legacy public pull-through behavior; leaving it unset with no `PROXY_TOKEN`/`PROXY_USERS` also keeps public behavior. |
| `ALLOW_AUTH_REDIRECT` | `1` allows HTTPS-only blob redirects in auth mode. |

> With `PROXY_AUTH_SECRET` plus `PROXY_TOKEN`/`PROXY_USERS` present, the proxy becomes read-only authenticated mode: only `GET`/`HEAD` (plus `POST /v2/auth`) are allowed, and `/v2/auth` issues short-lived stateless `rdk1.` tokens. Other legacy variables (such as `DOCKER_USERNAME` / `DOCKER_PASSWORD`, `EXTRA_REGISTRIES`) are documented in `.env.example`.

## Configuration Reference

**Self-hosted server** (`deploy/.env.server` — see `deploy/.env.server.example` for full comments):

| Variable | Meaning |
| --- | --- |
| `REDOCKER_LISTEN` | Listen address; keep `0.0.0.0:8787` inside the container. |
| `REDOCKER_DB` | SQLite file path (`.env.server.example` sets `/data/redocker.db`; the server falls back to `./redocker.db`, and the container `WORKDIR` is `/data`). |
| `REDOCKER_BASE_DOMAIN` | Public base domain; **required**. |
| `REDOCKER_MASTER_KEY` | 64-hex-char master key; **required**. |
| `REDOCKER_INIT_ADMIN_USER` / `REDOCKER_INIT_ADMIN_PASS` | Initial admin on first boot. |
| `REDOCKER_TRUSTED_PROXIES` | Only trust these proxies' `X-Forwarded-*` (`.env.server.example` sets `172.30.0.0/24`, matching the Compose subnet; when unset, no proxy headers are trusted). |
| `REDOCKER_SQLITE_SYNC` | `NORMAL` (default) or `FULL`. |
| `REDOCKER_EXTRA_REGISTRIES` | Optional: comma-separated extra upstream registry hostnames (no ports). |
| `DOCKER_HUB_FALLBACK_USER` / `DOCKER_HUB_FALLBACK_PAT` | Optional Docker Hub fallback account; **off by default**. |
| `REDOCKER_UPSTREAM_OVERRIDES` | Test-only: JSON upstream endpoint overrides. |
| `REDOCKER_ALLOW_PRIVATE_UPSTREAM` | Test-only: set to `1` to allow private/loopback HTTP upstreams; keep off in production. |

## Development & Testing

```bash
moon test --target native core server    # Native-target tests
moon test --target js core web           # JS-target tests
bash scripts/build-assets.sh             # build frontend / bridge assets (both targets by default)
npm run test:unit                        # deterministic routing/auth tests (mocked network)
node --test test/mock-upstream.test.mjs  # mock upstream self-test
node test/e2e-v2-protocol.mjs            # E2E protocol/security/quota acceptance (see env vars at top of file)
```

## How It Works

A shared `core/` holds host routing, repository normalization, and policy evaluation; the same logic compiles into both the Native server (self-hosted) and the JS ESM adapter (Vercel). Apex and mirror subdomains pick the upstream registry from the first path segment (defaulting to Docker Hub when it has no dot); the `ghcr-<slug>` passthrough subdomain pins the registry to ghcr.io. Upstream registries are a built-in whitelist (`core/repo.mbt`), never an open relay.

## Limitations

- **Public images first** — mirror subdomains (`registry-mirrors`) are inherently public-only, as explained above.
- **Private GHCR needs upstream credentials** — either Mode A (managed PAT) or Mode B (client passthrough).
- **No server-side cache** — every cold pull is a live upstream fetch (mitigated by Docker's local cache).

## License

[MIT](./LICENSE)
