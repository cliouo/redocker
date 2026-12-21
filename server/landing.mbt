///|
/// Public self-contained documentation landing page (`/`) and LLM-readable
/// guide (`/llms.txt`) for redocker v2.
///
/// Security: exposes ONLY generic usage instructions and the configured
/// `base_domain` / public registry allowlist — NEVER exposes usernames, slugs,
/// PATs, keys, or usage metrics. Sends `X-Robots-Tag: noindex, nofollow` and
/// `/robots.txt` so personal/team mirrors stay out of search engine indexes.

///|
fn escape_html_text(s : String) -> String {
  let out = StringBuilder()
  for ch in s {
    match ch {
      '&' => out.write_string("&amp;")
      '<' => out.write_string("&lt;")
      '>' => out.write_string("&gt;")
      '"' => out.write_string("&quot;")
      '\'' => out.write_string("&#39;")
      _ => out.write_char(ch)
    }
  }
  out.to_string()
}

///|
fn format_supported_registries(extra_registries : Array[String]) -> String {
  let list : Array[String] = [
    "docker.io", "ghcr.io", "quay.io", "registry.k8s.io", "mcr.microsoft.com",
    "gcr.io", "public.ecr.aws", "registry.gitlab.com", "nvcr.io", "*.pkg.dev",
  ]
  for r in extra_registries {
    let trimmed = r.trim().to_owned()
    if !trimmed.is_empty() {
      list.push(trimmed)
    }
  }
  list.join(", ")
}

///|
pub let robots_txt_body : String = "User-agent: *\nDisallow: /\n"

///|
/// Renders the machine- and LLM-friendly `/llms.txt` documentation.
pub fn render_llms_txt(
  base_domain : String,
  extra_registries : Array[String],
) -> String {
  let regs = format_supported_registries(extra_registries)
  let b = StringBuilder()
  b.write_string("# redocker — Docker & GHCR 镜像加速与私仓代理\n\n")
  b.write_string(
    "> Multi-user pull-through OCI / Docker Registry v2 mirror with traffic quotas, temporary credentials, wildcard subdomain mirrors, and isolated private GHCR support.\n\n",
  )
  b.write_string("## Endpoints\n\n")
  b.write_string(
    "- **Apex Registry (`docker login` mode)**: `https://\{base_domain}`\n",
  )
  b.write_string(
    "- **Web Management Console**: `https://admin.\{base_domain}`\n",
  )
  b.write_string(
    "- **Public Mirror Subdomain (`daemon.json` `registry-mirrors`)**: `https://<slug>.\{base_domain}`\n",
  )
  b.write_string(
    "- **Zero-Custody Private GHCR Passthrough Subdomain**: `https://ghcr-<slug>.\{base_domain}`\n",
  )
  b.write_string("- **Human Guide**: `https://\{base_domain}/`\n")
  b.write_string("- **LLM Guide**: `https://\{base_domain}/llms.txt`\n\n")

  b.write_string("## Quick Decision Guide (Which Mode to Use)\n\n")
  b.write_string(
    "1. **Daily use / Pull Docker Hub + GHCR + Private GHCR (`personal` key)** — RECOMMENDED:\n",
  )
  b.write_string(
    "   - Run `docker login \{base_domain} -u <login_username> -p <login_secret>`.\n",
  )
  b.write_string(
    "   - Pull Docker Hub: `docker pull \{base_domain}/nginx:latest` (auto-normalizes to `library/nginx`, no 301).\n",
  )
  b.write_string(
    "   - Pull GHCR (public or private): `docker pull \{base_domain}/ghcr.io/<org>/<repo>:<tag>`.\n",
  )
  b.write_string(
    "   - Works automatically with both your own saved GHCR PAT and any admin-granted `org/*` member grants (no PAT setup needed for granted orgs).\n\n",
  )
  b.write_string(
    "2. **Login-free Docker Hub mirror in `/etc/docker/daemon.json` (`mirror` subdomain)**:\n",
  )
  b.write_string(
    "   - **Why this exists (Docker Engine limitation)**: Docker's `daemon.json` `registry-mirrors` NEVER sends `docker login` credentials and rejects URLs with paths. If you put `https://\{base_domain}` into `registry-mirrors`, Docker fails auth and silently falls back to `registry-1.docker.io`.\n",
  )
  b.write_string(
    "   - **Solution**: Create a `mirror` key in `https://admin.\{base_domain}` to get a dedicated subdomain `https://<slug>.\{base_domain}`, then configure:\n",
  )
  b.write_string("   ```json\n")
  b.write_string("   {\n")
  b.write_string("     \"registry-mirrors\": [\"https://<slug>.\{base_domain}\"]\n")
  b.write_string("   }\n")
  b.write_string("   ```\n")
  b.write_string(
    "   - Restart Docker and run plain `docker pull nginx`. You can also pull public GHCR via `docker pull <slug>.\{base_domain}/ghcr.io/<org>/<repo>:<tag>`.\n",
  )
  b.write_string(
    "   - **Security boundary**: Because subdomains appear in DNS/SNI/logs, `mirror` subdomains ONLY serve public images and NEVER access managed private GHCR credentials.\n\n",
  )
  b.write_string(
    "3. **Temporary / Per-Server Access (`personal` or `share` key with TTL + quota)**:\n",
  )
  b.write_string(
    "   - Create a separate key per server or temporary task with an expiration (`1h`, `24h`, `7d`, or permanent) and a traffic cap (e.g. `5 GiB`, `20 GiB`).\n",
  )
  b.write_string(
    "   - You can see exact per-key traffic usage and disable/revoke a single server's key at any time — even if `~/.docker/config.json` is left behind on a public machine, revoking the key invalidates all issued tokens immediately.\n",
  )
  b.write_string(
    "   - Admins can also issue scoped `share` keys locked to exact repos (`org/repo`), comma-separated lists (`org/a,org/b`), or an entire org prefix (`org/*`) without revealing the underlying GitHub PAT.\n\n",
  )
  b.write_string(
    "4. **Zero-Custody Private GHCR Pull (`passthrough` subdomain)**:\n",
  )
  b.write_string(
    "   - If a user prefers not to store their GitHub PAT on this platform, create a `passthrough` key (`<slug>`) and log in directly with GitHub credentials:\n",
  )
  b.write_string("   ```bash\n")
  b.write_string(
    "   echo <GITHUB_CLASSIC_PAT> | docker login ghcr-<slug>.\{base_domain} -u <GITHUB_USER> --password-stdin\n",
  )
  b.write_string(
    "   docker pull ghcr-<slug>.\{base_domain}/<org>/<private-image>:<tag>\n",
  )
  b.write_string("   ```\n")
  b.write_string(
    "   - `<slug>` handles proxy auth and traffic metering; the GitHub PAT is forwarded to `ghcr.io/token` in memory and never persisted.\n\n",
  )

  b.write_string("## Private GHCR Access Summary\n\n")
  b.write_string(
    "- **Option A (Personal PAT)**: Save a GitHub Classic PAT with minimal `read:packages` scope in `https://admin.\{base_domain}` -> `我的私有仓库 Key`. Encrypted at rest with ChaCha20-Poly1305 + record-bound AAD, strictly isolated per user.\n",
  )
  b.write_string(
    "- **Option B (Admin-to-Member Grant)**: An admin can grant a member permanent or timed access to `org/*` (or specific repos) using the admin's PAT. The member configures nothing and pulls directly with their normal `personal` `docker login`.\n",
  )
  b.write_string(
    "- **Option C (Scoped Share Key)**: Admin issues a standalone temporary `share` `docker login` locked to `org/*` or explicit repos, with optional TTL and traffic cap.\n",
  )
  b.write_string(
    "- **Option D (Passthrough Subdomain)**: Use `ghcr-<slug>.\{base_domain}` to pass your own GitHub PAT at pull time without storing it.\n\n",
  )

  b.write_string("## Supported Registries\n\n")
  b.write_string("- Public pull allowlist: `\{regs}`\n")
  b.write_string("- Read-only proxy: only `GET` and `HEAD` pull operations (`pull` scope) are permitted; `push`/`delete` are rejected.\n")
  b.write_string(
    "- Quotas: enforced transactionally per-user (monthly + total) and per-key; exceeding quota returns HTTP `429`.\n",
  )
  b.to_string()
}

///|
/// Renders the public self-contained HTML guide page at `https://<base_domain>/`.
pub fn render_landing_html(
  base_domain : String,
  extra_registries : Array[String],
) -> String {
  let host = escape_html_text(base_domain)
  let regs = escape_html_text(format_supported_registries(extra_registries))
  let b = StringBuilder()
  b.write_string("<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n")
  b.write_string("  <meta charset=\"utf-8\">\n")
  b.write_string(
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
  )
  b.write_string("  <meta name=\"robots\" content=\"noindex, nofollow\">\n")
  b.write_string("  <title>redocker · 镜像加速与私仓代理使用指南</title>\n")
  b.write_string("  <style>\n")
  b.write_string(
    "    :root{color-scheme:light;--bg:#f1f4f8;--surface:#ffffff;--subtle:#f6f8fb;--code-bg:#0f172a;--code-ink:#e2e8f0;--ink:#0f172a;--ink2:#475569;--muted:#64748b;--border:#dde3ec;--accent:#1d5bbf;--accent-hover:#17499b;--accent-soft:#e8f0fc;--ok-bg:#e7f7ee;--ok-ink:#166534;--warn-bg:#fef3c7;--warn-ink:#92400e;--share-bg:#e0f2fe;--share-ink:#075985;--radius:14px;--font-sans:'SF Pro Text','PingFang SC','Hiragino Sans GB','Noto Sans SC','Microsoft YaHei',system-ui,-apple-system,sans-serif;--font-mono:'JetBrains Mono','SF Mono','Menlo','Consolas',ui-monospace,monospace}\n",
  )
  b.write_string("    *{box-sizing:border-box}\n")
  b.write_string(
    "    body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--font-sans);line-height:1.65;-webkit-font-smoothing:antialiased}\n",
  )
  b.write_string(
    "    .wrap{max-width:980px;margin:0 auto;padding:36px 20px 64px}\n",
  )
  b.write_string(
    "    .hero{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:32px;box-shadow:0 1px 3px rgba(15,23,42,.08);margin-bottom:24px}\n",
  )
  b.write_string(
    "    .badge-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}\n",
  )
  b.write_string(
    "    .pill{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:.01em}\n",
  )
  b.write_string("    .pill-accent{background:var(--accent-soft);color:var(--accent)}\n")
  b.write_string("    .pill-ok{background:var(--ok-bg);color:var(--ok-ink)}\n")
  b.write_string("    .pill-warn{background:var(--warn-bg);color:var(--warn-ink)}\n")
  b.write_string("    .pill-share{background:var(--share-bg);color:var(--share-ink)}\n")
  b.write_string("    h1{margin:0 0 10px;font-size:28px;line-height:1.25;letter-spacing:-.02em}\n")
  b.write_string("    h2{margin:0 0 8px;font-size:19px;line-height:1.3;letter-spacing:-.01em}\n")
  b.write_string("    h3{margin:0 0 6px;font-size:15px;line-height:1.35}\n")
  b.write_string("    p{margin:0 0 12px;color:var(--ink2)}\n")
  b.write_string("    .hero p{font-size:15px;max-width:68ch}\n")
  b.write_string(
    "    .actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px}\n",
  )
  b.write_string(
    "    .btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 16px;border-radius:9px;font-size:14px;font-weight:600;text-decoration:none;border:1px solid transparent;transition:background .15s,border-color .15s}\n",
  )
  b.write_string("    .btn-primary{background:var(--accent);color:#fff}\n")
  b.write_string("    .btn-primary:hover{background:var(--accent-hover)}\n")
  b.write_string(
    "    .btn-secondary{background:var(--surface);color:var(--ink);border-color:var(--border)}\n",
  )
  b.write_string("    .btn-secondary:hover{background:var(--subtle)}\n")
  b.write_string(
    "    .section{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:26px 28px;box-shadow:0 1px 3px rgba(15,23,42,.06);margin-bottom:20px}\n",
  )
  b.write_string(
    "    .grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:14px}\n",
  )
  b.write_string(
    "    .card{background:var(--subtle);border:1px solid var(--border);border-radius:11px;padding:16px 18px}\n",
  )
  b.write_string("    .card-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}\n")
  b.write_string("    .card p{font-size:13.5px;margin:0}\n")
  b.write_string(
    "    .callout{background:var(--warn-bg);color:var(--warn-ink);border-radius:10px;padding:13px 16px;font-size:13.5px;margin:14px 0}\n",
  )
  b.write_string("    .callout strong{font-weight:700}\n")
  b.write_string("    code{font-family:var(--font-mono);font-size:12.5px;background:var(--subtle);border:1px solid var(--border);padding:1px 6px;border-radius:5px;color:var(--ink)}\n")
  b.write_string(
    "    pre{margin:10px 0 16px;background:var(--code-bg);color:var(--code-ink);border-radius:10px;padding:14px 16px;overflow-x:auto;font-family:var(--font-mono);font-size:12.5px;line-height:1.6}\n",
  )
  b.write_string("    pre code{background:none;border:none;padding:0;color:inherit;font-size:inherit}\n")
  b.write_string("    table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13.5px}\n")
  b.write_string("    th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}\n")
  b.write_string("    th{color:var(--muted);font-weight:600;font-size:12.5px;background:var(--subtle)}\n")
  b.write_string("    ul{margin:8px 0 0;padding-left:20px;color:var(--ink2);font-size:14px}\n")
  b.write_string("    li{margin-bottom:6px}\n")
  b.write_string(
    "    .footer{text-align:center;color:var(--muted);font-size:12.5px;margin-top:28px}\n",
  )
  b.write_string("    .footer a{color:var(--accent);text-decoration:none}\n")
  b.write_string(
    "    @media(max-width:720px){.grid-2{grid-template-columns:1fr}.hero,.section{padding:20px}h1{font-size:23px}}\n",
  )
  b.write_string("  </style>\n</head>\n<body>\n<main class=\"wrap\">\n")

  // Hero
  b.write_string("  <header class=\"hero\">\n")
  b.write_string("    <div class=\"badge-row\">\n")
  b.write_string("      <span class=\"pill pill-accent\">redocker v2</span>\n")
  b.write_string("      <span class=\"pill pill-ok\">只读镜像代理 · 配额可控</span>\n")
  b.write_string("      <code>\{host}</code>\n")
  b.write_string("    </div>\n")
  b.write_string("    <h1>Docker &amp; GHCR 镜像加速与私仓代理</h1>\n")
  b.write_string(
    "    <p>为个人、团队与多台服务器提供可控的容器镜像拉取加速：支持 Docker Hub / GHCR 公开镜像、严格隔离的私有 GHCR 镜像、按台开独立凭证、限时临时凭证、以及免 <code>docker login</code> 的专属子域镜像源。</p>\n",
  )
  b.write_string("    <div class=\"actions\">\n")
  b.write_string(
    "      <a class=\"btn btn-primary\" href=\"https://admin.\{host}\">打开管理后台</a>\n",
  )
  b.write_string(
    "      <a class=\"btn btn-secondary\" href=\"/llms.txt\">查看 llms.txt（给 AI / 脚本读）</a>\n",
  )
  b.write_string("    </div>\n")
  b.write_string("  </header>\n")

  // Section 1: 4 modes at a glance
  b.write_string("  <section class=\"section\">\n")
  b.write_string("    <h2>一、4 种凭证与使用方式，一眼选对</h2>\n")
  b.write_string(
    "    <p>根据场景在 <a href=\"https://admin.\{host}\">管理后台</a> 创建对应类型的凭证即可（每个凭证独立统计流量、可随时一键停用）：</p>\n",
  )
  b.write_string("    <div class=\"grid-2\">\n")
  b.write_string("      <div class=\"card\">\n")
  b.write_string(
    "        <div class=\"card-head\"><h3>1. 个人登录凭证（主力推荐）</h3><span class=\"pill pill-accent\">personal</span></div>\n",
  )
  b.write_string(
    "        <p>标准 <code>docker login \{host}</code>，一次登录即可拉取 Docker Hub、公开 GHCR/Quay/K8s，以及<strong>你自己的或管理员授权给你的私有 GHCR</strong>。建议给不同服务器分别开独立凭证，随时可设有效期（1h / 24h / 7d）与流量上限。</p>\n",
  )
  b.write_string("      </div>\n")
  b.write_string("      <div class=\"card\">\n")
  b.write_string(
    "        <div class=\"card-head\"><h3>2. 专属加速子域（免登录）</h3><span class=\"pill pill-ok\">mirror</span></div>\n",
  )
  b.write_string(
    "        <p>分配专属子域 <code>https://&lt;slug&gt;.\{host}</code>，专为 <code>/etc/docker/daemon.json</code> 的 <code>registry-mirrors</code> 设计，免 <code>docker login</code> 直接 <code>docker pull nginx</code>。<strong>安全边界：仅放行公开镜像</strong>，绝不触碰任何私有仓库。</p>\n",
  )
  b.write_string("      </div>\n")
  b.write_string("      <div class=\"card\">\n")
  b.write_string(
    "        <div class=\"card-head\"><h3>3. 独立受限私仓分享</h3><span class=\"pill pill-share\">share</span></div>\n",
  )
  b.write_string(
    "        <p>管理员为临时外部服务器或朋友签发独立临时 <code>docker login</code>，范围严格锁定到 <code>org/*</code> 或指定仓库清单，可配时效与流量上限，用完一键销毁且绝不暴露原始 GitHub PAT。</p>\n",
  )
  b.write_string("      </div>\n")
  b.write_string("      <div class=\"card\">\n")
  b.write_string(
    "        <div class=\"card-head\"><h3>4. 零托管透传子域</h3><span class=\"pill pill-warn\">passthrough</span></div>\n",
  )
  b.write_string(
    "        <p>不想把自己的 GitHub PAT 存到平台？创建透传子域 <code>ghcr-&lt;slug&gt;.\{host}</code>，子域负责代理认证和计费，<code>docker login</code> 传入的 GitHub PAT 仅在内存中转发给 GHCR，绝不落库。</p>\n",
  )
  b.write_string("      </div>\n")
  b.write_string("    </div>\n")
  b.write_string("    <div class=\"callout\">\n")
  b.write_string(
    "      <strong>必看避坑（为什么有专属子域名）：</strong>Docker 原生规定 <code>/etc/docker/daemon.json</code> 中的 <code>registry-mirrors</code> <strong>既不会发送 <code>docker login</code> 账号密码，也不允许 URL 带路径</strong>。如果直接把主域填进 <code>registry-mirrors</code>，Docker 会因未认证静默回退去直连官方 Docker Hub。因此配 <code>daemon.json</code> 必须使用后台生成的 <strong><code>mirror</code> 专属子域名</strong>！\n",
  )
  b.write_string("    </div>\n")
  b.write_string("  </section>\n")

  // Section 2: Copy-paste commands
  b.write_string("  <section class=\"section\">\n")
  b.write_string("    <h2>二、常用命令速查</h2>\n")

  b.write_string("    <h3>① 标准登录拉取（公开镜像 + 私有 GHCR）</h3>\n")
  b.write_string(
    "    <pre><code># 1. 使用后台生成的 personal 或 share 凭证登录\ndocker login \{host} -u &lt;凭证用户名&gt; -p &lt;凭证密码&gt;\n\n# 2. 拉取 Docker Hub 镜像（自动补全 library/）\ndocker pull \{host}/nginx:latest\ndocker pull \{host}/postgres:16\n\n# 3. 拉取 GHCR 公开或私有镜像（个人 PAT 或管理员授权的 org/* 自动生效）\ndocker pull \{host}/ghcr.io/&lt;org&gt;/&lt;image&gt;:latest</code></pre>\n",
  )

  b.write_string(
    "    <h3>② 免登录配置 <code>daemon.json</code>（无感 <code>docker pull nginx</code>）</h3>\n",
  )
  b.write_string(
    "    <pre><code>// /etc/docker/daemon.json（Linux）或 Docker Desktop -&gt; Docker Engine\n{\n  \"registry-mirrors\": [\"https://&lt;你的mirror-slug&gt;.\{host}\"]\n}\n\n# 重启 Docker 后直接拉取：\ndocker pull nginx:latest\n# 也可免登录拉取任意公开 GHCR 镜像：\ndocker pull &lt;你的mirror-slug&gt;.\{host}/ghcr.io/astral-sh/uv:latest</code></pre>\n",
  )

  b.write_string("    <h3>③ 零托管透传拉取私有 GHCR（PAT 不存平台）</h3>\n")
  b.write_string(
    "    <pre><code># 用你自己的 GitHub 用户名和 read:packages Classic PAT 登录透传子域\necho &lt;GITHUB_PAT&gt; | docker login ghcr-&lt;你的slug&gt;.\{host} -u &lt;GITHUB_USER&gt; --password-stdin\ndocker pull ghcr-&lt;你的slug&gt;.\{host}/&lt;org&gt;/&lt;private-image&gt;:latest</code></pre>\n",
  )
  b.write_string("  </section>\n")

  // Section 3: Private GHCR & Multi-server best practices
  b.write_string("  <section class=\"section\">\n")
  b.write_string("    <h2>三、私有 GHCR 共享与多服务器最佳实践</h2>\n")
  b.write_string("    <table>\n")
  b.write_string(
    "      <thead><tr><th>场景</th><th>推荐操作</th><th>安全与配额效果</th></tr></thead>\n",
  )
  b.write_string("      <tbody>\n")
  b.write_string(
    "        <tr><td><strong>团队成员长期拉取某组织私仓</strong></td><td>管理员在「管理中心 → 成员私仓授权」将 PAT 按 <code>org/*</code> 永久授权给成员</td><td>成员免配 PAT，用自己原本的 <code>personal</code> 登录即可同时拉公开与授权私仓；流量计入成员名下</td></tr>\n",
  )
  b.write_string(
    "        <tr><td><strong>公共 / 临时服务器拉镜像</strong></td><td>在「拉取凭证」一键开临时凭证（如 1 小时 / 5 GiB）</td><td>用完后台一键删除或到点自动作废，哪怕忘记 <code>docker logout</code> 也不留后患</td></tr>\n",
  )
  b.write_string(
    "        <tr><td><strong>多台自用服务器</strong></td><td>每台服务器各开一个带备注的凭证或 <code>mirror</code> 子域</td><td>后台流水精准看到每台机器用量，单机异常可单独关停不影响其他机器</td></tr>\n",
  )
  b.write_string(
    "        <tr><td><strong>给无账号外部朋友临时分享私仓</strong></td><td>管理员用「独立受限私仓分享向导」锁定 <code>org/*</code> 或指定包并设时效</td><td>只放行白名单仓库，绝不暴露原始 PAT 或其他私有项目</td></tr>\n",
  )
  b.write_string("      </tbody>\n")
  b.write_string("    </table>\n")
  b.write_string("    <ul>\n")
  b.write_string("      <li><strong>支持的公开镜像源白名单：</strong><code>\{regs}</code></li>\n")
  b.write_string("      <li><strong>只读保护：</strong>仅放行 <code>GET</code> / <code>HEAD</code> 与 <code>pull</code> 权限，禁止任何 <code>push</code> / <code>delete</code>。</li>\n")
  b.write_string("      <li><strong>配额与秒级吊销：</strong>支持月配额、总配额、单凭证配额（并发事务预留防超发）；后台停用或撤销凭证/授权后已签发 Token 立刻失效。</li>\n")
  b.write_string("    </ul>\n")
  b.write_string("  </section>\n")

  b.write_string("  <footer class=\"footer\">\n")
  b.write_string(
    "    <a href=\"https://admin.\{host}\">管理后台</a> · <a href=\"/llms.txt\">llms.txt</a> · Powered by redocker v2 (MoonBit)\n",
  )
  b.write_string("  </footer>\n")
  b.write_string("</main>\n</body>\n</html>\n")
  b.to_string()
}
