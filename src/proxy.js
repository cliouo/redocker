// redocker — Docker Registry v2 pull-through proxy core.
//
// The Vercel adapter runs on the Node.js runtime and delegates routing,
// scope parsing, token sealing/opening and header policy to the compiled
// MoonBit core in ./generated/redocker_core.js.
//
// Two routing modes (public / legacy compatibility):
//   • APEX host (e.g. redocker.example.com) — public pulls. Docker Hub by
//     default; /v2/<registry-host>/<repo>/... routes to that registry by path
//     prefix. Anonymous (Docker Hub uses the owner's PAT for rate-limit).
//   • REGISTRY SUBDOMAIN (e.g. ghcr.redocker.example.com) — the whole host is
//     pinned to one upstream registry. This is what makes `docker login` work
//     per-registry, so PRIVATE images pull through with the CLIENT's own
//     credentials (forwarded, never stored by the proxy). When BASE_DOMAIN is
//     configured, host classification is delegated to the MoonBit core.
//
// Strict stateless authentication mode (Vercel):
//   • Enabled whenever PROXY_TOKEN or PROXY_USERS is configured (unless
//     AUTH_MODE=public). PROXY_AUTH_SECRET is mandatory, independent and at
//     least 32 bytes; misconfiguration fails closed with a 500 OCI error.
//   • Read-only: only GET/HEAD on registry endpoints (plus POST /v2/auth).
//   • Tokens are stateless rdk1. ChaCha20-Poly1305 envelopes created/opened by
//     the MoonBit core; /v2/auth exchanges Basic credentials for login/pull
//     tokens and proxy upstream credentials are never exposed to clients.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  parse_host_mode_json,
  parse_v2_route_json,
  parse_scopes_json,
  build_www_authenticate_js,
  oci_error_json_js,
  seal_vercel_token_js,
  open_vercel_token_js,
  should_drop_request_header_js,
  should_drop_response_header_js,
  should_strip_on_cross_origin_redirect_js,
  is_allowed_v2_method_js,
} from "./generated/redocker_core.js";

const DEFAULTS = {
  registry: "https://registry-1.docker.io",
  auth: "https://auth.docker.io",
  service: "registry.docker.io",
};

const LOGIN_TTL_SECONDS = 300;
const DEFAULT_PULL_TTL_SECONDS = 300;
const MAX_REDIRECTS = 5;
const DUMMY_PASSWORD = "redocker-unknown-user-placeholder-password";

// Registries reachable via the /v2/<host>/... path prefix on the apex domain.
// An allowlist (not "any host") so the deployment isn't an open relay. Extend
// via EXTRA_REGISTRIES.
const DEFAULT_REGISTRIES = [
  "docker.io",
  "registry-1.docker.io",
  "ghcr.io",
  "quay.io",
  "gcr.io",
  "registry.k8s.io",
  "k8s.gcr.io",
  "mcr.microsoft.com",
  "public.ecr.aws",
  "registry.gitlab.com",
  "nvcr.io",
];
const ALLOWED_SUFFIXES = [".pkg.dev"]; // Google Artifact Registry regional hosts

// First DNS label of the request host -> upstream registry (subdomain mode).
// Extend via EXTRA_SUBDOMAINS="label=host,label2=host2".
const SUBDOMAIN_REGISTRY = {
  ghcr: "ghcr.io",
  quay: "quay.io",
  gcr: "gcr.io",
  k8s: "registry.k8s.io",
  mcr: "mcr.microsoft.com",
  ecr: "public.ecr.aws",
  gitlab: "registry.gitlab.com",
  nvcr: "nvcr.io",
  docker: "registry-1.docker.io",
  dockerhub: "registry-1.docker.io",
};

function isDockerHub(registry) {
  return registry.includes("registry-1.docker.io") || registry.includes("docker.io");
}

function allowedRegistries(env) {
  const set = new Set(DEFAULT_REGISTRIES);
  if (env.EXTRA_REGISTRIES) {
    for (const r of String(env.EXTRA_REGISTRIES).split(",")) {
      const h = r.trim();
      if (h) set.add(h);
    }
  }
  return set;
}

// Is this path segment an explicit registry host (vs a Docker Hub namespace)?
function isRegistryHost(seg, env) {
  if (!seg || !seg.includes(".")) return false; // Docker Hub namespaces have no dots
  if (allowedRegistries(env).has(seg)) return true;
  return ALLOWED_SUFFIXES.some((s) => seg.endsWith(s));
}

// Registry host -> API base URL (Docker Hub's API host differs from its name).
function registryBase(host) {
  if (host === "docker.io" || host === "registry-1.docker.io" || host === "index.docker.io") {
    return DEFAULTS.registry;
  }
  return `https://${host}`;
}

function subdomainMap(env) {
  const map = { ...SUBDOMAIN_REGISTRY };
  if (env.EXTRA_SUBDOMAINS) {
    for (const pair of String(env.EXTRA_SUBDOMAINS).split(",")) {
      const [k, v] = pair.split("=").map((s) => (s ? s.trim() : s));
      if (k && v) map[k] = v;
    }
  }
  return map;
}

function parseHostMode(host, baseDomain) {
  try {
    const parsed = JSON.parse(parse_host_mode_json(String(host || ""), String(baseDomain || "")));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

// Request host -> pinned upstream registry (subdomain mode), or null for apex.
function registryFromHost(host, env) {
  if (!host) return null;
  const map = subdomainMap(env);
  if (env.BASE_DOMAIN) {
    const mode = parseHostMode(host, env.BASE_DOMAIN);
    if (mode) {
      if (mode.mode === "apex") return null;
      if (mode.mode === "passthrough_subdomain") return mode.registry || null;
      if (mode.mode === "reserved") {
        // Legacy subdomain labels (ghcr.*, docker.*, ...) stay reserved for
        // Vercel compatibility, while an exact base-domain match is Apex above.
        const label = host.split(".")[0].toLowerCase();
        return map[label] || null;
      }
      if (mode.mode === "mirror_subdomain") return null;
      return null;
    }
  }
  const label = host.split(".")[0].toLowerCase();
  return map[label] || null;
}

// --- Security / auth configuration ---------------------------------------

function sha256Digest(value) {
  return createHash("sha256").update(String(value), "utf8").digest();
}

// Constant-time comparison using SHA-256 digests of both operands, so unequal
// lengths never throw from timingSafeEqual and timing does not leak length.
function constantTimeEqual(a, b) {
  const da = sha256Digest(a);
  const db = sha256Digest(b);
  return timingSafeEqual(da, db);
}

function base64EncodeUtf8(value) {
  return Buffer.from(String(value), "utf8").toString("base64");
}

function getAuthConfig(env) {
  const authMode = env.AUTH_MODE == null ? "" : String(env.AUTH_MODE).trim().toLowerCase();
  const tokenRaw = env.PROXY_TOKEN == null ? "" : String(env.PROXY_TOKEN);
  const usersRaw = env.PROXY_USERS == null ? "" : String(env.PROXY_USERS);
  const hasToken = tokenRaw.length > 0;
  const hasUsers = usersRaw.trim().length > 0;

  if (authMode === "public" || (!hasToken && !hasUsers)) {
    return { enabled: false };
  }

  if (hasToken && hasUsers) {
    return {
      enabled: true,
      error: "PROXY_TOKEN and PROXY_USERS are mutually exclusive; configure only one",
    };
  }

  const secretRaw = env.PROXY_AUTH_SECRET == null ? "" : String(env.PROXY_AUTH_SECRET);
  const secretByteLength = new TextEncoder().encode(secretRaw).length;
  if (secretRaw.length === 0) {
    return {
      enabled: true,
      error:
        "PROXY_AUTH_SECRET is required whenever PROXY_TOKEN or PROXY_USERS is set; " +
        "configure an independent secret of at least 32 bytes (e.g. openssl rand -hex 32)",
    };
  }
  if (secretByteLength < 32) {
    return {
      enabled: true,
      error: "PROXY_AUTH_SECRET must be at least 32 UTF-8 bytes (independent from PROXY_TOKEN/PROXY_USERS)",
    };
  }

  if (hasToken) {
    if (constantTimeEqual(secretRaw, tokenRaw)) {
      return {
        enabled: true,
        error: "PROXY_AUTH_SECRET must be independent from PROXY_TOKEN",
      };
    }
    return { enabled: true, secret: secretRaw, mode: "token", token: tokenRaw };
  }

  let parsed;
  try {
    parsed = JSON.parse(usersRaw);
  } catch {
    return {
      enabled: true,
      error: "PROXY_USERS must be a valid JSON object mapping usernames to passwords",
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      enabled: true,
      error: "PROXY_USERS must be a JSON object mapping usernames to passwords",
    };
  }
  const entries = Object.entries(parsed);
  if (entries.length === 0) {
    return { enabled: true, error: "PROXY_USERS must contain at least one username" };
  }
  const users = new Map();
  for (const [user, pass] of entries) {
    if (typeof user !== "string" || user.length === 0) {
      return { enabled: true, error: "PROXY_USERS contains an empty or invalid username" };
    }
    if (typeof pass !== "string" || pass.length === 0) {
      return {
        enabled: true,
        error: `PROXY_USERS password for ${JSON.stringify(user)} must be a non-empty string`,
      };
    }
    if (constantTimeEqual(secretRaw, pass)) {
      return {
        enabled: true,
        error: "PROXY_AUTH_SECRET must be independent from PROXY_USERS passwords",
      };
    }
    users.set(user, pass);
  }
  return { enabled: true, secret: secretRaw, mode: "users", users };
}

function parseBasicAuth(header) {
  if (!header) return null;
  const match = /^Basic\s+(.+)$/i.exec(String(header).trim());
  if (!match) return null;
  let decoded;
  try {
    decoded = Buffer.from(match[1], "base64").toString("utf8");
  } catch {
    return null;
  }
  const sep = decoded.indexOf(":");
  if (sep < 0) return null;
  return { user: decoded.slice(0, sep), pass: decoded.slice(sep + 1) };
}

function verifyBasicCredentials(basic, auth) {
  if (!basic) return false;
  if (basic.user.length === 0 || basic.pass.length === 0) return false;
  if (auth.mode === "token") {
    return constantTimeEqual(basic.pass, auth.token);
  }
  const stored = auth.users.has(basic.user) ? auth.users.get(basic.user) : DUMMY_PASSWORD;
  const passOk = constantTimeEqual(basic.pass, stored);
  return auth.users.has(basic.user) && passOk;
}

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function extractBearer(headers) {
  const value = headers.get("authorization");
  if (!value) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(String(value).trim());
  return match ? match[1] : null;
}

function verifyVercelToken(token, secret) {
  if (!token) return null;
  const plain = open_vercel_token_js(secret, token);
  if (!plain) return null;
  let payload;
  try {
    payload = JSON.parse(plain);
  } catch {
    return null;
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  if (typeof payload.u !== "string" || payload.u.length === 0) return null;
  if (typeof payload.kind !== "string") return null;
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) return null;
  if (payload.exp <= nowSeconds()) return null;
  return payload;
}

function sealVercelToken(secret, payload) {
  const nonceHex = randomBytes(12).toString("hex");
  return seal_vercel_token_js(secret, nonceHex, JSON.stringify(payload));
}

function jsonResponse(value, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

function ociError(status, code, message, extraHeaders = {}) {
  return new Response(oci_error_json_js(code, message), {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

function isTruthyFlag(value) {
  return ["1", "true", "yes", "on"].includes(String(value == null ? "" : value).trim().toLowerCase());
}

function authUnauthorized(origin, scope = "") {
  return ociError(401, "UNAUTHORIZED", "authentication required", {
    "www-authenticate": build_www_authenticate_js(origin, scope),
  });
}

function insecureRedirectResponse() {
  return ociError(502, "UNAVAILABLE", "upstream redirect destination is not HTTPS");
}

// --- Header policy (delegated to the MoonBit core) -----------------------

function filterRequestHeaders(headers) {
  const out = new Headers();
  for (const [k, v] of headers) {
    if (should_drop_request_header_js(k.toLowerCase())) continue;
    out.set(k, v);
  }
  return out;
}

function buildResponseHeaders(headers) {
  const hasEncoding = headers.has("content-encoding");
  const out = new Headers();
  for (const [k, v] of headers) {
    if (should_drop_response_header_js(k.toLowerCase(), hasEncoding)) continue;
    out.set(k, v);
  }
  return out;
}

function forward(resp) {
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers: buildResponseHeaders(resp.headers),
  });
}

// Rewrite `realm="https://auth.docker.io/token"` -> our own token endpoint so
// the docker client comes back to us for the token. Works for any upstream —
// only the realm is swapped; service/scope/other params are preserved.
function rewriteAuthenticate(value, origin) {
  return value.replace(/realm="[^"]*"/i, `realm="${origin}/v2/auth"`);
}

function forwardAuthResponse(resp, url) {
  const headers = buildResponseHeaders(resp.headers);
  if (resp.status === 401 && resp.headers.has("www-authenticate")) {
    headers.set(
      "www-authenticate",
      rewriteAuthenticate(resp.headers.get("www-authenticate"), url.origin),
    );
  }
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

// Docker Hub official-image namespace expansion: /v2/<name>/<verb>/<ref> (single
// name, 5 segments) -> /v2/library/<name>/... Returns a 301 Response or null.
function libraryExpand(url, pathname, search) {
  const parts = pathname.split("/");
  const verbs = ["manifests", "blobs", "tags"];
  if (parts.length === 5 && verbs.includes(parts[3]) && parts[2] !== "library") {
    parts.splice(2, 0, "library");
    return Response.redirect(`${url.origin}${parts.join("/")}${search}`, 301);
  }
  return null;
}

async function handleToken(url, env, clientAuth, hostRegistry) {
  const service = url.searchParams.get("service") || DEFAULTS.service;
  const isHub = hostRegistry
    ? isDockerHub(hostRegistry)
    : service === DEFAULTS.service || service === "docker.io";

  // Docker Hub: realm is known. A logged-in client (clientAuth) pulls as itself
  // (e.g. private repos); otherwise inject the owner's PAT for rate-limit
  // attribution on anonymous/public pulls.
  if (isHub) {
    const authBase = env.UPSTREAM_AUTH || DEFAULTS.auth;
    const headers = new Headers({ accept: "application/json" });
    if (clientAuth) headers.set("authorization", clientAuth);
    else if (env.DOCKER_USERNAME && env.DOCKER_PASSWORD) {
      headers.set("authorization", "Basic " + base64EncodeUtf8(`${env.DOCKER_USERNAME}:${env.DOCKER_PASSWORD}`));
    }
    return forward(await fetch(`${authBase}/token${url.search}`, { headers }));
  }

  // Other registries: discover the realm by probing the registry's /v2/, then
  // forward the CLIENT's own credentials (if any) so private images work. The
  // proxy never stores credentials — each client authenticates as itself.
  const base = hostRegistry ? registryBase(hostRegistry) : registryBase(service);
  let realm = `${base}/token`;
  try {
    const probe = await fetch(`${base}/v2/`, { headers: { accept: "application/json" } });
    const wa = probe.headers.get("www-authenticate");
    const m = wa && wa.match(/realm="([^"]+)"/i);
    if (m) realm = m[1];
  } catch {
    /* fall back to <base>/token */
  }
  const headers = new Headers({ accept: "application/json" });
  if (clientAuth) headers.set("authorization", clientAuth);
  const sep = realm.includes("?") ? "&" : "?";
  const tokenUrl = `${realm}${sep}${url.search.replace(/^\?/, "")}`;
  return forward(await fetch(tokenUrl, { headers }));
}

async function proxyV2(request, url, route, path) {
  const target = route.upstream + path + url.search;
  const isBlob =
    (request.method === "GET" || request.method === "HEAD") && /\/blobs\/[^/]+$/.test(path);
  const passThroughBlob = isBlob && route.blobMode === "redirect";

  const init = {
    method: request.method,
    headers: filterRequestHeaders(request.headers),
    // stream mode: follow the blob 307 to the CDN and stream bytes through us
    // (fetch drops Authorization on the cross-origin hop, so no token leaks to
    // the CDN). redirect mode: don't follow — hand the CDN redirect back to the
    // client so layer bytes never traverse (or meter) this function.
    redirect: passThroughBlob ? "manual" : "follow",
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
    init.duplex = "half";
  }

  const resp = await fetch(target, init);

  // Blob pass-through: relay the upstream CDN redirect to the client untouched.
  // (If the upstream serves the blob directly with 2xx, fall through and stream.)
  if (passThroughBlob && resp.status >= 300 && resp.status < 400 && resp.headers.has("location")) {
    return new Response(null, {
      status: resp.status,
      headers: { location: new URL(resp.headers.get("location"), target).toString() },
    });
  }

  if (resp.status === 401 && resp.headers.has("www-authenticate")) {
    const headers = buildResponseHeaders(resp.headers);
    headers.set("www-authenticate", rewriteAuthenticate(resp.headers.get("www-authenticate"), url.origin));
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
  }

  return forward(resp);
}

// --- Strict stateless auth handlers --------------------------------------

async function handleAuthV2Auth(request, url, env, auth) {
  const basic = parseBasicAuth(request.headers.get("authorization"));
  if (!verifyBasicCredentials(basic, auth)) {
    return ociError(401, "UNAUTHORIZED", "invalid credentials", {
      "www-authenticate": 'Basic realm="redocker"',
    });
  }

  const host = url.host;
  const baseDomain = env.BASE_DOMAIN ? String(env.BASE_DOMAIN) : host;
  const extraRegistries = env.EXTRA_REGISTRIES ? String(env.EXTRA_REGISTRIES) : "";
  const rawScopes = url.searchParams.getAll("scope");

  let parsed;
  try {
    parsed = JSON.parse(
      parse_scopes_json(JSON.stringify(rawScopes), host, baseDomain, extraRegistries),
    );
  } catch {
    return ociError(400, "DENIED", "invalid scope request");
  }
  if (!parsed || typeof parsed !== "object" || parsed.kind === "error") {
    const errorCode = parsed && parsed.error ? parsed.error : "invalid_scope";
    const detail = parsed && parsed.detail ? parsed.detail : "invalid scope";
    const status = errorCode === "disallowed_registry" ? 403 : 400;
    return ociError(status, "DENIED", `${errorCode}: ${detail}`);
  }

  const issuedAt = nowSeconds();
  if (parsed.kind === "login_ping") {
    const ttl = LOGIN_TTL_SECONDS;
    const token = sealVercelToken(auth.secret, {
      u: basic.user,
      kind: "login",
      exp: issuedAt + ttl,
    });
    if (!token) return ociError(500, "INTERNAL_ERROR", "failed to seal token");
    return jsonResponse({ token, access_token: token, expires_in: ttl });
  }

  if (parsed.kind === "pull_repos") {
    const registry = typeof parsed.registry === "string" ? parsed.registry : "";
    const repos = Array.isArray(parsed.repos)
      ? parsed.repos.filter((r) => typeof r === "string" && r.length > 0)
      : [];
    const scopes = Array.isArray(parsed.scopes)
      ? parsed.scopes.filter((s) => typeof s === "string" && s.length > 0)
      : [];
    if (!registry || repos.length === 0) {
      return ociError(400, "DENIED", "requested scope resolved to no repositories");
    }

    // Trusted token endpoint ONLY from the MoonBit core (never the client's
    // untrusted `service` query parameter).
    const tokenUrl = typeof parsed.token_url === "string" ? parsed.token_url : "";
    let upstreamToken = "";
    let ttl = DEFAULT_PULL_TTL_SECONDS;
    if (tokenUrl) {
      let trustedUrl;
      try {
        trustedUrl = new URL(tokenUrl);
      } catch {
        return ociError(500, "INTERNAL_ERROR", "invalid trusted upstream token URL");
      }
      if (trustedUrl.protocol !== "https:") {
        return ociError(500, "INTERNAL_ERROR", "trusted upstream token URL must use HTTPS");
      }
      trustedUrl.searchParams.delete("scope");
      trustedUrl.searchParams.set("service", parsed.service_name || registry);
      for (const scope of scopes.length ? scopes : repos.map((r) => `repository:${r}:pull`)) {
        trustedUrl.searchParams.append("scope", scope);
      }

      const headers = new Headers({ accept: "application/json" });
      if (registry === "docker.io" && env.DOCKER_USERNAME && env.DOCKER_PASSWORD) {
        headers.set(
          "authorization",
          "Basic " + base64EncodeUtf8(`${env.DOCKER_USERNAME}:${env.DOCKER_PASSWORD}`),
        );
      }

      let resp;
      try {
        resp = await fetch(trustedUrl.toString(), { headers });
      } catch {
        return ociError(502, "UNAVAILABLE", "upstream token request failed");
      }
      if (!resp.ok) {
        return ociError(502, "UNAVAILABLE", `upstream token request failed (${resp.status})`);
      }
      let data;
      try {
        data = await resp.json();
      } catch {
        return ociError(502, "UNAVAILABLE", "upstream token response was not valid JSON");
      }
      upstreamToken =
        typeof data?.token === "string" && data.token.length > 0
          ? data.token
          : typeof data?.access_token === "string" && data.access_token.length > 0
            ? data.access_token
            : "";
      if (!upstreamToken) {
        return ociError(502, "UNAVAILABLE", "upstream token response did not include a token");
      }
      const upstreamTtl = Number(data?.expires_in);
      if (Number.isFinite(upstreamTtl) && upstreamTtl > 0) {
        ttl = Math.floor(upstreamTtl);
      }
    }

    const token = sealVercelToken(auth.secret, {
      u: basic.user,
      kind: "pull",
      reg: registry,
      repos,
      up: upstreamToken,
      exp: issuedAt + ttl,
    });
    if (!token) return ociError(500, "INTERNAL_ERROR", "failed to seal token");
    return jsonResponse({ token, access_token: token, expires_in: ttl });
  }

  return ociError(400, "DENIED", "unsupported scope request");
}

function routeTargetPath(route) {
  switch (route.kind) {
    case "manifest":
      return `/v2/${route.repo}/manifests/${route.reference}`;
    case "blob":
      return `/v2/${route.repo}/blobs/${route.digest}`;
    case "tags_list":
      return `/v2/${route.repo}/tags/list`;
    case "referrers":
      return `/v2/${route.repo}/referrers/${route.digest}`;
    default:
      return null;
  }
}

function resolveHttpsLocation(location, base) {
  try {
    const next = new URL(location, base);
    if (next.protocol !== "https:") return null;
    return next.toString();
  } catch {
    return null;
  }
}

async function handleAuthV2Registry(request, url, env, auth, routeBaseDomain) {
  const extraRegistries = env.EXTRA_REGISTRIES ? String(env.EXTRA_REGISTRIES) : "";
  let route;
  try {
    route = JSON.parse(
      parse_v2_route_json(url.pathname, url.host, routeBaseDomain, extraRegistries),
    );
  } catch {
    return ociError(400, "DENIED", "invalid registry path");
  }

  if (!route || typeof route !== "object") return new Response("Not Found", { status: 404 });
  if (route.kind === "not_found") {
    return new Response("Not Found", { status: 404 });
  }
  if (route.kind === "disallowed_registry") {
    return new Response(
      `Registry not allowed: ${route.host}\nAllowed: ${[...allowedRegistries(env)].join(", ")}\nAdd more via the EXTRA_REGISTRIES env var.\n`,
      { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } },
    );
  }
  if (route.kind === "rejected_method") {
    return ociError(405, "UNSUPPORTED", "method not allowed: read-only proxy");
  }

  const targetPath = routeTargetPath(route);
  if (!targetPath) return new Response("Not Found", { status: 404 });

  if (
    !is_allowed_v2_method_js(
      request.method.toUpperCase(),
      url.pathname,
      url.host,
      routeBaseDomain,
      extraRegistries,
    )
  ) {
    return ociError(405, "UNSUPPORTED", "method not allowed: read-only proxy");
  }

  const bearer = extractBearer(request.headers);
  const payload = bearer ? verifyVercelToken(bearer, auth.secret) : null;
  if (!payload || payload.kind !== "pull") {
    const scope = `repository:${route.repo}:pull`;
    return authUnauthorized(url.origin, scope);
  }
  if (
    payload.reg !== route.registry ||
    !Array.isArray(payload.repos) ||
    !payload.repos.includes(route.repo)
  ) {
    return ociError(403, "DENIED", "token does not grant access to this repository");
  }

  const apiBase = typeof route.api_base === "string" ? route.api_base : "";
  let apiOrigin;
  try {
    apiOrigin = new URL(apiBase);
  } catch {
    return ociError(502, "UNAVAILABLE", "trusted upstream registry URL is invalid");
  }
  if (apiOrigin.protocol !== "https:") {
    return ociError(502, "UNAVAILABLE", "trusted upstream registry URL must use HTTPS");
  }
  const target = `${apiBase.replace(/\/$/, "")}${targetPath}${url.search}`;

  const baseHeaders = filterRequestHeaders(request.headers);
  baseHeaders.delete("cookie");
  if (typeof payload.up === "string" && payload.up.length > 0) {
    baseHeaders.set("authorization", `Bearer ${payload.up}`);
  } else {
    baseHeaders.delete("authorization");
  }

  const allowAuthRedirect = isTruthyFlag(env.ALLOW_AUTH_REDIRECT);
  const effectiveBlobMode = allowAuthRedirect ? (env.BLOB_MODE === "redirect" ? "redirect" : "stream") : "stream";
  const isBlob = route.kind === "blob";
  const relayRedirect = isBlob && effectiveBlobMode === "redirect";

  const method = request.method.toUpperCase();

  if (relayRedirect) {
    let resp;
    try {
      resp = await fetch(target, { method, headers: baseHeaders, redirect: "manual" });
    } catch {
      return ociError(502, "UNAVAILABLE", "upstream request failed");
    }
    if (resp.status >= 300 && resp.status < 400 && resp.headers.has("location")) {
      const location = resolveHttpsLocation(resp.headers.get("location"), target);
      if (!location) return insecureRedirectResponse();
      return new Response(null, {
        status: resp.status,
        headers: { location },
      });
    }
    return forwardAuthResponse(resp, url);
  }

  // Authenticated stream mode: follow redirects manually so we can enforce
  // HTTPS destinations and strip sensitive headers on cross-origin hops.
  let currentTarget = target;
  let currentHeaders = baseHeaders;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let resp;
    try {
      resp = await fetch(currentTarget, { method, headers: currentHeaders, redirect: "manual" });
    } catch {
      return ociError(502, "UNAVAILABLE", "upstream request failed");
    }
    if (!(resp.status >= 300 && resp.status < 400 && resp.headers.has("location"))) {
      return forwardAuthResponse(resp, url);
    }
    if (hop === MAX_REDIRECTS) {
      return ociError(502, "UNAVAILABLE", "too many upstream redirects");
    }
    const location = resolveHttpsLocation(resp.headers.get("location"), currentTarget);
    if (!location) return insecureRedirectResponse();

    const currentOrigin = new URL(currentTarget).origin;
    const nextOrigin = new URL(location).origin;
    if (nextOrigin !== currentOrigin) {
      const stripped = new Headers();
      for (const [k, v] of currentHeaders) {
        if (!should_strip_on_cross_origin_redirect_js(k.toLowerCase())) stripped.set(k, v);
      }
      currentHeaders = stripped;
    }
    currentTarget = location;
  }
  return ociError(502, "UNAVAILABLE", "too many upstream redirects");
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const { pathname, search } = url;
  const method = request.method.toUpperCase();

  const auth = getAuthConfig(env);
  if (auth.error) {
    console.error(`[redocker] server misconfiguration: ${auth.error}`);
    return ociError(500, "INTERNAL_ERROR", `server misconfiguration: ${auth.error}`);
  }

  const routeBaseDomain = env.BASE_DOMAIN ? String(env.BASE_DOMAIN) : url.host;

  // Strict stateless authenticated deployment (Vercel).
  if (auth.enabled) {
    if (pathname === "/") {
      return new Response("Not Found", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }

    if (pathname === "/v2" || pathname === "/v2/") {
      if (method !== "GET" && method !== "HEAD") {
        return ociError(405, "UNSUPPORTED", "method not allowed: read-only proxy");
      }
      const bearer = extractBearer(request.headers);
      const payload = bearer ? verifyVercelToken(bearer, auth.secret) : null;
      if (!payload || (payload.kind !== "login" && payload.kind !== "pull")) {
        return authUnauthorized(url.origin, "");
      }
      return new Response(method === "HEAD" ? null : "{}", {
        status: 200,
        headers: {
          "content-type": "application/json",
          "docker-distribution-api-version": "registry/2.0",
        },
      });
    }

    if (pathname === "/v2/auth") {
      if (method !== "GET" && method !== "POST") {
        return ociError(405, "UNSUPPORTED", "method not allowed: read-only proxy");
      }
      return handleAuthV2Auth(request, url, env, auth);
    }

    if (pathname.startsWith("/v2/")) {
      if (method !== "GET" && method !== "HEAD") {
        return ociError(405, "UNSUPPORTED", "method not allowed: read-only proxy");
      }
      return handleAuthV2Registry(request, url, env, auth, routeBaseDomain);
    }

    return new Response("Not Found", {
      status: 404,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }

  // --- Backward-compatible public mode (no auth env vars or AUTH_MODE=public) ---
  const cfg = {
    registry: env.UPSTREAM_REGISTRY || DEFAULTS.registry,
    auth: env.UPSTREAM_AUTH || DEFAULTS.auth,
    service: env.UPSTREAM_SERVICE || DEFAULTS.service,
  };
  cfg.libraryRedirect =
    env.LIBRARY_REDIRECT != null
      ? !["0", "false", "off"].includes(String(env.LIBRARY_REDIRECT).toLowerCase())
      : isDockerHub(cfg.registry);
  cfg.blobMode = env.BLOB_MODE === "redirect" ? "redirect" : "stream";

  // Subdomain mode: the host pins the whole request to one upstream registry.
  const hostRegistry = registryFromHost(url.host, env);
  const clientAuth = request.headers.get("authorization");

  if (pathname === "/") {
    return new Response(landingPage(url.host), {
      status: 200,
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  }

  // Our rewritten token realm lands here. Forward the client's own credentials
  // (private pulls) and the host-pinned registry (subdomain mode).
  if (pathname === "/v2/auth") {
    return handleToken(url, env, clientAuth, hostRegistry);
  }

  // Registry v2 base ping. On a registry subdomain, proxy to THAT registry so
  // `docker login <subdomain>` gets the right challenge/service.
  if (pathname === "/v2/") {
    const upstream = hostRegistry ? registryBase(hostRegistry) : cfg.registry;
    return proxyV2(request, url, { upstream, blobMode: cfg.blobMode }, "/v2/");
  }

  if (pathname.startsWith("/v2/")) {
    // SUBDOMAIN MODE: the whole host is one registry; no path-prefix parsing.
    if (hostRegistry) {
      const upstream = registryBase(hostRegistry);
      if (isDockerHub(hostRegistry)) {
        const redir = libraryExpand(url, pathname, search);
        if (redir) return redir;
      }
      return proxyV2(request, url, { upstream, blobMode: cfg.blobMode }, pathname);
    }

    // APEX MODE: explicit registry via dotted first segment, else Docker Hub.
    const parts = pathname.split("/"); // ["", "v2", <seg>, ...]
    const first = parts[2];
    if (first && first.includes(".")) {
      if (!isRegistryHost(first, env)) {
        return new Response(
          `Registry not allowed: ${first}\nAllowed: ${[...allowedRegistries(env)].join(", ")}\nAdd more via the EXTRA_REGISTRIES env var.\n`,
          { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } },
        );
      }
      const strippedPath = "/v2/" + parts.slice(3).join("/");
      return proxyV2(request, url, { upstream: registryBase(first), blobMode: cfg.blobMode }, strippedPath);
    }

    if (cfg.libraryRedirect) {
      const redir = libraryExpand(url, pathname, search);
      if (redir) return redir;
    }
    return proxyV2(request, url, { upstream: cfg.registry, blobMode: cfg.blobMode }, pathname);
  }

  return new Response("Not Found", { status: 404 });
}

function landingPage(host) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>redocker</title>
<style>body{font-family:system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem;line-height:1.6;color:#222}code{background:#f4f4f5;padding:.1rem .35rem;border-radius:4px}pre{background:#f4f4f5;padding:1rem;border-radius:8px;overflow:auto}</style>
</head><body>
<h1>redocker</h1>
<p>A multi-registry Docker pull-through mirror running on Vercel.</p>
<h3>Docker Hub — use as a registry mirror</h3>
<pre>// /etc/docker/daemon.json
{
  "registry-mirrors": ["https://${host}"]
}</pre>
<h3>Public images — pull by prefix</h3>
<pre>docker pull ${host}/library/nginx          # Docker Hub (auto library/)
docker pull ${host}/ghcr.io/cli/cli        # any allowed registry</pre>
<h3>Private images — log in to a registry subdomain</h3>
<pre>docker login ghcr.${host} -u USER --password-stdin   # paste a read:packages PAT
docker pull  ghcr.${host}/owner/private-image:tag</pre>
</body></html>`;
}
