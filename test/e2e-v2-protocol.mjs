// E2E protocol / security / quota acceptance suite for redocker v2.
//
// Runs against any running redocker-server without external network access:
// the suite starts deterministic local mock upstreams (see mock-upstream.mjs).
//
// Environment:
//   PROXY_URL    apex proxy base URL          (default http://localhost:8787)
//   BASE_DOMAIN  base domain for subdomains   (default host:port of PROXY_URL)
//   ADMIN_URL    admin API base URL           (optional; enables admin tests)
//   ADMIN_USER   initial admin username       (default admin)
//   ADMIN_PASS   initial admin password
//   PROXY_USER / PROXY_PASS  fallback docker-login account for public tests
//   MOCK_HUB_PORT / MOCK_HUB_AUTH_PORT / MOCK_GHCR_PORT / MOCK_CDN_PORT
//                fixed mock ports so the already-running server can reach them.
//
// Admin API (JSON body + session Cookie + X-CSRF-Token):
//   POST   /api/login             { username, password }
//   POST   /api/users             { username, password }
//   POST   /api/keys              { kind, user_id, slug, share_registry,
//                                   share_repository, bound_upstream_cred_id,
//                                   quota_bytes, ... }
//   PATCH/DELETE /api/keys/:id    disable/delete key
//   POST   /api/upstream-creds    { user_id, registry, repo_prefix,
//                                   username, password }
//   DELETE /api/upstream-creds/:id  revoke managed PAT (fallback forms tried)
//   GET    /api/stats/overview    quota/usage overview
//
// Usage:
//   PROXY_URL=http://127.0.0.1:8787 BASE_DOMAIN=localhost:8787 \
//   ADMIN_URL=http://127.0.0.1:8788 ADMIN_USER=admin ADMIN_PASS=secret \
//   MOCK_HUB_PORT=18080 MOCK_HUB_AUTH_PORT=18081 MOCK_GHCR_PORT=18082 \
//   MOCK_CDN_PORT=18083 node test/e2e-v2-protocol.mjs

import http from "node:http";
import https from "node:https";
import { createHash } from "node:crypto";
import {
  startMockUpstreams,
  MOCK_CREDS,
  HUB_REPO,
  HUB_SERVICE,
  GHCR_SERVICE,
  GHCR_PUBLIC_REPO,
  GHCR_ALICE_REPO,
  GHCR_ADMIN_REPO,
  GHCR_ADMIN_OTHER_REPO,
  CONTENT_TYPES,
} from "./mock-upstream.mjs";

const PROXY_URL = (process.env.PROXY_URL || "http://localhost:8787").replace(/\/+$/, "");
const BASE_DOMAIN = process.env.BASE_DOMAIN || new URL(PROXY_URL).host;
const ADMIN_URL = (process.env.ADMIN_URL || "").replace(/\/+$/, "");
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "";
const ENV_PROXY_USER = process.env.PROXY_USER || "";
const ENV_PROXY_PASS = process.env.PROXY_PASS || "";
const DIRECT_SUBDOMAIN = process.env.DIRECT_SUBDOMAIN === "1";
const RUN_ID = Math.random().toString(36).slice(2, 8);
const ALICE_USERNAME = `e2e-alice-${RUN_ID}`;
const BOB_USERNAME = `e2e-bob-${RUN_ID}`;
const ALICE_PASSWORD = `E2eAlice-${RUN_ID}-Pass9`;
const BOB_PASSWORD = `E2eBob-${RUN_ID}-Pass9`;
const ADMIN_GHCR_PREFIX = "admin-org/private-app";
const ALICE_GHCR_PREFIX = "alice-org/secret-app";
const QUOTA_BYTES = Math.round(1.5 * 1024 * 1024); // 1.5 MiB
const OCI_ACCEPT = [
  CONTENT_TYPES.ociIndex,
  CONTENT_TYPES.ociManifest,
  "application/vnd.docker.distribution.manifest.list.v2+json",
  CONTENT_TYPES.dockerManifest,
].join(", ");

// --- Result tracking --------------------------------------------------------

const results = { pass: 0, fail: 0, skip: 0, failures: [] };

function section(title) {
  console.log(`\n=== ${title} ===`);
}
function check(name, cond, detail) {
  if (cond) {
    results.pass += 1;
    console.log(`  PASS ${name}`);
  } else {
    results.fail += 1;
    const d = detail ? ` -- ${detail}` : "";
    results.failures.push(`${name}${d}`);
    console.log(`  FAIL ${name}${d}`);
  }
  return !!cond;
}
function skip(name, why) {
  results.skip += 1;
  console.log(`  SKIP ${name} -- ${why}`);
}
function note(msg) {
  console.log(`  info ${msg}`);
}

// --- HTTP helpers -----------------------------------------------------------

function makeResponse(status, headers, body) {
  return {
    status,
    headers,
    body,
    header(name) {
      const v = headers[String(name).toLowerCase()];
      return Array.isArray(v) ? v[0] : v;
    },
    text() {
      return body.toString("utf8");
    },
    json() {
      try {
        return JSON.parse(body.toString("utf8"));
      } catch {
        return null;
      }
    },
  };
}

function sendHttp(urlStr, { method = "GET", headers = {}, body } = {}) {
  const target = new URL(urlStr);
  const mod = target.protocol === "https:" ? https : http;
  const outHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (v !== undefined && v !== null) outHeaders[k] = v;
  }
  let payload = null;
  if (body !== undefined && body !== null) {
    payload = Buffer.isBuffer(body)
      ? body
      : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
    if (!Object.keys(outHeaders).some((k) => k.toLowerCase() === "content-type")) {
      outHeaders["content-type"] =
        typeof body === "string" ? "application/x-www-form-urlencoded" : "application/json";
    }
    if (!Object.keys(outHeaders).some((k) => k.toLowerCase() === "content-length")) {
      outHeaders["content-length"] = String(payload.length);
    }
  }
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (target.protocol === "https:" ? 443 : 80),
        path: target.pathname + target.search,
        method,
        headers: outHeaders,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(makeResponse(res.statusCode, res.headers, Buffer.concat(chunks))));
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function subHost(sub) {
  const port = new URL(PROXY_URL).port;
  if (BASE_DOMAIN.includes(":") || !port) return `${sub}.${BASE_DOMAIN}`;
  return `${sub}.${BASE_DOMAIN}:${port}`;
}

function proxyReq(path, opts = {}) {
  return sendHttp(PROXY_URL + path, opts);
}

function hostReq(hostHeader, path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (!DIRECT_SUBDOMAIN) {
    headers.host = hostHeader;
    return sendHttp(PROXY_URL + path, { ...opts, headers });
  }
  const u = new URL(PROXY_URL);
  return sendHttp(`${u.protocol}//${hostHeader}${path}`, { ...opts, headers });
}

function subReq(sub, path, opts = {}) {
  return hostReq(subHost(sub), path, opts);
}

async function followLocation(location, baseUrl, { headers = {} } = {}) {
  const abs = new URL(location, baseUrl).toString();
  const safe = {};
  for (const [k, v] of Object.entries(headers)) {
    if (["authorization", "cookie", "proxy-authorization"].includes(k.toLowerCase())) continue;
    safe[k] = v;
  }
  return sendHttp(abs, { method: "GET", headers: safe });
}

const bodyDigest = (buf) => "sha256:" + createHash("sha256").update(buf).digest("hex");
const basicAuth = (username, password) =>
  "Basic " + Buffer.from(`${username}:${password}`).toString("base64");

function parseWwwAuthenticate(value) {
  const out = {};
  if (!value) return out;
  const text = String(value);
  const schemeMatch = /^([A-Za-z]+)\s+/.exec(text.trim());
  if (schemeMatch) out.scheme = schemeMatch[1];
  for (const m of text.matchAll(/([A-Za-z][A-Za-z0-9_-]*)\s*=\s*"([^"]*)"/g)) {
    out[m[1].toLowerCase()] = m[2];
  }
  return out;
}

function extractToken(res) {
  const j = res.json();
  if (!j || typeof j !== "object") return null;
  const token = j.token ?? j.access_token ?? j.accessToken;
  return typeof token === "string" && token.length ? token : null;
}

function credToAuthorization(cred) {
  if (!cred) return undefined;
  if (typeof cred === "string") return cred;
  if (cred.basic) return cred.basic;
  return basicAuth(cred.username, cred.password);
}

async function requestToken({ host, service = "redocker", scope, cred, method = "GET" } = {}) {
  const params = new URLSearchParams();
  if (service) params.set("service", service);
  if (scope) params.set("scope", scope);
  const headers = {};
  const auth = credToAuthorization(cred);
  if (auth) headers.authorization = auth;
  let body;
  if (method === "POST") {
    headers["content-type"] = "application/x-www-form-urlencoded";
    body = `${params.toString()}&client_id=redocker-e2e`;
  }
  const path = `/v2/auth?${params.toString()}`;
  const res = host
    ? await hostReq(host, path, { method, headers, body })
    : await proxyReq(path, { method, headers, body });
  return { res, token: extractToken(res) };
}

async function getChallenge(host) {
  const res = host ? await hostReq(host, "/v2/") : await proxyReq("/v2/");
  return { res, challenge: parseWwwAuthenticate(res.header("www-authenticate")) };
}

async function acquireToken(scope, { host, creds, service = "redocker", method = "GET" } = {}) {
  const list = creds ?? (primaryUser ? [primaryUser, null] : [null]);
  const attempts = [];
  for (const cred of list) {
    const r = await requestToken({ host, service, scope, cred, method });
    attempts.push({ cred, status: r.res.status, token: r.token, res: r.res });
    if (r.res.status === 200 && r.token) return { ...attempts.at(-1), attempts };
  }
  return { ...(attempts.at(-1) || {}), attempts };
}

async function fetchManifest({ host, imagePath, token, accept = OCI_ACCEPT, method = "GET", ref = "latest" }) {
  const path = `/v2/${imagePath}/manifests/${ref}`;
  const headers = { accept };
  if (token) headers.authorization = `Bearer ${token}`;
  return host ? hostReq(host, path, { method, headers }) : proxyReq(path, { method, headers });
}

function attemptSummary(result) {
  return (result.attempts || [])
    .map((a) => `tok=${a.tokenStatus}${a.manifestStatus != null ? ` man=${a.manifestStatus}` : ""}`)
    .join(" | ");
}

function allDenied(result, codes = [401, 403]) {
  if (!result || result.ok) return false;
  const attempts = result.attempts || [];
  if (!attempts.length) return false;
  return attempts.every((a) => {
    if (a.manifestStatus != null) return codes.includes(a.manifestStatus);
    return codes.includes(a.tokenStatus);
  });
}

async function attemptPull({ host, imagePath, scope, creds, accept = OCI_ACCEPT, method = "GET" }) {
  const list = creds && creds.length ? creds : [null];
  const attempts = [];
  for (const cred of list) {
    const tok = await requestToken({ host, scope, cred });
    if (tok.res.status !== 200 || !tok.token) {
      attempts.push({ cred, tokenStatus: tok.res.status, tokenRes: tok.res, manifestStatus: null });
      continue;
    }
    const mres = await fetchManifest({ host, imagePath, token: tok.token, accept, method });
    attempts.push({
      cred,
      token: tok.token,
      tokenStatus: 200,
      manifestRes: mres,
      manifestStatus: mres.status,
    });
    if (mres.status === 200) {
      return {
        ok: true,
        token: tok.token,
        cred,
        manifestRes: mres,
        manifestStatus: 200,
        tokenStatus: 200,
        attempts,
      };
    }
  }
  return { ok: false, ...(attempts.at(-1) || {}), attempts };
}

async function resolveTokenForCandidates(scope, candidates, { host } = {}) {
  const attempts = [];
  for (const cred of candidates) {
    const tok = await requestToken({ host, scope, cred });
    attempts.push({ cred, status: tok.res.status, token: tok.token });
    if (tok.res.status === 200 && tok.token) {
      return { ok: true, cred, token: tok.token, attempts };
    }
  }
  return { ok: false, attempts };
}

// --- Admin API client -------------------------------------------------------

function unwrapEntity(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return {};
  let out = { ...json };
  for (const k of ["data", "result", "item", "user", "key", "cred", "upstreamCred", "upstream_cred"]) {
    const v = json[k];
    if (v && typeof v === "object" && !Array.isArray(v)) {
      out = { ...out, ...unwrapEntity(v) };
    }
  }
  return out;
}

function extractArray(json) {
  if (Array.isArray(json)) return json;
  if (!json || typeof json !== "object") return [];
  for (const k of [
    "items",
    "data",
    "users",
    "keys",
    "upstreamCreds",
    "upstream_creds",
    "creds",
    "list",
    "results",
  ]) {
    const v = json[k];
    if (Array.isArray(v)) return v;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const inner = extractArray(v);
      if (inner.length) return inner;
    }
  }
  return [];
}

function pickField(obj, keys) {
  if (!obj || typeof obj !== "object") return undefined;
  for (const k of keys) {
    const v = obj[k];
    if (v !== undefined && v !== null && v !== "") return v;
  }
  return undefined;
}

function firstId(obj, keys) {
  const v = pickField(obj, keys);
  if (v === undefined) return null;
  if (typeof v === "string" && /^\d+$/.test(v)) return Number(v);
  return v;
}

function unique(list) {
  const seen = new Set();
  const out = [];
  for (const v of list) {
    if (v === undefined || v === null) continue;
    const k = String(v);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(v);
  }
  return out;
}

function keyCredentialCandidates(key) {
  const data = unwrapEntity(key);
  const secrets = unique(
    [
      data.password,
      data.secret,
      data.key,
      data.token,
      data.value,
      data.plaintext,
      data.plain_secret,
      data.secret_plaintext,
      data.apiKey,
      data.api_key,
    ].filter((v) => typeof v === "string" && v.length > 0),
  );
  const usernames = unique(
    [
      data.username,
      data.key_username,
      data.keyUsername,
      data.login,
      data.slug,
      data.id,
      data.key_id,
      data.keyId,
    ]
      .filter((v) => v !== undefined && v !== null && String(v).length > 0)
      .map(String),
  );
  const out = [];
  if (typeof data.username === "string" && typeof data.password === "string") {
    out.push({ username: data.username, password: data.password });
  }
  const fallbackNames = unique([...usernames, "key"]);
  for (const password of secrets) {
    for (const username of fallbackNames) {
      out.push({ username, password });
    }
  }
  const seen = new Set();
  return out.filter((c) => {
    const k = `${c.username}\0${c.password}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

class AdminClient {
  constructor(baseUrl, username, password) {
    this.baseUrl = baseUrl;
    this.username = username;
    this.password = password;
    this.cookies = new Map();
    this.csrf = null;
    this.loginInfo = null;
  }

  cookieHeader() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  absorbCookies(headers) {
    const raw = headers["set-cookie"];
    const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
    for (const line of list) {
      const first = String(line).split(";")[0].trim();
      const idx = first.indexOf("=");
      if (idx > 0) this.cookies.set(first.slice(0, idx), first.slice(idx + 1));
    }
  }

  cookieCsrf() {
    for (const [k, v] of this.cookies) {
      if (/csrf|xsrf/i.test(k)) {
        try {
          return decodeURIComponent(v);
        } catch {
          return v;
        }
      }
    }
    return null;
  }

  async request(method, path, body, { auth = true } = {}) {
    const headers = { accept: "application/json" };
    if (auth) {
      const cookie = this.cookieHeader();
      if (cookie) headers.cookie = cookie;
      if (this.csrf) headers["x-csrf-token"] = this.csrf;
    }
    const res = await sendHttp(this.baseUrl + path, { method, headers, body });
    this.absorbCookies(res.headers);
    const headerCsrf = res.header("x-csrf-token");
    if (headerCsrf) this.csrf = headerCsrf;
    if (!this.csrf) this.csrf = this.cookieCsrf();
    return res;
  }

  async login() {
    const res = await this.request(
      "POST",
      "/api/login",
      { username: this.username, password: this.password },
      { auth: false },
    );
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`POST /api/login -> ${res.status}: ${res.text().slice(0, 200)}`);
    }
    const json = res.json();
    this.loginInfo = unwrapEntity(json);
    const bodyCsrf = pickField(this.loginInfo, ["csrfToken", "csrf_token", "csrf"]);
    this.csrf =
      (typeof bodyCsrf === "string" && bodyCsrf) ||
      res.header("x-csrf-token") ||
      this.cookieCsrf() ||
      this.csrf;
    if (!this.csrf) {
      const probe = await this.request("GET", "/api/stats/overview");
      const pj = probe.json();
      const pcs = pj ? pickField(unwrapEntity(pj), ["csrfToken", "csrf_token", "csrf"]) : null;
      this.csrf =
        probe.header("x-csrf-token") ||
        (typeof pcs === "string" && pcs) ||
        this.cookieCsrf() ||
        null;
    }
    return this.loginInfo;
  }

  async listUsers() {
    return this.request("GET", "/api/users");
  }

  async findUser(username) {
    const res = await this.listUsers();
    if (res.status !== 200) return null;
    return (
      extractArray(res.json()).find((u) => u && (u.username === username || u.name === username)) ||
      null
    );
  }

  async createUser(username, password) {
    const variants = [
      { username, password, role: "user", is_admin: false, isAdmin: false },
      { username, password, role: "user" },
      { username, password },
    ];
    let last = null;
    for (const body of variants) {
      const res = await this.request("POST", "/api/users", body);
      last = res;
      if (res.status >= 200 && res.status < 300) {
        let data = unwrapEntity(res.json());
        let id = firstId(data, ["id", "user_id", "userId"]);
        if (id == null) {
          const found = await this.findUser(username);
          if (found) {
            data = { ...found, ...data };
            id = firstId(found, ["id", "user_id", "userId"]);
          }
        }
        return { ...data, id, username: data.username ?? username, password };
      }
      if (res.status === 409) {
        const found = await this.findUser(username);
        if (found) return { ...found, username, password };
      }
      if (![400, 422].includes(res.status)) break;
    }
    throw new Error(`POST /api/users -> ${last.status}: ${last.text().slice(0, 250)}`);
  }

  async listUpstreamCreds() {
    return this.request("GET", "/api/upstream-creds");
  }

  async findCredInList({ registry, repoPrefix, username }) {
    const res = await this.listUpstreamCreds();
    if (res.status !== 200) return null;
    return (
      extractArray(res.json()).find((c) => {
        if (!c) return false;
        const reg = c.registry;
        const prefix = c.repo_prefix ?? c.repoPrefix;
        return reg === registry && prefix === repoPrefix && (username ? c.username === username : true);
      }) || null
    );
  }

  async createCred({ userId, registry, repoPrefix, username, password }) {
    const snake = {
      user_id: userId,
      registry,
      repo_prefix: repoPrefix,
      username,
      password,
      enabled: true,
    };
    const camel = { userId, registry, repoPrefix, username, password, enabled: true };
    const rich = { ...snake, ...camel, pat: password, token: password, secret: password };
    let last = null;
    for (const rawBody of [rich, snake, camel]) {
      const body = {};
      for (const [k, v] of Object.entries(rawBody)) if (v !== undefined && v !== null) body[k] = v;
      const res = await this.request("POST", "/api/upstream-creds", body);
      last = res;
      if (res.status >= 200 && res.status < 300) {
        let data = unwrapEntity(res.json());
        let id = firstId(data, ["id", "cred_id", "credId"]);
        if (id == null) {
          const found = await this.findCredInList({ registry, repoPrefix, username });
          if (found) {
            data = { ...found, ...data };
            id = firstId(found, ["id", "cred_id", "credId"]);
          }
        }
        return { ...data, id, userId, registry, repoPrefix, username, password };
      }
      if (![400, 422].includes(res.status)) break;
    }
    throw new Error(`POST /api/upstream-creds -> ${last.status}: ${last.text().slice(0, 250)}`);
  }

  async revokeCred(cred) {
    let id = cred.id ?? null;
    if (id == null) {
      const found = await this.findCredInList({
        registry: cred.registry,
        repoPrefix: cred.repoPrefix,
        username: cred.username,
      });
      if (found) id = firstId(found, ["id", "cred_id", "credId"]);
    }
    const userId = cred.userId ?? cred.user_id;
    const tries = [];
    if (id != null) {
      const eid = encodeURIComponent(String(id));
      tries.push({
        desc: `PATCH /api/upstream-creds/${id}`,
        fn: () => this.request("PATCH", `/api/upstream-creds/${eid}`, { enabled: false, disabled: true }),
      });
      tries.push({
        desc: `DELETE /api/upstream-creds/${id}`,
        fn: () => this.request("DELETE", `/api/upstream-creds/${eid}`),
      });
      tries.push({
        desc: `POST /api/upstream-creds/${id}/revoke`,
        fn: () => this.request("POST", `/api/upstream-creds/${eid}/revoke`, {}),
      });
      tries.push({
        desc: `POST /api/upstream-creds/${id}/disable`,
        fn: () => this.request("POST", `/api/upstream-creds/${eid}/disable`, { enabled: false }),
      });
    }
    if (userId != null) {
      const q = new URLSearchParams({
        user_id: String(userId),
        userId: String(userId),
        registry: cred.registry || "ghcr.io",
        repo_prefix: cred.repoPrefix || "",
        repoPrefix: cred.repoPrefix || "",
      }).toString();
      tries.push({
        desc: "DELETE /api/upstream-creds?...",
        fn: () => this.request("DELETE", `/api/upstream-creds?${q}`),
      });
    }
    const body = {
      user_id: userId,
      userId,
      registry: cred.registry,
      repo_prefix: cred.repoPrefix,
      repoPrefix: cred.repoPrefix,
      enabled: false,
      revoke: true,
      disabled: true,
    };
    tries.push({
      desc: "PATCH /api/upstream-creds (body)",
      fn: () => this.request("PATCH", "/api/upstream-creds", body),
    });
    tries.push({
      desc: "DELETE /api/upstream-creds (body)",
      fn: () => this.request("DELETE", "/api/upstream-creds", body),
    });
    const attempts = [];
    for (const t of tries) {
      const res = await t.fn();
      attempts.push({
        desc: t.desc,
        status: res.status,
        text: res.status < 300 ? "" : res.text().slice(0, 120),
      });
      if (res.status >= 200 && res.status < 300) return { ok: true, desc: t.desc, attempts };
    }
    return { ok: false, attempts };
  }

  async listKeys() {
    return this.request("GET", "/api/keys");
  }

  async createKey(spec) {
    const fullTarget =
      spec.shareRegistry && spec.shareRepository
        ? `${spec.shareRegistry}/${spec.shareRepository}`
        : undefined;
    const snake = {
      name: spec.name,
      kind: spec.kind,
      user_id: spec.userId,
      slug: spec.slug,
      share_registry: spec.shareRegistry,
      share_repository: spec.shareRepository,
      bound_upstream_cred_id: spec.boundUpstreamCredId,
      quota_bytes: spec.quotaBytes,
      enabled: true,
    };
    const camel = {
      name: spec.name,
      kind: spec.kind,
      type: spec.kind,
      userId: spec.userId,
      slug: spec.slug,
      shareRegistry: spec.shareRegistry,
      shareRepository: spec.shareRepository,
      boundUpstreamCredId: spec.boundUpstreamCredId,
      quotaBytes: spec.quotaBytes,
      enabled: true,
    };
    const rich = {
      ...snake,
      ...camel,
      registry: spec.shareRegistry,
      repository: spec.shareRepository,
      target: fullTarget,
      image: fullTarget,
    };
    const variants = [];
    for (const kind of unique([spec.kind, spec.kind ? spec.kind[0].toUpperCase() + spec.kind.slice(1) : undefined])) {
      for (const base of [rich, snake, camel]) variants.push({ ...base, kind, type: kind });
    }
    let last = null;
    for (const rawBody of variants) {
      const body = {};
      for (const [k, v] of Object.entries(rawBody)) if (v !== undefined && v !== null) body[k] = v;
      const res = await this.request("POST", "/api/keys", body);
      last = res;
      if (res.status >= 200 && res.status < 300) {
        const data = unwrapEntity(res.json());
        return { ...data, id: firstId(data, ["id", "key_id", "keyId"]), raw: res.json() };
      }
      if (![400, 422].includes(res.status)) break;
    }
    throw new Error(`POST /api/keys -> ${last.status}: ${last.text().slice(0, 250)}`);
  }

  async disableKey(key) {
    let id = key.id ?? null;
    if (id == null) {
      const list = await this.listKeys();
      if (list.status === 200) {
        const found = extractArray(list.json()).find(
          (k) =>
            k &&
            ((key.name && k.name === key.name) ||
              (key.slug && k.slug === key.slug) ||
              (key.id != null && String(k.id) === String(key.id))),
        );
        if (found) id = firstId(found, ["id", "key_id", "keyId"]);
      }
    }
    const tries = [];
    if (id != null) {
      const eid = encodeURIComponent(String(id));
      tries.push({
        desc: `PATCH /api/keys/${id} enabled=false`,
        fn: () => this.request("PATCH", `/api/keys/${eid}`, { enabled: false, disabled: true }),
      });
      tries.push({
        desc: `POST /api/keys/${id}/disable`,
        fn: () => this.request("POST", `/api/keys/${eid}/disable`, { enabled: false }),
      });
      tries.push({
        desc: `DELETE /api/keys/${id}`,
        fn: () => this.request("DELETE", `/api/keys/${eid}`),
      });
    }
    tries.push({
      desc: "PATCH /api/keys (body)",
      fn: () =>
        this.request("PATCH", "/api/keys", {
          id,
          key_id: id,
          keyId: id,
          slug: key.slug,
          name: key.name,
          enabled: false,
          disabled: true,
        }),
    });
    const attempts = [];
    for (const t of tries) {
      const res = await t.fn();
      attempts.push({
        desc: t.desc,
        status: res.status,
        text: res.status < 300 ? "" : res.text().slice(0, 120),
      });
      if (res.status >= 200 && res.status < 300) return { ok: true, desc: t.desc, attempts };
    }
    return { ok: false, attempts };
  }

  async getStatsOverview() {
    return this.request("GET", "/api/stats/overview");
  }
}

// --- Usage metrics helpers --------------------------------------------------

async function getUsedMetrics(adminClient) {
  if (!adminClient) return null;
  try {
    const res = await adminClient.getStatsOverview();
    if (res.status !== 200) return null;
    const json = res.json();
    if (!json) return null;
    const found = new Map();
    const visit = (node, path) => {
      if (node == null) return;
      if (Array.isArray(node)) {
        node.forEach((v, i) => visit(v, `${path}[${i}]`));
        return;
      }
      if (typeof node !== "object") return;
      for (const [k, v] of Object.entries(node)) {
        const p = path ? `${path}.${k}` : k;
        if (typeof v === "number" && /used/i.test(k)) found.set(p, v);
        else if (typeof v === "string" && /used/i.test(k) && /^\d+$/.test(v)) found.set(p, Number(v));
        else if (v && typeof v === "object") visit(v, p);
      }
    };
    visit(json, "");
    return found;
  } catch {
    return null;
  }
}

async function assertNotMetered(label, adminClient, beforeMap) {
  if (!adminClient) return;
  const afterMap = await getUsedMetrics(adminClient);
  if (!beforeMap || !afterMap || beforeMap.size === 0 || afterMap.size === 0) {
    note(`${label}: /api/stats/overview exposes no used-bytes metric; meter delta not asserted`);
    return;
  }
  const keys = new Set([...beforeMap.keys(), ...afterMap.keys()]);
  const increases = [];
  for (const k of keys) {
    const b = beforeMap.get(k) ?? 0;
    const a = afterMap.get(k) ?? 0;
    if (a > b) increases.push(`${k} ${b}->${a}`);
  }
  check(`${label}: 0 bytes metered (used unchanged)`, increases.length === 0, increases.join(", "));
}

async function assertQuotaDelta(label, adminClient, beforeMap, quotaBytes) {
  if (!adminClient) return;
  const afterMap = await getUsedMetrics(adminClient);
  if (!beforeMap || !afterMap || beforeMap.size === 0 || afterMap.size === 0) {
    note(`${label}: /api/stats/overview exposes no used-bytes metric; quota delta not asserted`);
    return;
  }
  const keys = new Set([...beforeMap.keys(), ...afterMap.keys()]);
  const over = [];
  let increased = false;
  for (const k of keys) {
    const b = beforeMap.get(k) ?? 0;
    const a = afterMap.get(k) ?? 0;
    const delta = a - b;
    if (delta > 0) increased = true;
    if (delta > quotaBytes) over.push(`${k} +${delta} > ${quotaBytes}`);
  }
  check(
    `${label}: total used delta never exceeds quota (${quotaBytes} bytes)`,
    over.length === 0,
    over.join(", "),
  );
  if (!increased) note(`${label}: no used metric increased (stats overview may not meter this key)`);
}

// --- Mock upstream expected bytes (prefetched before tests) -----------------

async function getMockHubManifest(accept) {
  const tokenUrl = new URL(`${mock.hubAuthUrl}/token`);
  tokenUrl.searchParams.set("service", HUB_SERVICE);
  tokenUrl.searchParams.set("scope", `repository:${HUB_REPO}:pull`);
  const tokenRes = await fetch(tokenUrl);
  const tokenJson = await tokenRes.json();
  const res = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/manifests/latest`, {
    headers: { authorization: `Bearer ${tokenJson.token}`, accept },
  });
  return { status: res.status, headers: res.headers, body: Buffer.from(await res.arrayBuffer()) };
}

async function getMockGhcrManifest(repo, basic) {
  const tokenUrl = new URL(`${mock.ghcrUrl}/token`);
  tokenUrl.searchParams.set("service", GHCR_SERVICE);
  tokenUrl.searchParams.set("scope", `repository:${repo}:pull`);
  const tokenHeaders = basic ? { authorization: basic } : {};
  const tokenRes = await fetch(tokenUrl, { headers: tokenHeaders });
  const tokenJson = await tokenRes.json();
  const res = await fetch(`${mock.ghcrUrl}/v2/${repo}/manifests/latest`, {
    headers: { authorization: `Bearer ${tokenJson.token}` },
  });
  return { status: res.status, headers: res.headers, body: Buffer.from(await res.arrayBuffer()) };
}

async function getMockCdnBlob(digest) {
  const res = await fetch(`${mock.cdnUrl}/blobs/${digest}`);
  return Buffer.from(await res.arrayBuffer());
}

// --- Main -------------------------------------------------------------------

const mock = await startMockUpstreams();
const EXPECTED = { hubOci: null, hubDocker: null, ghcr: {}, blobs: {} };
let admin = null;
let adminReady = false;
let adminUser = null;
let alice = null;
let bob = null;
let aliceCred = null;
let adminCred = null;
let aliceCreds = null;
let bobCreds = null;
let primaryUser = null;
let passthroughSlug = null;
let t09Creds = null;

console.log("redocker v2 E2E protocol/security/quota harness");
console.log(`  PROXY_URL=${PROXY_URL}`);
console.log(`  BASE_DOMAIN=${BASE_DOMAIN}`);
console.log(`  ADMIN_URL=${ADMIN_URL || "(unset)"}`);
console.log(
  `  mock upstreams: hub=${mock.hubUrl} hubAuth=${mock.hubAuthUrl} ghcr=${mock.ghcrUrl} cdn=${mock.cdnUrl}`,
);
if (!process.env.MOCK_HUB_PORT) {
  note(
    "MOCK_*_PORT not set: mocks use ephemeral ports; set fixed MOCK_HUB_PORT/MOCK_HUB_AUTH_PORT/MOCK_GHCR_PORT/MOCK_CDN_PORT so redocker-server can reach them",
  );
}

try {
  // Reachability check.
  try {
    const ping = await proxyReq("/v2/");
    if (ping.status !== 401) note(`initial GET /v2/ returned ${ping.status} (expected 401)`);
  } catch (err) {
    console.error(`Cannot reach redocker-server at PROXY_URL=${PROXY_URL}: ${err.message}`);
    await mock.close();
    process.exit(2);
  }

  // Prefetch expected raw upstream bytes from the mocks, then clear stats.
  EXPECTED.hubOci = await getMockHubManifest(OCI_ACCEPT);
  EXPECTED.hubDocker = await getMockHubManifest(CONTENT_TYPES.dockerManifest);
  EXPECTED.ghcr[GHCR_PUBLIC_REPO] = await getMockGhcrManifest(GHCR_PUBLIC_REPO);
  EXPECTED.ghcr[GHCR_ALICE_REPO] = await getMockGhcrManifest(
    GHCR_ALICE_REPO,
    basicAuth(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password),
  );
  EXPECTED.ghcr[GHCR_ADMIN_REPO] = await getMockGhcrManifest(
    GHCR_ADMIN_REPO,
    basicAuth(MOCK_CREDS.admin.username, MOCK_CREDS.admin.password),
  );
  EXPECTED.ghcr[GHCR_ADMIN_OTHER_REPO] = await getMockGhcrManifest(
    GHCR_ADMIN_OTHER_REPO,
    basicAuth(MOCK_CREDS.admin.username, MOCK_CREDS.admin.password),
  );
  EXPECTED.blobs.loop = await getMockCdnBlob(mock.blobs.layer1m.digest);
  mock.resetStats();

  // Admin setup (users, upstream credentials).
  if (ADMIN_URL && ADMIN_PASS) {
    admin = new AdminClient(ADMIN_URL, ADMIN_USER, ADMIN_PASS);
    try {
      const loginInfo = await admin.login();
      adminUser =
        loginInfo && (loginInfo.id != null || loginInfo.username)
          ? loginInfo
          : await admin.findUser(ADMIN_USER);
      if (adminUser && adminUser.id == null) {
        const found = await admin.findUser(ADMIN_USER);
        if (found) adminUser = { ...adminUser, ...found };
      }
      alice = await admin.createUser(ALICE_USERNAME, ALICE_PASSWORD);
      bob = await admin.createUser(BOB_USERNAME, BOB_PASSWORD);
      aliceCred = await admin.createCred({
        userId: alice.id,
        registry: "ghcr.io",
        repoPrefix: ALICE_GHCR_PREFIX,
        username: MOCK_CREDS.alice.username,
        password: MOCK_CREDS.alice.password,
      });
      adminCred = await admin.createCred({
        userId: adminUser ? adminUser.id : undefined,
        registry: "ghcr.io",
        repoPrefix: ADMIN_GHCR_PREFIX,
        username: MOCK_CREDS.admin.username,
        password: MOCK_CREDS.admin.password,
      });
      adminReady = true;
      aliceCreds = { username: ALICE_USERNAME, password: ALICE_PASSWORD };
      bobCreds = { username: BOB_USERNAME, password: BOB_PASSWORD };
      primaryUser = aliceCreds;
    } catch (err) {
      check("admin setup (login/users/upstream-creds)", false, err.message);
    }
  } else {
    note("ADMIN_URL/ADMIN_PASS not set: admin-dependent tests (T08-T12, T14-T15) will skip");
  }
  if (!primaryUser && ENV_PROXY_USER && ENV_PROXY_PASS) {
    primaryUser = { username: ENV_PROXY_USER, password: ENV_PROXY_PASS };
  }

  // Helper to require admin readiness.
  const requireAdmin = (label) => {
    if (adminReady && admin) return true;
    skip(label, "admin API not configured or setup failed");
    return false;
  };

  // --- T01 ----------------------------------------------------------------
  section("T01: Apex /v2/ challenge, docker login (GET & containerd POST), login-only token rejection");
  {
    const { res: ping, challenge } = await getChallenge();
    check("apex GET /v2/ -> 401", ping.status === 401, `status ${ping.status}`);
    const wa = ping.header("www-authenticate") || "";
    check(
      'WWW-Authenticate is Bearer with fixed service="redocker"',
      /^Bearer\b/i.test(wa) && challenge.service === "redocker",
      wa,
    );
    let realmOk = false;
    try {
      realmOk = new URL(challenge.realm || "").pathname === "/v2/auth";
    } catch {
      realmOk = false;
    }
    check("realm points back to proxy /v2/auth", realmOk, challenge.realm || "(missing)");
    check(
      "challenge never exposes upstream realm/service",
      !/docker\.io|ghcr\.io|auth\.docker/i.test(wa),
      wa,
    );

    const badCred = { username: primaryUser ? primaryUser.username : "nobody", password: "wrong-password-xyz" };
    const badGet = await requestToken({ scope: `repository:${HUB_REPO}:pull`, cred: badCred });
    check("invalid docker login GET /v2/auth -> 401/403", [401, 403].includes(badGet.res.status), `status ${badGet.res.status}`);
    const badPost = await requestToken({ scope: `repository:${HUB_REPO}:pull`, cred: badCred, method: "POST" });
    check("invalid docker login POST /v2/auth -> 401/403", [401, 403].includes(badPost.res.status), `status ${badPost.res.status}`);

    if (!primaryUser) {
      skip("valid docker login (GET & POST) + login-only token checks", "no proxy credentials available");
    } else {
      const goodGet = await requestToken({ scope: `repository:${HUB_REPO}:pull`, cred: primaryUser });
      check(
        "valid docker login GET /v2/auth -> 200 + token",
        goodGet.res.status === 200 && !!goodGet.token,
        `status ${goodGet.res.status}`,
      );
      const goodPost = await requestToken({
        scope: `repository:${HUB_REPO}:pull`,
        cred: primaryUser,
        method: "POST",
      });
      check(
        "containerd-style POST /v2/auth -> 200 + token",
        goodPost.res.status === 200 && !!goodPost.token,
        `status ${goodPost.res.status}`,
      );
      if (goodGet.token) {
        const m = await fetchManifest({ imagePath: HUB_REPO, token: goodGet.token });
        check("valid login token accepted on manifest -> 200", m.status === 200, `status ${m.status}`);
      } else {
        check("valid login token accepted on manifest -> 200", false, "no token issued");
      }
      if (goodPost.token) {
        const m = await fetchManifest({ imagePath: HUB_REPO, token: goodPost.token });
        check("POST-issued token accepted on manifest -> 200", m.status === 200, `status ${m.status}`);
      } else {
        check("POST-issued token accepted on manifest -> 200", false, "no token issued");
      }

      const loginOnly = await requestToken({ cred: primaryUser });
      if (loginOnly.res.status === 200 && loginOnly.token) {
        const m = await fetchManifest({ imagePath: HUB_REPO, token: loginOnly.token });
        check(
          "login-only token rejected on /v2/.../manifests/... -> 401/403",
          [401, 403].includes(m.status),
          `status ${m.status}`,
        );
      } else {
        check(
          "login-only token issued by ping (then rejected on manifests)",
          false,
          `token endpoint status ${loginOnly.res.status}`,
        );
      }

      const ghost = await fetchManifest({ imagePath: HUB_REPO, token: "not.a.valid.token" });
      check("invalid Bearer token rejected -> 401/403", [401, 403].includes(ghost.status), `status ${ghost.status}`);

      const otherScope = await requestToken({
        scope: `repository:ghcr.io/${GHCR_PUBLIC_REPO}:pull`,
        cred: primaryUser,
      });
      if (otherScope.res.status === 200 && otherScope.token) {
        const m = await fetchManifest({ imagePath: HUB_REPO, token: otherScope.token });
        check(
          "token scoped to another repo rejected on library/nginx -> 401/403",
          [401, 403].includes(m.status),
          `status ${m.status}`,
        );
      } else {
        check("token scoped to another repo rejected on library/nginx -> 401/403", false, `token status ${otherScope.res.status}`);
      }
    }
  }

  // --- T02 / T03 -----------------------------------------------------------
  section("T02/T03: BASE/nginx, BASE/library/nginx, BASE/docker.io/nginx normalize transparently (NO 301)");
  {
    mock.resetStats();
    const variants = [
      { label: "BASE/nginx", imagePath: "nginx", scope: "repository:nginx:pull" },
      { label: "BASE/library/nginx", imagePath: "library/nginx", scope: "repository:library/nginx:pull" },
      { label: "BASE/docker.io/nginx", imagePath: "docker.io/nginx", scope: "repository:docker.io/nginx:pull" },
    ];
    const expectedDigest = mock.images.hub[HUB_REPO].latest.index.digest;
    for (const v of variants) {
      const tok = await acquireToken(v.scope);
      if (!check(`${v.label}: token issued for scope ${v.scope}`, tok.res && tok.res.status === 200 && !!tok.token, `status ${tok.res ? tok.res.status : "n/a"}`)) continue;
      const res = await fetchManifest({ imagePath: v.imagePath, token: tok.token });
      check(
        `${v.label}: manifest 200 with no 301 redirect`,
        res.status === 200 && !res.header("location"),
        `status ${res.status} location=${res.header("location")}`,
      );
      if (res.status === 200) {
        check(`${v.label}: content-type OCI index preserved`, res.header("content-type") === CONTENT_TYPES.ociIndex, res.header("content-type"));
        check(`${v.label}: Docker-Content-Digest matches library/nginx`, res.header("docker-content-digest") === expectedDigest, res.header("docker-content-digest"));
        check(`${v.label}: normalized upstream repo is library/nginx`, bodyDigest(res.body) === expectedDigest, bodyDigest(res.body));
      }
    }
    const upstreamRepos = mock.stats.hubManifestRequests.map((r) => r.repo);
    check(
      "mock Hub only ever received library/nginx (never nginx/docker.io/nginx)",
      upstreamRepos.length >= 3 && upstreamRepos.every((r) => r === HUB_REPO),
      JSON.stringify(upstreamRepos),
    );
  }

  // --- T04 -----------------------------------------------------------------
  section("T04: Apex pulls Docker Hub + public GHCR under unified service=redocker + prefix scope");
  {
    mock.resetStats();
    const ghcrScope = `repository:ghcr.io/${GHCR_PUBLIC_REPO}:pull`;
    const ghcrTok = await acquireToken(ghcrScope);
    check(
      "apex /v2/auth issues token for prefix scope repository:ghcr.io/public-org/hello:pull",
      ghcrTok.res && ghcrTok.res.status === 200 && !!ghcrTok.token,
      `status ${ghcrTok.res ? ghcrTok.res.status : "n/a"}`,
    );
    if (ghcrTok.token) {
      const res = await fetchManifest({ imagePath: `ghcr.io/${GHCR_PUBLIC_REPO}`, token: ghcrTok.token });
      check("apex GHCR public manifest -> 200", res.status === 200, `status ${res.status}`);
      check("apex GHCR content-type OCI index", res.header("content-type") === CONTENT_TYPES.ociIndex, res.header("content-type"));
      check(
        "apex GHCR raw bytes match mock GHCR",
        res.body.equals(EXPECTED.ghcr[GHCR_PUBLIC_REPO].body),
        `len ${res.body.length} vs ${EXPECTED.ghcr[GHCR_PUBLIC_REPO].body.length}`,
      );
    }
    const hubTok = await acquireToken(`repository:${HUB_REPO}:pull`);
    check(
      "apex /v2/auth issues token for Docker Hub scope",
      hubTok.res && hubTok.res.status === 200 && !!hubTok.token,
      `status ${hubTok.res ? hubTok.res.status : "n/a"}`,
    );
    if (hubTok.token) {
      const res = await fetchManifest({ imagePath: HUB_REPO, token: hubTok.token });
      check("apex Docker Hub manifest -> 200", res.status === 200, `status ${res.status}`);
    }
    check(
      "mock GHCR upstream token flow was exercised for public-org/hello",
      mock.stats.ghcrTokenRequests.some((r) => r.repo === GHCR_PUBLIC_REPO && r.status === 200),
      JSON.stringify(mock.stats.ghcrTokenRequests),
    );
  }

  // --- T05 -----------------------------------------------------------------
  section("T05: read-only method rejection + push/delete scope stripping/rejection");
  {
    const tok = await acquireToken(`repository:${HUB_REPO}:pull`);
    if (check("T05 token acquired", !!(tok.res && tok.res.status === 200 && tok.token), `status ${tok.res ? tok.res.status : "n/a"}`)) {
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
        const res = await proxyReq(`/v2/${HUB_REPO}/manifests/latest`, {
          method,
          headers: { authorization: `Bearer ${tok.token}`, "content-type": "application/json" },
          body: method === "DELETE" ? undefined : { schemaVersion: 2 },
        });
        check(`${method} manifest rejected -> 405/403`, [405, 403].includes(res.status), `status ${res.status}`);
      }
      const both = await requestToken({
        scope: `repository:${HUB_REPO}:pull,push`,
        cred: primaryUser,
      });
      if (both.res.status === 200 && both.token) {
        const get = await fetchManifest({ imagePath: HUB_REPO, token: both.token });
        check("pull,push scope retains pull (GET 200)", get.status === 200, `status ${get.status}`);
        const post = await proxyReq(`/v2/${HUB_REPO}/manifests/latest`, {
          method: "POST",
          headers: { authorization: `Bearer ${both.token}`, "content-type": "application/json" },
          body: { schemaVersion: 2 },
        });
        check("pull,push scope does NOT grant push (POST 405/403)", [403, 405].includes(post.status), `status ${post.status}`);
      } else {
        check(
          "pull,push scope handled (stripped or rejected)",
          [400, 401, 403].includes(both.res.status),
          `status ${both.res.status}`,
        );
      }
      for (const action of ["push", "delete"]) {
        const r = await requestToken({ scope: `repository:${HUB_REPO}:${action}`, cred: primaryUser });
        if (r.res.status === 200 && r.token) {
          const get = await fetchManifest({ imagePath: HUB_REPO, token: r.token });
          check(`${action}-only scope yields no pull access (401/403)`, [401, 403].includes(get.status), `status ${get.status}`);
        } else {
          check(`${action}-only scope rejected -> 400/403`, [400, 401, 403].includes(r.res.status), `status ${r.res.status}`);
        }
      }
    }
    check(
      "no write method reached mock upstream Hub",
      mock.stats.hubManifestRequests.every((r) => r.method === "GET" || r.method === "HEAD"),
      JSON.stringify(mock.stats.hubManifestRequests.map((r) => r.method)),
    );
  }

  // --- T06 / T07 -----------------------------------------------------------
  section("T06/T07: raw manifest bytes/content-type, HEAD, Range 206/416, If-None-Match 304");
  {
    const tok = await acquireToken(`repository:${HUB_REPO}:pull`);
    const token = tok.token;
    const headBefore = await getUsedMetrics(admin);
    const headManifest = await fetchManifest({ imagePath: HUB_REPO, token, method: "HEAD", accept: OCI_ACCEPT });
    check("HEAD manifest -> 200", headManifest.status === 200, `status ${headManifest.status}`);
    check("HEAD manifest carries Docker-Content-Digest", !!headManifest.header("docker-content-digest"), String(headManifest.header("docker-content-digest")));
    check(
      "HEAD manifest Content-Length == raw index size",
      headManifest.header("content-length") === String(EXPECTED.hubOci.body.length),
      `${headManifest.header("content-length")} vs ${EXPECTED.hubOci.body.length}`,
    );
    check("HEAD manifest sends 0-byte body", headManifest.body.length === 0, `${headManifest.body.length}`);
    await assertNotMetered("HEAD manifest", admin, headBefore);

    if (!check("valid token for manifest/blob content checks", !!token, `status ${tok.res ? tok.res.status : "n/a"}`)) {
      // nothing more to check
    } else {
      const ociRes = await fetchManifest({ imagePath: HUB_REPO, token, accept: OCI_ACCEPT });
      check("OCI index GET -> 200", ociRes.status === 200, `status ${ociRes.status}`);
      check("OCI index Content-Type preserved", ociRes.header("content-type") === CONTENT_TYPES.ociIndex, ociRes.header("content-type"));
      check("OCI index raw bytes byte-identical", ociRes.body.equals(EXPECTED.hubOci.body), `len ${ociRes.body.length} vs ${EXPECTED.hubOci.body.length}`);
      check("OCI index Docker-Content-Digest matches raw bytes", ociRes.header("docker-content-digest") === bodyDigest(EXPECTED.hubOci.body), ociRes.header("docker-content-digest"));

      const dockerRes = await fetchManifest({ imagePath: HUB_REPO, token, accept: CONTENT_TYPES.dockerManifest });
      check("Docker manifest v2 Content-Type negotiated", dockerRes.header("content-type") === CONTENT_TYPES.dockerManifest, dockerRes.header("content-type"));
      check("Docker manifest v2 raw bytes byte-identical", dockerRes.body.equals(EXPECTED.hubDocker.body), `len ${dockerRes.body.length} vs ${EXPECTED.hubDocker.body.length}`);

      const ghcrTok = await acquireToken(`repository:ghcr.io/${GHCR_PUBLIC_REPO}:pull`);
      if (ghcrTok.token) {
        const ghcrRes = await fetchManifest({ imagePath: `ghcr.io/${GHCR_PUBLIC_REPO}`, token: ghcrTok.token });
        check("GHCR public manifest raw bytes byte-identical", ghcrRes.status === 200 && ghcrRes.body.equals(EXPECTED.ghcr[GHCR_PUBLIC_REPO].body), `status ${ghcrRes.status} len ${ghcrRes.body.length} vs ${EXPECTED.ghcr[GHCR_PUBLIC_REPO].body.length}`);
        check("GHCR public Content-Type preserved", ghcrRes.header("content-type") === CONTENT_TYPES.ociIndex, ghcrRes.header("content-type"));
      } else {
        check("GHCR public manifest raw bytes byte-identical", false, `token status ${ghcrTok.res ? ghcrTok.res.status : "n/a"}`);
      }

      const amd64 = mock.images.hub[HUB_REPO].latest.manifests.find((m) => m.platform.architecture === "amd64");
      const digest = amd64.layers[0].digest;
      const blobSize = amd64.layers[0].size;
      const fullBlob = EXPECTED.blobs.loop; // layer1m
      const blobPath = `/v2/${HUB_REPO}/blobs/${digest}`;

      const blobHeadBefore = await getUsedMetrics(admin);
      const headBlob = await proxyReq(blobPath, { method: "HEAD", headers: { authorization: `Bearer ${token}` } });
      check(
        "HEAD blob -> 200, Content-Length correct, empty body",
        headBlob.status === 200 && headBlob.header("content-length") === String(blobSize) && headBlob.body.length === 0,
        `status ${headBlob.status} cl=${headBlob.header("content-length")} body=${headBlob.body.length}`,
      );
      await assertNotMetered("HEAD blob", admin, blobHeadBefore);

      const rangeRes = await proxyReq(blobPath, {
        headers: { authorization: `Bearer ${token}`, range: "bytes=0-1023" },
      });
      check("Range bytes=0-1023 -> 206", rangeRes.status === 206, `status ${rangeRes.status}`);
      check(
        "Range Content-Range correct",
        rangeRes.header("content-range") === `bytes 0-1023/${blobSize}`,
        String(rangeRes.header("content-range")),
      );
      check(
        "Range body is byte-exact prefix",
        rangeRes.body.length === 1024 && rangeRes.body.equals(fullBlob.subarray(0, 1024)),
        `len ${rangeRes.body.length}`,
      );

      const badRange = await proxyReq(blobPath, {
        headers: { authorization: `Bearer ${token}`, range: `bytes=${blobSize}-` },
      });
      check("invalid Range -> 416", badRange.status === 416, `status ${badRange.status}`);
      check(
        "416 Content-Range bytes */total when present",
        !badRange.header("content-range") || badRange.header("content-range") === `bytes */${blobSize}`,
        String(badRange.header("content-range")),
      );

      let etag = headBlob.header("etag") || rangeRes.header("etag");
      if (!etag) {
        const cdnHead = await sendHttp(`${mock.cdnUrl}/blobs/${digest}`, { method: "HEAD" });
        etag = cdnHead.header("etag");
      }
      const condRes = await proxyReq(blobPath, {
        headers: { authorization: `Bearer ${token}`, "if-none-match": etag },
      });
      check("If-None-Match matching ETag -> 304", condRes.status === 304, `status ${condRes.status} etag=${etag}`);
      check("304 response has 0-byte body", condRes.body.length === 0, `${condRes.body.length}`);
    }
  }

  // --- T08 -----------------------------------------------------------------
  section("T08: private GHCR isolation (Alice with PAT vs Bob without)");
  if (!requireAdmin("T08")) {
    // skipped
  } else {
    const alicePull = await attemptPull({
      imagePath: `ghcr.io/${GHCR_ALICE_REPO}`,
      scope: `repository:ghcr.io/${GHCR_ALICE_REPO}:pull`,
      creds: [aliceCreds],
    });
    check(
      "Alice (with her PAT) pulls alice-org/secret-app -> 200",
      alicePull.ok,
      `tok=${alicePull.tokenStatus} man=${alicePull.manifestStatus}`,
    );
    if (alicePull.ok) {
      check(
        "Alice manifest raw bytes match mock GHCR",
        alicePull.manifestRes.body.equals(EXPECTED.ghcr[GHCR_ALICE_REPO].body),
        `len ${alicePull.manifestRes.body.length} vs ${EXPECTED.ghcr[GHCR_ALICE_REPO].body.length}`,
      );
    }
    const bobAlice = await attemptPull({
      imagePath: `ghcr.io/${GHCR_ALICE_REPO}`,
      scope: `repository:ghcr.io/${GHCR_ALICE_REPO}:pull`,
      creds: [bobCreds],
    });
    check(
      "Bob (no Alice PAT) pulling alice-org/secret-app -> 401/403",
      allDenied(bobAlice),
      attemptSummary(bobAlice),
    );
    const bobAdmin = await attemptPull({
      imagePath: `ghcr.io/${GHCR_ADMIN_REPO}`,
      scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
      creds: [bobCreds],
    });
    check(
      "Bob (no admin PAT) pulling admin-org/private-app -> 401/403",
      allDenied(bobAdmin),
      attemptSummary(bobAdmin),
    );
    const aliceAdmin = await attemptPull({
      imagePath: `ghcr.io/${GHCR_ADMIN_REPO}`,
      scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
      creds: [aliceCreds],
    });
    check(
      "Alice cannot pull admin-org/private-app -> 401/403",
      allDenied(aliceAdmin),
      attemptSummary(aliceAdmin),
    );
  }

  // --- T09 -----------------------------------------------------------------
  section("T09: admin share key scoped to exact ghcr.io/admin-org/private-app");
  if (!requireAdmin("T09")) {
    // skipped
  } else {
    try {
      const shareKey = await admin.createKey({
        name: `e2e-share-${RUN_ID}`,
        kind: "share",
        userId: adminUser ? adminUser.id : undefined,
        shareRegistry: "ghcr.io",
        shareRepository: GHCR_ADMIN_REPO,
        boundUpstreamCredId: adminCred ? adminCred.id : undefined,
        quotaBytes: 512 * 1024 * 1024,
      });
      const candidates = keyCredentialCandidates(shareKey);
      const okPull = await attemptPull({
        imagePath: `ghcr.io/${GHCR_ADMIN_REPO}`,
        scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
        creds: candidates,
      });
      check(
        "share key pulls admin-org/private-app -> 200",
        okPull.ok,
        attemptSummary(okPull),
      );
      if (okPull.ok) {
        t09Creds = okPull.cred;
        check(
          "share key manifest raw bytes match mock GHCR",
          okPull.manifestRes.body.equals(EXPECTED.ghcr[GHCR_ADMIN_REPO].body),
          `len ${okPull.manifestRes.body.length} vs ${EXPECTED.ghcr[GHCR_ADMIN_REPO].body.length}`,
        );
      }
      const otherCreds = t09Creds ? [t09Creds] : candidates;
      const denied = await attemptPull({
        imagePath: `ghcr.io/${GHCR_ADMIN_OTHER_REPO}`,
        scope: `repository:ghcr.io/${GHCR_ADMIN_OTHER_REPO}:pull`,
        creds: otherCreds,
      });
      const status = denied.tokenStatus !== 200 ? denied.tokenStatus : denied.manifestStatus;
      check(
        "share key pull admin-org/other-app -> 403",
        status === 403,
        `tok=${denied.tokenStatus} man=${denied.manifestStatus}`,
      );
    } catch (err) {
      check("share key creation/pull", false, err.message);
    }
  }

  // --- T10 -----------------------------------------------------------------
  section("T10: mirror subdomain public-only + passthrough subdomain forwards client PAT");
  if (!requireAdmin("T10")) {
    // skipped
  } else {
    const mirrorSlug = `m${RUN_ID}`;
    try {
      const mirrorKey = await admin.createKey({
        name: `e2e-mirror-${RUN_ID}`,
        kind: "mirror",
        slug: mirrorSlug,
        userId: adminUser ? adminUser.id : undefined,
      });
      const mirrorKeyCreds = keyCredentialCandidates(mirrorKey);
      const mirrorHost = subHost(mirrorSlug);
      const hubPull = await attemptPull({
        host: mirrorHost,
        imagePath: HUB_REPO,
        scope: `repository:${HUB_REPO}:pull`,
        creds: [null, ...mirrorKeyCreds],
      });
      check(
        `mirror subdomain ${mirrorSlug}.* pulls public Docker Hub image -> 200`,
        hubPull.ok,
        attemptSummary(hubPull),
      );
      const ghcrPull = await attemptPull({
        host: mirrorHost,
        imagePath: `ghcr.io/${GHCR_PUBLIC_REPO}`,
        scope: `repository:ghcr.io/${GHCR_PUBLIC_REPO}:pull`,
        creds: [null, ...mirrorKeyCreds],
      });
      check(
        "mirror subdomain pulls public GHCR image -> 200",
        ghcrPull.ok,
        attemptSummary(ghcrPull),
      );
      const resolvedMirrorCred = hubPull.cred ?? ghcrPull.cred ?? null;
      const mirrorCreds = resolvedMirrorCred ? [resolvedMirrorCred, null] : [null, ...mirrorKeyCreds];
      const privAlice = await attemptPull({
        host: mirrorHost,
        imagePath: `ghcr.io/${GHCR_ALICE_REPO}`,
        scope: `repository:ghcr.io/${GHCR_ALICE_REPO}:pull`,
        creds: mirrorCreds,
      });
      check(
        "mirror subdomain MUST NOT access private managed GHCR (alice) -> 401/403",
        allDenied(privAlice),
        attemptSummary(privAlice),
      );
      const privAdmin = await attemptPull({
        host: mirrorHost,
        imagePath: `ghcr.io/${GHCR_ADMIN_REPO}`,
        scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
        creds: mirrorCreds,
      });
      check(
        "mirror subdomain MUST NOT access private managed GHCR (admin) -> 401/403",
        allDenied(privAdmin),
        attemptSummary(privAdmin),
      );
    } catch (err) {
      check("mirror key setup/pulls", false, err.message);
    }

    passthroughSlug = `p${RUN_ID}`;
    try {
      await admin.createKey({
        name: `e2e-passthrough-${RUN_ID}`,
        kind: "passthrough",
        slug: passthroughSlug,
        userId: adminUser ? adminUser.id : undefined,
      });
      const ptHost = subHost(`ghcr-${passthroughSlug}`);
      const beforeCredsRes = await admin.listUpstreamCreds();
      const beforeCount = beforeCredsRes.status === 200 ? extractArray(beforeCredsRes.json()).length : null;
      mock.resetStats();

      const clientBasic = basicAuth(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password);
      const ptTok = await requestToken({
        host: ptHost,
        scope: `repository:${GHCR_ALICE_REPO}:pull`,
        cred: { basic: clientBasic },
      });
      check(
        "passthrough token request forwards client PAT -> 200",
        ptTok.res.status === 200 && !!ptTok.token,
        `status ${ptTok.res.status}`,
      );
      if (ptTok.token) {
        const mres = await fetchManifest({
          host: ptHost,
          imagePath: GHCR_ALICE_REPO,
          token: ptTok.token,
        });
        check("passthrough pull alice-org/secret-app -> 200", mres.status === 200, `status ${mres.status}`);
        if (mres.status === 200) {
          check(
            "passthrough manifest raw bytes match mock GHCR",
            mres.body.equals(EXPECTED.ghcr[GHCR_ALICE_REPO].body),
            `len ${mres.body.length} vs ${EXPECTED.ghcr[GHCR_ALICE_REPO].body.length}`,
          );
        }
      }
      const forwarded = mock.stats.ghcrTokenRequests.find(
        (r) => r.repo === GHCR_ALICE_REPO && r.authorization === clientBasic && r.status === 200,
      );
      check(
        "GHCR token endpoint received forwarded client PAT (not server substitute)",
        !!forwarded,
        JSON.stringify(mock.stats.ghcrTokenRequests),
      );
      const afterCredsRes = await admin.listUpstreamCreds();
      check(
        "GET /api/upstream-creds available for no-store check",
        afterCredsRes.status === 200,
        `status ${afterCredsRes.status}`,
      );
      if (afterCredsRes.status === 200) {
        if (beforeCount != null) {
          const afterCount = extractArray(afterCredsRes.json()).length;
          check(
            "passthrough did not create a stored upstream credential",
            afterCount === beforeCount,
            `${beforeCount} -> ${afterCount}`,
          );
        }
        check(
          "upstream-creds API never echoes raw PAT",
          !afterCredsRes.text().includes(MOCK_CREDS.alice.password),
          "raw PAT found in response body",
        );
      }
    } catch (err) {
      check("passthrough key setup/pull", false, err.message);
    }
  }

  // --- T11 -----------------------------------------------------------------
  section("T11: revoking managed PAT immediately invalidates already-issued Bearer token on next blob request");
  if (!requireAdmin("T11")) {
    // skipped
  } else if (!aliceCred) {
    skip("T11", "Alice upstream credential was not created");
  } else {
    const tok = await requestToken({
      scope: `repository:ghcr.io/${GHCR_ALICE_REPO}:pull`,
      cred: aliceCreds,
    });
    check(
      "Alice obtains Bearer token before revocation",
      tok.res.status === 200 && !!tok.token,
      `status ${tok.res.status}`,
    );
    if (tok.token) {
      const digest = mock.images.ghcr[GHCR_ALICE_REPO].latest.manifests[0].layers[0].digest;
      const blobPath = `/v2/ghcr.io/${GHCR_ALICE_REPO}/blobs/${digest}`;
      const before = await proxyReq(blobPath, {
        method: "HEAD",
        headers: { authorization: `Bearer ${tok.token}` },
      });
      check(
        "blob endpoint accessible with token before revocation",
        [200, 206, 307].includes(before.status),
        `status ${before.status}`,
      );
      const revoked = await admin.revokeCred(aliceCred);
      check("admin revoked Alice managed PAT", revoked.ok, JSON.stringify(revoked.attempts));
      if (revoked.ok) {
        const after = await proxyReq(blobPath, {
          headers: { authorization: `Bearer ${tok.token}` },
        });
        check(
          "already-issued Bearer token rejected on next blob request -> 401/403",
          [401, 403].includes(after.status),
          `status ${after.status}`,
        );
        const mAfter = await fetchManifest({
          imagePath: `ghcr.io/${GHCR_ALICE_REPO}`,
          token: tok.token,
        });
        check(
          "already-issued Bearer token rejected on manifest -> 401/403",
          [401, 403].includes(mAfter.status),
          `status ${mAfter.status}`,
        );
        if (passthroughSlug) {
          const ptHost = subHost(`ghcr-${passthroughSlug}`);
          const ptTok = await requestToken({
            host: ptHost,
            scope: `repository:${GHCR_ALICE_REPO}:pull`,
            cred: { basic: basicAuth(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password) },
          });
          if (ptTok.res.status === 200 && ptTok.token) {
            const ptManifest = await fetchManifest({
              host: ptHost,
              imagePath: GHCR_ALICE_REPO,
              token: ptTok.token,
            });
            check(
              "passthrough still works with client PAT after stored PAT revoked -> 200",
              ptManifest.status === 200,
              `status ${ptManifest.status}`,
            );
          } else {
            check(
              "passthrough still works with client PAT after stored PAT revoked -> 200",
              false,
              `token status ${ptTok.res.status}`,
            );
          }
        }
      }
    }
  }

  // --- T12 -----------------------------------------------------------------
  section("T12: disabling share key immediately invalidates already-issued Bearer token on next blob request");
  if (!requireAdmin("T12")) {
    // skipped
  } else {
    try {
      const key = await admin.createKey({
        name: `e2e-disable-${RUN_ID}`,
        kind: "share",
        userId: adminUser ? adminUser.id : undefined,
        shareRegistry: "ghcr.io",
        shareRepository: GHCR_ADMIN_REPO,
        boundUpstreamCredId: adminCred ? adminCred.id : undefined,
        quotaBytes: 512 * 1024 * 1024,
      });
      const candidates = keyCredentialCandidates(key);
      const pull = await attemptPull({
        imagePath: `ghcr.io/${GHCR_ADMIN_REPO}`,
        scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
        creds: candidates,
      });
      check("T12 share key works before disable", pull.ok, attemptSummary(pull));
      const workingCred = pull.cred ?? candidates[0];
      if (pull.ok && workingCred) {
        const digest = mock.images.ghcr[GHCR_ADMIN_REPO].latest.manifests[0].layers[0].digest;
        const blobPath = `/v2/ghcr.io/${GHCR_ADMIN_REPO}/blobs/${digest}`;
        const before = await proxyReq(blobPath, {
          method: "HEAD",
          headers: { authorization: `Bearer ${pull.token}` },
        });
        check(
          "T12 blob endpoint accessible before key disable",
          [200, 307].includes(before.status),
          `status ${before.status}`,
        );
        const disabled = await admin.disableKey(key);
        check("admin disabled share key", disabled.ok, JSON.stringify(disabled.attempts));
        if (disabled.ok) {
          const after = await proxyReq(blobPath, {
            headers: { authorization: `Bearer ${pull.token}` },
          });
          check(
            "already-issued Bearer token rejected on next blob request after key disabled -> 401/403",
            [401, 403].includes(after.status),
            `status ${after.status}`,
          );
          const newTok = await requestToken({
            scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
            cred: workingCred,
          });
          check(
            "disabled key cannot obtain a new token -> 401/403",
            [401, 403].includes(newTok.res.status),
            `status ${newTok.res.status}`,
          );
        }
      }
    } catch (err) {
      check("T12 key setup/disable", false, err.message);
    }
  }

  // --- T13 -----------------------------------------------------------------
  section("T13: 307 CDN redirect strips Authorization & Cookie (cdnLeakedAuthCount === 0)");
  if (!requireAdmin("T13")) {
    // skipped
  } else if (!t09Creds) {
    skip("T13", "no active share-key credential from T09");
  } else {
    const tok = await requestToken({
      scope: `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
      cred: t09Creds,
    });
    check(
      "T13 token acquired",
      tok.res.status === 200 && !!tok.token,
      `status ${tok.res.status}`,
    );
    if (tok.token) {
      mock.resetStats();
      const digest = mock.images.ghcr[GHCR_ADMIN_REPO].latest.manifests[0].layers[0].digest;
      const blobPath = `/v2/ghcr.io/${GHCR_ADMIN_REPO}/blobs/${digest}`;
      const res = await proxyReq(blobPath, {
        headers: { authorization: `Bearer ${tok.token}`, cookie: "e2e_session=leak-marker" },
      });
      let fetched = res;
      if ([301, 302, 303, 307, 308].includes(res.status) && res.header("location")) {
        const loc = res.header("location");
        check(
          "CDN redirect Location points at mock CDN blob URL",
          loc.includes(mock.cdnUrl) && loc.includes(digest),
          loc,
        );
        fetched = await followLocation(loc, PROXY_URL, { headers: {} });
      } else {
        check("blob served through proxy -> 200", res.status === 200, `status ${res.status}`);
      }
      check(
        "blob bytes fetched successfully",
        fetched.status === 200 &&
          fetched.body.length === mock.blobs.layer1m.size &&
          bodyDigest(fetched.body) === digest,
        `status ${fetched.status} len ${fetched.body.length}`,
      );
      check("mock CDN saw at least one request", mock.stats.cdnRequests.length > 0, `${mock.stats.cdnRequests.length}`);
      check(
        "stats.cdnLeakedAuthCount === 0",
        mock.stats.cdnLeakedAuthCount === 0,
        JSON.stringify(mock.stats.cdnLeakedAuthHeaders),
      );
      check(
        "stats.cdnLeakedCookieCount === 0",
        mock.stats.cdnLeakedCookieCount === 0,
        JSON.stringify(mock.stats.cdnLeakedCookieHeaders),
      );
    }
  }

  // --- T14 / T15 -----------------------------------------------------------
  section("T14/T15: concurrent blob pulls vs 1.5 MiB quota (transactional reservation, 429, never exceeds quota)");
  if (!requireAdmin("T14/T15")) {
    // skipped
  } else {
    const digest = mock.blobs.layer1m.digest;
    const blobPath = `/v2/ghcr.io/${GHCR_ADMIN_REPO}/blobs/${digest}`;
    try {
      const quotaKey = await admin.createKey({
        name: `e2e-quota-${RUN_ID}`,
        kind: "share",
        userId: adminUser ? adminUser.id : undefined,
        shareRegistry: "ghcr.io",
        shareRepository: GHCR_ADMIN_REPO,
        boundUpstreamCredId: adminCred ? adminCred.id : undefined,
        quotaBytes: QUOTA_BYTES,
      });
      const candidates = keyCredentialCandidates(quotaKey);
      const resolved = await resolveTokenForCandidates(
        `repository:ghcr.io/${GHCR_ADMIN_REPO}:pull`,
        candidates,
      );
      check(
        "T14 quota share key obtains Bearer token",
        resolved.ok && !!resolved.token,
        attemptSummary({ attempts: resolved.attempts }),
      );
      if (resolved.ok) {
        const beforeMetrics = await getUsedMetrics(admin);
        mock.setSlowRedirect([digest], { delayMs: 40 });
        try {
          const pullOnce = async () => {
            const res = await proxyReq(blobPath, {
              headers: { authorization: `Bearer ${resolved.token}` },
            });
            const out = {
              rawStatus: res.status,
              finalStatus: res.status,
              body: res.body,
              location: res.header("location") || null,
            };
            if ([301, 302, 303, 307, 308].includes(res.status) && out.location) {
              const followed = await followLocation(out.location, PROXY_URL, { headers: {} });
              out.finalStatus = followed.status;
              out.body = followed.body;
            }
            return out;
          };

          const [a, b] = await Promise.all([pullOnce(), pullOnce()]);
          const all = [a, b];
          const rejected = all.filter((r) => r.rawStatus === 429);
          const accepted = all.filter((r) => [200, 206, 307].includes(r.rawStatus));
          check(
            "exactly one concurrent 1 MiB download rejected with 429",
            rejected.length === 1,
            `raw statuses: ${all.map((r) => r.rawStatus).join(", ")}`,
          );
          check(
            "exactly one concurrent 1 MiB download accepted",
            accepted.length === 1,
            `raw statuses: ${all.map((r) => r.rawStatus).join(", ")}`,
          );
          const winner = accepted[0];
          if (winner) {
            check(
              "accepted download streams complete 1 MiB layer byte-exact",
              winner.finalStatus === 200 &&
                winner.body.length === mock.blobs.layer1m.size &&
                bodyDigest(winner.body) === digest,
              `final ${winner.finalStatus} len ${winner.body.length}`,
            );
          }

          // T15: total used never exceeds quota (stats overview delta).
          await assertQuotaDelta("T15", admin, beforeMetrics, QUOTA_BYTES);

          // Remaining quota (~0.5 MiB) cannot fit another 1 MiB blob -> 429.
          const third = await proxyReq(blobPath, {
            headers: { authorization: `Bearer ${resolved.token}` },
          });
          check(
            "T15 subsequent 1 MiB pull rejected with 429 (remaining quota 0.5 MiB)",
            third.status === 429,
            `status ${third.status}`,
          );
        } finally {
          mock.setSlowRedirect(false);
        }
      }
    } catch (err) {
      mock.setSlowRedirect(false);
      check("T14/T15 quota test setup/execution", false, err.message);
    }
  }

  // --- Global invariants ---------------------------------------------------
  section("GLOBAL: no CDN credential leaks across the whole suite");
  check(
    "stats.cdnLeakedAuthCount === 0 (entire run)",
    mock.stats.cdnLeakedAuthCount === 0,
    JSON.stringify(mock.stats.cdnLeakedAuthHeaders),
  );
  check(
    "stats.cdnLeakedCookieCount === 0 (entire run)",
    mock.stats.cdnLeakedCookieCount === 0,
    JSON.stringify(mock.stats.cdnLeakedCookieHeaders),
  );
} catch (err) {
  results.fail += 1;
  results.failures.push(`unexpected harness error: ${err && err.stack ? err.stack : err}`);
  console.error(`\nUnexpected harness error: ${err && err.stack ? err.stack : err}`);
} finally {
  await mock.close();
}

section("RESULT");
console.log(`  ${results.pass} passed, ${results.fail} failed, ${results.skip} skipped`);
if (results.fail > 0) {
  console.log("  Failures:");
  for (const f of results.failures) console.log(`   - ${f}`);
}
process.exit(results.fail > 0 ? 1 : 0);
