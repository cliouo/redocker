// Deterministic, zero-dependency mock upstream infrastructure for redocker
// tests. Everything binds to loopback and uses fake credentials/tokens — no
// external network access and no real PATs are ever involved.
//
// Servers:
//   • hubUrl      — Docker Hub registry (GET /v2/, manifests, blob 307s)
//   • hubAuthUrl  — Docker Hub token endpoint (GET /token)
//   • ghcrUrl     — GHCR registry + token endpoint (GET /v2/, GET /token)
//   • cdnUrl      — CDN blob origin (Range/206/416, If-None-Match/304, HEAD,
//                   chunked streaming, slow-stream endpoint, auth/cookie leak
//                   detector)
//
//   import { startMockUpstreams } from "./mock-upstream.mjs";
//   const mock = await startMockUpstreams();
//   // ... use mock.hubUrl, mock.hubAuthUrl, mock.ghcrUrl, mock.cdnUrl ...
//   await mock.close();
//
// Optional ports (all default to 0 / ephemeral):
//   startMockUpstreams({ hubPort, hubAuthPort, ghcrPort, cdnPort })
//   or env vars MOCK_HUB_PORT, MOCK_HUB_AUTH_PORT, MOCK_GHCR_PORT,
//   MOCK_CDN_PORT (used when the matching option is not supplied).

import { createServer } from "node:http";
import { createHash } from "node:crypto";

// --- Public constants (safe to import in tests) -----------------------------

export const MOCK_CREDS = Object.freeze({
  alice: Object.freeze({ username: "alice_gh", password: "ghp_alice_secret" }),
  admin: Object.freeze({ username: "admin_gh", password: "ghp_admin_secret" }),
});

export const MOCK_TOKENS = Object.freeze({
  ghcrPublic: "ghcr_pub_tok",
  ghcrAlice: "ghcr_alice_tok",
  ghcrAdmin: "ghcr_admin_tok",
  ghcrAdminOther: "ghcr_admin_other_tok",
});

export const HUB_REPO = "library/nginx";
export const HUB_SERVICE = "registry.docker.io";
export const GHCR_SERVICE = "ghcr.io";
export const GHCR_PUBLIC_REPO = "public-org/hello";
export const GHCR_ALICE_REPO = "alice-org/secret-app";
export const GHCR_ADMIN_REPO = "admin-org/private-app";
export const GHCR_ADMIN_OTHER_REPO = "admin-org/other-app";
export const CDN_HUB_SIGNATURE = "secret_cdn_sig";
export const CDN_GHCR_SIGNATURE = "ghcr_sig";
export const CHUNK_SIZE = 64 * 1024; // streamed in 64 KiB chunks

export const CONTENT_TYPES = Object.freeze({
  ociIndex: "application/vnd.oci.image.index.v1+json",
  ociManifest: "application/vnd.oci.image.manifest.v1+json",
  dockerManifest: "application/vnd.docker.distribution.manifest.v2+json",
  dockerConfig: "application/vnd.docker.container.image.v1+json",
  dockerLayer: "application/vnd.docker.image.rootfs.diff.tar.gzip",
  ociConfig: "application/vnd.oci.image.config.v1+json",
  ociLayer: "application/vnd.oci.image.layer.v1.tar+gzip",
});

// --- Small helpers ----------------------------------------------------------

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha256Digest = (buf) => `sha256:${sha256Hex(buf)}`;
const jsonBytes = (obj) => Buffer.from(JSON.stringify(obj));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Deterministic pseudo-random bytes (xorshift32), built from a 64 KiB block and
// repeated so multi-MiB blobs are cheap to construct while staying byte-exact.
function deterministicBytes(size, seed) {
  const blockSize = Math.min(size, CHUNK_SIZE);
  const base = Buffer.allocUnsafe(blockSize);
  let x = (seed >>> 0) || 0x9e3779b9;
  for (let i = 0; i < blockSize; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    base[i] = x & 0xff;
  }
  if (size <= blockSize) return base;
  const out = Buffer.allocUnsafe(size);
  for (let off = 0; off < size; off += blockSize) {
    const remaining = size - off;
    if (remaining >= blockSize) base.copy(out, off);
    else base.copy(out, off, 0, remaining);
  }
  return out;
}

function registryError(code, message) {
  return { errors: [{ code, message }] };
}

function bearerToken(authHeader) {
  if (!authHeader) return null;
  const m = /^Bearer\s+(\S+)\s*$/i.exec(String(authHeader));
  return m ? m[1] : null;
}

function parseBasic(authHeader) {
  if (!authHeader) return null;
  const m = /^Basic\s+(\S+)\s*$/i.exec(String(authHeader));
  if (!m) return null;
  let decoded;
  try {
    decoded = Buffer.from(m[1], "base64").toString("utf8");
  } catch {
    return null;
  }
  const idx = decoded.indexOf(":");
  if (idx < 0) return null;
  return { username: decoded.slice(0, idx), password: decoded.slice(idx + 1) };
}

// "repository:library/nginx:pull repository:foo/bar:pull,push" ->
// [{ type, name, actions: ["pull","push"] }]
function parseScopes(scopeParam) {
  if (!scopeParam) return [];
  return String(scopeParam)
    .split(/\s+/)
    .filter(Boolean)
    .map((entry) => {
      const first = entry.indexOf(":");
      if (first < 0) return { type: entry, name: "", actions: [] };
      const second = entry.indexOf(":", first + 1);
      const type = entry.slice(0, first);
      if (second < 0) return { type, name: entry.slice(first + 1), actions: [] };
      const name = entry.slice(first + 1, second);
      const actions = entry
        .slice(second + 1)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      return { type, name, actions };
    });
}

function scopeAllows(scopes, repo, action) {
  return scopes.some(
    (s) =>
      s.type === "repository" &&
      s.name === repo &&
      (s.actions.includes(action) || s.actions.includes("*")),
  );
}

function firstRepositoryScope(scopeParam) {
  const found = parseScopes(scopeParam).find((s) => s.type === "repository");
  return found ? found.name : null;
}

function sendJson(req, res, status, obj, extraHeaders = {}) {
  const body = jsonBytes(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
    ...extraHeaders,
  });
  if (req.method === "HEAD") res.end();
  else res.end(body);
}

function sendChallenge(req, res, challenge, extraHeaders = {}) {
  return sendJson(
    req,
    res,
    401,
    registryError("UNAUTHORIZED", "authentication required"),
    {
      "WWW-Authenticate": challenge,
      "Docker-Distribution-Api-Version": "registry/2.0",
      ...extraHeaders,
    },
  );
}

function sendManifest(req, res, entry) {
  res.writeHead(200, {
    "Content-Type": entry.mediaType,
    "Docker-Content-Digest": entry.digest,
    "Content-Length": String(entry.bytes.length),
  });
  if (req.method === "HEAD") res.end();
  else res.end(entry.bytes);
}

function sendBlobRedirect(req, res, location) {
  res.writeHead(307, {
    Location: location,
    "Content-Length": "0",
  });
  res.end();
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// --- Stats ------------------------------------------------------------------

function createStats() {
  return {
    hubPings: 0,
    hubTokenRequests: [],
    hubManifestRequests: [],
    hubBlobRequests: [],
    ghcrPings: 0,
    ghcrTokenRequests: [],
    ghcrManifestRequests: [],
    ghcrBlobRequests: [],
    cdnRequests: [],
    cdnLeakedAuthCount: 0,
    cdnLeakedCookieCount: 0,
    cdnLeakedAuthHeaders: [],
    cdnLeakedCookieHeaders: [],
    cdnHeadRequests: 0,
    cdnRangeRequests: 0,
    cdnPartialResponses: 0,
    cdnNotModifiedResponses: 0,
    cdnRangeNotSatisfiableResponses: 0,
    cdnSlowRequests: 0,
    cdnSlowActive: 0,
    cdnSlowMaxActive: 0,
    cdnAbortedStreams: 0,
  };
}

const STAT_ARRAY_KEYS = [
  "hubTokenRequests",
  "hubManifestRequests",
  "hubBlobRequests",
  "ghcrTokenRequests",
  "ghcrManifestRequests",
  "ghcrBlobRequests",
  "cdnRequests",
  "cdnLeakedAuthHeaders",
  "cdnLeakedCookieHeaders",
];

function resetStats(stats) {
  for (const key of Object.keys(stats)) {
    if (STAT_ARRAY_KEYS.includes(key)) stats[key].length = 0;
    else stats[key] = 0;
  }
}

// --- Catalog / images -------------------------------------------------------

function createCatalog() {
  const catalog = new Map(); // digest -> { name, digest, size, buffer, etag }
  const meta = {};

  function addBlob(name, buffer) {
    const hex = sha256Hex(buffer);
    const digest = `sha256:${hex}`;
    const entry = {
      name,
      digest,
      size: buffer.length,
      buffer,
      etag: `"${hex}"`,
    };
    catalog.set(digest, entry);
    meta[name] = { digest, size: buffer.length };
    return entry;
  }

  const configAmd64 = addBlob(
    "configAmd64",
    jsonBytes({
      architecture: "amd64",
      os: "linux",
      created: "2024-01-01T00:00:00Z",
      config: { Cmd: ["nginx", "-g", "daemon off;"] },
      rootfs: { type: "layers", diff_ids: [] },
    }),
  );
  const configArm64 = addBlob(
    "configArm64",
    jsonBytes({
      architecture: "arm64",
      os: "linux",
      created: "2024-01-01T00:00:00Z",
      config: { Cmd: ["nginx", "-g", "daemon off;"] },
      rootfs: { type: "layers", diff_ids: [] },
    }),
  );
  const layer64k = addBlob("layer64k", deterministicBytes(64 * 1024, 0x64));
  const layer1m = addBlob("layer1m", deterministicBytes(1024 * 1024, 0x1));
  const layer4m = addBlob("layer4m", deterministicBytes(4 * 1024 * 1024, 0x4));

  return { catalog, meta, blobs: { configAmd64, configArm64, layer64k, layer1m, layer4m } };
}

function buildImage(repo, platforms, { withDockerFallback = false } = {}) {
  const manifests = platforms.map(({ architecture, os, config, layer }) => {
    const bytes = jsonBytes({
      schemaVersion: 2,
      mediaType: CONTENT_TYPES.ociManifest,
      config: {
        mediaType: CONTENT_TYPES.ociConfig,
        size: config.size,
        digest: config.digest,
      },
      layers: [
        {
          mediaType: CONTENT_TYPES.ociLayer,
          size: layer.size,
          digest: layer.digest,
        },
      ],
    });
    const digest = sha256Digest(bytes);
    return {
      platform: { architecture, os },
      bytes,
      digest,
      size: bytes.length,
      mediaType: CONTENT_TYPES.ociManifest,
      config: { digest: config.digest, size: config.size },
      layers: [{ digest: layer.digest, size: layer.size }],
    };
  });

  const indexBytes = jsonBytes({
    schemaVersion: 2,
    mediaType: CONTENT_TYPES.ociIndex,
    manifests: manifests.map((m) => ({
      mediaType: m.mediaType,
      size: m.size,
      digest: m.digest,
      platform: m.platform,
    })),
  });
  const index = {
    bytes: indexBytes,
    digest: sha256Digest(indexBytes),
    size: indexBytes.length,
    mediaType: CONTENT_TYPES.ociIndex,
  };

  const manifestMap = new Map();
  manifestMap.set(index.digest, {
    bytes: indexBytes,
    digest: index.digest,
    mediaType: CONTENT_TYPES.ociIndex,
  });
  for (const m of manifests) {
    manifestMap.set(m.digest, {
      bytes: m.bytes,
      digest: m.digest,
      mediaType: m.mediaType,
    });
  }

  let dockerManifest = null;
  if (withDockerFallback) {
    const first = platforms[0];
    const bytes = jsonBytes({
      schemaVersion: 2,
      mediaType: CONTENT_TYPES.dockerManifest,
      config: {
        mediaType: CONTENT_TYPES.dockerConfig,
        size: first.config.size,
        digest: first.config.digest,
      },
      layers: [
        {
          mediaType: CONTENT_TYPES.dockerLayer,
          size: first.layer.size,
          digest: first.layer.digest,
        },
      ],
    });
    dockerManifest = {
      bytes,
      digest: sha256Digest(bytes),
      size: bytes.length,
      mediaType: CONTENT_TYPES.dockerManifest,
    };
    manifestMap.set(dockerManifest.digest, {
      bytes: dockerManifest.bytes,
      digest: dockerManifest.digest,
      mediaType: dockerManifest.mediaType,
    });
  }

  return { repo, index, manifests, manifestMap, dockerManifest };
}

function imageMeta(img) {
  return {
    repo: img.repo,
    index: {
      digest: img.index.digest,
      size: img.index.size,
      mediaType: img.index.mediaType,
    },
    dockerManifest: img.dockerManifest
      ? {
          digest: img.dockerManifest.digest,
          size: img.dockerManifest.size,
          mediaType: img.dockerManifest.mediaType,
        }
      : null,
    manifests: img.manifests.map((m) => ({
      platform: m.platform,
      digest: m.digest,
      size: m.size,
      mediaType: m.mediaType,
      config: m.config,
      layers: m.layers,
    })),
  };
}

// --- CDN request helpers ----------------------------------------------------

function parseRangeHeader(header, total) {
  const value = String(header).trim();
  if (!value.toLowerCase().startsWith("bytes=")) return null;
  const spec = value.slice(6).trim();
  if (!spec || spec.includes(",")) return null; // single range only
  const m = /^(\d*)-(\d*)$/.exec(spec);
  if (!m) return null;
  const [, rawStart, rawEnd] = m;
  if (rawStart === "" && rawEnd === "") return null;
  let start;
  let end;
  if (rawStart === "") {
    const suffix = Number(rawEnd);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    if (total <= 0) return null;
    start = Math.max(0, total - suffix);
    end = total - 1;
  } else {
    start = Number(rawStart);
    if (!Number.isSafeInteger(start) || start < 0 || start >= total) return null;
    if (rawEnd === "") {
      end = total - 1;
    } else {
      end = Number(rawEnd);
      if (!Number.isSafeInteger(end) || end < start) return null;
      end = Math.min(end, total - 1);
    }
  }
  if (total <= 0 || start > end) return null;
  return { start, end };
}

function ifNoneMatchMatches(header, etag) {
  if (!header) return false;
  for (const part of String(header).split(",")) {
    const candidate = part.trim();
    if (candidate === "*") return true;
    const normalized = candidate.startsWith("W/") ? candidate.slice(2) : candidate;
    if (normalized === etag) return true;
  }
  return false;
}

async function waitDrainOrClose(res) {
  if (res.destroyed) return;
  await new Promise((resolve) => {
    const done = () => {
      res.off("drain", done);
      res.off("close", done);
      resolve();
    };
    res.on("drain", done);
    res.on("close", done);
  });
}

// Streams buffer[start..end] in 64 KiB chunks. Returns { aborted }.
async function streamSlice(res, buffer, start, end, { slow, delayMs }) {
  let aborted = false;
  const onClose = () => {
    if (!res.writableEnded) aborted = true;
  };
  res.on("close", onClose);

  let pos = start;
  try {
    while (pos <= end) {
      if (aborted || res.destroyed) {
        aborted = true;
        return { aborted };
      }
      const chunkEnd = Math.min(pos + CHUNK_SIZE, end + 1);
      const chunk = buffer.subarray(pos, chunkEnd);
      pos = chunkEnd;
      const ok = res.write(chunk);
      if (pos <= end) {
        if (slow) {
          await sleep(delayMs);
          if (aborted || res.destroyed) return { aborted: true };
        } else if (!ok) {
          await waitDrainOrClose(res);
        }
      }
    }
    if (!aborted && !res.destroyed) res.end();
    return { aborted };
  } finally {
    res.off("close", onClose);
  }
}

// --- Servers ----------------------------------------------------------------

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve(server.address().port);
    });
  });
}

function trackSockets(server) {
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  return () => {
    for (const socket of sockets) socket.destroy();
  };
}

function envPort(name) {
  const raw = process.env[name];
  if (raw == null || raw === "") return undefined;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 ? n : undefined;
}

export async function startMockUpstreams(options = {}) {
  const host = options.host || "127.0.0.1";
  const slowDelayMs =
    Number.isInteger(options.slowDelayMs) && options.slowDelayMs >= 0 ? options.slowDelayMs : 50;

  const stats = createStats();
  const { catalog, meta: blobMeta, blobs } = createCatalog();

  // Optional slow-redirect mode: when enabled, blob 307 Locations point at the
  // CDN slow-stream endpoint instead of the fast endpoint. Used by E2E quota
  // concurrency tests to keep downloads in flight long enough to overlap.
  const allBlobDigests = [...catalog.keys()];
  function resolveSlowSelection(selection) {
    if (selection == null || selection === false) return null;
    if (selection === true) return () => true;
    if (typeof selection === "function") return (digest) => !!selection(digest);
    if (Array.isArray(selection)) {
      const wanted = new Set();
      for (const item of selection) {
        if (typeof item !== "string") continue;
        if (blobs[item]) wanted.add(blobs[item].digest);
        else wanted.add(item);
      }
      return (digest) => wanted.has(digest);
    }
    if (typeof selection === "string") {
      return (digest) => digest === selection || (blobs[selection] && blobs[selection].digest === digest);
    }
    return null;
  }
  let slowRedirectMatcher = resolveSlowSelection(options.slowRedirect);
  let slowRedirectDelayMs =
    Number.isInteger(options.slowRedirectDelayMs) && options.slowRedirectDelayMs >= 0
      ? options.slowRedirectDelayMs
      : 40;
  const shouldSlowRedirect = (digest) => !!(slowRedirectMatcher && slowRedirectMatcher(digest));
  const blobRedirectLocation = (digest, sig) =>
    shouldSlowRedirect(digest)
      ? `${urls.cdnUrl}/slow/blobs/${digest}?delay=${slowRedirectDelayMs}`
      : `${urls.cdnUrl}/blobs/${digest}?sig=${sig}`;
  function setSlowRedirect(selection, opts = {}) {
    slowRedirectMatcher = resolveSlowSelection(selection);
    if (Number.isInteger(opts.delayMs) && opts.delayMs >= 0) slowRedirectDelayMs = opts.delayMs;
  }

  // Image catalog -----------------------------------------------------------
  const hubImages = {
    [HUB_REPO]: buildImage(
      HUB_REPO,
      [
        { architecture: "amd64", os: "linux", config: blobs.configAmd64, layer: blobs.layer1m },
        { architecture: "arm64", os: "linux", config: blobs.configArm64, layer: blobs.layer4m },
      ],
      { withDockerFallback: true },
    ),
  };
  const ghcrImages = {
    [GHCR_PUBLIC_REPO]: buildImage(GHCR_PUBLIC_REPO, [
      { architecture: "amd64", os: "linux", config: blobs.configAmd64, layer: blobs.layer64k },
      { architecture: "arm64", os: "linux", config: blobs.configArm64, layer: blobs.layer1m },
    ]),
    [GHCR_ALICE_REPO]: buildImage(GHCR_ALICE_REPO, [
      { architecture: "amd64", os: "linux", config: blobs.configAmd64, layer: blobs.layer1m },
    ]),
    [GHCR_ADMIN_REPO]: buildImage(GHCR_ADMIN_REPO, [
      { architecture: "amd64", os: "linux", config: blobs.configAmd64, layer: blobs.layer1m },
    ]),
    [GHCR_ADMIN_OTHER_REPO]: buildImage(GHCR_ADMIN_OTHER_REPO, [
      { architecture: "amd64", os: "linux", config: blobs.configAmd64, layer: blobs.layer64k },
    ]),
  };

  // Token registries --------------------------------------------------------
  const hubTokens = new Map(); // token -> { service, scope, scopes, authorization }
  const ghcrTokens = new Map(); // token -> { repo, scope, scopes, service, authorization }
  let hubTokenSeq = 0;

  // URLs are filled in after all servers are listening; handlers read them at
  // request time.
  const urls = { hubUrl: null, hubAuthUrl: null, ghcrUrl: null, cdnUrl: null };

  // --- Docker Hub auth server ---------------------------------------------
  const hubAuthHandler = (req, res) => {
    const url = new URL(req.url || "/", "http://mock.hub.auth");
    if (url.pathname !== "/token" && url.pathname !== "/v2/token") {
      sendJson(req, res, 404, registryError("NOT_FOUND", "not found"));
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD" });
      res.end();
      return;
    }
    const service = url.searchParams.get("service") || HUB_SERVICE;
    const scope = url.searchParams.get("scope") || "";
    const authorization = req.headers.authorization ?? null;
    const account = url.searchParams.get("account") ?? null;
    hubTokenSeq += 1;
    const fingerprint = createHash("sha256")
      .update(`${service}|${scope}|${authorization ?? ""}|${hubTokenSeq}`)
      .digest("hex")
      .slice(0, 24);
    const token = `hub_tok_${fingerprint}`;
    const scopes = parseScopes(scope);
    hubTokens.set(token, { service, scope, scopes, authorization });
    stats.hubTokenRequests.push({
      authorization,
      service,
      scope,
      account,
      token,
    });
    sendJson(req, res, 200, {
      token,
      access_token: token,
      expires_in: 300,
      issued_at: "2024-01-01T00:00:00Z",
    });
  };

  // --- Docker Hub registry -------------------------------------------------
  const hubHandler = (req, res) => {
    const url = new URL(req.url || "/", "http://mock.hub");
    const pathname = url.pathname;
    const method = req.method;

    if (pathname === "/v2/" || pathname === "/v2") {
      stats.hubPings += 1;
      if (method !== "GET" && method !== "HEAD") {
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      sendChallenge(
        req,
        res,
        `Bearer realm="${urls.hubAuthUrl}/token",service="${HUB_SERVICE}"`,
      );
      return;
    }

    const manifestMatch = /^\/v2\/(.+)\/manifests\/([^/]+)$/.exec(pathname);
    const blobMatch = /^\/v2\/(.+)\/blobs\/([^/]+)$/.exec(pathname);

    if (manifestMatch) {
      const repo = safeDecode(manifestMatch[1]);
      const ref = safeDecode(manifestMatch[2]);
      const entry = {
        method,
        repo,
        ref,
        accept: req.headers.accept ?? null,
        authorization: req.headers.authorization ?? null,
        status: null,
      };
      stats.hubManifestRequests.push(entry);
      if (method !== "GET" && method !== "HEAD") {
        entry.status = 405;
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      const image = hubImages[repo];
      if (!image) {
        // Deliberately 404 (not 401) so tests can prove that `library/`
        // normalization happened before upstream routing.
        entry.status = 404;
        sendJson(req, res, 404, registryError("NAME_UNKNOWN", `repository ${repo} not found`));
        return;
      }
      const token = bearerToken(req.headers.authorization);
      const record = token ? hubTokens.get(token) : null;
      if (
        !record ||
        record.service !== HUB_SERVICE ||
        !scopeAllows(record.scopes, repo, "pull")
      ) {
        entry.status = 401;
        sendChallenge(
          req,
          res,
          `Bearer realm="${urls.hubAuthUrl}/token",service="${HUB_SERVICE}",scope="repository:${repo}:pull"`,
        );
        return;
      }
      let resolved = null;
      if (ref === "latest") {
        const accept = String(req.headers.accept || "");
        const wantsOciIndex = /application\/vnd\.oci\.image\.index\.v1\+json/i.test(accept);
        resolved = wantsOciIndex ? image.index : image.dockerManifest;
      } else {
        resolved = image.manifestMap.get(ref) || null;
      }
      if (!resolved) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("MANIFEST_UNKNOWN", `manifest ${ref} not found`));
        return;
      }
      entry.status = 200;
      entry.digest = resolved.digest;
      sendManifest(req, res, resolved);
      return;
    }

    if (blobMatch) {
      const repo = safeDecode(blobMatch[1]);
      const digest = safeDecode(blobMatch[2]);
      const entry = {
        method,
        repo,
        digest,
        authorization: req.headers.authorization ?? null,
        status: null,
      };
      stats.hubBlobRequests.push(entry);
      if (method !== "GET" && method !== "HEAD") {
        entry.status = 405;
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      if (!hubImages[repo]) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("NAME_UNKNOWN", `repository ${repo} not found`));
        return;
      }
      const token = bearerToken(req.headers.authorization);
      const record = token ? hubTokens.get(token) : null;
      if (
        !record ||
        record.service !== HUB_SERVICE ||
        !scopeAllows(record.scopes, repo, "pull")
      ) {
        entry.status = 401;
        sendChallenge(
          req,
          res,
          `Bearer realm="${urls.hubAuthUrl}/token",service="${HUB_SERVICE}",scope="repository:${repo}:pull"`,
        );
        return;
      }
      if (!catalog.has(digest)) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("BLOB_UNKNOWN", `blob ${digest} not found`));
        return;
      }
      entry.status = 307;
      sendBlobRedirect(
        req,
        res,
        blobRedirectLocation(digest, CDN_HUB_SIGNATURE),
      );
      return;
    }

    sendJson(req, res, 404, registryError("NOT_FOUND", "not found"));
  };

  // --- GHCR registry + token endpoint --------------------------------------
  const ghcrHandler = (req, res) => {
    const url = new URL(req.url || "/", "http://mock.ghcr");
    const pathname = url.pathname;
    const method = req.method;

    if (pathname === "/v2/" || pathname === "/v2") {
      stats.ghcrPings += 1;
      if (method !== "GET" && method !== "HEAD") {
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      sendChallenge(
        req,
        res,
        `Bearer realm="${urls.ghcrUrl}/token",service="${GHCR_SERVICE}"`,
      );
      return;
    }

    if (pathname === "/token" || pathname === "/v2/token") {
      if (method !== "GET" && method !== "HEAD") {
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      const service = url.searchParams.get("service") || GHCR_SERVICE;
      const scope = url.searchParams.get("scope") || "";
      const authorization = req.headers.authorization ?? null;
      const basic = parseBasic(authorization);
      const repo = firstRepositoryScope(scope);
      const entry = {
        authorization,
        username: basic ? basic.username : null,
        service,
        scope,
        repo,
        status: null,
        token: null,
      };
      stats.ghcrTokenRequests.push(entry);

      if (!repo || !ghcrImages[repo]) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("NAME_UNKNOWN", `repository ${repo || ""} not found`));
        return;
      }

      let token = null;
      if (repo === GHCR_PUBLIC_REPO) {
        // Public repo: anonymous pulls are allowed.
        token = MOCK_TOKENS.ghcrPublic;
      } else if (repo === GHCR_ALICE_REPO) {
        if (
          basic &&
          basic.username === MOCK_CREDS.alice.username &&
          basic.password === MOCK_CREDS.alice.password
        ) {
          token = MOCK_TOKENS.ghcrAlice;
        }
      } else if (repo === GHCR_ADMIN_REPO) {
        if (
          basic &&
          basic.username === MOCK_CREDS.admin.username &&
          basic.password === MOCK_CREDS.admin.password
        ) {
          token = MOCK_TOKENS.ghcrAdmin;
        }
      } else if (repo === GHCR_ADMIN_OTHER_REPO) {
        if (
          basic &&
          basic.username === MOCK_CREDS.admin.username &&
          basic.password === MOCK_CREDS.admin.password
        ) {
          token = MOCK_TOKENS.ghcrAdminOther;
        }
      }

      if (!token) {
        entry.status = 401;
        sendJson(
          req,
          res,
          401,
          registryError("UNAUTHORIZED", "authentication required"),
          {
            "WWW-Authenticate": `Bearer realm="${urls.ghcrUrl}/token",service="${GHCR_SERVICE}",scope="repository:${repo}:pull"`,
          },
        );
        return;
      }

      ghcrTokens.set(token, {
        repo,
        scope,
        scopes: parseScopes(scope),
        service,
        authorization,
      });
      entry.status = 200;
      entry.token = token;
      sendJson(req, res, 200, {
        token,
        access_token: token,
        expires_in: 300,
        issued_at: "2024-01-01T00:00:00Z",
      });
      return;
    }

    const manifestMatch = /^\/v2\/(.+)\/manifests\/([^/]+)$/.exec(pathname);
    const blobMatch = /^\/v2\/(.+)\/blobs\/([^/]+)$/.exec(pathname);

    if (manifestMatch) {
      const repo = safeDecode(manifestMatch[1]);
      const ref = safeDecode(manifestMatch[2]);
      const entry = {
        method,
        repo,
        ref,
        accept: req.headers.accept ?? null,
        authorization: req.headers.authorization ?? null,
        status: null,
      };
      stats.ghcrManifestRequests.push(entry);
      if (method !== "GET" && method !== "HEAD") {
        entry.status = 405;
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      const image = ghcrImages[repo];
      if (!image) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("NAME_UNKNOWN", `repository ${repo} not found`));
        return;
      }
      const auth = req.headers.authorization;
      const isPublic = repo === GHCR_PUBLIC_REPO;
      const token = bearerToken(auth);
      const record = token ? ghcrTokens.get(token) : null;
      const valid = auth
        ? !!(
            record &&
            record.repo === repo &&
            scopeAllows(record.scopes, repo, "pull")
          )
        : isPublic;
      if (!valid) {
        entry.status = 401;
        sendChallenge(
          req,
          res,
          `Bearer realm="${urls.ghcrUrl}/token",service="${GHCR_SERVICE}",scope="repository:${repo}:pull"`,
        );
        return;
      }
      let resolved = null;
      if (ref === "latest") resolved = image.index;
      else resolved = image.manifestMap.get(ref) || null;
      if (!resolved) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("MANIFEST_UNKNOWN", `manifest ${ref} not found`));
        return;
      }
      entry.status = 200;
      entry.digest = resolved.digest;
      sendManifest(req, res, resolved);
      return;
    }

    if (blobMatch) {
      const repo = safeDecode(blobMatch[1]);
      const digest = safeDecode(blobMatch[2]);
      const entry = {
        method,
        repo,
        digest,
        authorization: req.headers.authorization ?? null,
        status: null,
      };
      stats.ghcrBlobRequests.push(entry);
      if (method !== "GET" && method !== "HEAD") {
        entry.status = 405;
        res.writeHead(405, { Allow: "GET, HEAD" });
        res.end();
        return;
      }
      if (!ghcrImages[repo]) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("NAME_UNKNOWN", `repository ${repo} not found`));
        return;
      }
      const auth = req.headers.authorization;
      const isPublic = repo === GHCR_PUBLIC_REPO;
      const token = bearerToken(auth);
      const record = token ? ghcrTokens.get(token) : null;
      const valid = auth
        ? !!(
            record &&
            record.repo === repo &&
            scopeAllows(record.scopes, repo, "pull")
          )
        : isPublic;
      if (!valid) {
        entry.status = 401;
        sendChallenge(
          req,
          res,
          `Bearer realm="${urls.ghcrUrl}/token",service="${GHCR_SERVICE}",scope="repository:${repo}:pull"`,
        );
        return;
      }
      if (!catalog.has(digest)) {
        entry.status = 404;
        sendJson(req, res, 404, registryError("BLOB_UNKNOWN", `blob ${digest} not found`));
        return;
      }
      entry.status = 307;
      sendBlobRedirect(
        req,
        res,
        blobRedirectLocation(digest, CDN_GHCR_SIGNATURE),
      );
      return;
    }

    sendJson(req, res, 404, registryError("NOT_FOUND", "not found"));
  };

  // --- CDN -----------------------------------------------------------------
  const cdnHandler = (req, res) => {
    const url = new URL(req.url || "/", "http://mock.cdn");
    const pathname = url.pathname;

    // Leak detector: MUST stay 0 in all redocker tests.
    const leakedAuth = req.headers.authorization ?? null;
    const leakedCookie = req.headers.cookie ?? null;
    if (leakedAuth != null) {
      stats.cdnLeakedAuthCount += 1;
      stats.cdnLeakedAuthHeaders.push(leakedAuth);
    }
    if (leakedCookie != null) {
      stats.cdnLeakedCookieCount += 1;
      stats.cdnLeakedCookieHeaders.push(leakedCookie);
    }
    const entry = {
      method: req.method,
      path: pathname + url.search,
      headers: { ...req.headers },
      range: req.headers.range ?? null,
      ifNoneMatch: req.headers["if-none-match"] ?? null,
      status: null,
      leakedAuth: leakedAuth != null,
      leakedCookie: leakedCookie != null,
    };
    stats.cdnRequests.push(entry);

    if (req.method !== "GET" && req.method !== "HEAD") {
      entry.status = 405;
      res.writeHead(405, { Allow: "GET, HEAD" });
      res.end();
      return;
    }

    const isSlowPath = pathname.startsWith("/slow/");
    const slowRequested =
      isSlowPath || url.searchParams.get("slow") === "1" || url.searchParams.get("slow") === "true";
    let rawDigest = null;
    if (pathname.startsWith("/slow/blobs/")) rawDigest = pathname.slice("/slow/blobs/".length);
    else if (pathname.startsWith("/slow/")) rawDigest = pathname.slice("/slow/".length);
    else if (pathname.startsWith("/blobs/")) rawDigest = pathname.slice("/blobs/".length);

    if (!rawDigest || rawDigest.includes("/")) {
      entry.status = 404;
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("not found");
      return;
    }
    const digest = safeDecode(rawDigest);
    const blob = catalog.get(digest);
    if (!blob) {
      entry.status = 404;
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("blob not found");
      return;
    }

    const total = blob.buffer.length;
    const baseHeaders = {
      "Content-Type": "application/octet-stream",
      ETag: blob.etag,
      "Accept-Ranges": "bytes",
      "Cache-Control": "public, max-age=31536000, immutable",
      "X-Mock-CDN": "1",
    };

    // Conditional GET/HEAD: If-None-Match -> 304 (takes precedence over Range).
    if (ifNoneMatchMatches(req.headers["if-none-match"], blob.etag)) {
      entry.status = 304;
      stats.cdnNotModifiedResponses += 1;
      res.writeHead(304, {
        ETag: blob.etag,
        "Cache-Control": "public, max-age=31536000, immutable",
        "X-Mock-CDN": "1",
      });
      res.end();
      return;
    }

    // Range handling.
    let range = null;
    if (req.headers.range != null) {
      range = parseRangeHeader(req.headers.range, total);
      if (!range) {
        entry.status = 416;
        stats.cdnRangeNotSatisfiableResponses += 1;
        res.writeHead(416, {
          ...baseHeaders,
          "Content-Range": `bytes */${total}`,
          "Content-Length": "0",
        });
        res.end();
        return;
      }
      stats.cdnRangeRequests += 1;
    }

    const start = range ? range.start : 0;
    const end = range ? range.end : total - 1;
    const length = end - start + 1;
    const status = range ? 206 : 200;
    const headers = {
      ...baseHeaders,
      "Content-Length": String(length),
    };
    if (range) headers["Content-Range"] = `bytes ${start}-${end}/${total}`;
    if (slowRequested) headers["X-Mock-CDN-Slow"] = "1";
    entry.status = status;
    entry.contentRange = headers["Content-Range"] ?? null;
    entry.bytesWritten = req.method === "HEAD" ? 0 : length;

    if (req.method === "HEAD") {
      stats.cdnHeadRequests += 1;
      res.writeHead(status, headers);
      res.end();
      return;
    }

    if (range) stats.cdnPartialResponses += 1;

    const slow = slowRequested && req.method === "GET";
    let delayMs = slowDelayMs;
    if (slow) {
      stats.cdnSlowRequests += 1;
      stats.cdnSlowActive += 1;
      if (stats.cdnSlowActive > stats.cdnSlowMaxActive) {
        stats.cdnSlowMaxActive = stats.cdnSlowActive;
      }
      const delayParam = url.searchParams.get("delay") ?? url.searchParams.get("delayMs");
      if (delayParam != null) {
        const parsed = Number(delayParam);
        if (Number.isFinite(parsed) && parsed >= 0) delayMs = Math.min(parsed, 5000);
      }
    }

    res.writeHead(status, headers);
    streamSlice(res, blob.buffer, start, end, { slow, delayMs })
      .then(({ aborted }) => {
        if (slow) {
          stats.cdnSlowActive = Math.max(0, stats.cdnSlowActive - 1);
          if (aborted) stats.cdnAbortedStreams += 1;
        }
      })
      .catch(() => {
        if (slow) {
          stats.cdnSlowActive = Math.max(0, stats.cdnSlowActive - 1);
          stats.cdnAbortedStreams += 1;
        }
      });
  };

  // --- Start all servers ---------------------------------------------------
  const hubServer = createServer(hubHandler);
  const hubAuthServer = createServer(hubAuthHandler);
  const ghcrServer = createServer(ghcrHandler);
  const cdnServer = createServer(cdnHandler);

  const servers = [hubServer, hubAuthServer, ghcrServer, cdnServer];
  const destroySockets = servers.map((s) => trackSockets(s));

  const hubPort =
    options.hubPort ?? options.ports?.hub ?? envPort("MOCK_HUB_PORT") ?? 0;
  const hubAuthPort =
    options.hubAuthPort ?? options.ports?.hubAuth ?? envPort("MOCK_HUB_AUTH_PORT") ?? 0;
  const ghcrPort =
    options.ghcrPort ?? options.ports?.ghcr ?? envPort("MOCK_GHCR_PORT") ?? 0;
  const cdnPort =
    options.cdnPort ?? options.ports?.cdn ?? envPort("MOCK_CDN_PORT") ?? 0;

  let actualPorts;
  try {
    actualPorts = await Promise.all([
      listen(hubServer, hubPort, host),
      listen(hubAuthServer, hubAuthPort, host),
      listen(ghcrServer, ghcrPort, host),
      listen(cdnServer, cdnPort, host),
    ]);
  } catch (err) {
    for (let i = 0; i < servers.length; i++) {
      destroySockets[i]();
      try {
        servers[i].close();
      } catch {
        /* ignore */
      }
    }
    throw err;
  }

  const [pHub, pHubAuth, pGhcr, pCdn] = actualPorts;
  const fmtHost = host.includes(":") ? `[${host}]` : host;
  urls.hubUrl = `http://${fmtHost}:${pHub}`;
  urls.hubAuthUrl = `http://${fmtHost}:${pHubAuth}`;
  urls.ghcrUrl = `http://${fmtHost}:${pGhcr}`;
  urls.cdnUrl = `http://${fmtHost}:${pCdn}`;

  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    for (const destroy of destroySockets) destroy();
    await Promise.all(
      servers.map(
        (server) =>
          new Promise((resolve) => {
            try {
              server.close(() => resolve());
            } catch {
              resolve();
            }
          }),
      ),
    );
  }

  // Metadata exposed for tests (no giant blob buffers in metadata).
  const images = {
    hub: Object.fromEntries(
      Object.entries(hubImages).map(([repo, img]) => [
        repo,
        { latest: imageMeta(img) },
      ]),
    ),
    ghcr: Object.fromEntries(
      Object.entries(ghcrImages).map(([repo, img]) => [
        repo,
        { latest: imageMeta(img) },
      ]),
    ),
  };

  return {
    hubUrl: urls.hubUrl,
    hubAuthUrl: urls.hubAuthUrl,
    ghcrUrl: urls.ghcrUrl,
    cdnUrl: urls.cdnUrl,
    slowUrl: `${urls.cdnUrl}/slow`,
    ports: { hub: pHub, hubAuth: pHubAuth, ghcr: pGhcr, cdn: pCdn },
    urls: { ...urls },
    stats,
    resetStats: () => resetStats(stats),
    close,
    setSlowRedirect,
    images,
    blobs: blobMeta,
    chunkSize: CHUNK_SIZE,
    allBlobDigests,
  };
}

export default startMockUpstreams;
