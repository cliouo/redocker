// Standalone self-test for test/mock-upstream.mjs. Proves every mock endpoint
// works without redocker or any external network:
//   node --test test/mock-upstream.test.mjs
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  startMockUpstreams,
  MOCK_CREDS,
  MOCK_TOKENS,
  HUB_REPO,
  HUB_SERVICE,
  GHCR_SERVICE,
  GHCR_PUBLIC_REPO,
  GHCR_ALICE_REPO,
  GHCR_ADMIN_REPO,
  GHCR_ADMIN_OTHER_REPO,
  CDN_HUB_SIGNATURE,
  CDN_GHCR_SIGNATURE,
  CONTENT_TYPES,
} from "./mock-upstream.mjs";

let mock;

const basic = (username, password) =>
  "Basic " + Buffer.from(`${username}:${password}`).toString("base64");

const digestOf = (buf) => "sha256:" + createHash("sha256").update(buf).digest("hex");

async function hubToken(scope = `repository:${HUB_REPO}:pull`, authorization) {
  const url = new URL(`${mock.hubAuthUrl}/token`);
  url.searchParams.set("service", HUB_SERVICE);
  if (scope !== undefined) url.searchParams.set("scope", scope);
  const headers = {};
  if (authorization) headers.authorization = authorization;
  const res = await fetch(url, { headers });
  const body = await res.json().catch(() => null);
  return { res, body, url };
}

async function ghcrToken(repo, authorization) {
  const url = new URL(`${mock.ghcrUrl}/token`);
  url.searchParams.set("service", GHCR_SERVICE);
  url.searchParams.set("scope", `repository:${repo}:pull`);
  const headers = {};
  if (authorization) headers.authorization = authorization;
  const res = await fetch(url, { headers });
  const body = await res.json().catch(() => null);
  return { res, body };
}

async function waitFor(predicate, { timeoutMs = 2000, intervalMs = 10 } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (predicate()) return true;
    if (Date.now() > deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

before(async () => {
  mock = await startMockUpstreams({ slowDelayMs: 20 });
});

after(async () => {
  await mock.close();
});

beforeEach(() => {
  mock.resetStats();
});

// --- Docker Hub -------------------------------------------------------------

test("hub: GET /v2/ returns 401 challenge pointing at mock auth server", async () => {
  const res = await fetch(`${mock.hubUrl}/v2/`);
  assert.equal(res.status, 401);
  assert.equal(
    res.headers.get("www-authenticate"),
    `Bearer realm="${mock.hubAuthUrl}/token",service="registry.docker.io"`,
  );
  assert.equal(mock.stats.hubPings, 1);
});

test("hub: /token records Authorization (Basic or none) and binds opaque token to scope", async () => {
  const auth = basic("hubuser", "hubpass");
  const withAuth = await hubToken(`repository:${HUB_REPO}:pull`, auth);
  assert.equal(withAuth.res.status, 200);
  assert.match(withAuth.body.token, /^hub_tok_[0-9a-f]+$/);
  assert.equal(withAuth.body.access_token, withAuth.body.token);
  assert.ok(!withAuth.body.token.includes("library/nginx"), "token must be opaque");
  assert.equal(mock.stats.hubTokenRequests.length, 1);
  assert.equal(mock.stats.hubTokenRequests[0].authorization, auth);
  assert.equal(mock.stats.hubTokenRequests[0].service, HUB_SERVICE);
  assert.equal(mock.stats.hubTokenRequests[0].scope, `repository:${HUB_REPO}:pull`);

  const anonymous = await hubToken(`repository:${HUB_REPO}:pull`);
  assert.equal(anonymous.res.status, 200);
  assert.equal(mock.stats.hubTokenRequests[1].authorization, null);
  assert.notEqual(anonymous.body.token, withAuth.body.token);

  const otherScope = await hubToken("repository:other/repo:pull");
  assert.equal(otherScope.res.status, 200);
  assert.notEqual(otherScope.body.token, anonymous.body.token);
});

test("hub: manifest requires a token whose scope covers library/nginx", async () => {
  const manifestUrl = `${mock.hubUrl}/v2/${HUB_REPO}/manifests/latest`;
  const noAuth = await fetch(manifestUrl);
  assert.equal(noAuth.status, 401);
  assert.equal(
    noAuth.headers.get("www-authenticate"),
    `Bearer realm="${mock.hubAuthUrl}/token",service="${HUB_SERVICE}",scope="repository:${HUB_REPO}:pull"`,
  );

  const wrongScope = (await hubToken("repository:someone/else:pull")).body.token;
  const wrong = await fetch(manifestUrl, {
    headers: { authorization: `Bearer ${wrongScope}` },
  });
  assert.equal(wrong.status, 401);

  const emptyScope = (await hubToken("")).body.token;
  const unbound = await fetch(manifestUrl, {
    headers: { authorization: `Bearer ${emptyScope}` },
  });
  assert.equal(unbound.status, 401);

  const token = (await hubToken()).body.token;
  const ok = await fetch(manifestUrl, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(ok.status, 200);
  assert.equal(mock.stats.hubManifestRequests.at(-1).status, 200);
});

test("hub: non-library/nginx repo is rejected with 404 (proves library/ normalization)", async () => {
  const token = (await hubToken()).body.token;
  // Even with a valid token, `/v2/nginx/...` (no library/) must be 404.
  for (const path of ["/v2/nginx/manifests/latest", "/v2/nginx/blobs/sha256:abc"]) {
    const res = await fetch(`${mock.hubUrl}${path}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 404, path);
    const body = await res.json();
    assert.equal(body.errors[0].code, "NAME_UNKNOWN");
  }
  // And without auth too — routing rejects unknown repo before auth.
  const noAuth = await fetch(`${mock.hubUrl}/v2/nginx/manifests/latest`);
  assert.equal(noAuth.status, 404);
});

test("hub: manifest content-negotiates OCI index vs Docker manifest v2 with exact bytes", async () => {
  const token = (await hubToken()).body.token;
  const manifestUrl = `${mock.hubUrl}/v2/${HUB_REPO}/manifests/latest`;
  const auth = { authorization: `Bearer ${token}` };

  // OCI index requested -> raw multi-arch OCI index.
  const ociRes = await fetch(manifestUrl, {
    headers: {
      ...auth,
      accept: `${CONTENT_TYPES.ociIndex}, ${CONTENT_TYPES.ociManifest}`,
    },
  });
  assert.equal(ociRes.status, 200);
  assert.equal(ociRes.headers.get("content-type"), CONTENT_TYPES.ociIndex);
  const ociBuf = Buffer.from(await ociRes.arrayBuffer());
  assert.equal(ociRes.headers.get("docker-content-digest"), digestOf(ociBuf));
  assert.equal(digestOf(ociBuf), mock.images.hub[HUB_REPO].latest.index.digest);
  const ociJson = JSON.parse(ociBuf.toString("utf8"));
  assert.equal(ociJson.mediaType, CONTENT_TYPES.ociIndex);
  assert.equal(ociJson.manifests.length, 2);
  const platforms = ociJson.manifests.map((m) => m.platform.architecture).sort();
  assert.deepEqual(platforms, ["amd64", "arm64"]);

  // Raw bytes are byte-identical across requests.
  const ociAgain = await fetch(manifestUrl, {
    headers: {
      ...auth,
      accept: CONTENT_TYPES.ociIndex,
    },
  });
  assert.deepEqual(Buffer.from(await ociAgain.arrayBuffer()), ociBuf);

  // No OCI index in Accept -> Docker manifest v2.
  const dockerRes = await fetch(manifestUrl, {
    headers: {
      ...auth,
      accept: `${CONTENT_TYPES.dockerManifest}, ${CONTENT_TYPES.dockerConfig}`,
    },
  });
  assert.equal(dockerRes.status, 200);
  assert.equal(dockerRes.headers.get("content-type"), CONTENT_TYPES.dockerManifest);
  const dockerBuf = Buffer.from(await dockerRes.arrayBuffer());
  assert.equal(dockerRes.headers.get("docker-content-digest"), digestOf(dockerBuf));
  assert.equal(
    digestOf(dockerBuf),
    mock.images.hub[HUB_REPO].latest.dockerManifest.digest,
  );
  const dockerJson = JSON.parse(dockerBuf.toString("utf8"));
  assert.equal(dockerJson.mediaType, CONTENT_TYPES.dockerManifest);
  assert.equal(dockerJson.schemaVersion, 2);
});

test("hub: HEAD manifest returns headers with Content-Length and zero body", async () => {
  const token = (await hubToken()).body.token;
  const meta = mock.images.hub[HUB_REPO].latest.index;
  const res = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/manifests/latest`, {
    method: "HEAD",
    headers: {
      authorization: `Bearer ${token}`,
      accept: CONTENT_TYPES.ociIndex,
    },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), CONTENT_TYPES.ociIndex);
  assert.equal(res.headers.get("docker-content-digest"), meta.digest);
  assert.equal(res.headers.get("content-length"), String(meta.size));
  const body = Buffer.from(await res.arrayBuffer());
  assert.equal(body.length, 0);
});

test("hub: manifest by digest resolves to the exact platform image manifest", async () => {
  const token = (await hubToken()).body.token;
  const amd64 = mock.images.hub[HUB_REPO].latest.manifests.find(
    (m) => m.platform.architecture === "amd64",
  );
  const res = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/manifests/${amd64.digest}`, {
    headers: {
      authorization: `Bearer ${token}`,
      accept: `${CONTENT_TYPES.ociManifest}, ${CONTENT_TYPES.dockerManifest}`,
    },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), CONTENT_TYPES.ociManifest);
  const buf = Buffer.from(await res.arrayBuffer());
  assert.equal(digestOf(buf), amd64.digest);
  assert.equal(res.headers.get("docker-content-digest"), amd64.digest);
  const json = JSON.parse(buf.toString("utf8"));
  assert.equal(json.config.digest, amd64.config.digest);
  assert.equal(json.layers[0].digest, amd64.layers[0].digest);
  assert.equal(json.layers[0].size, mock.blobs.layer1m.size);
});

test("hub: unknown manifest reference returns 404", async () => {
  const token = (await hubToken()).body.token;
  for (const ref of ["does-not-exist", "sha256:" + "0".repeat(64)]) {
    const res = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/manifests/${ref}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 404, ref);
  }
});

test("hub: blob GET/HEAD returns 307 to CDN with sig=secret_cdn_sig", async () => {
  const token = (await hubToken()).body.token;
  const digest = mock.blobs.layer64k.digest;
  const expected = `${mock.cdnUrl}/blobs/${digest}?sig=${CDN_HUB_SIGNATURE}`;

  for (const method of ["GET", "HEAD"]) {
    const res = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/blobs/${digest}`, {
      method,
      redirect: "manual",
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 307, method);
    assert.equal(res.headers.get("location"), expected, method);
  }

  const noAuth = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/blobs/${digest}`, {
    redirect: "manual",
  });
  assert.equal(noAuth.status, 401);

  const unknown = await fetch(`${mock.hubUrl}/v2/${HUB_REPO}/blobs/sha256:${"f".repeat(64)}`, {
    redirect: "manual",
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(unknown.status, 404);
});

// --- GHCR -------------------------------------------------------------------

test("ghcr: GET /v2/ returns 401 challenge with realm on the GHCR mock itself", async () => {
  const res = await fetch(`${mock.ghcrUrl}/v2/`);
  assert.equal(res.status, 401);
  assert.equal(
    res.headers.get("www-authenticate"),
    `Bearer realm="${mock.ghcrUrl}/token",service="ghcr.io"`,
  );
  assert.equal(mock.stats.ghcrPings, 1);
});

test("ghcr: public repo allows anonymous and issues ghcr_pub_tok", async () => {
  const { res, body } = await ghcrToken(GHCR_PUBLIC_REPO);
  assert.equal(res.status, 200);
  assert.equal(body.token, MOCK_TOKENS.ghcrPublic);
  assert.equal(mock.stats.ghcrTokenRequests.length, 1);
  assert.equal(mock.stats.ghcrTokenRequests[0].authorization, null);
  assert.equal(mock.stats.ghcrTokenRequests[0].repo, GHCR_PUBLIC_REPO);
  assert.equal(mock.stats.ghcrTokenRequests[0].token, MOCK_TOKENS.ghcrPublic);
});

test("ghcr: private repos enforce exact Basic credentials and issue per-repo tokens", async () => {
  const aliceAuth = basic(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password);
  const adminAuth = basic(MOCK_CREDS.admin.username, MOCK_CREDS.admin.password);
  const wrongAuth = basic("alice_gh", "wrong-password");
  const unknownAuth = basic("nobody", "nope");

  // alice-org/secret-app
  for (const auth of [undefined, wrongAuth, unknownAuth, adminAuth]) {
    const { res } = await ghcrToken(GHCR_ALICE_REPO, auth);
    assert.equal(res.status, 401, `expected 401 for ${auth}`);
  }
  const alice = await ghcrToken(GHCR_ALICE_REPO, aliceAuth);
  assert.equal(alice.res.status, 200);
  assert.equal(alice.body.token, MOCK_TOKENS.ghcrAlice);
  assert.equal(mock.stats.ghcrTokenRequests.at(-1).authorization, aliceAuth);
  assert.equal(mock.stats.ghcrTokenRequests.at(-1).username, "alice_gh");

  // admin-org/private-app
  const adminWrong = await ghcrToken(GHCR_ADMIN_REPO, aliceAuth);
  assert.equal(adminWrong.res.status, 401);
  const adminPrivate = await ghcrToken(GHCR_ADMIN_REPO, adminAuth);
  assert.equal(adminPrivate.res.status, 200);
  assert.equal(adminPrivate.body.token, MOCK_TOKENS.ghcrAdmin);

  // admin-org/other-app -> distinct token for the same admin credentials
  const adminOther = await ghcrToken(GHCR_ADMIN_OTHER_REPO, adminAuth);
  assert.equal(adminOther.res.status, 200);
  assert.equal(adminOther.body.token, MOCK_TOKENS.ghcrAdminOther);
  assert.notEqual(adminOther.body.token, adminPrivate.body.token);

  // unknown repo -> 404 JSON error
  const unknown = await ghcrToken("unknown-org/repo");
  assert.equal(unknown.res.status, 404);
  assert.equal(unknown.body.errors[0].code, "NAME_UNKNOWN");
});

test("ghcr: public manifest is readable anonymously with exact bytes and digest", async () => {
  const meta = mock.images.ghcr[GHCR_PUBLIC_REPO].latest.index;
  const noAuth = await fetch(`${mock.ghcrUrl}/v2/${GHCR_PUBLIC_REPO}/manifests/latest`);
  assert.equal(noAuth.status, 200);
  assert.equal(noAuth.headers.get("content-type"), CONTENT_TYPES.ociIndex);
  const buf = Buffer.from(await noAuth.arrayBuffer());
  assert.equal(digestOf(buf), meta.digest);
  assert.equal(noAuth.headers.get("docker-content-digest"), meta.digest);
  assert.equal(noAuth.headers.get("content-length"), String(meta.size));

  const pubToken = (await ghcrToken(GHCR_PUBLIC_REPO)).body.token;
  const withToken = await fetch(`${mock.ghcrUrl}/v2/${GHCR_PUBLIC_REPO}/manifests/latest`, {
    headers: { authorization: `Bearer ${pubToken}` },
  });
  assert.equal(withToken.status, 200);
  assert.deepEqual(Buffer.from(await withToken.arrayBuffer()), buf);

  const head = await fetch(`${mock.ghcrUrl}/v2/${GHCR_PUBLIC_REPO}/manifests/latest`, {
    method: "HEAD",
  });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("docker-content-digest"), meta.digest);
  assert.equal(head.headers.get("content-length"), String(meta.size));
  assert.equal((await head.arrayBuffer()).byteLength, 0);
});

test("ghcr: private manifests are isolated per repo token and require auth", async () => {
  const aliceAuth = basic(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password);
  const adminAuth = basic(MOCK_CREDS.admin.username, MOCK_CREDS.admin.password);
  const aliceToken = (await ghcrToken(GHCR_ALICE_REPO, aliceAuth)).body.token;
  const adminToken = (await ghcrToken(GHCR_ADMIN_REPO, adminAuth)).body.token;
  const adminOtherToken = (await ghcrToken(GHCR_ADMIN_OTHER_REPO, adminAuth)).body.token;
  const pubToken = (await ghcrToken(GHCR_PUBLIC_REPO)).body.token;

  const aliceUrl = `${mock.ghcrUrl}/v2/${GHCR_ALICE_REPO}/manifests/latest`;
  const noAuth = await fetch(aliceUrl);
  assert.equal(noAuth.status, 401);
  assert.equal(
    noAuth.headers.get("www-authenticate"),
    `Bearer realm="${mock.ghcrUrl}/token",service="ghcr.io",scope="repository:${GHCR_ALICE_REPO}:pull"`,
  );

  // Wrong/cross-repo tokens are rejected.
  for (const token of [pubToken, adminToken, adminOtherToken]) {
    const res = await fetch(aliceUrl, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 401, `token ${token} must not open alice repo`);
  }

  const aliceOk = await fetch(aliceUrl, {
    headers: { authorization: `Bearer ${aliceToken}` },
  });
  assert.equal(aliceOk.status, 200);
  assert.equal(aliceOk.headers.get("content-type"), CONTENT_TYPES.ociIndex);
  const aliceBuf = Buffer.from(await aliceOk.arrayBuffer());
  assert.equal(digestOf(aliceBuf), mock.images.ghcr[GHCR_ALICE_REPO].latest.index.digest);

  // admin token opens admin-org/private-app but NOT admin-org/other-app.
  const privateOk = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_ADMIN_REPO}/manifests/latest`,
    { headers: { authorization: `Bearer ${adminToken}` } },
  );
  assert.equal(privateOk.status, 200);
  const otherDenied = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_ADMIN_OTHER_REPO}/manifests/latest`,
    { headers: { authorization: `Bearer ${adminToken}` } },
  );
  assert.equal(otherDenied.status, 401);
  const otherOk = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_ADMIN_OTHER_REPO}/manifests/latest`,
    { headers: { authorization: `Bearer ${adminOtherToken}` } },
  );
  assert.equal(otherOk.status, 200);

  // Manifest by digest preserves bytes + content type.
  const amd64 = mock.images.ghcr[GHCR_ALICE_REPO].latest.manifests[0];
  const byDigest = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_ALICE_REPO}/manifests/${amd64.digest}`,
    { headers: { authorization: `Bearer ${aliceToken}` } },
  );
  assert.equal(byDigest.status, 200);
  assert.equal(byDigest.headers.get("content-type"), CONTENT_TYPES.ociManifest);
  const byDigestBuf = Buffer.from(await byDigest.arrayBuffer());
  assert.equal(digestOf(byDigestBuf), amd64.digest);
  const json = JSON.parse(byDigestBuf.toString("utf8"));
  assert.equal(json.config.digest, amd64.config.digest);
  assert.equal(json.layers[0].digest, amd64.layers[0].digest);

  // Unknown repo -> 404.
  const unknown = await fetch(`${mock.ghcrUrl}/v2/no-such/repo/manifests/latest`);
  assert.equal(unknown.status, 404);
});

test("ghcr: blob GET/HEAD returns 307 to CDN with sig=ghcr_sig and enforces repo auth", async () => {
  const aliceAuth = basic(MOCK_CREDS.alice.username, MOCK_CREDS.alice.password);
  const adminAuth = basic(MOCK_CREDS.admin.username, MOCK_CREDS.admin.password);
  const aliceToken = (await ghcrToken(GHCR_ALICE_REPO, aliceAuth)).body.token;
  const adminToken = (await ghcrToken(GHCR_ADMIN_REPO, adminAuth)).body.token;
  const pubToken = (await ghcrToken(GHCR_PUBLIC_REPO)).body.token;
  const digest = mock.blobs.layer1m.digest;

  // Public repo: anonymous 307 with ghcr_sig.
  const publicRes = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_PUBLIC_REPO}/blobs/${mock.blobs.layer64k.digest}`,
    { redirect: "manual" },
  );
  assert.equal(publicRes.status, 307);
  assert.equal(
    publicRes.headers.get("location"),
    `${mock.cdnUrl}/blobs/${mock.blobs.layer64k.digest}?sig=${CDN_GHCR_SIGNATURE}`,
  );

  // Private repo: no auth / wrong token -> 401.
  const privateUrl = `${mock.ghcrUrl}/v2/${GHCR_ALICE_REPO}/blobs/${digest}`;
  assert.equal((await fetch(privateUrl, { redirect: "manual" })).status, 401);
  assert.equal(
    (
      await fetch(privateUrl, {
        redirect: "manual",
        headers: { authorization: `Bearer ${adminToken}` },
      })
    ).status,
    401,
  );

  for (const method of ["GET", "HEAD"]) {
    const res = await fetch(privateUrl, {
      method,
      redirect: "manual",
      headers: { authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(res.status, 307, method);
    assert.equal(
      res.headers.get("location"),
      `${mock.cdnUrl}/blobs/${digest}?sig=${CDN_GHCR_SIGNATURE}`,
      method,
    );
  }

  // Public token cannot access private repo blobs.
  const cross = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_ALICE_REPO}/blobs/${digest}`,
    { redirect: "manual", headers: { authorization: `Bearer ${pubToken}` } },
  );
  assert.equal(cross.status, 401);

  // Unknown blob digest -> 404.
  const unknown = await fetch(
    `${mock.ghcrUrl}/v2/${GHCR_PUBLIC_REPO}/blobs/sha256:${"9".repeat(64)}`,
    { redirect: "manual" },
  );
  assert.equal(unknown.status, 404);
});

// --- CDN --------------------------------------------------------------------

test("cdn: serves deterministic blobs of 64 KiB, 1 MiB and 4 MiB", async () => {
  for (const [name, expectedSize] of [
    ["layer64k", 64 * 1024],
    ["layer1m", 1024 * 1024],
    ["layer4m", 4 * 1024 * 1024],
  ]) {
    const blob = mock.blobs[name];
    assert.equal(blob.size, expectedSize);

    const head = await fetch(`${mock.cdnUrl}/blobs/${blob.digest}`, { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("content-length"), String(expectedSize), name);
    assert.equal(head.headers.get("accept-ranges"), "bytes");
    assert.ok(head.headers.get("etag"), name);
    assert.equal((await head.arrayBuffer()).byteLength, 0, name);
  }

  const small = mock.blobs.layer64k;
  const res = await fetch(`${mock.cdnUrl}/blobs/${small.digest}`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "application/octet-stream");
  assert.equal(res.headers.get("content-length"), String(64 * 1024));
  const buf = Buffer.from(await res.arrayBuffer());
  assert.equal(buf.length, 64 * 1024);
  assert.equal(digestOf(buf), small.digest);

  // Deterministic across requests.
  const res2 = await fetch(`${mock.cdnUrl}/blobs/${small.digest}`);
  assert.deepEqual(Buffer.from(await res2.arrayBuffer()), buf);

  // 1 MiB blob integrity.
  const oneM = mock.blobs.layer1m;
  const big = await fetch(`${mock.cdnUrl}/blobs/${oneM.digest}`);
  const bigBuf = Buffer.from(await big.arrayBuffer());
  assert.equal(bigBuf.length, 1024 * 1024);
  assert.equal(digestOf(bigBuf), oneM.digest);

  // Unknown digest -> 404.
  const unknown = await fetch(`${mock.cdnUrl}/blobs/sha256:${"a".repeat(64)}`);
  assert.equal(unknown.status, 404);
});

test("cdn: Range returns 206 with Content-Range for prefix, open-ended and suffix ranges", async () => {
  const blob = mock.blobs.layer64k;
  const total = blob.size;
  const full = Buffer.from(
    await (await fetch(`${mock.cdnUrl}/blobs/${blob.digest}`)).arrayBuffer(),
  );

  const cases = [
    { header: "bytes=0-1023", start: 0, end: 1023 },
    { header: "bytes=1024-2047", start: 1024, end: 2047 },
    { header: `bytes=${total - 500}-`, start: total - 500, end: total - 1 },
    { header: "bytes=-256", start: total - 256, end: total - 1 },
    { header: `bytes=65000-999999`, start: 65000, end: total - 1 },
  ];

  for (const { header, start, end } of cases) {
    const res = await fetch(`${mock.cdnUrl}/blobs/${blob.digest}`, {
      headers: { Range: header },
    });
    assert.equal(res.status, 206, header);
    assert.equal(res.headers.get("content-range"), `bytes ${start}-${end}/${total}`, header);
    assert.equal(res.headers.get("content-length"), String(end - start + 1), header);
    const body = Buffer.from(await res.arrayBuffer());
    assert.equal(body.length, end - start + 1, header);
    assert.deepEqual(body, full.subarray(start, end + 1), header);
  }
  assert.equal(mock.stats.cdnPartialResponses, cases.length);
});

test("cdn: invalid / unsatisfiable Range returns 416 with Content-Range: bytes */total", async () => {
  const blob = mock.blobs.layer64k;
  const total = blob.size;
  for (const header of [
    `bytes=${total}-`,
    `bytes=${total + 10}-${total + 20}`,
    "bytes=500-100",
    "bytes=-0",
    "bytes=abc-def",
    "bytes=0-1,4-5",
  ]) {
    const res = await fetch(`${mock.cdnUrl}/blobs/${blob.digest}`, {
      headers: { Range: header },
    });
    assert.equal(res.status, 416, header);
    assert.equal(res.headers.get("content-range"), `bytes */${total}`, header);
    assert.equal((await res.arrayBuffer()).byteLength, 0, header);
  }
  assert.equal(mock.stats.cdnRangeNotSatisfiableResponses, 6);
});

test("cdn: If-None-Match matching ETag returns 304 (and takes precedence over Range)", async () => {
  const blob = mock.blobs.layer64k;
  const url = `${mock.cdnUrl}/blobs/${blob.digest}`;
  const first = await fetch(url);
  const etag = first.headers.get("etag");
  assert.ok(etag);
  await first.arrayBuffer();

  const notModified = await fetch(url, { headers: { "If-None-Match": etag } });
  assert.equal(notModified.status, 304);
  assert.equal(notModified.headers.get("etag"), etag);
  assert.equal((await notModified.arrayBuffer()).byteLength, 0);

  const star = await fetch(url, { headers: { "If-None-Match": "*" } });
  assert.equal(star.status, 304);
  await star.arrayBuffer();

  const withRange = await fetch(url, {
    headers: { "If-None-Match": etag, Range: "bytes=0-10" },
  });
  assert.equal(withRange.status, 304);
  await withRange.arrayBuffer();

  const mismatch = await fetch(url, {
    headers: { "If-None-Match": '"not-the-etag"' },
  });
  assert.equal(mismatch.status, 200);
  assert.equal((await mismatch.arrayBuffer()).byteLength, blob.size);

  const weakMatch = await fetch(url, {
    headers: { "If-None-Match": `W/${etag}` },
  });
  assert.equal(weakMatch.status, 304);
  await weakMatch.arrayBuffer();

  assert.equal(mock.stats.cdnNotModifiedResponses, 4);
});

test("cdn: HEAD honors Range and conditional headers with an empty body", async () => {
  const blob = mock.blobs.layer1m;
  const url = `${mock.cdnUrl}/blobs/${blob.digest}`;

  const ranged = await fetch(url, {
    method: "HEAD",
    headers: { Range: "bytes=0-99" },
  });
  assert.equal(ranged.status, 206);
  assert.equal(ranged.headers.get("content-range"), `bytes 0-99/${blob.size}`);
  assert.equal(ranged.headers.get("content-length"), "100");
  assert.equal((await ranged.arrayBuffer()).byteLength, 0);

  const first = await fetch(url, { method: "HEAD" });
  const etag = first.headers.get("etag");
  const notModified = await fetch(url, {
    method: "HEAD",
    headers: { "If-None-Match": etag },
  });
  assert.equal(notModified.status, 304);
  assert.equal((await notModified.arrayBuffer()).byteLength, 0);

  const invalid = await fetch(url, {
    method: "HEAD",
    headers: { Range: `bytes=${blob.size}-` },
  });
  assert.equal(invalid.status, 416);
  assert.equal(invalid.headers.get("content-range"), `bytes */${blob.size}`);
  assert.equal((await invalid.arrayBuffer()).byteLength, 0);
});

test("cdn: leak detector records Authorization/Cookie headers and resetStats zeroes them", async () => {
  const blob = mock.blobs.layer64k;
  const url = `${mock.cdnUrl}/blobs/${blob.digest}`;

  // Clean request: counters stay 0.
  const clean = await fetch(url);
  assert.equal(clean.status, 200);
  await clean.arrayBuffer();
  assert.equal(mock.stats.cdnLeakedAuthCount, 0);
  assert.equal(mock.stats.cdnLeakedCookieCount, 0);
  assert.equal(mock.stats.cdnRequests.length, 1);
  assert.equal(mock.stats.cdnRequests[0].leakedAuth, false);
  assert.equal(mock.stats.cdnRequests[0].leakedCookie, false);

  // Leaky request: both headers counted + captured.
  const leaky = await fetch(url, {
    headers: {
      Authorization: "Bearer leaked-token",
      Cookie: "session=leaked-cookie",
    },
  });
  assert.equal(leaky.status, 200);
  await leaky.arrayBuffer();
  assert.equal(mock.stats.cdnLeakedAuthCount, 1);
  assert.equal(mock.stats.cdnLeakedCookieCount, 1);
  assert.deepEqual(mock.stats.cdnLeakedAuthHeaders, ["Bearer leaked-token"]);
  assert.deepEqual(mock.stats.cdnLeakedCookieHeaders, ["session=leaked-cookie"]);
  const last = mock.stats.cdnRequests.at(-1);
  assert.equal(last.leakedAuth, true);
  assert.equal(last.leakedCookie, true);

  // HEAD leak also detected.
  const headLeak = await fetch(url, {
    method: "HEAD",
    headers: { Authorization: "Basic abc" },
  });
  assert.equal(headLeak.status, 200);
  await headLeak.arrayBuffer();
  assert.equal(mock.stats.cdnLeakedAuthCount, 2);
  assert.equal(mock.stats.cdnLeakedCookieCount, 1);

  mock.resetStats();
  assert.equal(mock.stats.cdnLeakedAuthCount, 0);
  assert.equal(mock.stats.cdnLeakedCookieCount, 0);
  assert.equal(mock.stats.cdnLeakedAuthHeaders.length, 0);
  assert.equal(mock.stats.cdnLeakedCookieHeaders.length, 0);
  assert.equal(mock.stats.cdnRequests.length, 0);
  assert.equal(mock.stats.hubPings, 0);
  assert.equal(mock.stats.cdnHeadRequests, 0);
});

test("cdn: slow stream endpoint supports concurrent downloads and mid-download abort", async () => {
  const blob = mock.blobs.layer1m;
  const slowUrl = `${mock.cdnUrl}/slow/blobs/${blob.digest}?delay=80`;

  const ac1 = new AbortController();
  const ac2 = new AbortController();
  const [res1, res2] = await Promise.all([
    fetch(slowUrl, { signal: ac1.signal }),
    fetch(slowUrl, { signal: ac2.signal }),
  ]);
  assert.equal(res1.status, 200);
  assert.equal(res2.status, 200);
  assert.equal(res1.headers.get("x-mock-cdn-slow"), "1");
  assert.equal(res1.headers.get("content-length"), String(blob.size));

  const reader1 = res1.body.getReader();
  const reader2 = res2.body.getReader();
  const [first1, first2] = await Promise.all([reader1.read(), reader2.read()]);
  assert.ok(first1.value && first1.value.length > 0);
  assert.ok(first2.value && first2.value.length > 0);
  assert.equal(mock.stats.cdnSlowMaxActive, 2);

  // Abort both downloads mid-stream.
  ac1.abort();
  ac2.abort();
  reader1.cancel().catch(() => {});
  reader2.cancel().catch(() => {});

  assert.ok(
    await waitFor(
      () => mock.stats.cdnSlowActive === 0 && mock.stats.cdnAbortedStreams >= 2,
      { timeoutMs: 2000 },
    ),
    `slow streams did not abort: ${JSON.stringify({
      active: mock.stats.cdnSlowActive,
      aborted: mock.stats.cdnAbortedStreams,
    })}`,
  );
  assert.equal(mock.stats.cdnSlowRequests, 2);

  // Server is still healthy after aborted streams.
  const healthy = await fetch(`${mock.cdnUrl}/blobs/${mock.blobs.layer64k.digest}`);
  assert.equal(healthy.status, 200);
  const healthyBuf = Buffer.from(await healthy.arrayBuffer());
  assert.equal(digestOf(healthyBuf), mock.blobs.layer64k.digest);
});

test("cdn: ?slow=1 query form also streams slowly", async () => {
  const blob = mock.blobs.layer64k;
  const res = await fetch(`${mock.cdnUrl}/blobs/${blob.digest}?slow=1&delay=0`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-mock-cdn-slow"), "1");
  const buf = Buffer.from(await res.arrayBuffer());
  assert.equal(digestOf(buf), blob.digest);
  assert.equal(mock.stats.cdnSlowRequests, 1);
  assert.ok(
    await waitFor(() => mock.stats.cdnSlowActive === 0, { timeoutMs: 1000 }),
    "slow request did not finish",
  );
});

// --- Wiring / env-driven ports ---------------------------------------------

test("startMockUpstreams honors explicit port options and closes cleanly", async () => {
  // Ask ephemeral ports explicitly via the options object and verify the
  // returned URLs use those exact ports.
  const second = await startMockUpstreams({});
  try {
    for (const key of ["hub", "hubAuth", "ghcr", "cdn"]) {
      assert.ok(Number.isInteger(second.ports[key]) && second.ports[key] > 0, key);
    }
    assert.equal(new URL(second.hubUrl).port, String(second.ports.hub));
    assert.equal(new URL(second.hubAuthUrl).port, String(second.ports.hubAuth));
    assert.equal(new URL(second.ghcrUrl).port, String(second.ports.ghcr));
    assert.equal(new URL(second.cdnUrl).port, String(second.ports.cdn));
    assert.match(second.slowUrl, /\/slow$/);

    // All four servers respond on their own URLs.
    const hub = await fetch(`${second.hubUrl}/v2/`);
    assert.equal(hub.status, 401);
    const auth = await fetch(
      `${second.hubAuthUrl}/token?service=registry.docker.io&scope=repository:${HUB_REPO}:pull`,
    );
    assert.equal(auth.status, 200);
    const ghcr = await fetch(`${second.ghcrUrl}/v2/`);
    assert.equal(ghcr.status, 401);
    const cdn = await fetch(
      `${second.cdnUrl}/blobs/${second.blobs.layer64k.digest}`,
      { method: "HEAD" },
    );
    assert.equal(cdn.status, 200);
  } finally {
    // close() is idempotent.
    await second.close();
    await second.close();
  }
});

test("mock metadata exposes digests/sizes without leaking proto keys", async () => {
  // HUB_REPO is the only Hub image; ghcr has the four contract repos.
  assert.deepEqual(Object.keys(mock.images.hub), [HUB_REPO]);
  assert.deepEqual(
    Object.keys(mock.images.ghcr).sort(),
    [GHCR_ALICE_REPO, GHCR_ADMIN_OTHER_REPO, GHCR_ADMIN_REPO, GHCR_PUBLIC_REPO].sort(),
  );
  const nginx = mock.images.hub[HUB_REPO].latest;
  assert.equal(nginx.index.mediaType, CONTENT_TYPES.ociIndex);
  assert.equal(nginx.dockerManifest.mediaType, CONTENT_TYPES.dockerManifest);
  assert.equal(nginx.manifests.length, 2);
  const amd64 = nginx.manifests.find((m) => m.platform.architecture === "amd64");
  assert.equal(amd64.config.digest, mock.blobs.configAmd64.digest);
  assert.equal(amd64.layers[0].digest, mock.blobs.layer1m.digest);
  assert.equal(amd64.layers[0].size, 1024 * 1024);
  assert.equal(mock.blobs.layer4m.size, 4 * 1024 * 1024);
});
