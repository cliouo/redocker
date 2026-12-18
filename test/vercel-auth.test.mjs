// Deterministic Vercel compatibility-layer tests: compiled MoonBit core routing,
// strict stateless env auth (fail-closed), constant-time credential checks,
// read-only enforcement, Cookie/Set-Cookie stripping, and HTTPS redirect policy.
// Zero network: globalThis.fetch is mocked for every test.
import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/proxy.js";

const SECRET_32 = "0123456789abcdef0123456789abcdef"; // exactly 32 UTF-8 bytes
const SHARED_TOKEN = "s3cret-shared-token";
const TOKEN_ENV = { PROXY_TOKEN: SHARED_TOKEN, PROXY_AUTH_SECRET: SECRET_32 };

function basic(user, pass) {
  return "Basic " + Buffer.from(`${user}:${pass}`, "utf8").toString("base64");
}

function proxyRequest(path, { method = "GET", headers = {} } = {}) {
  return new Request("https://proxy.test" + path, { method, headers });
}

async function withMockFetch(handler, fn) {
  const realFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    const headers =
      init.headers instanceof Headers ? new Headers(init.headers) : new Headers(init.headers || {});
    const call = { url, method: init.method || "GET", headers, redirect: init.redirect };
    calls.push(call);
    return handler(url, init, call);
  };
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = realFetch;
  }
}

function unexpectedFetch(url) {
  throw new Error(`Unexpected network fetch in test: ${url}`);
}

function ghcrHandler({ token = "upstream-ghcr-token", expiresIn = 1200 } = {}) {
  return (url) => {
    if (url.startsWith("https://ghcr.io/token")) {
      return new Response(JSON.stringify({ token, expires_in: expiresIn }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.startsWith("https://ghcr.io/v2/")) {
      return new Response("manifest-body", {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "docker-content-digest": "sha256:abc",
          "set-cookie": "upstream_leak=1; Path=/",
        },
      });
    }
    return unexpectedFetch(url);
  };
}

test("unconfigured auth keeps backward-compatible public behavior", async () => {
  await withMockFetch(
    (url) => {
      if (url === "https://registry-1.docker.io/v2/library/nginx/manifests/latest") {
        return new Response("public-manifest", { status: 200 });
      }
      return unexpectedFetch(url);
    },
    async (calls) => {
      const resp = await handleRequest(
        proxyRequest("/v2/library/nginx/manifests/latest", {
          headers: { authorization: "Bearer x" },
        }),
        {},
      );
      assert.equal(resp.status, 200);
      assert.equal(await resp.text(), "public-manifest");
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, "https://registry-1.docker.io/v2/library/nginx/manifests/latest");

      const landing = await handleRequest(proxyRequest("/"), {});
      assert.equal(landing.status, 200);
      assert.match(await landing.text(), /redocker/);
      assert.equal(calls.length, 1);
    },
  );
});

test("AUTH_MODE=public keeps legacy public behavior even if PROXY_TOKEN is set", async () => {
  await withMockFetch(
    (url) => {
      if (url === "https://registry-1.docker.io/v2/library/nginx/manifests/latest") {
        return new Response("public-manifest", { status: 200 });
      }
      return unexpectedFetch(url);
    },
    async (calls) => {
      const env = { AUTH_MODE: "public", PROXY_TOKEN: SHARED_TOKEN };
      const resp = await handleRequest(proxyRequest("/v2/library/nginx/manifests/latest"), env);
      assert.equal(resp.status, 200);
      assert.equal(await resp.text(), "public-manifest");
      assert.equal(calls.length, 1);
      const landing = await handleRequest(proxyRequest("/"), env);
      assert.equal(landing.status, 200);
    },
  );
});

test("BASE_DOMAIN exact match is Apex (docker.mirror.example.com collision fixed)", async () => {
  await withMockFetch(
    (url) => {
      if (url === "https://ghcr.io/v2/owner/app/manifests/latest") {
        return new Response("ok", { status: 200 });
      }
      return unexpectedFetch(url);
    },
    async (calls) => {
      const env = { BASE_DOMAIN: "docker.mirror.example.com" };
      const req = new Request(
        "https://docker.mirror.example.com/v2/ghcr.io/owner/app/manifests/latest",
        { headers: { authorization: "Bearer x" } },
      );
      const resp = await handleRequest(req, env);
      assert.equal(resp.status, 200);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, "https://ghcr.io/v2/owner/app/manifests/latest");
    },
  );
});

test("auth misconfiguration fails closed with 500 OCI error and no upstream fetch", async () => {
  const cases = [
    ["PROXY_TOKEN without PROXY_AUTH_SECRET", { PROXY_TOKEN: SHARED_TOKEN }],
    ["short PROXY_AUTH_SECRET (<32 bytes)", { PROXY_TOKEN: SHARED_TOKEN, PROXY_AUTH_SECRET: "a".repeat(31) }],
    ["PROXY_AUTH_SECRET equal to PROXY_TOKEN", { PROXY_TOKEN: "x".repeat(32), PROXY_AUTH_SECRET: "x".repeat(32) }],
    [
      "both PROXY_TOKEN and PROXY_USERS set",
      { PROXY_TOKEN: SHARED_TOKEN, PROXY_USERS: '{"alice":"secret1"}', PROXY_AUTH_SECRET: SECRET_32 },
    ],
    ["malformed PROXY_USERS JSON", { PROXY_USERS: "{not-json", PROXY_AUTH_SECRET: SECRET_32 }],
    ["PROXY_USERS JSON array", { PROXY_USERS: '["alice"]', PROXY_AUTH_SECRET: SECRET_32 }],
    ["PROXY_USERS empty object", { PROXY_USERS: "{}", PROXY_AUTH_SECRET: SECRET_32 }],
    ["PROXY_USERS empty password", { PROXY_USERS: '{"alice":""}', PROXY_AUTH_SECRET: SECRET_32 }],
    ["PROXY_USERS non-string password", { PROXY_USERS: '{"alice":123}', PROXY_AUTH_SECRET: SECRET_32 }],
  ];

  const logged = [];
  const realError = console.error;
  console.error = (...args) => logged.push(args.join(" "));
  try {
    for (const [name, env] of cases) {
      logged.length = 0;
      await withMockFetch(unexpectedFetch, async (calls) => {
        const resp = await handleRequest(
          proxyRequest("/v2/library/nginx/manifests/latest", {
            headers: { authorization: basic("alice", "whatever") },
          }),
          env,
        );
        assert.equal(resp.status, 500, name);
        assert.match(resp.headers.get("content-type") || "", /application\/json/, name);
        const body = await resp.json();
        assert.ok(Array.isArray(body.errors) && body.errors.length > 0, name);
        assert.equal(body.errors[0].code, "INTERNAL_ERROR", name);
        assert.equal(calls.length, 0, `${name}: must not fetch upstream`);
        assert.ok(
          logged.some((line) => line.includes("misconfiguration")),
          `${name}: expected misconfiguration log`,
        );
      });
    }
  } finally {
    console.error = realError;
  }
});

test("valid PROXY_TOKEN + 32-byte secret enforces stateless auth end to end", async () => {
  // 1. Unauthenticated /v2/ -> local 401 with realm/service, zero upstream fetch.
  await withMockFetch(unexpectedFetch, async (calls) => {
    const resp = await handleRequest(proxyRequest("/v2/"), TOKEN_ENV);
    assert.equal(resp.status, 401);
    const challenge = resp.headers.get("www-authenticate");
    assert.match(challenge, /realm="https:\/\/proxy\.test\/v2\/auth"/);
    assert.match(challenge, /service="redocker"/);
    const body = await resp.json();
    assert.equal(body.errors[0].code, "UNAUTHORIZED");
    assert.equal(calls.length, 0);
  });

  // 2. Wrong Basic password -> 401, zero upstream fetch.
  await withMockFetch(unexpectedFetch, async (calls) => {
    const resp = await handleRequest(
      proxyRequest("/v2/auth", { headers: { authorization: basic("alice", "wrong-password") } }),
      TOKEN_ENV,
    );
    assert.equal(resp.status, 401);
    assert.equal(calls.length, 0);
  });

  // 3. Login (no scope) issues rdk1. token; ping accepts it; repo routes reject it.
  let loginToken = "";
  await withMockFetch(unexpectedFetch, async (calls) => {
    const resp = await handleRequest(
      proxyRequest("/v2/auth?service=redocker", {
        headers: { authorization: basic("any-user", SHARED_TOKEN) },
      }),
      TOKEN_ENV,
    );
    assert.equal(resp.status, 200);
    const data = await resp.json();
    assert.match(data.token, /^rdk1\./);
    assert.equal(data.access_token, data.token);
    assert.ok(Number.isFinite(data.expires_in) && data.expires_in > 0);
    loginToken = data.token;

    const ping = await handleRequest(
      proxyRequest("/v2/", { headers: { authorization: "Bearer " + loginToken } }),
      TOKEN_ENV,
    );
    assert.equal(ping.status, 200);
    assert.equal(ping.headers.get("docker-distribution-api-version"), "registry/2.0");

    const repo = await handleRequest(
      proxyRequest("/v2/library/nginx/manifests/latest", {
        headers: { authorization: "Bearer " + loginToken },
      }),
      TOKEN_ENV,
    );
    assert.equal(repo.status, 401, "login-only token must not authorize repo pulls");
    assert.equal(calls.length, 0);
  });

  // 4. Pull scope: trusted token_url only, bounded repo access, header stripping.
  await withMockFetch(ghcrHandler(), async (calls) => {
    const authResp = await handleRequest(
      proxyRequest(
        "/v2/auth?service=https%3A%2F%2Fevil.example%2Ftoken&scope=" +
          encodeURIComponent("repository:ghcr.io/owner/app:pull"),
        {
          headers: {
            authorization: basic("alice", SHARED_TOKEN),
            cookie: "proxy_session=secret",
          },
        },
      ),
      TOKEN_ENV,
    );
    assert.equal(authResp.status, 200);
    const data = await authResp.json();
    assert.match(data.token, /^rdk1\./);
    assert.equal(data.expires_in, 1200);

    assert.equal(calls.length, 1);
    const tokenCall = new URL(calls[0].url);
    assert.equal(tokenCall.origin + tokenCall.pathname, "https://ghcr.io/token");
    assert.equal(tokenCall.searchParams.get("service"), "ghcr.io");
    assert.deepEqual(tokenCall.searchParams.getAll("scope"), ["repository:owner/app:pull"]);
    assert.ok(!calls[0].url.includes("evil.example"), "untrusted service param must be ignored");
    assert.equal(calls[0].headers.get("cookie"), null, "Cookie must be stripped from token fetch");

    const manifest = await handleRequest(
      proxyRequest("/v2/ghcr.io/owner/app/manifests/latest", {
        headers: {
          authorization: "Bearer " + data.token,
          cookie: "client_session=secret",
        },
      }),
      TOKEN_ENV,
    );
    assert.equal(manifest.status, 200);
    assert.equal(await manifest.text(), "manifest-body");
    assert.equal(manifest.headers.get("set-cookie"), null, "Set-Cookie must be stripped");

    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, "https://ghcr.io/v2/owner/app/manifests/latest");
    assert.equal(calls[1].headers.get("authorization"), "Bearer upstream-ghcr-token");
    assert.equal(calls[1].headers.get("cookie"), null, "Cookie must be stripped from upstream request");

    const otherRepo = await handleRequest(
      proxyRequest("/v2/ghcr.io/other/app/manifests/latest", {
        headers: { authorization: "Bearer " + data.token },
      }),
      TOKEN_ENV,
    );
    assert.ok([401, 403].includes(otherRepo.status), `expected 401/403, got ${otherRepo.status}`);
    assert.equal(calls.length, 2, "out-of-scope repo must not call upstream");

    const wrongSecretEnv = { ...TOKEN_ENV, PROXY_AUTH_SECRET: "f".repeat(32) };
    const tampered = await handleRequest(
      proxyRequest("/v2/ghcr.io/owner/app/manifests/latest", {
        headers: { authorization: "Bearer " + data.token },
      }),
      wrongSecretEnv,
    );
    assert.equal(tampered.status, 401, "token must not verify under a different secret");
    assert.equal(calls.length, 2);
  });

  // 5. Read-only method enforcement + authenticated landing page suppression.
  await withMockFetch(unexpectedFetch, async (calls) => {
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const resp = await handleRequest(
        proxyRequest("/v2/library/nginx/manifests/latest", { method }),
        TOKEN_ENV,
      );
      assert.equal(resp.status, 405, `${method} must be rejected`);
    }
    const postAuth = await handleRequest(
      proxyRequest("/v2/auth", {
        method: "POST",
        headers: { authorization: basic("alice", SHARED_TOKEN) },
      }),
      TOKEN_ENV,
    );
    assert.equal(postAuth.status, 200, "POST /v2/auth is allowed");
    const root = await handleRequest(proxyRequest("/"), TOKEN_ENV);
    assert.equal(root.status, 404, "landing page must be hidden in auth mode");
    assert.equal(calls.length, 0);
  });
});

test("authenticated blob handling forces streaming, strips auth on cross-origin, and only allows HTTPS redirects", async () => {
  let mode = "stream";
  const cdnHeaders = [];
  const handler = (url, _init, call) => {
    if (url.startsWith("https://ghcr.io/token")) {
      return new Response(JSON.stringify({ token: "up-blob-token", expires_in: 600 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.startsWith("https://ghcr.io/v2/owner/app/blobs/")) {
      const location =
        mode === "insecure" ? "http://cdn.example.test/layer" : "https://cdn.example.test/layer";
      return new Response(null, { status: 307, headers: { location } });
    }
    if (url === "https://cdn.example.test/layer") {
      cdnHeaders.push(call.headers);
      return new Response("layer-bytes", { status: 200 });
    }
    return unexpectedFetch(url);
  };

  await withMockFetch(handler, async (calls) => {
    const authResp = await handleRequest(
      proxyRequest(
        "/v2/auth?scope=" + encodeURIComponent("repository:ghcr.io/owner/app:pull"),
        { headers: { authorization: basic("alice", SHARED_TOKEN) } },
      ),
      TOKEN_ENV,
    );
    assert.equal(authResp.status, 200);
    const { token } = await authResp.json();

    // BLOB_MODE=redirect is ignored in auth mode unless ALLOW_AUTH_REDIRECT=1.
    const envRedirect = { ...TOKEN_ENV, BLOB_MODE: "redirect" };
    const streamed = await handleRequest(
      proxyRequest("/v2/ghcr.io/owner/app/blobs/sha256:deadbeef", {
        headers: { authorization: "Bearer " + token, cookie: "client=secret" },
      }),
      envRedirect,
    );
    assert.equal(streamed.status, 200, "auth mode must stream instead of handing out a 307");
    assert.equal(await streamed.text(), "layer-bytes");
    assert.equal(cdnHeaders.length, 1);
    assert.equal(cdnHeaders[0].get("authorization"), null, "Authorization stripped cross-origin");
    assert.equal(cdnHeaders[0].get("cookie"), null, "Cookie stripped cross-origin");

    // Explicit opt-in allows the HTTPS redirect to be relayed.
    const allowed = await handleRequest(
      proxyRequest("/v2/ghcr.io/owner/app/blobs/sha256:deadbeef", {
        headers: { authorization: "Bearer " + token },
      }),
      { ...envRedirect, ALLOW_AUTH_REDIRECT: "1" },
    );
    assert.equal(allowed.status, 307);
    assert.equal(allowed.headers.get("location"), "https://cdn.example.test/layer");
    assert.equal(allowed.body, null);

    // Non-HTTPS redirect destinations are rejected even when relaying is enabled.
    mode = "insecure";
    const rejected = await handleRequest(
      proxyRequest("/v2/ghcr.io/owner/app/blobs/sha256:deadbeef", {
        headers: { authorization: "Bearer " + token },
      }),
      { ...envRedirect, ALLOW_AUTH_REDIRECT: "1" },
    );
    assert.equal(rejected.status, 502);
    assert.ok(!calls.some((c) => c.url === "http://cdn.example.test/layer"));
  });
});

test("PROXY_USERS JSON multi-user auth works and malformed JSON fails closed", async () => {
  const env = {
    PROXY_AUTH_SECRET: SECRET_32,
    PROXY_USERS: JSON.stringify({ alice: "secret1", bob: "secret2" }),
  };

  await withMockFetch(unexpectedFetch, async (calls) => {
    for (const [user, pass] of [
      ["alice", "secret1"],
      ["bob", "secret2"],
    ]) {
      const resp = await handleRequest(
        proxyRequest("/v2/auth", { headers: { authorization: basic(user, pass) } }),
        env,
      );
      assert.equal(resp.status, 200, `${user} should authenticate`);
      const data = await resp.json();
      assert.match(data.token, /^rdk1\./);
      const ping = await handleRequest(
        proxyRequest("/v2/", { headers: { authorization: "Bearer " + data.token } }),
        env,
      );
      assert.equal(ping.status, 200);
    }

    for (const [user, pass] of [
      ["alice", "secret2"],
      ["carol", "secret1"],
      ["bob", "wrong"],
    ]) {
      const resp = await handleRequest(
        proxyRequest("/v2/auth", { headers: { authorization: basic(user, pass) } }),
        env,
      );
      assert.equal(resp.status, 401, `${user}/${pass} must be rejected`);
    }
    assert.equal(calls.length, 0);
  });

  // Malformed JSON is already covered by the fail-closed table above; assert
  // explicitly that it never opens the proxy for /v2/ ping either.
  await withMockFetch(unexpectedFetch, async (calls) => {
    const realError = console.error;
    console.error = () => {};
    try {
      const resp = await handleRequest(proxyRequest("/v2/"), {
        PROXY_AUTH_SECRET: SECRET_32,
        PROXY_USERS: '{"alice":',
      });
      assert.equal(resp.status, 500);
      assert.equal(calls.length, 0);
    } finally {
      console.error = realError;
    }
  });
});
