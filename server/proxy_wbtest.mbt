///|
fn make_deterministic_blob(size : Int32) -> Bytes {
  let arr = FixedArray::makei(size, i => ((i * 31 + 17) & 0xFF).to_byte())
  Bytes::from_array(arr)
}

///|
async fn raw_http_request(
  port : UInt16,
  meth : @http.RequestMethod,
  path : String,
  headers~ : @http.Headers = Map([]),
  body~ : Bytes = b"",
) -> (@http.ResponseHeader, Bytes) {
  let host_key = @http.CaseInsensitiveString("Host")
  let target_host = headers
    .get(host_key)
    .unwrap_or("127.0.0.1:" + port.to_int().to_string())
  let tcp_uri = "http://127.0.0.1:" + port.to_int().to_string()
  let tunnel = @http.Proxy::custom_tunnel(async fn(_h, _p) {
    let raw = @http.ClientConnection(tcp_uri[:])
    errdefer raw.close()
    raw.enter_passthrough_mode()
    raw
  })
  let conn = @http.ClientConnection(("http://" + target_host)[:], proxy=tunnel)
  defer conn.close()
  let req_headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Accept-Encoding"), "identity"),
  ])
  for k, v in headers {
    if k != host_key {
      req_headers[k] = v
    }
  }
  if !body.is_empty() {
    req_headers[@http.CaseInsensitiveString("Content-Length")] = body.length().to_string()
  }
  conn.request(meth, path[:], extra_headers=req_headers)
  if !body.is_empty() {
    conn.write(body[:])
  }
  let res = conn.end_request()
  let data = if meth is Head || res.code == 304 || res.code == 204 {
    b""
  } else {
    conn.read_all()
  }
  (res, data)
}

///|
fn extract_json_token(body : Bytes) -> String? {
  let s = @utf8.decode(body[:]) catch { _ => return None }
  let j = @json.parse(s[:]) catch { _ => return None }
  match j {
    Object(m) =>
      match m.get("token") {
        Some(String(t)) => Some(t)
        _ => None
      }
    _ => None
  }
}

///|
async test "proxy e2e: full protocol, isolation, redirect leak guard, revocation, and concurrent quota" {
  let oci_index_bytes = b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[]}"
  let docker_manifest_bytes = b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\",\"layers\":[]}"
  let blob_1m = make_deterministic_blob(1048576) // 1 MiB
  let blob_digest = "sha256:" + @core.sha256_hex(blob_1m[:])
  let blob_etag = "\"" + @core.sha256_hex(blob_1m[:]) + "\""
  let chunked_blob = make_deterministic_blob(300000) // ~300 KiB unknown-length stream
  let chunked_digest = "sha256:" + @core.sha256_hex(chunked_blob[:])
  // Shared counters inspected by assertions
  let mut cdn_leaked_auth = 0
  let mut cdn_leaked_cookie = 0
  let mut cdn_requests = 0
  let hub_manifest_repos : Array[String] = []
  let mut passthrough_saw_client_basic = false
  let mut slow_cdn_mode = false
  // 1. Start mock CDN server (separate origin/port!)
  let cdn_server = @http.Server(
    @socket.Addr::parse("127.0.0.1:0"),
    reuse_addr=true,
  )
  let cdn_port = cdn_server.local_addr().port
  // 2. Start mock Upstream Registry + Token server
  let upstream_server = @http.Server(
    @socket.Addr::parse("127.0.0.1:0"),
    reuse_addr=true,
  )
  let up_port = upstream_server.local_addr().port
  // 3. Configure and start our real redocker server
  let up_origin = "http://127.0.0.1:" + up_port.to_int().to_string()
  let overrides_json = "{\"docker.io\":{\"api\":\"" +
    up_origin +
    "\",\"token\":\"" +
    up_origin +
    "/token\"},\"ghcr.io\":{\"api\":\"" +
    up_origin +
    "\",\"token\":\"" +
    up_origin +
    "/token\"}}"
  let env : Map[String, String] = Map([
    ("REDOCKER_LISTEN", "127.0.0.1:0"),
    ("REDOCKER_DB", ":memory:"),
    ("REDOCKER_BASE_DOMAIN", "localhost"),
    (
      "REDOCKER_MASTER_KEY",
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
    ("REDOCKER_UPSTREAM_OVERRIDES", overrides_json),
    ("REDOCKER_ALLOW_PRIVATE_UPSTREAM", "1"),
  ])
  let config = match Config::from_env_map(env) {
    Ok(c) => c
    Err(e) => fail(e)
  }
  let crypto = CryptoKeys::from_master_key(config.master_key[:])
  let db = Db::open(":memory:").unwrap()
  defer db.close()
  // Seed users, PATs, and keys
  let admin = db.create_user("admin", "$argon2id$stub", role="admin").unwrap()
  let alice = db.create_user("alice", "$argon2id$stub", role="user").unwrap()
  let bob = db.create_user("bob", "$argon2id$stub", role="user").unwrap()
  let alice_pat = db
    .create_upstream_cred(
      crypto,
      alice.id,
      "ghcr.io",
      "alice-org/secret",
      "alice_gh",
      "ghp_alice_secret",
    )
    .unwrap()
  let admin_pat = db
    .create_upstream_cred(
      crypto,
      admin.id,
      "ghcr.io",
      "admin-org/private",
      "admin_gh",
      "ghp_admin_secret",
    )
    .unwrap()
  let alice_key = db
    .create_access_key(
      crypto,
      alice.id,
      alice.id,
      @core.KeyKind::Personal,
      login_username=Some("alice_login"),
      login_secret=Some("alice_secret_32b"),
    )
    .unwrap()
  let _bob_key = db
    .create_access_key(
      crypto,
      bob.id,
      bob.id,
      @core.KeyKind::Personal,
      login_username=Some("bob_login"),
      login_secret=Some("bob_secret_32b"),
    )
    .unwrap()
  let share_key = db
    .create_access_key(
      crypto,
      admin.id,
      admin.id,
      @core.KeyKind::Share,
      login_username=Some("share_admin"),
      login_secret=Some("share_secret_32b"),
      bound_upstream_cred_id=Some(admin_pat.id),
      share_registry=Some("ghcr.io"),
      share_repository=Some("admin-org/private"),
    )
    .unwrap()
  let _mirror_key = db
    .create_access_key(
      crypto,
      admin.id,
      admin.id,
      @core.KeyKind::Mirror,
      subdomain_slug=Some("m1"),
    )
    .unwrap()
  let _pt_key = db
    .create_access_key(
      crypto,
      admin.id,
      admin.id,
      @core.KeyKind::Passthrough,
      subdomain_slug=Some("p1"),
    )
    .unwrap()
  let quota_key = db
    .create_access_key(
      crypto,
      admin.id,
      admin.id,
      @core.KeyKind::Share,
      login_username=Some("quota_share"),
      login_secret=Some("quota_secret_32b"),
      bound_upstream_cred_id=Some(admin_pat.id),
      share_registry=Some("ghcr.io"),
      share_repository=Some("admin-org/private"),
      admin_quota_bytes=Some(1572864L), // 1.5 MiB
    )
    .unwrap()
  let chunk_quota_key = db
    .create_access_key(
      crypto,
      bob.id,
      bob.id,
      @core.KeyKind::Personal,
      login_username=Some("chunk_user"),
      login_secret=Some("chunk_secret_32b"),
      admin_quota_bytes=Some(100000L), // 100 KiB (< 300 KiB chunked blob!)
    )
    .unwrap()
  let state = AppState::new(config, crypto, db)
  let proxy_server = @http.Server(
    @socket.Addr::parse("127.0.0.1:0"),
    reuse_addr=true,
  )
  let proxy_port = proxy_server.local_addr().port
  let apex_host = "localhost:" + proxy_port.to_int().to_string()
  let admin_host = "admin.localhost:" + proxy_port.to_int().to_string()
  let mirror_host = "m1.localhost:" + proxy_port.to_int().to_string()
  let pt_host = "ghcr-p1.localhost:" + proxy_port.to_int().to_string()
  @async.with_task_group(group => {
    // Background CDN mock
    group.spawn_bg(no_wait=true, allow_failure=true, async fn() {
      cdn_server.run_forever(
        async fn(req, conn) {
          cdn_requests += 1
          if req.headers.contains(@http.CaseInsensitiveString("Authorization")) {
            cdn_leaked_auth += 1
          }
          if req.headers.contains(@http.CaseInsensitiveString("Cookie")) {
            cdn_leaked_cookie += 1
          }
          let is_head = req.meth is Head
          let (pathname, _) = split_path_and_query(req.path)
          if pathname == "/blobs/" + chunked_digest {
            // Stream chunked response (NO Content-Length!)
            let hdrs : @http.Headers = Map([
              (
                @http.CaseInsensitiveString("Content-Type"),
                "application/octet-stream",
              ),
            ])
            conn.send_response(200, "OK", extra_headers=hdrs)
            if !is_head {
              let mut pos = 0
              while pos < chunked_blob.length() {
                let end = if pos + 32768 < chunked_blob.length() {
                  pos + 32768
                } else {
                  chunked_blob.length()
                }
                conn.write(chunked_blob[pos:end])
                pos = end
              }
            }
            conn.end_response()
            return
          }
          if pathname != "/blobs/" + blob_digest {
            send_bytes_response(conn, is_head, 404, "text/plain", b"not found")
            return
          }
          match
            req.headers.get(@http.CaseInsensitiveString("If-None-Match")) {
            Some(inm) if inm == blob_etag => {
              let hdrs : @http.Headers = Map([
                (@http.CaseInsensitiveString("ETag"), blob_etag),
              ])
              conn.send_response(304, "Not Modified", extra_headers=hdrs)
              conn.end_response()
              return
            }
            _ => ()
          }
          match req.headers.get(@http.CaseInsensitiveString("Range")) {
            Some(rng) =>
              if rng == "bytes=0-1023" {
                let slice = blob_1m[0:1024].to_owned()
                send_bytes_response(
                  conn,
                  is_head,
                  206,
                  "application/octet-stream",
                  slice,
                  extra=[
                    (
                      "Content-Range",
                      "bytes 0-1023/" + blob_1m.length().to_string(),
                    ),
                    ("ETag", blob_etag),
                  ],
                )
                return
              } else {
                send_bytes_response(
                  conn,
                  is_head,
                  416,
                  "application/octet-stream",
                  b"",
                  extra=[
                    ("Content-Range", "bytes */" + blob_1m.length().to_string()),
                  ],
                )
                return
              }
            None => ()
          }
          let hdrs : @http.Headers = Map([
            (
              @http.CaseInsensitiveString("Content-Type"),
              "application/octet-stream",
            ),
            (
              @http.CaseInsensitiveString("Content-Length"),
              blob_1m.length().to_string(),
            ),
            (@http.CaseInsensitiveString("ETag"), blob_etag),
          ])
          conn.send_response(200, "OK", extra_headers=hdrs)
          if !is_head {
            let mut pos = 0
            while pos < blob_1m.length() {
              let end = if pos + 65536 < blob_1m.length() {
                pos + 65536
              } else {
                blob_1m.length()
              }
              conn.write(blob_1m[pos:end])
              pos = end
              if slow_cdn_mode && pos < blob_1m.length() {
                @async.sleep(25)
              }
            }
          }
          conn.end_response()
        },
        allow_failure=true,
      )
    })
    // Background Registry + Token mock
    group.spawn_bg(no_wait=true, allow_failure=true, async fn() {
      upstream_server.run_forever(
        async fn(req, conn) {
          let is_head = req.meth is Head
          let (pathname, raw_q) = split_path_and_query(req.path)
          if pathname == "/token" {
            let params = parse_query_params(raw_q[:])
            let mut scope = ""
            for p in params {
              if p.0 == "scope" {
                scope = p.1
              }
            }
            let auth = req.headers.get(
              @http.CaseInsensitiveString("Authorization"),
            )
            let basic = match auth {
              Some(h) => parse_basic_auth(h)
              None => None
            }
            let tok : String? = if scope == "repository:library/nginx:pull" ||
              scope == "repository:public-org/hello:pull" {
              Some("up_pub")
            } else if scope == "repository:alice-org/secret:pull" {
              match basic {
                Some(("alice_gh", "ghp_alice_secret")) => {
                  passthrough_saw_client_basic = true
                  Some("up_alice")
                }
                _ => None
              }
            } else if scope == "repository:admin-org/private:pull" {
              match basic {
                Some(("admin_gh", "ghp_admin_secret")) => Some("up_admin")
                _ => None
              }
            } else {
              None
            }
            match tok {
              Some(t) => {
                let body = "{\"token\":\"" + t + "\",\"expires_in\":300}"
                send_bytes_response(
                  conn,
                  is_head,
                  200,
                  "application/json",
                  @utf8.encode(body[:]),
                )
              }
              None =>
                send_oci_error(
                  conn, is_head, 401, "UNAUTHORIZED", "upstream denied",
                )
            }
            return
          }
          let bearer = match
            req.headers.get(@http.CaseInsensitiveString("Authorization")) {
            Some(h) => parse_bearer_token(h)
            None => None
          }
          if pathname == "/v2/library/nginx/manifests/latest" {
            hub_manifest_repos.push("library/nginx")
            if bearer != Some("up_pub") {
              send_oci_error(conn, is_head, 401, "UNAUTHORIZED", "bad token")
              return
            }
            let accept = req.headers
              .get(@http.CaseInsensitiveString("Accept"))
              .unwrap_or("")
            if accept.contains("application/vnd.oci.image.index.v1+json") {
              send_bytes_response(
                conn,
                is_head,
                200,
                "application/vnd.oci.image.index.v1+json",
                oci_index_bytes,
                extra=[
                  (
                    "Docker-Content-Digest",
                    "sha256:" + @core.sha256_hex(oci_index_bytes[:]),
                  ),
                ],
              )
            } else {
              send_bytes_response(
                conn,
                is_head,
                200,
                "application/vnd.docker.distribution.manifest.v2+json",
                docker_manifest_bytes,
                extra=[
                  (
                    "Docker-Content-Digest",
                    "sha256:" + @core.sha256_hex(docker_manifest_bytes[:]),
                  ),
                ],
              )
            }
            return
          }
          if pathname == "/v2/alice-org/secret/manifests/latest" {
            if bearer != Some("up_alice") {
              send_oci_error(conn, is_head, 401, "UNAUTHORIZED", "bad token")
              return
            }
            send_bytes_response(
              conn,
              is_head,
              200,
              "application/vnd.oci.image.index.v1+json",
              oci_index_bytes,
            )
            return
          }
          if pathname == "/v2/admin-org/private/manifests/latest" {
            if bearer != Some("up_admin") {
              send_oci_error(conn, is_head, 401, "UNAUTHORIZED", "bad token")
              return
            }
            send_bytes_response(
              conn,
              is_head,
              200,
              "application/vnd.oci.image.index.v1+json",
              oci_index_bytes,
            )
            return
          }
          if pathname == "/v2/library/nginx/blobs/" + blob_digest ||
            pathname == "/v2/admin-org/private/blobs/" + blob_digest ||
            pathname == "/v2/library/nginx/blobs/" + chunked_digest {
            let expected = if pathname.contains("admin-org/private") {
              "up_admin"
            } else {
              "up_pub"
            }
            if bearer != Some(expected) {
              send_oci_error(conn, is_head, 401, "UNAUTHORIZED", "bad token")
              return
            }
            let target_digest = if pathname.contains(chunked_digest) {
              chunked_digest
            } else {
              blob_digest
            }
            let loc = "http://127.0.0.1:" +
              cdn_port.to_int().to_string() +
              "/blobs/" +
              target_digest +
              "?sig=topsecret"
            let hdrs : @http.Headers = Map([
              (@http.CaseInsensitiveString("Location"), loc),
              (@http.CaseInsensitiveString("Content-Length"), "0"),
            ])
            conn.send_response(307, "Temporary Redirect", extra_headers=hdrs)
            conn.end_response()
            return
          }
          send_oci_error(conn, is_head, 404, "NAME_UNKNOWN", "not found")
        },
        allow_failure=true,
      )
    })
    // Background Redocker proxy server
    group.spawn_bg(no_wait=true, allow_failure=true, async fn() {
      proxy_server.run_forever(
        async fn(req, conn) { handle_request(state, req, conn) },
        allow_failure=true,
      )
    })
    // ---- Test 1: /healthz, unknown Host, Admin stub ----
    let (h_res, h_body) = raw_http_request(
      proxy_port,
      Get,
      "/healthz",
      headers=Map([(@http.CaseInsensitiveString("Host"), "any.random.host")]),
    )
    assert_eq(h_res.code, 200)
    assert_eq(h_body, b"{\"status\":\"ok\"}")
    let (u_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/",
      headers=Map([(@http.CaseInsensitiveString("Host"), "unknown.example.org")]),
    )
    assert_eq(u_res.code, 404)
    let (adm_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/api/stats/overview",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(adm_res.code, 401)
    // ---- Test 2: Apex /v2/ challenge & docker login (GET + POST + login-only token) ----
    let (p_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/",
      headers=Map([(@http.CaseInsensitiveString("Host"), apex_host)]),
    )
    assert_eq(p_res.code, 401)
    let wa = p_res.headers
      .get(@http.CaseInsensitiveString("WWW-Authenticate"))
      .unwrap_or("")
    assert_eq(
      wa,
      "Bearer realm=\"http://" + apex_host + "/v2/auth\",service=\"redocker\"",
    )
    // Reject refresh_token grant on POST /v2/auth
    let (rt_res, _) = raw_http_request(
      proxy_port,
      Post,
      "/v2/auth",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (
          @http.CaseInsensitiveString("Content-Type"),
          "application/x-www-form-urlencoded",
        ),
      ]),
      body=b"grant_type=refresh_token&refresh_token=abc",
    )
    assert_eq(rt_res.code, 400)
    // Login-only token via containerd POST password grant (no scope)
    let (lp_res, lp_body) = raw_http_request(
      proxy_port,
      Post,
      "/v2/auth",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (
          @http.CaseInsensitiveString("Content-Type"),
          "application/x-www-form-urlencoded",
        ),
      ]),
      body=b"grant_type=password&username=alice_login&password=alice_secret_32b&service=redocker",
    )
    assert_eq(lp_res.code, 200)
    let login_tok = extract_json_token(lp_body).unwrap()
    assert_true(login_tok.has_prefix("rdk2."))
    // Login-only token works on /v2/
    let (p2_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + login_tok),
      ]),
    )
    assert_eq(p2_res.code, 200)
    // Login-only token REJECTED on manifests!
    let (lm_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/library/nginx/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + login_tok),
      ]),
    )
    assert_eq(lm_res.code, 401)
    // ---- Test 3: Transparent normalization (nginx, library/nginx, docker.io/nginx) + Accept negotiation ----
    let alice_basic = encode_basic_auth("alice_login", "alice_secret_32b")
    for pair in [
      ("nginx", "repository:nginx:pull"),
      ("library/nginx", "repository:library/nginx:pull"),
      ("docker.io/nginx", "repository:docker.io/nginx:pull"),
    ] {
      let (t_res, t_body) = raw_http_request(
        proxy_port,
        Get,
        "/v2/auth?service=redocker&scope=" + url_encode_query(pair.1),
        headers=Map([
          (@http.CaseInsensitiveString("Host"), apex_host),
          (@http.CaseInsensitiveString("Authorization"), alice_basic),
        ]),
      )
      assert_eq(t_res.code, 200)
      let tok = extract_json_token(t_body).unwrap()
      let (m_res, m_body) = raw_http_request(
        proxy_port,
        Get,
        "/v2/" + pair.0 + "/manifests/latest",
        headers=Map([
          (@http.CaseInsensitiveString("Host"), apex_host),
          (@http.CaseInsensitiveString("Authorization"), "Bearer " + tok),
          (
            @http.CaseInsensitiveString("Accept"),
            "application/vnd.oci.image.index.v1+json",
          ),
        ]),
      )
      assert_eq(m_res.code, 200)
      assert_eq(m_body, oci_index_bytes)
    }
    assert_eq(hub_manifest_repos.length(), 3)
    // ---- Test 4: Read-only enforcement & HEAD / Range / 416 / 304 / CDN leak guard ----
    let (t_hub, t_hub_body) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:library/nginx:pull,push"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), alice_basic),
      ]),
    )
    assert_eq(t_hub.code, 200)
    let hub_tok = extract_json_token(t_hub_body).unwrap()
    // PUT/DELETE rejected with 405
    let (put_res, _) = raw_http_request(
      proxy_port,
      Put,
      "/v2/library/nginx/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + hub_tok),
      ]),
      body=b"{}",
    )
    assert_eq(put_res.code, 405)
    // push-only scope rejected
    let (po_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:library/nginx:push"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), alice_basic),
      ]),
    )
    assert_eq(po_res.code, 403)
    // HEAD blob -> 200, exact Content-Length, 0 bytes metered!
    let used_before_head = db
      .get_access_key_by_id(alice_key.id)
      .unwrap()
      .unwrap().used_bytes
    let (hb_res, hb_body) = raw_http_request(
      proxy_port,
      Head,
      "/v2/library/nginx/blobs/" + blob_digest,
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + hub_tok),
        (@http.CaseInsensitiveString("Cookie"), "session=secret_cookie"),
      ]),
    )
    assert_eq(hb_res.code, 200)
    assert_eq(
      hb_res.headers.get(@http.CaseInsensitiveString("Content-Length")),
      Some("1048576"),
    )
    assert_eq(hb_body.length(), 0)
    assert_eq(
      db.get_access_key_by_id(alice_key.id).unwrap().unwrap().used_bytes,
      used_before_head,
    )
    // Range 206 byte-exact
    let (r206_res, r206_body) = raw_http_request(
      proxy_port,
      Get,
      "/v2/library/nginx/blobs/" + blob_digest,
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + hub_tok),
        (@http.CaseInsensitiveString("Range"), "bytes=0-1023"),
        (@http.CaseInsensitiveString("Cookie"), "session=secret_cookie"),
      ]),
    )
    assert_eq(r206_res.code, 206)
    assert_eq(r206_body.length(), 1024)
    assert_eq(r206_body, blob_1m[0:1024].to_owned())
    // Invalid Range -> 416
    let (r416_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/library/nginx/blobs/" + blob_digest,
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + hub_tok),
        (@http.CaseInsensitiveString("Range"), "bytes=9999999-"),
      ]),
    )
    assert_eq(r416_res.code, 416)
    // If-None-Match -> 304 (0 bytes metered!)
    let used_before_304 = db
      .get_access_key_by_id(alice_key.id)
      .unwrap()
      .unwrap().used_bytes
    let (r304_res, r304_body) = raw_http_request(
      proxy_port,
      Get,
      "/v2/library/nginx/blobs/" + blob_digest,
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + hub_tok),
        (@http.CaseInsensitiveString("If-None-Match"), blob_etag),
      ]),
    )
    assert_eq(r304_res.code, 304)
    assert_eq(r304_body.length(), 0)
    assert_eq(
      db.get_access_key_by_id(alice_key.id).unwrap().unwrap().used_bytes,
      used_before_304,
    )
    // ---- Test 5: Private GHCR isolation, Mirror public-only, Passthrough forwarding ----
    let (alice_priv_t, alice_priv_tb) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/alice-org/secret:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), alice_basic),
      ]),
    )
    assert_eq(alice_priv_t.code, 200)
    let alice_priv_tok = extract_json_token(alice_priv_tb).unwrap()
    let (ap_m, ap_mb) = raw_http_request(
      proxy_port,
      Get,
      "/v2/ghcr.io/alice-org/secret/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (
          @http.CaseInsensitiveString("Authorization"),
          "Bearer " + alice_priv_tok,
        ),
      ]),
    )
    assert_eq(ap_m.code, 200)
    assert_eq(ap_mb, oci_index_bytes)
    // Bob (no Alice PAT) cannot pull Alice's private repo
    let bob_basic = encode_basic_auth("bob_login", "bob_secret_32b")
    let (bob_t, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/alice-org/secret:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), bob_basic),
      ]),
    )
    assert_eq(bob_t.code, 401)
    // Mirror subdomain pulls public Docker Hub even if bogus Basic header sent, and CANNOT pull private repo!
    let (mir_pub_t, mir_pub_tb) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:library/nginx:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), mirror_host),
        (
          @http.CaseInsensitiveString("Authorization"),
          encode_basic_auth("alice_gh", "ghp_alice_secret"),
        ),
      ]),
    )
    assert_eq(mir_pub_t.code, 200)
    let mir_tok = extract_json_token(mir_pub_tb).unwrap()
    let (mir_m, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/library/nginx/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), mirror_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + mir_tok),
      ]),
    )
    assert_eq(mir_m.code, 200)
    let (mir_priv_t, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/admin-org/private:pull"),
      headers=Map([(@http.CaseInsensitiveString("Host"), mirror_host)]),
    )
    assert_eq(mir_priv_t.code, 401)
    // Passthrough subdomain forwards client Basic PAT directly to upstream!
    passthrough_saw_client_basic = false
    let (pt_t, pt_tb) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:alice-org/secret:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), pt_host),
        (
          @http.CaseInsensitiveString("Authorization"),
          encode_basic_auth("alice_gh", "ghp_alice_secret"),
        ),
      ]),
    )
    assert_eq(pt_t.code, 200)
    assert_true(passthrough_saw_client_basic)
    let pt_tok = extract_json_token(pt_tb).unwrap()
    let (pt_m, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/alice-org/secret/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), pt_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + pt_tok),
      ]),
    )
    assert_eq(pt_m.code, 200)
    // ---- Test 6: Share key scope + immediate revocation of already-issued Bearer token ----
    let share_basic = encode_basic_auth("share_admin", "share_secret_32b")
    let (sh_bad, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/admin-org/other:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), share_basic),
      ]),
    )
    assert_eq(sh_bad.code, 403)
    let (sh_ok, sh_ok_b) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/admin-org/private:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), share_basic),
      ]),
    )
    assert_eq(sh_ok.code, 200)
    let sh_tok = extract_json_token(sh_ok_b).unwrap()
    // Disable share key -> already-issued token immediately rejected on next request!
    ignore(db.update_access_key(share_key.id, enabled=Some(false)).unwrap())
    let (sh_after, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/ghcr.io/admin-org/private/blobs/" + blob_digest,
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), "Bearer " + sh_tok),
      ]),
    )
    assert_eq(sh_after.code, 401)
    // Revoke Alice's PAT -> Alice's already-issued token immediately rejected!
    ignore(db.revoke_upstream_cred(alice_pat.id).unwrap())
    let (ap_after, _) = raw_http_request(
      proxy_port,
      Get,
      "/v2/ghcr.io/alice-org/secret/manifests/latest",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (
          @http.CaseInsensitiveString("Authorization"),
          "Bearer " + alice_priv_tok,
        ),
      ]),
    )
    assert_eq(ap_after.code, 401)
    // ---- Test 7: Concurrent 1 MiB downloads vs 1.5 MiB quota (exact 1x200 + 1x429 + 3rd=429) ----
    let q_basic = encode_basic_auth("quota_share", "quota_secret_32b")
    let (qt_res, qt_body) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:ghcr.io/admin-org/private:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), q_basic),
      ]),
    )
    assert_eq(qt_res.code, 200)
    let q_tok = extract_json_token(qt_body).unwrap()
    slow_cdn_mode = true
    let q_headers : @http.Headers = Map([
      (@http.CaseInsensitiveString("Host"), apex_host),
      (@http.CaseInsensitiveString("Authorization"), "Bearer " + q_tok),
    ])
    let q_path = "/v2/ghcr.io/admin-org/private/blobs/" + blob_digest
    let mut r_a : (Int32, Int32) = (0, 0)
    let mut r_b : (Int32, Int32) = (0, 0)
    @async.with_task_group(cg => {
      let ta = cg.spawn(async fn() {
        let (res, data) = raw_http_request(
          proxy_port,
          Get,
          q_path,
          headers=q_headers,
        )
        (res.code, data.length())
      })
      let tb = cg.spawn(async fn() {
        let (res, data) = raw_http_request(
          proxy_port,
          Get,
          q_path,
          headers=q_headers,
        )
        (res.code, data.length())
      })
      r_a = ta.wait()
      r_b = tb.wait()
    })
    slow_cdn_mode = false
    let ok_count = (if r_a.0 == 200 { 1 } else { 0 }) +
      (if r_b.0 == 200 { 1 } else { 0 })
    let reject_count = (if r_a.0 == 429 { 1 } else { 0 }) +
      (if r_b.0 == 429 { 1 } else { 0 })
    assert_eq(ok_count, 1)
    assert_eq(reject_count, 1)
    let winner_len = if r_a.0 == 200 { r_a.1 } else { r_b.1 }
    assert_eq(winner_len, 1048576)
    let qk_after = db.get_access_key_by_id(quota_key.id).unwrap().unwrap()
    assert_eq(qk_after.used_bytes, 1048576L)
    assert_eq(qk_after.reserved_bytes, 0L)
    // Subsequent 1 MiB download against 0.5 MiB remaining -> 429!
    let (r_third, _) = raw_http_request(
      proxy_port,
      Get,
      q_path,
      headers=q_headers,
    )
    assert_eq(r_third.code, 429)
    // ---- Test 8: Unknown-length chunked stream aborts before exceeding 100 KiB quota ----
    let ck_basic = encode_basic_auth("chunk_user", "chunk_secret_32b")
    let (ckt_res, ckt_body) = raw_http_request(
      proxy_port,
      Get,
      "/v2/auth?service=redocker&scope=" +
      url_encode_query("repository:library/nginx:pull"),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), apex_host),
        (@http.CaseInsensitiveString("Authorization"), ck_basic),
      ]),
    )
    assert_eq(ckt_res.code, 200)
    let ck_tok = extract_json_token(ckt_body).unwrap()
    let chunk_attempt : Result[(@http.ResponseHeader, Bytes), Error] = try {
      Ok(
        raw_http_request(
          proxy_port,
          Get,
          "/v2/library/nginx/blobs/" + chunked_digest,
          headers=Map([
            (@http.CaseInsensitiveString("Host"), apex_host),
            (@http.CaseInsensitiveString("Authorization"), "Bearer " + ck_tok),
          ]),
        ),
      )
    } catch {
      e => Err(e)
    }
    // Connection closes mid-stream when extension fails (or short body), and used_bytes <= 100 KiB!
    match chunk_attempt {
      Ok((_, body)) => assert_true(body.length() <= 100000)
      Err(_) => ()
    }
    // Wait briefly for server defer cleanup to settle
    @async.sleep(30)
    let ck_after = db.get_access_key_by_id(chunk_quota_key.id).unwrap().unwrap()
    assert_true(ck_after.used_bytes <= 100000L)
    assert_eq(ck_after.reserved_bytes, 0L)
    // ---- Test 1b: Public landing page (/), /llms.txt, /robots.txt ----
    let (land_res, land_body) = raw_http_request(
      proxy_port,
      Get,
      "/",
      headers=Map([(@http.CaseInsensitiveString("Host"), apex_host)]),
    )
    assert_eq(land_res.code, 200)
    assert_eq(
      land_res.headers
      .get(@http.CaseInsensitiveString("X-Robots-Tag"))
      .unwrap_or(""),
      "noindex, nofollow",
    )
    let land_text = @utf8.decode_lossy(land_body[:])
    assert_true(land_text.contains("registry-mirrors"))
    assert_true(land_text.contains("/llms.txt"))
    let (llms_res, llms_body) = raw_http_request(
      proxy_port,
      Get,
      "/llms.txt",
      headers=Map([(@http.CaseInsensitiveString("Host"), apex_host)]),
    )
    assert_eq(llms_res.code, 200)
    assert_eq(
      llms_res.headers
      .get(@http.CaseInsensitiveString("X-Robots-Tag"))
      .unwrap_or(""),
      "noindex, nofollow",
    )
    assert_true(@utf8.decode_lossy(llms_body[:]).contains("ghcr-<slug>"))
    let (adm_llms_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/llms.txt",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(adm_llms_res.code, 200)
    let (rob_res, rob_body) = raw_http_request(
      proxy_port,
      Get,
      "/robots.txt",
      headers=Map([(@http.CaseInsensitiveString("Host"), apex_host)]),
    )
    assert_eq(rob_res.code, 200)
    assert_eq(@utf8.decode_lossy(rob_body[:]), robots_txt_body)
    let (m_root_res, _) = raw_http_request(
      proxy_port,
      Get,
      "/",
      headers=Map([(@http.CaseInsensitiveString("Host"), "m-pub." + apex_host)]),
    )
    assert_eq(m_root_res.code, 404)
    // ---- Global invariant: ZERO Authorization or Cookie leaks to CDN ----
    assert_true(cdn_requests > 0)
    assert_eq(cdn_leaked_auth, 0)
    assert_eq(cdn_leaked_cookie, 0)
  })
}

///|
test "landing html and llms.txt rendering" {
  let html = render_landing_html("docker.mirror.example.com", ["custom.reg.io"])
  assert_true(html.contains("docker.mirror.example.com"))
  assert_true(html.contains("https://admin.docker.mirror.example.com"))
  assert_true(html.contains("registry-mirrors"))
  assert_true(html.contains("ghcr-&lt;slug&gt;.docker.mirror.example.com"))
  assert_true(html.contains("custom.reg.io"))
  assert_true(html.contains("noindex, nofollow"))
  let escaped = render_landing_html("a<b&c>.test", [])
  assert_true(escaped.contains("a&lt;b&amp;c&gt;.test"))
  assert_true(!escaped.contains("a<b&c>.test"))
  let llms = render_llms_txt("docker.mirror.example.com", ["custom.reg.io"])
  assert_true(llms.contains("https://docker.mirror.example.com"))
  assert_true(llms.contains("https://admin.docker.mirror.example.com"))
  assert_true(llms.contains("registry-mirrors"))
  assert_true(llms.contains("ghcr-<slug>.docker.mirror.example.com"))
  assert_true(llms.contains("custom.reg.io"))
}
