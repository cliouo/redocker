///|
fn parse_json_obj_exn(body : Bytes) -> Map[String, Json] {
  let s = @utf8.decode(body[:]) catch { _ => abort("invalid UTF-8 JSON body") }
  let j = @json.parse(s[:], preserve_number_repr=true) catch {
    _ => abort("invalid JSON: " + s)
  }
  match j {
    Object(m) => m
    _ => abort("expected JSON object: " + s)
  }
}

///|
fn extract_set_cookie_pair(res : @http.ResponseHeader) -> String {
  if res.cookies.is_empty() {
    return ""
  }
  let c = res.cookies[0]
  c.name + "=" + c.value
}

///|
fn json_field_str(m : Map[String, Json], key : String) -> String {
  match m.get(key) {
    Some(String(s)) => s
    _ => ""
  }
}

///|
fn json_field_i64(m : Map[String, Json], key : String) -> Int64 {
  match m.get(key) {
    Some(v) => json_val_to_i64(v).unwrap_or(-1L)
    None => -1L
  }
}

///|
fn json_field_obj(m : Map[String, Json], key : String) -> Map[String, Json] {
  match m.get(key) {
    Some(Object(inner)) => inner
    _ => Map([])
  }
}

///|
test "admin: unix_sec_to_iso8601 formats epoch, leap day, and current dates" {
  assert_eq(unix_sec_to_iso8601(0L), "1970-01-01T00:00:00Z")
  assert_eq(unix_sec_to_iso8601(1709208065L), "2024-02-29T12:01:05Z")
  assert_eq(unix_sec_to_iso8601(1797552000L), "2026-12-18T00:00:00Z")
}

///|
test "admin: cookie extraction enforces __Host- prefix over HTTPS" {
  assert_eq(
    extract_session_cookie("rdk_session=http_tok", false),
    Some("http_tok"),
  )
  assert_eq(extract_session_cookie("rdk_session=http_tok", true), None)
  assert_eq(
    extract_session_cookie("__Host-rdk_session=https_tok", true),
    Some("https_tok"),
  )
  assert_eq(
    extract_session_cookie("rdk_session=old; __Host-rdk_session=pref", false),
    Some("pref"),
  )
}

///|
test "admin: verify_admin_origin accepts same-origin or absent and rejects cross-origin" {
  assert_true(verify_admin_origin(None, "admin.example.com", "https"))
  assert_true(
    verify_admin_origin(
      Some("https://admin.example.com"),
      "admin.example.com",
      "https",
    ),
  )
  assert_true(
    verify_admin_origin(
      Some("http://admin.localhost:8787"),
      "admin.localhost:8787",
      "http",
    ),
  )
  assert_false(
    verify_admin_origin(Some("https://evil.com"), "admin.example.com", "https"),
  )
  assert_false(
    verify_admin_origin(
      Some("http://admin.example.com"),
      "admin.example.com",
      "https",
    ),
  )
  assert_false(verify_admin_origin(Some("null"), "admin.example.com", "https"))
  assert_false(
    verify_admin_origin(
      Some("http://localhost:8787"),
      "admin.localhost:8787",
      "http",
    ),
  )
}

///|
test "admin: embedded Rabbita UI assets are non-empty and well-formed" {
  assert_true(index_html.contains("<div id=\"app\">"))
  assert_true(index_html.contains("/app.js"))
  assert_true(index_html.contains("/styles.css"))
  assert_true(styles_css.length() > 1000)
  assert_true(app_js.length() > 10000)
}

///|
async test "admin api: full auth, CSRF/Origin, RBAC, keys, PAT test & revocation, settings, UI assets" {
  // 1. Start mock upstream GHCR token server for PAT connectivity test
  let mock_token_server = @http.Server(
    @socket.Addr::parse("127.0.0.1:0"),
    reuse_addr=true,
  )
  let mock_port = mock_token_server.local_addr().port
  let mock_origin = "http://127.0.0.1:" + mock_port.to_int().to_string()
  let overrides_json = "{\"ghcr.io\":{\"api\":\"" +
    mock_origin +
    "\",\"token\":\"" +
    mock_origin +
    "/token\"}}"
  let env : Map[String, String] = Map([
    ("REDOCKER_LISTEN", "127.0.0.1:0"),
    ("REDOCKER_DB", ":memory:"),
    ("REDOCKER_BASE_DOMAIN", "localhost"),
    (
      "REDOCKER_MASTER_KEY",
      "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    ),
    ("REDOCKER_TRUSTED_PROXIES", "127.0.0.1/32"),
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
  let fast_params = @argon2.Params::new(memory=64, passes=1, lanes=1)
  let admin_hash = hash_password("AdminPass123!", params=fast_params)
  let admin_user = db
    .bootstrap_admin_if_empty("admin", admin_hash)
    .unwrap()
    .unwrap()
  let state = AppState::new(config, crypto, db)
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"), reuse_addr=true)
  let port = server.local_addr().port
  let admin_host = "admin.localhost:" + port.to_int().to_string()
  let admin_origin = "http://" + admin_host
  @async.with_task_group(group => {
    group.spawn_bg(no_wait=true, allow_failure=true, async fn() {
      mock_token_server.run_forever(
        async fn(req, conn) {
          let auth = req.headers
            .get(@http.CaseInsensitiveString("Authorization"))
            .unwrap_or("")
          if auth == encode_basic_auth("good_gh", "ghp_good_pat_value") {
            send_bytes_response(
              conn,
              false,
              200,
              "application/json",
              b"{\"token\":\"mock_upstream_tok\",\"expires_in\":300}",
            )
          } else {
            send_bytes_response(
              conn,
              false,
              401,
              "application/json",
              b"{\"errors\":[{\"code\":\"UNAUTHORIZED\"}]}",
            )
          }
        },
        allow_failure=true,
      )
    })
    group.spawn_bg(no_wait=true, allow_failure=true, async fn() {
      server.run_forever(
        async fn(req, conn) { handle_request(state, req, conn) },
        allow_failure=true,
      )
    })
    @async.pause()

    // ---- 1. Static asset serving & security headers (no auth required) ----
    let (ui_res, ui_body) = raw_http_request(
      port,
      Get,
      "/",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(ui_res.code, 200)
    assert_eq(
      ui_res.headers.get(@http.CaseInsensitiveString("Content-Type")),
      Some("text/html; charset=utf-8"),
    )
    assert_eq(
      ui_res.headers.get(@http.CaseInsensitiveString("X-Content-Type-Options")),
      Some("nosniff"),
    )
    assert_eq(
      ui_res.headers.get(@http.CaseInsensitiveString("X-Frame-Options")),
      Some("DENY"),
    )
    assert_eq(
      ui_res.headers.get(@http.CaseInsensitiveString("Referrer-Policy")),
      Some("no-referrer"),
    )
    let csp = ui_res.headers
      .get(@http.CaseInsensitiveString("Content-Security-Policy"))
      .unwrap_or("")
    assert_true(csp.contains("script-src 'self'"))
    assert_true(csp.contains("style-src 'self'"))
    assert_true(@utf8.decode_lossy(ui_body[:]).contains("<div id=\"app\">"))

    // SPA fallback route serves HTML
    let (spa_res, _) = raw_http_request(
      port,
      Get,
      "/keys/overview",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(spa_res.code, 200)
    assert_eq(
      spa_res.headers.get(@http.CaseInsensitiveString("Content-Type")),
      Some("text/html; charset=utf-8"),
    )

    let (css_res, css_body) = raw_http_request(
      port,
      Get,
      "/styles.css",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(css_res.code, 200)
    assert_eq(
      css_res.headers.get(@http.CaseInsensitiveString("Content-Type")),
      Some("text/css; charset=utf-8"),
    )
    assert_true(css_body.length() > 1000)

    let (js_res, js_body) = raw_http_request(
      port,
      Get,
      "/app.js",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(js_res.code, 200)
    assert_eq(
      js_res.headers.get(@http.CaseInsensitiveString("Content-Type")),
      Some("application/javascript; charset=utf-8"),
    )
    assert_true(js_body.length() > 10000)

    // Unknown /api/* returns JSON 404 + Cache-Control: no-store
    let (nf_res, _) = raw_http_request(
      port,
      Get,
      "/api/does-not-exist",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(nf_res.code, 404)
    assert_eq(
      nf_res.headers.get(@http.CaseInsensitiveString("Cache-Control")),
      Some("no-store"),
    )

    // ---- 2. Auth, Cookie modes (HTTP vs HTTPS), CSRF & Origin checks ----
    let (me_unauth, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
    )
    assert_eq(me_unauth.code, 401)

    let (bad_login, _) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
      body=b"{\"username\":\"admin\",\"password\":\"wrong\"}",
    )
    assert_eq(bad_login.code, 401)

    let (login_res, login_body) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
      body=b"{\"username\":\"admin\",\"password\":\"AdminPass123!\"}",
    )
    assert_eq(login_res.code, 200)
    assert_eq(login_res.cookies.length(), 1)
    let c_http = login_res.cookies[0]
    assert_eq(c_http.name, "rdk_session")
    assert_eq(c_http.path, Some("/"))
    assert_true(c_http.http_only)
    assert_false(c_http.secure)
    assert_true(c_http.extensions.contains("SameSite=Strict"))
    let admin_cookie = extract_set_cookie_pair(login_res)
    let login_obj = parse_json_obj_exn(login_body)
    let admin_csrf = json_field_str(login_obj, "csrf_token")
    assert_true(admin_csrf.length() >= 32)
    assert_eq(json_field_str(login_obj, "base_domain"), "localhost")
    assert_eq(json_field_i64(json_field_obj(login_obj, "user"), "id"), admin_user.id)

    // HTTPS login via trusted proxy issues __Host-rdk_session; Secure
    let (https_login, _) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("X-Forwarded-Proto"), "https"),
      ]),
      body=b"{\"username\":\"admin\",\"password\":\"AdminPass123!\"}",
    )
    assert_eq(https_login.code, 200)
    assert_eq(https_login.cookies.length(), 1)
    let c_https = https_login.cookies[0]
    assert_eq(c_https.name, "__Host-rdk_session")
    assert_eq(c_https.path, Some("/"))
    assert_true(c_https.secure)
    assert_true(c_https.http_only)
    assert_true(c_https.extensions.contains("SameSite=Strict"))
    // Plain rdk_session cookie MUST be rejected when request is HTTPS!
    let (https_reject_plain, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("X-Forwarded-Proto"), "https"),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
    )
    assert_eq(https_reject_plain.code, 401)
    let https_cookie = extract_set_cookie_pair(https_login)
    let (https_accept_host, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("X-Forwarded-Proto"), "https"),
        (@http.CaseInsensitiveString("Cookie"), https_cookie),
      ]),
    )
    assert_eq(https_accept_host.code, 200)

    // Missing CSRF token -> 403
    let (no_csrf_res, _) = raw_http_request(
      port,
      Post,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\"}",
    )
    assert_eq(no_csrf_res.code, 403)

    // Cross-origin Origin header -> 403 even with valid CSRF!
    let (bad_origin_res, _) = raw_http_request(
      port,
      Post,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
        (@http.CaseInsensitiveString("Origin"), "https://evil.example"),
      ]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\"}",
    )
    assert_eq(bad_origin_res.code, 403)

    // ---- 3. Users CRUD, RBAC & default personal key provisioning ----
    let (create_alice, create_alice_body) = raw_http_request(
      port,
      Post,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
        (@http.CaseInsensitiveString("Origin"), admin_origin),
      ]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\",\"role\":\"user\"}",
    )
    assert_eq(create_alice.code, 201)
    let alice_id = json_field_i64(
      json_field_obj(parse_json_obj_exn(create_alice_body), "user"),
      "id",
    )
    assert_true(alice_id > 0L)

    // Duplicate username -> 409
    let (dup_alice, _) = raw_http_request(
      port,
      Post,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\"}",
    )
    assert_eq(dup_alice.code, 409)

    // Alice logs in
    let (alice_login, alice_login_body) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\"}",
    )
    assert_eq(alice_login.code, 200)
    let alice_cookie = extract_set_cookie_pair(alice_login)
    let alice_csrf = json_field_str(
      parse_json_obj_exn(alice_login_body),
      "csrf_token",
    )

    // Non-admin RBAC checks: /api/users & /api/settings -> 403
    let (alice_users, _) = raw_http_request(
      port,
      Get,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
      ]),
    )
    assert_eq(alice_users.code, 403)
    let (alice_settings, _) = raw_http_request(
      port,
      Get,
      "/api/settings",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
      ]),
    )
    assert_eq(alice_settings.code, 403)
    // Non-admin cannot create key for another user or set admin_quota_bytes or create share key
    let (alice_other_key, _) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=@utf8.encode(
        ("{\"kind\":\"personal\",\"name\":\"hijack\",\"user_id\":" +
        admin_user.id.to_string() +
        "}")[:],
      ),
    )
    assert_eq(alice_other_key.code, 403)
    let (alice_admin_q, _) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"kind\":\"personal\",\"name\":\"q\",\"admin_quota_bytes\":1000}",
    )
    assert_eq(alice_admin_q.code, 403)
    let (alice_share, _) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"kind\":\"share\",\"name\":\"s\",\"bound_upstream_cred_id\":1,\"share_registry\":\"ghcr.io\",\"share_repository\":\"a/b\"}",
    )
    assert_eq(alice_share.code, 403)

    // ---- 4. Keys CRUD (personal, mirror, passthrough, reserved slug rejection) ----
    let (bad_slug, _) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"kind\":\"mirror\",\"name\":\"bad\",\"subdomain_slug\":\"admin\"}",
    )
    assert_eq(bad_slug.code, 400)

    let (mk_personal, mk_personal_body) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"kind\":\"personal\",\"name\":\"alice-laptop\",\"quota_bytes\":1048576}",
    )
    assert_eq(mk_personal.code, 201)
    let mk_personal_obj = parse_json_obj_exn(mk_personal_body)
    let secret_once = json_field_str(mk_personal_obj, "login_secret")
    assert_true(secret_once.length() >= 32)
    assert_eq(json_field_str(mk_personal_obj, "secret"), secret_once)
    let personal_key_id = json_field_i64(
      json_field_obj(mk_personal_obj, "key"),
      "id",
    )

    // GET /api/keys MUST NOT leak login_secret
    let (list_keys, list_keys_body) = raw_http_request(
      port,
      Get,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
      ]),
    )
    assert_eq(list_keys.code, 200)
    assert_false(@utf8.decode_lossy(list_keys_body[:]).contains(secret_once))

    // ---- 5. Upstream PAT create, never-echo, connectivity test, share key & cascade revoke ----
    let (mk_cred, mk_cred_body) = raw_http_request(
      port,
      Post,
      "/api/upstream-creds",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"name\":\"Admin GHCR\",\"registry\":\"ghcr.io\",\"repo_prefix\":\"admin-org/private\",\"upstream_username\":\"good_gh\",\"password\":\"ghp_good_pat_value\"}",
    )
    assert_eq(mk_cred.code, 201)
    let mk_cred_text = @utf8.decode_lossy(mk_cred_body[:])
    assert_false(mk_cred_text.contains("ghp_good_pat_value"))
    let cred_id = json_field_i64(
      json_field_obj(parse_json_obj_exn(mk_cred_body), "cred"),
      "id",
    )
    assert_true(cred_id > 0L)

    // Test connectivity against mock GHCR token server -> ok: true, 200, no PAT/token leak!
    let (test_ok_res, test_ok_body) = raw_http_request(
      port,
      Post,
      "/api/upstream-creds/" + cred_id.to_string() + "/test",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{}",
    )
    assert_eq(test_ok_res.code, 200)
    let test_ok_text = @utf8.decode_lossy(test_ok_body[:])
    assert_false(test_ok_text.contains("ghp_good_pat_value"))
    assert_false(test_ok_text.contains("mock_upstream_tok"))
    let test_ok_obj = parse_json_obj_exn(test_ok_body)
    assert_eq(test_ok_obj.get("ok"), Some(Json::boolean(true)))
    assert_eq(json_field_i64(test_ok_obj, "status_code"), 200L)

    // Create a bad PAT and test connectivity -> ok: false, 401
    let (mk_bad_cred, mk_bad_cred_body) = raw_http_request(
      port,
      Post,
      "/api/upstream-creds",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"name\":\"Bad GHCR\",\"registry\":\"ghcr.io\",\"repo_prefix\":\"admin-org/private\",\"upstream_username\":\"bad_gh\",\"password\":\"ghp_bad_pat_value\"}",
    )
    assert_eq(mk_bad_cred.code, 201)
    let bad_cred_id = json_field_i64(
      json_field_obj(parse_json_obj_exn(mk_bad_cred_body), "cred"),
      "id",
    )
    let (test_bad_res, test_bad_body) = raw_http_request(
      port,
      Post,
      "/api/upstream-creds/" + bad_cred_id.to_string() + "/test",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{}",
    )
    assert_eq(test_bad_res.code, 200)
    let test_bad_obj = parse_json_obj_exn(test_bad_body)
    assert_eq(test_bad_obj.get("ok"), Some(Json::boolean(false)))
    assert_eq(json_field_i64(test_bad_obj, "status_code"), 401L)

    // Admin creates share key bound to cred_id, issues an active token, then revokes PAT!
    let (mk_share, mk_share_body) = raw_http_request(
      port,
      Post,
      "/api/keys",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=@utf8.encode(
        ("{\"kind\":\"share\",\"name\":\"s1\",\"bound_upstream_cred_id\":" +
        cred_id.to_string() +
        ",\"share_registry\":\"ghcr.io\",\"share_repository\":\"admin-org/private\"}")[:],
      ),
    )
    assert_eq(mk_share.code, 201)
    let share_key_id = json_field_i64(
      json_field_obj(parse_json_obj_exn(mk_share_body), "key"),
      "id",
    )
    let active_share_tok = state.token_store.issue({
      user_id: admin_user.id,
      key_id: share_key_id,
      key_version: 1,
      cred_id: Some(cred_id),
      cred_version: Some(1),
      grant_id: None,
      host_mode: @core.HostMode::Apex,
      registry: "ghcr.io",
      allowed_repos: ["admin-org/private"],
      is_login_ping: false,
      upstream_bearer: Some("mock_upstream_tok"),
      expires_at: now_sec() + 300L,
      created_at: now_sec(),
    })
    assert_true(
      state.token_store.validate(db, active_share_tok) is TokenValidation::Valid(_),
    )
    // Revoke PAT via DELETE /api/upstream-creds/:id -> dependent share key & token die immediately!
    let (del_cred, _) = raw_http_request(
      port,
      Delete,
      "/api/upstream-creds/" + cred_id.to_string(),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
    )
    assert_eq(del_cred.code, 200)
    assert_false(
      state.token_store.validate(db, active_share_tok) is TokenValidation::Valid(_),
    )
    let share_row_after = db.get_access_key_by_id(share_key_id).unwrap().unwrap()
    assert_false(share_row_after.enabled)
    assert_true(share_row_after.revoked_at is Some(_))

    // ---- 6. Settings GET / PUT live reload + validation ----
    let (put_bad_settings, _) = raw_http_request(
      port,
      Put,
      "/api/settings",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"extra_registries\":[\"127.0.0.1:8080\"]}",
    )
    assert_eq(put_bad_settings.code, 400)

    let (put_settings, _) = raw_http_request(
      port,
      Put,
      "/api/settings",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"extra_registries\":[\"registry.example.org\",\"mirror.corp.io\"]}",
    )
    assert_eq(put_settings.code, 200)
    assert_eq(state.extra_registries, ["registry.example.org", "mirror.corp.io"])
    assert_true(state.resolve_registry_spec("registry.example.org") is Some(_))

    let (get_settings, get_settings_body) = raw_http_request(
      port,
      Get,
      "/api/settings",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
    )
    assert_eq(get_settings.code, 200)
    assert_true(
      @utf8.decode_lossy(get_settings_body[:]).contains("registry.example.org"),
    )

    // ---- 7. Overview stats & events ----
    let (ov_res, ov_body) = raw_http_request(
      port,
      Get,
      "/api/stats/overview",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
    )
    assert_eq(ov_res.code, 200)
    let ov_obj = parse_json_obj_exn(ov_body)
    assert_true(ov_obj.contains("today_bytes"))
    assert_true(ov_obj.contains("month_bytes"))
    assert_true(ov_obj.contains("total_bytes"))
    assert_true(ov_obj.contains("users"))

    let (ev_res, ev_body) = raw_http_request(
      port,
      Get,
      "/api/events?limit=10",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
    )
    assert_eq(ev_res.code, 200)
    assert_true(parse_json_obj_exn(ev_body).contains("events"))

    // ---- 8. Password change keeps current session, revokes other sessions ----
    let (alice_login2, _) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
      body=b"{\"username\":\"alice\",\"password\":\"AlicePass123!\"}",
    )
    assert_eq(alice_login2.code, 200)
    let alice_cookie2 = extract_set_cookie_pair(alice_login2)

    // Wrong current password -> 400 (NOT 401!)
    let (pw_wrong, _) = raw_http_request(
      port,
      Post,
      "/api/me/password",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"current_password\":\"nope\",\"new_password\":\"AliceNewPass99!\"}",
    )
    assert_eq(pw_wrong.code, 400)

    let (pw_ok, _) = raw_http_request(
      port,
      Post,
      "/api/me/password",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
      body=b"{\"current_password\":\"AlicePass123!\",\"new_password\":\"AliceNewPass99!\"}",
    )
    assert_eq(pw_ok.code, 200)
    // Current session stays valid
    let (alice_me_still_ok, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
      ]),
    )
    assert_eq(alice_me_still_ok.code, 200)
    // Other session was revoked!
    let (alice_me2_revoked, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie2),
      ]),
    )
    assert_eq(alice_me2_revoked.code, 401)

    // ---- 9. PATCH user (disable invalidates session + rdk2 token) & DELETE key & DELETE user & logout ----
    let (create_bob, create_bob_body) = raw_http_request(
      port,
      Post,
      "/api/users",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"username\":\"bob\",\"password\":\"BobPass123!\",\"monthly_quota_bytes\":10485760}",
    )
    assert_eq(create_bob.code, 201)
    let bob_id = json_field_i64(
      json_field_obj(parse_json_obj_exn(create_bob_body), "user"),
      "id",
    )
    let (bob_login, _) = raw_http_request(
      port,
      Post,
      "/api/login",
      headers=Map([(@http.CaseInsensitiveString("Host"), admin_host)]),
      body=b"{\"username\":\"bob\",\"password\":\"BobPass123!\"}",
    )
    assert_eq(bob_login.code, 200)
    let bob_cookie = extract_set_cookie_pair(bob_login)
    let bob_default_key = db.get_access_key_by_login_username("bob").unwrap().unwrap()
    let bob_tok = state.token_store.issue({
      user_id: bob_id,
      key_id: bob_default_key.id,
      key_version: bob_default_key.version,
      cred_id: None,
      cred_version: None,
      grant_id: None,
      host_mode: @core.HostMode::Apex,
      registry: "docker.io",
      allowed_repos: ["library/nginx"],
      is_login_ping: false,
      upstream_bearer: None,
      expires_at: now_sec() + 300L,
      created_at: now_sec(),
    })
    assert_true(
      state.token_store.validate(db, bob_tok) is TokenValidation::Valid(_),
    )
    let (disable_bob, _) = raw_http_request(
      port,
      Patch,
      "/api/users/" + bob_id.to_string(),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{\"enabled\":false,\"monthly_quota_bytes\":null}",
    )
    assert_eq(disable_bob.code, 200)
    let (bob_me_after, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), bob_cookie),
      ]),
    )
    assert_eq(bob_me_after.code, 401)
    assert_false(
      state.token_store.validate(db, bob_tok) is TokenValidation::Valid(_),
    )

    let (del_key, _) = raw_http_request(
      port,
      Delete,
      "/api/keys/" + personal_key_id.to_string(),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), alice_csrf),
      ]),
    )
    assert_eq(del_key.code, 200)

    let (del_alice, _) = raw_http_request(
      port,
      Delete,
      "/api/users/" + alice_id.to_string(),
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
    )
    assert_eq(del_alice.code, 200)
    let (alice_after_del, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), alice_cookie),
      ]),
    )
    assert_eq(alice_after_del.code, 401)

    let (logout_res, _) = raw_http_request(
      port,
      Post,
      "/api/logout",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
        (@http.CaseInsensitiveString("X-CSRF-Token"), admin_csrf),
      ]),
      body=b"{}",
    )
    assert_eq(logout_res.code, 200)
    let (admin_after_logout, _) = raw_http_request(
      port,
      Get,
      "/api/me",
      headers=Map([
        (@http.CaseInsensitiveString("Host"), admin_host),
        (@http.CaseInsensitiveString("Cookie"), admin_cookie),
      ]),
    )
    assert_eq(admin_after_logout.code, 401)

    // ---- 10. Per-IP login rate limit returns 429 ----
    let mut saw_429 = false
    for _ in 0..<35 {
      let (rl_res, _) = raw_http_request(
        port,
        Post,
        "/api/login",
        headers=Map([
          (@http.CaseInsensitiveString("Host"), admin_host),
          (@http.CaseInsensitiveString("X-Forwarded-For"), "203.0.113.55"),
        ]),
        body=b"{\"username\":\"nobody\",\"password\":\"badpass\"}",
      )
      if rl_res.code == 429 {
        saw_429 = true
        break
      }
    }
    assert_true(saw_429)
  })
}
