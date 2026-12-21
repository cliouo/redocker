///|
/// Unit tests for byte/quota formatting, command snippet generators, JSON
/// decoding/encoding, CSRF rules, and Rabbita TEA update state transitions.

///|
fn dummy_emit() -> @cmd.Emit[Msg] {
  @cmd.Emit(_ => @cmd.none)
}

///|
fn sample_user(role : String, id : Int64) -> UserInfo {
  {
    id,
    username: if role == "admin" { "admin" } else { "alice" },
    role,
    enabled: true,
    monthly_quota_bytes: Some(21474836480L),
    total_quota_bytes: None,
  }
}

///|
fn sample_key(
  id~ : Int64 = 10L,
  kind~ : String = "personal",
  name~ : String = "Laptop Key",
  login_username~ : String = "rk_alice_01",
  subdomain_slug~ : String = "",
  share_registry~ : String = "",
  share_repository~ : String = "",
  enabled~ : Bool = true,
) -> AccessKey {
  {
    id,
    user_id: 2L,
    username: "alice",
    issued_by_username: "admin",
    kind,
    name,
    login_username,
    subdomain_slug,
    bound_upstream_cred_id: None,
    share_registry,
    share_repository,
    admin_quota_bytes: Some(21474836480L),
    user_quota_bytes: Some(5368709120L),
    used_bytes: 1073741824L,
    reserved_bytes: 0L,
    expires_at: "2026-12-25T12:00:00Z",
    enabled,
    last_used_at: "",
    created_at: "2026-12-18T12:00:00Z",
  }
}

///|
test "format_bytes formats B, KiB, MiB, GiB, TiB cleanly" {
  @test.assert_eq(format_bytes(-10L), "0 B")
  @test.assert_eq(format_bytes(0L), "0 B")
  @test.assert_eq(format_bytes(512L), "512 B")
  @test.assert_eq(format_bytes(1024L), "1.00 KiB")
  @test.assert_eq(format_bytes(1536L), "1.50 KiB")
  @test.assert_eq(format_bytes(10485760L), "10.00 MiB")
  @test.assert_eq(format_bytes(5368709120L), "5.00 GiB")
  @test.assert_eq(format_bytes(2684354560L), "2.50 GiB")
  @test.assert_eq(format_bytes(1374389534720L), "1.25 TiB")
}

///|
test "quota helpers parse GiB, compute effective quota, percent, and severity" {
  @test.assert_eq(parse_gib_to_bytes(""), Ok(None))
  @test.assert_eq(parse_gib_to_bytes("5"), Ok(Some(5368709120L)))
  @test.assert_eq(parse_gib_to_bytes("2.5"), Ok(Some(2684354560L)))
  @test.assert_eq(parse_gib_to_bytes("0") is Err(_), true)
  @test.assert_eq(parse_gib_to_bytes("-3") is Err(_), true)
  @test.assert_eq(parse_gib_to_bytes("abc") is Err(_), true)

  @test.assert_eq(bytes_to_gib_input(None), "")
  @test.assert_eq(bytes_to_gib_input(Some(5368709120L)), "5")
  @test.assert_eq(bytes_to_gib_input(Some(2684354560L)), "2.50")

  let k = sample_key()
  @test.assert_eq(effective_key_quota(k), Some(5368709120L))
  @test.assert_eq(quota_percent(1073741824L, Some(5368709120L)), 20)
  @test.assert_eq(quota_percent(6000000000L, Some(5368709120L)), 100)
  @test.assert_eq(quota_percent(100L, None), 0)
  @test.assert_eq(quota_level_class(100L, None), "meter-unlimited")
  @test.assert_eq(quota_level_class(50L, Some(100L)), "meter-ok")
  @test.assert_eq(quota_level_class(85L, Some(100L)), "meter-warn")
  @test.assert_eq(quota_level_class(98L, Some(100L)), "meter-danger")
}

///|
test "duration, timestamp, preset, and slug helpers" {
  @test.assert_eq(format_duration_ms(45L), "45 ms")
  @test.assert_eq(format_duration_ms(1250L), "1.25 s")
  @test.assert_eq(format_duration_ms(125000L), "2m 5s")
  @test.assert_eq(format_timestamp_short(""), "-")
  @test.assert_eq(
    format_timestamp_short("2026-12-18T12:34:56.789Z"),
    "2026-12-18 12:34:56",
  )

  @test.assert_eq(preset_ttl_seconds(OneHour), Some(3600L))
  @test.assert_eq(preset_ttl_seconds(OneDay), Some(86400L))
  @test.assert_eq(preset_ttl_seconds(SevenDays), Some(604800L))
  @test.assert_eq(preset_ttl_seconds(Forever), None)

  @test.assert_eq(preset_quota_bytes(FiveGiB, ""), Ok(Some(5368709120L)))
  @test.assert_eq(preset_quota_bytes(TwentyGiB, ""), Ok(Some(21474836480L)))
  @test.assert_eq(preset_quota_bytes(Unlimited, ""), Ok(None))
  @test.assert_eq(preset_quota_bytes(Custom, "10"), Ok(Some(10737418240L)))

  @test.assert_eq(is_valid_slug_input("dev01"), true)
  @test.assert_eq(is_valid_slug_input("team-ci-2"), true)
  @test.assert_eq(is_valid_slug_input("a"), false)
  @test.assert_eq(is_valid_slug_input("-bad"), false)
  @test.assert_eq(is_valid_slug_input("bad-"), false)
  @test.assert_eq(is_valid_slug_input("BadUpper"), false)
}

///|
test "command snippet generators cover personal, share, mirror, and passthrough" {
  let domain = "mirror.example.com"

  // personal
  let k_personal = sample_key(
    kind="personal",
    login_username="rk_alice_01",
  )
  let cmds_p = build_key_commands(k_personal, domain, Some("sec_12345"))
  @test.assert_eq(cmds_p.length(), 2)
  @test.assert_eq(
    cmds_p[0].code,
    "docker login mirror.example.com -u rk_alice_01 -p sec_12345",
  )
  @test.assert_eq(
    cmds_p[1].code.contains("docker pull mirror.example.com/ghcr.io/"),
    true,
  )

  // share
  let k_share = sample_key(
    kind="share",
    login_username="rk_share_99",
    share_registry="ghcr.io",
    share_repository="my-org/private-app",
  )
  let cmds_s = build_key_commands(k_share, domain, Some("sec_share_xyz"))
  @test.assert_eq(cmds_s.length(), 2)
  @test.assert_eq(
    cmds_s[0].code,
    "docker login mirror.example.com -u rk_share_99 -p sec_share_xyz",
  )
  @test.assert_eq(
    cmds_s[1].code,
    "docker pull mirror.example.com/ghcr.io/my-org/private-app:latest",
  )

  // mirror
  let k_mirror = sample_key(kind="mirror", subdomain_slug="office")
  let cmds_m = build_key_commands(k_mirror, domain, None)
  @test.assert_eq(cmds_m.length(), 2)
  @test.assert_eq(
    cmds_m[0].code,
    "{\n  \"registry-mirrors\": [\"https://office.mirror.example.com\"]\n}",
  )

  // passthrough
  let k_pass = sample_key(kind="passthrough", subdomain_slug="team1")
  let cmds_pt = build_key_commands(k_pass, domain, None)
  @test.assert_eq(cmds_pt.length(), 2)
  @test.assert_eq(
    cmds_pt[0].code,
    "docker login ghcr-team1.mirror.example.com -u <github_user> --password-stdin",
  )
  @test.assert_eq(
    cmds_pt[1].code,
    "docker pull ghcr-team1.mirror.example.com/owner/repo:tag",
  )
}

///|
test "JSON decoders handle 64-bit byte counts as both strings and numbers" {
  let auth_json =
    #|{
    #|  "user": {
    #|    "id": "1",
    #|    "username": "admin",
    #|    "role": "admin",
    #|    "enabled": true,
    #|    "monthly_quota_bytes": "53687091200",
    #|    "total_quota_bytes": 107374182400
    #|  },
    #|  "csrf_token": "csrf_abc123",
    #|  "base_domain": "mirror.example.com"
    #|}
  match decode_auth_session(auth_json) {
    Ok(sess) => {
      @test.assert_eq(sess.user.id, 1L)
      @test.assert_eq(sess.user.username, "admin")
      @test.assert_eq(sess.user.is_admin(), true)
      @test.assert_eq(sess.user.monthly_quota_bytes, Some(53687091200L))
      @test.assert_eq(sess.user.total_quota_bytes, Some(107374182400L))
      @test.assert_eq(sess.csrf_token, "csrf_abc123")
      @test.assert_eq(sess.base_domain, "mirror.example.com")
    }
    Err(e) => fail("unexpected decode error: \{e}")
  }

  let overview_json =
    #|{
    #|  "today_bytes": "9007199254740993",
    #|  "month_bytes": 21474836480,
    #|  "total_bytes": "1099511627776",
    #|  "users": [
    #|    {
    #|      "user_id": 2,
    #|      "username": "alice",
    #|      "role": "user",
    #|      "enabled": 1,
    #|      "month_used_bytes": "1073741824",
    #|      "total_used_bytes": 2147483648,
    #|      "monthly_quota_bytes": "5368709120",
    #|      "total_quota_bytes": null
    #|    }
    #|  ]
    #|}
  match decode_overview_stats(overview_json) {
    Ok(stats) => {
      @test.assert_eq(stats.today_bytes, 9007199254740993L)
      @test.assert_eq(stats.month_bytes, 21474836480L)
      @test.assert_eq(stats.total_bytes, 1099511627776L)
      @test.assert_eq(stats.users.length(), 1)
      @test.assert_eq(stats.users[0].enabled, true)
      @test.assert_eq(stats.users[0].month_used_bytes, 1073741824L)
      @test.assert_eq(stats.users[0].monthly_quota_bytes, Some(5368709120L))
      @test.assert_eq(stats.users[0].total_quota_bytes, None)
    }
    Err(e) => fail("unexpected overview decode error: \{e}")
  }

  let events_json =
    #|{
    #|  "events": [
    #|    {
    #|      "id": "42",
    #|      "request_id": "req-1",
    #|      "username": "alice",
    #|      "key_name": "ci",
    #|      "registry": "ghcr.io",
    #|      "repo": "org/app",
    #|      "kind": "share",
    #|      "bytes": "1048576",
    #|      "status_code": 200,
    #|      "outcome": "ok",
    #|      "duration_ms": "320",
    #|      "client_ip": "10.0.0.5",
    #|      "created_at": "2026-12-18T11:00:00Z"
    #|    }
    #|  ]
    #|}
  match decode_pull_events(events_json) {
    Ok(evts) => {
      @test.assert_eq(evts.length(), 1)
      @test.assert_eq(evts[0].id, 42L)
      @test.assert_eq(evts[0].bytes, 1048576L)
      @test.assert_eq(evts[0].outcome, "ok")
    }
    Err(e) => fail("unexpected events decode error: \{e}")
  }

  let create_key_json =
    #|{
    #|  "key": {
    #|    "id": "77",
    #|    "user_id": "2",
    #|    "username": "alice",
    #|    "issued_by_username": "admin",
    #|    "kind": "share",
    #|    "name": "share:org/app",
    #|    "login_username": "rk_share_77",
    #|    "subdomain_slug": "",
    #|    "bound_upstream_cred_id": "5",
    #|    "share_registry": "ghcr.io",
    #|    "share_repository": "org/app",
    #|    "admin_quota_bytes": "5368709120",
    #|    "user_quota_bytes": null,
    #|    "used_bytes": "0",
    #|    "reserved_bytes": "0",
    #|    "expires_at": "2026-12-25T00:00:00Z",
    #|    "enabled": true,
    #|    "last_used_at": null,
    #|    "created_at": "2026-12-18T00:00:00Z"
    #|  },
    #|  "login_secret": "rd_sec_onetime"
    #|}
  match decode_create_key_result(create_key_json) {
    Ok(res) => {
      @test.assert_eq(res.key.id, 77L)
      @test.assert_eq(res.key.bound_upstream_cred_id, Some(5L))
      @test.assert_eq(res.login_secret, Some("rd_sec_onetime"))
    }
    Err(e) => fail("unexpected create_key decode error: \{e}")
  }

  let test_cred_json =
    #|{ "ok": false, "status_code": 401, "message": "bad credentials" }
  match decode_test_cred_result(test_cred_json) {
    Ok(r) => {
      @test.assert_eq(r.ok, false)
      @test.assert_eq(r.status_code, 401)
      @test.assert_eq(r.message, "bad credentials")
    }
    Err(e) => fail("unexpected test_cred decode error: \{e}")
  }

  // Settings with array vs CSV string
  let settings_arr =
    #|{ "base_domain": "mirror.example.com", "extra_registries": ["nvcr.io", "mcr.microsoft.com"], "docker_hub_fallback_configured": true }
  match decode_settings(settings_arr) {
    Ok(s) => {
      @test.assert_eq(s.extra_registries, ["nvcr.io", "mcr.microsoft.com"])
      @test.assert_eq(s.extra_registries_as_string, false)
      @test.assert_eq(s.docker_hub_fallback_configured, true)
    }
    Err(e) => fail("unexpected settings decode error: \{e}")
  }
  let settings_str =
    #|{ "base_domain": "mirror.example.com", "extra_registries": "nvcr.io, mcr.microsoft.com", "docker_hub_fallback_configured": false }
  match decode_settings(settings_str) {
    Ok(s) => {
      @test.assert_eq(s.extra_registries, ["nvcr.io", "mcr.microsoft.com"])
      @test.assert_eq(s.extra_registries_as_string, true)
      @test.assert_eq(s.docker_hub_fallback_configured, false)
    }
    Err(e) => fail("unexpected settings string decode error: \{e}")
  }
}

///|
test "CSRF policy and fetch response interpretation" {
  @test.assert_eq(should_attach_csrf("GET", "/api/me"), false)
  @test.assert_eq(should_attach_csrf("POST", "/api/login"), false)
  @test.assert_eq(should_attach_csrf("POST", "/api/logout"), true)
  @test.assert_eq(should_attach_csrf("POST", "/api/keys"), true)
  @test.assert_eq(should_attach_csrf("PATCH", "/api/keys/1"), true)
  @test.assert_eq(should_attach_csrf("PUT", "/api/settings"), true)
  @test.assert_eq(should_attach_csrf("DELETE", "/api/users/2"), true)

  let env_401 = parse_fetch_envelope(
    "{\"ok\":false,\"status\":401,\"body\":\"{\\\"error\\\":\\\"session expired\\\"}\",\"network_error\":\"\"}",
  )
  @test.assert_eq(
    interpret_raw_response(env_401, decode_ok_flag),
    ApiUnauthorized("session expired"),
  )

  let env_net = parse_fetch_envelope(
    "{\"ok\":false,\"status\":0,\"body\":\"\",\"network_error\":\"Failed to fetch\"}",
  )
  @test.assert_eq(
    interpret_raw_response(env_net, decode_ok_flag),
    ApiErr(0, "网络请求失败: Failed to fetch"),
  )
}

///|
test "TEA update transitions cover auth boot, admin guard, key creation modal, and cred testing" {
  let emit = dummy_emit()
  let m0 = initial_model()

  // 1. Boot 401 -> LoggedOut
  let (m1, _) = update(m0, BootMeLoaded(ApiUnauthorized("not logged in")), emit)
  @test.assert_eq(m1.auth_state, LoggedOut)
  @test.assert_eq(m1.session, None)

  // 2. Empty login validation
  let (m2, _) = update(m1, SubmitLogin, emit)
  @test.assert_eq(m2.login_error, "请输入用户名")

  // 3. Regular user login succeeds and cannot open TabAdmin
  let user_sess : AuthSession = {
    user: sample_user("user", 2L),
    csrf_token: "tok_user",
    base_domain: "mirror.example.com",
  }
  let (m3, _) = update(
    { ..m1, login_username: "alice", login_password: "secret" },
    LoginDone(ApiOk(user_sess)),
    emit,
  )
  @test.assert_eq(m3.auth_state, Authenticated)
  @test.assert_eq(m3.login_password, "")
  let (m4, _) = update(m3, SelectTab(TabAdmin), emit)
  @test.assert_eq(m4.active_tab, TabDashboard)

  // 4. Admin login can switch to TabAdmin
  let admin_sess : AuthSession = {
    user: sample_user("admin", 1L),
    csrf_token: "tok_admin",
    base_domain: "mirror.example.com",
  }
  let (ma, _) = update(m0, BootMeLoaded(ApiOk(admin_sess)), emit)
  @test.assert_eq(ma.auth_state, Authenticated)
  let (ma2, _) = update(ma, SelectTab(TabAdmin), emit)
  @test.assert_eq(ma2.active_tab, TabAdmin)

  // 5. Key creation reveals one-time secret modal, and closing wipes secret
  let created_key = sample_key(id=88L, kind="personal", name="Temp CI")
  let (mk1, _) = update(
    ma2,
    KeyCreated(
      ApiOk({ key: created_key, login_secret: Some("one_time_secret_val") }),
    ),
    emit,
  )
  @test.assert_eq(mk1.keys.length(), 1)
  @test.assert_eq(mk1.keys[0].id, 88L)
  @test.assert_eq(
    mk1.secret_modal,
    Some({
      key: created_key,
      login_secret: Some("one_time_secret_val"),
      is_fresh_create: true,
    }),
  )
  let (mk2, _) = update(mk1, CloseSecretModal(""), emit)
  @test.assert_eq(mk2.secret_modal, None)

  // 6. Toggle patch updates key in list, delete removes key
  let disabled_key = { ..created_key, enabled: false }
  let (mk3, _) = update(mk2, KeyPatched(ApiOk(disabled_key)), emit)
  @test.assert_eq(mk3.keys[0].enabled, false)
  let (mk4, _) = update(mk3, KeyDeleted(88L, ApiOk(true)), emit)
  @test.assert_eq(mk4.keys.length(), 0)

  // 7. Cred connectivity test result recorded
  let (mc1, _) = update(
    mk4,
    CredTested(
      5L,
      ApiOk({ ok: true, status_code: 200, message: "GHCR token valid" }),
    ),
    emit,
  )
  @test.assert_eq(
    mc1.cred_test_results.get(5L),
    Some({ ok: true, status_code: 200, message: "GHCR token valid" }),
  )

  // 8. Share wizard rejects repository without slash
  let (ms1, _) = update(
    {
      ..mc1,
      share_form: {
        ..mc1.share_form,
        cred_id_str: "5",
        recipient_user_id_str: "2",
        share_repository: "invalidrepo",
      },
    },
    SubmitShareWizard,
    emit,
  )
  @test.assert_eq(ms1.share_form.error.contains("gameomen/*"), true)

  // 8b. Member grant form rejects bare "*" and accepts "gameomen/*"
  let (mg_bad, _) = update(
    {
      ..mc1,
      grant_form: {
        ..mc1.grant_form,
        cred_id_str: "5",
        grantee_user_id_str: "2",
        repo_scope: "*",
      },
    },
    SubmitCreateGrant,
    emit,
  )
  @test.assert_eq(mg_bad.grant_form.error.contains("禁止单独填 *"), true)
  let (mg_ok, _) = update(
    {
      ..mc1,
      grant_form: {
        ..mc1.grant_form,
        cred_id_str: "5",
        grantee_user_id_str: "2",
        repo_scope: "gameomen/*",
      },
    },
    SubmitCreateGrant,
    emit,
  )
  @test.assert_eq(mg_ok.grant_form.submitting, true)
  @test.assert_eq(mg_ok.grant_form.error, "")

  // 9. Password mismatch validation
  let (mp1, _) = update(
    {
      ..mc1,
      password_form: {
        ..mc1.password_form,
        current_password: "oldpassword",
        new_password: "newpassword1",
        confirm_password: "newpassword2",
      },
    },
    SubmitChangePassword,
    emit,
  )
  @test.assert_eq(mp1.password_form.error, "两次输入的新密码不一致")

  // 10. 401 during authenticated request drops cleanly back to LoggedOut
  let (m_exp, _) = update(mc1, KeysLoaded(ApiUnauthorized("expired")), emit)
  @test.assert_eq(m_exp.auth_state, LoggedOut)
  @test.assert_eq(m_exp.session, None)

  // 11. ShareKeyCreated opens one-time secret modal and resets repo input
  let share_key = sample_key(
    id=99L,
    kind="share",
    name="share:my-org/app",
    login_username="rk_share_99",
    share_registry="ghcr.io",
    share_repository="my-org/app",
  )
  let (m_shared, _) = update(
    {
      ..ma2,
      share_form: { ..ma2.share_form, share_repository: "my-org/app" },
    },
    ShareKeyCreated(
      ApiOk({ key: share_key, login_secret: Some("share_secret_once") }),
    ),
    emit,
  )
  @test.assert_eq(m_shared.share_form.share_repository, "")
  @test.assert_eq(
    m_shared.secret_modal,
    Some({
      key: share_key,
      login_secret: Some("share_secret_once"),
      is_fresh_create: true,
    }),
  )

  // 12. LogoutDone wipes session and returns to LoggedOut
  let (m_out, _) = update(m_shared, LogoutDone(ApiOk(true)), emit)
  @test.assert_eq(m_out.auth_state, LoggedOut)
  @test.assert_eq(m_out.session, None)
}

///|
test "request payload encoders and extra_registries normalization" {
  @test.assert_eq(
    parse_extra_registries_input("NVCR.IO, mcr.microsoft.com\n nvcr.io \n"),
    ["nvcr.io", "mcr.microsoft.com"],
  )
  @test.assert_eq(
    encode_put_settings_payload(["nvcr.io", "mcr.microsoft.com"], as_string=false),
    "{\"extra_registries\":[\"nvcr.io\",\"mcr.microsoft.com\"]}",
  )
  @test.assert_eq(
    encode_put_settings_payload(["nvcr.io", "mcr.microsoft.com"], as_string=true),
    "{\"extra_registries\":\"nvcr.io,mcr.microsoft.com\"}",
  )
  @test.assert_eq(
    encode_patch_key_quota_payload(true, None),
    "{\"admin_quota_bytes\":null}",
  )
  @test.assert_eq(
    encode_patch_key_quota_payload(false, Some(5368709120L)),
    "{\"user_quota_bytes\":5368709120}",
  )
  let share_payload = encode_create_key_payload(
    kind="share",
    name="share:org/app",
    user_id=Some(2L),
    expires_in_seconds=Some(604800L),
    quota_bytes=Some(5368709120L),
    bound_upstream_cred_id=Some(21L),
    share_registry=Some("ghcr.io"),
    share_repository=Some("org/app"),
  )
  match parse_json_preserve(share_payload) {
    Ok(Object(m)) => {
      @test.assert_eq(obj_str(m, "kind"), "share")
      @test.assert_eq(obj_i64(m, "user_id"), 2L)
      @test.assert_eq(obj_i64(m, "bound_upstream_cred_id"), 21L)
      @test.assert_eq(obj_str(m, "share_registry"), "ghcr.io")
      @test.assert_eq(obj_str(m, "share_repository"), "org/app")
      @test.assert_eq(obj_i64(m, "expires_in_seconds"), 604800L)
      @test.assert_eq(obj_i64(m, "quota_bytes"), 5368709120L)
    }
    _ => fail("expected valid JSON object for share payload")
  }
}

///|
test "admin_shareable_creds prefers admin-owned creds when present" {
  let admin_sess : AuthSession = {
    user: sample_user("admin", 1L),
    csrf_token: "tok",
    base_domain: "mirror.example.com",
  }
  let c1 : UpstreamCred = {
    id: 1L,
    user_id: 1L,
    username: "admin",
    name: "Admin PAT",
    registry: "ghcr.io",
    repo_prefix: "",
    upstream_username: "admin-gh",
    version: 1,
    created_at: "",
    updated_at: "",
  }
  let c2 : UpstreamCred = {
    id: 2L,
    user_id: 2L,
    username: "alice",
    name: "Alice PAT",
    registry: "ghcr.io",
    repo_prefix: "",
    upstream_username: "alice-gh",
    version: 1,
    created_at: "",
    updated_at: "",
  }
  let m = { ..initial_model(), session: Some(admin_sess), creds: [c2, c1] }
  let shareable = admin_shareable_creds(m)
  @test.assert_eq(shareable.length(), 1)
  @test.assert_eq(shareable[0].id, 1L)
}
