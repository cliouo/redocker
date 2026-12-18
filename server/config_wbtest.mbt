///|
let valid_hex_key : String = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

///|
test "config: rejects missing or invalid REDOCKER_MASTER_KEY and REDOCKER_BASE_DOMAIN" {
  // Missing base domain
  let r1 = Config::from_env_map(Map([("REDOCKER_MASTER_KEY", valid_hex_key)]))
  assert_true(r1 is Err(_))
  // Missing master key
  let r2 = Config::from_env_map(Map([("REDOCKER_BASE_DOMAIN", "example.com")]))
  assert_true(r2 is Err(_))
  // Short master key
  let r3 = Config::from_env_map(
    Map([("REDOCKER_BASE_DOMAIN", "example.com"), ("REDOCKER_MASTER_KEY", "abcd")]),
  )
  assert_true(r3 is Err(_))
  // Non-hex master key (64 chars)
  let bad_hex = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
  let r4 = Config::from_env_map(
    Map([("REDOCKER_BASE_DOMAIN", "example.com"), ("REDOCKER_MASTER_KEY", bad_hex)]),
  )
  assert_true(r4 is Err(_))
}

///|
test "config: parses full configuration, CIDRs, overrides, and fallback rules" {
  let env : Map[String, String] = Map([
    ("REDOCKER_LISTEN", "127.0.0.1:9999"),
    ("REDOCKER_DB", ":memory:"),
    ("REDOCKER_BASE_DOMAIN", "DOCKER.MIRROR.EXAMPLE.COM:8787"),
    ("REDOCKER_MASTER_KEY", valid_hex_key),
    ("REDOCKER_SQLITE_SYNC", "full"),
    ("REDOCKER_TRUSTED_PROXIES", "172.30.0.0/24, 127.0.0.1, ::1"),
    ("REDOCKER_EXTRA_REGISTRIES", "registry.example.org,ghcr.io"),
    ("DOCKER_HUB_FALLBACK_USER", "onlyuser"),
    ("DOCKER_HUB_FALLBACK_PAT", ""),
    (
      "REDOCKER_UPSTREAM_OVERRIDES",
      "{\"docker.io\":{\"api\":\"http://127.0.0.1:18080/\",\"token\":\"http://127.0.0.1:18081/token\"},\"ghcr.io\":{\"api\":\"http://127.0.0.1:18082\",\"token\":\"http://127.0.0.1:18082/token\"}}",
    ),
    ("REDOCKER_ALLOW_PRIVATE_UPSTREAM", "1"),
  ])
  let cfg = match Config::from_env_map(env) {
    Ok(c) => c
    Err(e) => fail("unexpected config error: " + e)
  }
  assert_eq(cfg.base_domain, "docker.mirror.example.com")
  assert_eq(cfg.db_path, ":memory:")
  assert_eq(cfg.sqlite_sync, SqliteSyncMode::Full)
  assert_true(cfg.allow_private_upstream)
  // Fallback stays OFF when only one of user/pat is set
  assert_eq(cfg.dockerhub_fallback, None)
  // Trusted proxy matching (IPv4, CIDR, IPv6, IPv4-mapped IPv6)
  assert_true(cfg.is_trusted_proxy(@socket.IpAddr::parse("172.30.0.42")))
  assert_false(cfg.is_trusted_proxy(@socket.IpAddr::parse("172.30.1.1")))
  assert_true(cfg.is_trusted_proxy(@socket.IpAddr::parse("127.0.0.1")))
  assert_true(cfg.is_trusted_proxy(@socket.IpAddr::parse("::1")))
  assert_true(cfg.is_trusted_proxy(@socket.IpAddr::parse("::ffff:172.30.0.5")))
  // Upstream overrides apply cleanly and strip trailing slash
  let hub = cfg.resolve_registry_spec("docker.io").unwrap()
  assert_eq(hub.api_base, "http://127.0.0.1:18080")
  assert_eq(hub.token_url, "http://127.0.0.1:18081/token")
  assert_eq(hub.service_name, "registry.docker.io")
  let ghcr = cfg.resolve_registry_spec("ghcr.io").unwrap()
  assert_eq(ghcr.api_base, "http://127.0.0.1:18082")
  assert_eq(ghcr.token_url, "http://127.0.0.1:18082/token")
  // Extra registry resolves
  let extra = cfg.resolve_registry_spec("registry.example.org").unwrap()
  assert_eq(extra.api_base, "https://registry.example.org")
}

///|
test "config: dockerhub fallback activates only when both user and pat are non-empty" {
  let env : Map[String, String] = Map([
    ("REDOCKER_BASE_DOMAIN", "localhost"),
    ("REDOCKER_MASTER_KEY", valid_hex_key),
    ("DOCKER_HUB_FALLBACK_USER", "bot"),
    ("DOCKER_HUB_FALLBACK_PAT", "dckr_pat_xyz"),
  ])
  let cfg = match Config::from_env_map(env) {
    Ok(c) => c
    Err(e) => fail(e)
  }
  assert_eq(cfg.dockerhub_fallback, Some(("bot", "dckr_pat_xyz")))
  assert_false(cfg.allow_private_upstream)
  assert_eq(cfg.sqlite_sync, SqliteSyncMode::Normal)
}
