///|
test "token_store: bounded capacity, expiry, and live DB revocation checks" {
  let db = open_test_db()
  defer db.close()
  let crypto = test_crypto()
  let user = db.create_user("alice", "$argon2id$stub").unwrap()
  let cred = db
    .create_upstream_cred(
      crypto,
      user.id,
      "ghcr.io",
      "alice-org",
      "alice_gh",
      "ghp_secret",
    )
    .unwrap()
  let share = db
    .create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Share,
      login_username=Some("alice_sh"),
      login_secret=Some("secret"),
      bound_upstream_cred_id=Some(cred.id),
      share_registry=Some("ghcr.io"),
      share_repository=Some("alice-org/app"),
    )
    .unwrap()
  let store = TokenStore::new(max_entries=2)
  let tok1 = store.issue(
    {
      user_id: user.id,
      key_id: share.id,
      key_version: share.version,
      cred_id: Some(cred.id),
      cred_version: Some(cred.version),
      grant_id: None,
      host_mode: @core.HostMode::Apex,
      registry: "ghcr.io",
      allowed_repos: ["alice-org/app"],
      is_login_ping: false,
      upstream_bearer: Some("up_tok_1"),
      expires_at: 1000L,
      created_at: 500L,
    },
    now=500L,
  )
  assert_true(tok1.has_prefix("rdk2."))
  // Valid before expiry
  assert_true(store.validate(db, tok1, now=600L) is TokenValidation::Valid(_))
  // Reject non-rdk2 tokens
  assert_true(store.validate(db, "rdk1.fake", now=600L) is TokenValidation::Invalid(_))
  // Issue 2 more tokens -> bounded to max_entries=2 (oldest tok1 evicted)
  let tok2 = store.issue(
    {
      user_id: user.id,
      key_id: share.id,
      key_version: share.version,
      cred_id: Some(cred.id),
      cred_version: Some(cred.version),
      grant_id: None,
      host_mode: @core.HostMode::Apex,
      registry: "ghcr.io",
      allowed_repos: ["alice-org/app"],
      is_login_ping: false,
      upstream_bearer: Some("up_tok_2"),
      expires_at: 1000L,
      created_at: 501L,
    },
    now=501L,
  )
  let tok3 = store.issue(
    {
      user_id: user.id,
      key_id: share.id,
      key_version: share.version,
      cred_id: Some(cred.id),
      cred_version: Some(cred.version),
      grant_id: None,
      host_mode: @core.HostMode::Apex,
      registry: "ghcr.io",
      allowed_repos: ["alice-org/app"],
      is_login_ping: false,
      upstream_bearer: Some("up_tok_3"),
      expires_at: 1000L,
      created_at: 502L,
    },
    now=502L,
  )
  assert_eq(store.length(), 2)
  assert_true(store.validate(db, tok1, now=600L) is TokenValidation::Invalid(_))
  assert_true(store.validate(db, tok2, now=600L) is TokenValidation::Valid(_))
  assert_true(store.validate(db, tok3, now=600L) is TokenValidation::Valid(_))
  // Expiry check
  assert_eq(store.validate(db, tok2, now=1000L), TokenValidation::Expired)
  // Live PAT revocation immediately invalidates tok3 (even without calling evict_cred)!
  assert_eq(db.revoke_upstream_cred(cred.id, now=650L), Ok(true))
  assert_true(store.validate(db, tok3, now=651L) is TokenValidation::Revoked(_))
}

///|
test "token_store: sliding-window rate limiter enforces limits and bounds buckets" {
  let rl = RateLimiter::new(3, 60L, max_buckets=2)
  assert_true(rl.allow("1.2.3.4", now=100L))
  assert_true(rl.allow("1.2.3.4", now=110L))
  assert_true(rl.allow("1.2.3.4", now=120L))
  assert_false(rl.allow("1.2.3.4", now=130L))
  // Window slides past t=100 at t=161 -> allowed again!
  assert_true(rl.allow("1.2.3.4", now=161L))
  // Bounded buckets
  assert_true(rl.allow("5.6.7.8", now=161L))
  assert_true(rl.allow("9.10.11.12", now=161L))
  assert_true(rl.buckets.length() <= 2)
}
