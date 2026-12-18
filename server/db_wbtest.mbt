///|
fn open_test_db() -> Db {
  match Db::open(":memory:", sync_mode=SqliteSyncMode::Normal) {
    Ok(d) => d
    Err(e) => abort("open_test_db failed: " + e.to_string())
  }
}

///|
fn test_crypto() -> CryptoKeys {
  CryptoKeys::from_master_key(Bytes::make(32, b'\x7a')[:]) catch {
    _ => abort("test_crypto failed")
  }
}

///|
test "db: UTC YYYY-MM conversion handles epoch, leap years, and current dates" {
  assert_eq(unix_sec_to_utc_ym(0L), "1970-01")
  // 2024-02-29 12:00:00 UTC = 1709208000
  assert_eq(unix_sec_to_utc_ym(1709208000L), "2024-02")
  // 2024-03-01 00:00:00 UTC = 1709251200
  assert_eq(unix_sec_to_utc_ym(1709251200L), "2024-03")
  // 2026-12-18 00:00:00 UTC = 1797552000
  assert_eq(unix_sec_to_utc_ym(1797552000L), "2026-12")
}

///|
test "db: DDL v2 CHECK constraints and ON DELETE RESTRICT enforce invariants" {
  let db = open_test_db()
  defer db.close()
  let crypto = test_crypto()
  let user = match db.create_user("alice", "$argon2id$stub", role="user") {
    Ok(u) => u
    Err(e) => fail(e.to_string())
  }
  let cred = match
    db.create_upstream_cred(
      crypto,
      user.id,
      "ghcr.io",
      "alice-org/app",
      "alice_gh",
      "ghp_secret",
    ) {
    Ok(c) => c
    Err(e) => fail(e.to_string())
  }
  // 1. Share key with NULL bound_upstream_cred_id MUST fail at SQLite CHECK level
  let bad_share_null_cred = db.exec_checked(
    "INSERT INTO access_keys (user_id, issued_by_user_id, kind, login_username, login_secret_hmac, bound_upstream_cred_id, share_registry, share_repository, created_at, updated_at) VALUES (\{user.id}, \{user.id}, 'share', 'sh1', zeroblob(32), NULL, 'ghcr.io', 'alice-org/app', 1, 1);",
  )
  assert_true(bad_share_null_cred is Err(_))
  // 2. Share key with empty share_repository MUST fail at SQLite CHECK level
  let bad_share_empty_repo = db.exec_checked(
    "INSERT INTO access_keys (user_id, issued_by_user_id, kind, login_username, login_secret_hmac, bound_upstream_cred_id, share_registry, share_repository, created_at, updated_at) VALUES (\{user.id}, \{user.id}, 'share', 'sh2', zeroblob(32), \{cred.id}, 'ghcr.io', '', 1, 1);",
  )
  assert_true(bad_share_empty_repo is Err(_))
  // 3. Mirror key with bound_upstream_cred_id MUST fail at SQLite CHECK level
  let bad_mirror_cred = db.exec_checked(
    "INSERT INTO access_keys (user_id, issued_by_user_id, kind, subdomain_slug, bound_upstream_cred_id, created_at, updated_at) VALUES (\{user.id}, \{user.id}, 'mirror', 'm123', \{cred.id}, 1, 1);",
  )
  assert_true(bad_mirror_cred is Err(_))
  // 4. Negative quota MUST fail CHECK
  let bad_neg_quota = db.exec_checked(
    "UPDATE users SET monthly_quota_bytes = -1 WHERE id = \{user.id};",
  )
  assert_true(bad_neg_quota is Err(_))
  // 5. Valid share key succeeds, and ON DELETE RESTRICT blocks deleting bound cred!
  let share_key = match
    db.create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Share,
      name="share1",
      login_username=Some("share_user_1"),
      login_secret=Some("secret_32_bytes_value"),
      bound_upstream_cred_id=Some(cred.id),
      share_registry=Some("ghcr.io"),
      share_repository=Some("alice-org/app"),
    ) {
    Ok(k) => k
    Err(e) => fail(e.to_string())
  }
  assert_eq(share_key.version, 1)
  let del_cred = db.exec_checked(
    "DELETE FROM upstream_creds WHERE id = \{cred.id};",
  )
  assert_true(del_cred is Err(_))
  // 6. Verify subsequent SELECT does NOT inherit stale error after constraint failure
  let fetched = db.get_access_key_by_id(999999L)
  assert_eq(fetched, Ok(None))
}

///|
test "db: revoking PAT atomically disables dependent share keys and increments versions" {
  let db = open_test_db()
  defer db.close()
  let crypto = test_crypto()
  let user = db.create_user("admin", "$argon2id$stub", role="admin").unwrap()
  let cred = db
    .create_upstream_cred(
      crypto,
      user.id,
      "ghcr.io",
      "admin-org",
      "admin_gh",
      "ghp_admin_pat",
    )
    .unwrap()
  // Decrypt verifies AAD with auto-generated cred_id
  assert_eq(decrypt_active_upstream_cred(crypto, cred), Some("ghp_admin_pat"))
  let share = db
    .create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Share,
      login_username=Some("share_a"),
      login_secret=Some("sec_a"),
      bound_upstream_cred_id=Some(cred.id),
      share_registry=Some("ghcr.io"),
      share_repository=Some("admin-org/private"),
    )
    .unwrap()
  let personal = db
    .create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Personal,
      login_username=Some("pers_a"),
      login_secret=Some("sec_p"),
    )
    .unwrap()
  assert_eq(db.revoke_upstream_cred(cred.id, now=2000L), Ok(true))
  let cred_after = db.get_upstream_cred_by_id(cred.id).unwrap().unwrap()
  assert_false(cred_after.enabled)
  assert_eq(cred_after.revoked_at, Some(2000L))
  assert_eq(cred_after.version, 2)
  assert_eq(decrypt_active_upstream_cred(crypto, cred_after), None)
  // Dependent share key MUST be disabled, revoked, and version incremented
  let share_after = db.get_access_key_by_id(share.id).unwrap().unwrap()
  assert_false(share_after.enabled)
  assert_eq(share_after.revoked_at, Some(2000L))
  assert_eq(share_after.version, 2)
  // Unrelated personal key remains active
  let pers_after = db.get_access_key_by_id(personal.id).unwrap().unwrap()
  assert_true(pers_after.enabled)
  assert_eq(pers_after.version, 1)
}

///|
test "db: transactional quota reservation, partial settlement, idempotency, recovery, and 64-bit >4GiB" {
  let db = open_test_db()
  defer db.close()
  let crypto = test_crypto()
  let mib : Int64 = 1048576L
  let user = db
    .create_user(
      "bob",
      "$argon2id$stub",
      monthly_quota_bytes=Some(100L * mib),
      total_quota_bytes=Some(500L * mib),
    )
    .unwrap()
  let key = db
    .create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Personal,
      login_username=Some("bob_key"),
      login_secret=Some("bob_sec"),
      admin_quota_bytes=Some(100L * mib),
      user_quota_bytes=Some(150L * mib), // effective key quota = min(100, 150) = 100 MiB
    )
    .unwrap()
  // 1. Two concurrent 70 MiB reservations against 100 MiB quota -> 1st succeeds, 2nd fails!
  let r1 = db.reserve_quota("tx-1", user.id, key.id, "2026-12", 70L * mib, now=100L)
  assert_eq(r1, ReserveResult::Reserved(70L * mib))
  let r2 = db.reserve_quota("tx-2", user.id, key.id, "2026-12", 70L * mib, now=101L)
  assert_true(r2 is ReserveResult::QuotaExceeded(_))
  // 2. Partial settlement of tx-1: 30 MiB actually transferred -> releases 40 MiB remainder!
  let s1 = db.settle_transfer("tx-1", 30L * mib, "aborted", None, now=102L)
  assert_eq(s1, Ok(true))
  let k_after1 = db.get_access_key_by_id(key.id).unwrap().unwrap()
  assert_eq(k_after1.used_bytes, 30L * mib)
  assert_eq(k_after1.reserved_bytes, 0L)
  // 3. Double settlement MUST be idempotent (returns Ok(false), used_bytes unchanged!)
  let s1_dup = db.settle_transfer("tx-1", 30L * mib, "completed", None, now=103L)
  assert_eq(s1_dup, Ok(false))
  let k_after_dup = db.get_access_key_by_id(key.id).unwrap().unwrap()
  assert_eq(k_after_dup.used_bytes, 30L * mib)
  // 4. Now 70 MiB remaining fits exactly!
  let r3 = db.reserve_quota("tx-3", user.id, key.id, "2026-12", 70L * mib, now=104L)
  assert_eq(r3, ReserveResult::Reserved(70L * mib))
  // 5. Simulate server crash while tx-3 is still active -> startup recovery releases reserved_bytes!
  let recovered = db.recover_stale_transfers(now=200L)
  assert_eq(recovered, Ok(1))
  let k_rec = db.get_access_key_by_id(key.id).unwrap().unwrap()
  assert_eq(k_rec.reserved_bytes, 0L)
  assert_eq(k_rec.used_bytes, 30L * mib)
  let u_all = db.get_user_usage(user.id, "all").unwrap().unwrap()
  assert_eq(u_all.reserved_bytes, 0L)
  assert_eq(u_all.used_bytes, 30L * mib)
  let tx3 = db.get_transfer("tx-3").unwrap().unwrap()
  assert_eq(tx3.state, "aborted")
  // 6. 64-bit > 4 GiB counter roundtrip test (10 GiB = 10_737_418_240 bytes)
  let ten_gib : Int64 = 10L * 1024L * 1024L * 1024L
  let big_user = db
    .create_user(
      "whale",
      "$argon2id$stub",
      monthly_quota_bytes=Some(ten_gib * 2L),
      total_quota_bytes=Some(ten_gib * 2L),
    )
    .unwrap()
  let big_key = db
    .create_access_key(
      crypto,
      big_user.id,
      big_user.id,
      @core.KeyKind::Personal,
      login_username=Some("whale_key"),
      login_secret=Some("whale_sec"),
      admin_quota_bytes=Some(ten_gib * 2L),
    )
    .unwrap()
  assert_eq(
    db.reserve_quota("tx-big", big_user.id, big_key.id, "2026-12", ten_gib, now=300L),
    ReserveResult::Reserved(ten_gib),
  )
  assert_eq(
    db.settle_transfer("tx-big", ten_gib, "completed", None, now=301L),
    Ok(true),
  )
  let big_key_after = db.get_access_key_by_id(big_key.id).unwrap().unwrap()
  assert_eq(big_key_after.used_bytes, ten_gib)
  let big_usage = db.get_user_usage(big_user.id, "all").unwrap().unwrap()
  assert_eq(big_usage.used_bytes, ten_gib)
}

///|
test "db: chunked reservation and dynamic extension never exceed quota" {
  let db = open_test_db()
  defer db.close()
  let crypto = test_crypto()
  let mib : Int64 = 1048576L
  let user = db.create_user("chunker", "$argon2id$stub").unwrap()
  let key = db
    .create_access_key(
      crypto,
      user.id,
      user.id,
      @core.KeyKind::Personal,
      login_username=Some("chunk_key"),
      login_secret=Some("chunk_sec"),
      admin_quota_bytes=Some(3L * mib),
    )
    .unwrap()
  // Initial 2 MiB chunk reserve
  assert_eq(
    db.reserve_quota_chunked("tx-c", user.id, key.id, "2026-12", 2L * mib, now=10L),
    ReserveResult::Reserved(2L * mib),
  )
  // Extend preferring 2 MiB, needing 512 KiB -> clamped to remaining 1 MiB!
  assert_eq(
    db.extend_reservation_range("tx-c", 524288L, 2L * mib, now=11L),
    ReserveResult::Reserved(1L * mib),
  )
  // Any further extension fails with QuotaExceeded!
  assert_true(
    db.extend_reservation_range("tx-c", 1L, 2L * mib, now=12L)
      is ReserveResult::QuotaExceeded(_),
  )
  assert_eq(
    db.settle_transfer("tx-c", 2L * mib + 524288L, "completed", None, now=13L),
    Ok(true),
  )
  let k = db.get_access_key_by_id(key.id).unwrap().unwrap()
  assert_eq(k.used_bytes, 2L * mib + 524288L)
  assert_eq(k.reserved_bytes, 0L)
}

///|
test "db: bootstrap_admin_if_empty only creates initial admin once" {
  let db = open_test_db()
  defer db.close()
  let first = db.bootstrap_admin_if_empty("admin", "$argon2id$h1").unwrap()
  assert_true(first is Some(_))
  assert_eq(first.unwrap().role, "admin")
  let second = db.bootstrap_admin_if_empty("admin2", "$argon2id$h2").unwrap()
  assert_eq(second, None)
  assert_eq(db.count_users(), Ok(1L))
}
