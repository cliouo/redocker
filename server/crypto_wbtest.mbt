///|
fn test_master_key() -> Bytes {
  Bytes::make(32, b'\x42')
}

///|
test "crypto: HKDF derives 3 distinct 32-byte subkeys" {
  let keys = CryptoKeys::from_master_key(test_master_key()[:])
  assert_eq(keys.k_cred.length(), 32)
  assert_eq(keys.k_key_hmac.length(), 32)
  assert_eq(keys.k_session.length(), 32)
  assert_true(keys.k_cred != keys.k_key_hmac)
  assert_true(keys.k_cred != keys.k_session)
  assert_true(keys.k_key_hmac != keys.k_session)
  // Reject non-32-byte master keys
  let bad : Result[CryptoKeys, CryptoError] = try {
    Ok(CryptoKeys::from_master_key(b"too-short"[:]))
  } catch {
    e => Err(e)
  }
  assert_true(bad is Err(CryptoError::InvalidMasterKey))
}

///|
test "crypto: CSPRNG produces non-trivial unique outputs" {
  let a = random_bytes(32)
  let b = random_bytes(32)
  assert_eq(a.length(), 32)
  assert_eq(b.length(), 32)
  assert_true(a != b)
  let t1 = random_token_b64url(32)
  let t2 = random_token_b64url(32)
  assert_true(t1.length() == 43)
  assert_true(t1 != t2)
}

///|
test "crypto: PAT ChaCha20-Poly1305 roundtrip and AAD tampering rejection" {
  let keys = CryptoKeys::from_master_key(test_master_key()[:])
  let secret = "ghp_super_secret_token_value_123456"
  let (nonce, cipher) = keys.encrypt_upstream_secret(
    7L, 42L, "ghcr.io", 1, secret,
  )
  assert_eq(nonce.length(), 12)
  assert_true(cipher.length() == secret.length() + 16)
  // Exact AAD succeeds
  assert_eq(
    keys.decrypt_upstream_secret(
      7L,
      42L,
      "ghcr.io",
      1,
      nonce[:],
      cipher[:],
    ),
    Some(secret),
  )
  // Tampering user_id in AAD rejects
  assert_eq(
    keys.decrypt_upstream_secret(
      8L,
      42L,
      "ghcr.io",
      1,
      nonce[:],
      cipher[:],
    ),
    None,
  )
  // Tampering cred_id in AAD rejects
  assert_eq(
    keys.decrypt_upstream_secret(
      7L,
      43L,
      "ghcr.io",
      1,
      nonce[:],
      cipher[:],
    ),
    None,
  )
  // Tampering registry in AAD rejects
  assert_eq(
    keys.decrypt_upstream_secret(
      7L,
      42L,
      "docker.io",
      1,
      nonce[:],
      cipher[:],
    ),
    None,
  )
  // Tampering version in AAD rejects
  assert_eq(
    keys.decrypt_upstream_secret(
      7L,
      42L,
      "ghcr.io",
      2,
      nonce[:],
      cipher[:],
    ),
    None,
  )
  // Tampering a ciphertext byte rejects
  let tampered = FixedArray::makei(cipher.length(), i => {
    if i == 0 {
      (cipher[i].to_int() ^ 0x01).to_byte()
    } else {
      cipher[i]
    }
  })
  let tampered_bytes = Bytes::from_array(tampered)
  assert_eq(
    keys.decrypt_upstream_secret(
      7L,
      42L,
      "ghcr.io",
      1,
      nonce[:],
      tampered_bytes[:],
    ),
    None,
  )
}

///|
test "crypto: HMAC-SHA256 access key secret verification" {
  let keys = CryptoKeys::from_master_key(test_master_key()[:])
  let secret = random_token_b64url(32)
  let tag = keys.compute_key_secret_hmac(secret)
  assert_eq(tag.length(), 32)
  assert_true(keys.verify_key_secret_hmac(secret, tag[:]))
  assert_false(keys.verify_key_secret_hmac(secret + "x", tag[:]))
  assert_false(keys.verify_key_secret_hmac("wrong", tag[:]))
  assert_false(keys.verify_key_secret_hmac(secret, b"short"[:]))
}

///|
test "crypto: Argon2id password hash and constant-time verify" {
  let h1 = hash_password("CorrectHorseBatteryStaple!", params=@argon2.minimum)
  let h2 = hash_password("CorrectHorseBatteryStaple!", params=@argon2.minimum)
  // Unique random 16B salts produce distinct hashes for the same password
  assert_true(h1 != h2)
  assert_true(h1.has_prefix("$argon2id$v=19$"))
  assert_true(verify_password("CorrectHorseBatteryStaple!", h1))
  assert_true(verify_password("CorrectHorseBatteryStaple!", h2))
  assert_false(verify_password("WrongPassword!", h1))
  assert_false(verify_password("CorrectHorseBatteryStaple!", "not-a-hash"))
  assert_false(
    verify_password("CorrectHorseBatteryStaple!", "$argon2id$v=19$bad$aa$bb"),
  )
}

///|
test "crypto: default OWASP Argon2id params roundtrip" {
  let h = hash_password("Admin-Pass-2026!")
  assert_true(h.has_prefix("$argon2id$v=19$m=19456,t=2,p=1$"))
  assert_true(verify_password("Admin-Pass-2026!", h))
  assert_false(verify_password("wrong", h))
}
