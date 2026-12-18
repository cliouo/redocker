///|
test "derive_subkey produces distinct 32-byte domain-separated keys" {
  let master = b"super-secret-master-key-material"
  let k1 = @core.derive_subkey(master[:], "redocker:pat:v1")
  let k2 = @core.derive_subkey(master[:], "redocker:vercel-token:v1")
  let k1_again = @core.derive_subkey(master[:], "redocker:pat:v1")
  @test.assert_eq(k1.length(), 32)
  @test.assert_eq(k2.length(), 32)
  @test.assert_eq(k1, k1_again)
  @test.assert_not_eq(k1, k2)
}

///|
test "aead_seal and aead_open roundtrip and reject AAD/nonce/key/ciphertext tampering" {
  let key = @core.derive_subkey(b"master-key"[:], "redocker:pat:v1")
  let other_key = @core.derive_subkey(b"other-key"[:], "redocker:pat:v1")
  let nonce = try! @hex.decode("000102030405060708090a0b")
  let other_nonce = try! @hex.decode("000102030405060708090a0c")
  let plain = @utf8.encode("ghp_example_secret_token_123456"[:])
  let aad = @utf8.encode("user=1;cred=42;registry=ghcr.io"[:])
  let wrong_aad = @utf8.encode("user=2;cred=42;registry=ghcr.io"[:])
  let cipher = @core.aead_seal(key[:], nonce[:], plain[:], aad[:])
  @test.assert_eq(cipher.length(), plain.length() + 16)
  // Valid open
  @test.assert_eq(
    @core.aead_open(key[:], nonce[:], cipher[:], aad[:]),
    Some(plain),
  )
  // AAD mismatch rejected!
  @test.assert_eq(
    @core.aead_open(key[:], nonce[:], cipher[:], wrong_aad[:]),
    None,
  )
  // Nonce mismatch rejected!
  @test.assert_eq(
    @core.aead_open(key[:], other_nonce[:], cipher[:], aad[:]),
    None,
  )
  // Key mismatch rejected!
  @test.assert_eq(
    @core.aead_open(other_key[:], nonce[:], cipher[:], aad[:]),
    None,
  )
  // Bit-flipped ciphertext rejected!
  let tampered = cipher.to_array()
  tampered[0] = (tampered[0].to_int() ^ 0x01).to_byte()
  let tampered_bytes = Bytes::from_array(tampered)
  @test.assert_eq(
    @core.aead_open(key[:], nonce[:], tampered_bytes[:], aad[:]),
    None,
  )
  // Bad lengths safely return None on open
  @test.assert_eq(
    @core.aead_open(b"short"[:], nonce[:], cipher[:], aad[:]),
    None,
  )
  @test.assert_eq(@core.aead_open(key[:], b"short"[:], cipher[:], aad[:]), None)
  @test.assert_eq(
    @core.aead_open(key[:], nonce[:], b"too-short"[:], aad[:]),
    None,
  )
}

///|
test "seal_vercel_token and open_vercel_token roundtrip and reject tampering" {
  let secret = @utf8.encode("vercel-edge-secret-key"[:])
  let wrong_secret = @utf8.encode("wrong-secret-key"[:])
  let nonce = try! @hex.decode("aabbccddeeff001122334455")
  let payload = @utf8.encode("{\"sub\":\"u1\",\"exp\":1900000000}"[:])
  let token = match @core.seal_vercel_token(secret[:], nonce[:], payload[:]) {
    Some(t) => t
    None => @test.fail("expected Some token")
  }
  @test.assert_eq(token.has_prefix("rdk1."), true)
  @test.assert_eq(token.contains_char('='), false)
  @test.assert_eq(token.contains_char('+'), false)
  @test.assert_eq(token.contains_char('/'), false)
  @test.assert_eq(@core.open_vercel_token(secret[:], token), Some(payload))
  // Wrong secret rejected
  @test.assert_eq(@core.open_vercel_token(wrong_secret[:], token), None)
  // Wrong prefix rejected
  @test.assert_eq(
    @core.open_vercel_token(secret[:], "rdk2." + token[5:].to_owned()),
    None,
  )
  // Padded or tampered token rejected
  @test.assert_eq(@core.open_vercel_token(secret[:], token + "="), None)
  @test.assert_eq(@core.open_vercel_token(secret[:], "rdk1.AAAA"), None)
  // Empty secret or bad nonce rejected
  @test.assert_eq(@core.seal_vercel_token(b""[:], nonce[:], payload[:]), None)
  @test.assert_eq(
    @core.seal_vercel_token(secret[:], b"bad"[:], payload[:]),
    None,
  )
  @test.assert_eq(@core.open_vercel_token(b""[:], token), None)
  // Empty plaintext AEAD & Vercel token roundtrip
  let empty_tok = match @core.seal_vercel_token(secret[:], nonce[:], b""[:]) {
    Some(t) => t
    None => @test.fail("expected Some empty-payload token")
  }
  @test.assert_eq(@core.open_vercel_token(secret[:], empty_tok), Some(b""))
  // Non-url-safe base64 characters (+ or /) rejected
  @test.assert_eq(
    @core.open_vercel_token(
      secret[:],
      "rdk1.++++////++++////++++////++++////++++",
    ),
    None,
  )
}

///|
test "hmac_sha256_verify matches RFC 4231 test vector and rejects mismatches" {
  // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
  let key = @utf8.encode("Jefe"[:])
  let msg = @utf8.encode("what do ya want for nothing?"[:])
  let expected = try! @hex.decode(
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
  @test.assert_eq(@core.hmac_sha256(key[:], msg[:]), expected)
  @test.assert_eq(@core.hmac_sha256_verify(key[:], msg[:], expected[:]), true)
  let wrong = expected.to_array()
  wrong[31] = (wrong[31].to_int() ^ 0x01).to_byte()
  @test.assert_eq(
    @core.hmac_sha256_verify(key[:], msg[:], Bytes::from_array(wrong)[:]),
    false,
  )
  @test.assert_eq(@core.hmac_sha256_verify(key[:], msg[:], b"short"[:]), false)
  // SHA-256 hex sanity check
  @test.assert_eq(
    @core.sha256_hex(b""[:]),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  )
}
