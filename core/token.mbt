///|
let vercel_token_prefix : String = "rdk1."

///|
let vercel_token_aad : Bytes = b"rdk1"

///|
let vercel_token_kdf_info : String = "redocker:vercel-token:v1"

///|
fn sha256_hasher() -> &@spec.Hash {
  @sha2.Hasher::new(kind=@sha2.Kind::Sha256)
}

///|
/// Derives a 32-byte subkey from `master_key` and domain-separation `info`
/// using RFC 5869 HKDF-SHA256.
pub fn derive_subkey(master_key : BytesView, info : String) -> Bytes {
  let info_bytes = @utf8.encode(info[:])
  @hkdf.key(master_key, sha256_hasher, info=info_bytes[:], len=32)
}

///|
/// Encrypts and authenticates `plain` under a 32-byte key and 12-byte nonce
/// with associated data `aad` using RFC 8439 ChaCha20-Poly1305.
/// Returns `ciphertext || 16-byte tag`.
pub fn aead_seal(
  key32 : BytesView,
  nonce12 : BytesView,
  plain : BytesView,
  aad : BytesView,
) -> Bytes {
  guard key32.length() == 32 else {
    abort("aead_seal: key must be exactly 32 bytes")
  }
  guard nonce12.length() == 12 else {
    abort("aead_seal: nonce must be exactly 12 bytes")
  }
  let cipher = @chachapoly.ChaChaPoly::new(key32) catch {
    _ => abort("aead_seal: invalid key length")
  }
  cipher.seal(nonce=nonce12, plain~, aad~)
}

///|
/// Verifies and decrypts `cipher` (`ciphertext || 16-byte tag`) under a 32-byte
/// key, 12-byte nonce, and associated data `aad`. Returns `None` on any length,
/// tag, or AAD mismatch.
pub fn aead_open(
  key32 : BytesView,
  nonce12 : BytesView,
  cipher : BytesView,
  aad : BytesView,
) -> Bytes? {
  if key32.length() != 32 || nonce12.length() != 12 {
    return None
  }
  try {
    let aead = @chachapoly.ChaChaPoly::new(key32)
    Some(aead.open(nonce=nonce12, cipher~, aad~))
  } catch {
    _ => None
  }
}

///|
/// Computes HMAC-SHA256(key, msg) returning the 32-byte authentication tag.
pub fn hmac_sha256(key : BytesView, msg : BytesView) -> Bytes {
  @hmac.mac(key, msg, sha256_hasher)
}

///|
/// Verifies an HMAC-SHA256 tag in constant time using `@spec.eq`.
pub fn hmac_sha256_verify(
  key : BytesView,
  msg : BytesView,
  expected : BytesView,
) -> Bool {
  let computed = hmac_sha256(key, msg)
  @spec.eq(computed[:], expected)
}

///|
/// Computes lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data : BytesView) -> String {
  @hex.encode(@sha2.hash(data, kind=@sha2.Kind::Sha256)[:])
}

///|
/// Seals a stateless Vercel token:
/// `rdk1.<base64url_nopad(nonce12 || chacha20poly1305(subkey, nonce12, payload, aad="rdk1"))>`.
/// Returns `None` if `secret` is empty or `nonce12` is not 12 bytes.
pub fn seal_vercel_token(
  secret : BytesView,
  nonce12 : BytesView,
  payload : BytesView,
) -> String? {
  if secret.is_empty() || nonce12.length() != 12 {
    return None
  }
  let subkey = derive_subkey(secret, vercel_token_kdf_info)
  let ciphertext = aead_seal(subkey[:], nonce12, payload, vercel_token_aad[:])
  let wire = nonce12.to_owned() + ciphertext
  let encoded = @base64.encode(wire[:], padding=false, url_safe=true)
  Some(vercel_token_prefix + encoded)
}

///|
/// Opens and authenticates a stateless `rdk1.` Vercel token.
/// Returns `None` on empty secret, wrong prefix, malformed base64url (or padding),
/// truncated wire format, or AEAD tag/AAD verification failure.
pub fn open_vercel_token(secret : BytesView, token : String) -> Bytes? {
  if secret.is_empty() {
    return None
  }
  let body = match token.strip_prefix(vercel_token_prefix[:]) {
    Some(b) => b
    None => return None
  }
  if body.is_empty() || body.contains_char('=') {
    return None
  }
  let wire = @base64.decode(body, ignore_whitespace=false, url_safe=true) catch {
    _ => return None
  }
  // Minimum: 12-byte nonce + 16-byte Poly1305 tag = 28 bytes.
  if wire.length() < 28 {
    return None
  }
  let nonce12 = wire[0:12]
  let cipher = wire[12:]
  let subkey = derive_subkey(secret, vercel_token_kdf_info)
  aead_open(subkey[:], nonce12, cipher, vercel_token_aad[:])
}
