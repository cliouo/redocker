///|
#derive(Eq, @debug.Debug)
pub(all) suberror CryptoError {
  InvalidMasterKey
  CsprngUnavailable
}

///|
/// Derived 32-byte domain-separated subkeys from `REDOCKER_MASTER_KEY`.
pub struct CryptoKeys {
  k_cred : Bytes
  k_key_hmac : Bytes
  k_session : Bytes
}

///|
/// OWASP-aligned interactive Argon2id parameters for human web admin passwords:
/// 19 MiB memory, 2 passes, 1 lane (never used on `/v2/auth`).
pub let default_password_params : @argon2.Params = @argon2.Params::new(
  memory=19456,
  passes=2,
  lanes=1,
)

///|
/// Derives the three independent 32-byte subkeys via HKDF-SHA256.
pub fn CryptoKeys::from_master_key(
  master_key : BytesView,
) -> CryptoKeys raise CryptoError {
  if master_key.length() != 32 {
    raise CryptoError::InvalidMasterKey
  }
  let k_cred = @core.derive_subkey(master_key, "redocker:v2:upstream-cred")
  let k_key_hmac = @core.derive_subkey(
    master_key, "redocker:v2:access-key-hmac",
  )
  let k_session = @core.derive_subkey(master_key, "redocker:v2:admin-session")
  { k_cred, k_key_hmac, k_session }
}

///|
/// Generates `len` cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(len : Int32) -> Bytes raise CryptoError {
  if len <= 0 {
    return b""
  }
  let buf = FixedArray::make(len, b'\x00')
  @system.source.fill(buf) catch {
    _ => raise CryptoError::CsprngUnavailable
  }
  Bytes::from_array(buf)
}

///|
/// Generates `num_bytes` of CSPRNG output encoded as unpadded base64url.
pub fn random_token_b64url(num_bytes : Int32) -> String raise CryptoError {
  let raw = random_bytes(num_bytes)
  @base64.encode(raw[:], padding=false, url_safe=true)
}

///|
/// Builds the ChaCha20-Poly1305 AAD binding an encrypted upstream PAT to its
/// owner, credential ID, canonical registry, and version:
/// `user_id:cred_id:registry:version`.
pub fn upstream_cred_aad(
  user_id : Int64,
  cred_id : Int64,
  registry : String,
  version : Int32,
) -> Bytes {
  let canon_reg = @core.canonicalize_registry(registry)
  let s = "\{user_id}:\{cred_id}:\{canon_reg}:\{version}"
  @utf8.encode(s[:])
}

///|
/// Encrypts an upstream PAT with ChaCha20-Poly1305 under `k_cred` using a
/// fresh 12-byte OS CSPRNG nonce and AAD `user_id:cred_id:registry:version`.
/// Returns `(nonce12, ciphertext_with_tag)`.
pub fn CryptoKeys::encrypt_upstream_secret(
  self : CryptoKeys,
  user_id : Int64,
  cred_id : Int64,
  registry : String,
  version : Int32,
  plaintext : String,
) -> (Bytes, Bytes) raise CryptoError {
  let nonce = random_bytes(12)
  let aad = upstream_cred_aad(user_id, cred_id, registry, version)
  let plain = @utf8.encode(plaintext[:])
  let ciphertext = @core.aead_seal(
    self.k_cred[:],
    nonce[:],
    plain[:],
    aad[:],
  )
  (nonce, ciphertext)
}

///|
/// Authenticates and decrypts an upstream PAT under `k_cred` and its exact AAD.
/// Returns `None` on tag mismatch, AAD tampering, bad nonce length, or invalid UTF-8.
pub fn CryptoKeys::decrypt_upstream_secret(
  self : CryptoKeys,
  user_id : Int64,
  cred_id : Int64,
  registry : String,
  version : Int32,
  nonce : BytesView,
  ciphertext : BytesView,
) -> String? {
  let aad = upstream_cred_aad(user_id, cred_id, registry, version)
  match @core.aead_open(self.k_cred[:], nonce, ciphertext, aad[:]) {
    None => None
    Some(plain) => {
      let decoded = @utf8.decode(plain[:]) catch { _ => return None }
      Some(decoded)
    }
  }
}

///|
/// Computes HMAC-SHA256 over a Docker login access-key secret under `k_key_hmac`.
/// Fast microsecond verification for `/v2/auth` (never Argon2id).
pub fn CryptoKeys::compute_key_secret_hmac(
  self : CryptoKeys,
  secret : String,
) -> Bytes {
  let msg = @utf8.encode(secret[:])
  @core.hmac_sha256(self.k_key_hmac[:], msg[:])
}

///|
/// Constant-time verification of a Docker login access-key secret against its stored HMAC.
pub fn CryptoKeys::verify_key_secret_hmac(
  self : CryptoKeys,
  secret : String,
  stored_hmac : BytesView,
) -> Bool {
  if stored_hmac.length() != 32 {
    return false
  }
  let msg = @utf8.encode(secret[:])
  @core.hmac_sha256_verify(self.k_key_hmac[:], msg[:], stored_hmac)
}

///|
/// Computes a keyed lowercase-hex HMAC-SHA256 hash of an admin session token under `k_session`.
pub fn CryptoKeys::hash_session_token(
  self : CryptoKeys,
  raw_token : String,
) -> String {
  let msg = @utf8.encode(raw_token[:])
  let tag = @core.hmac_sha256(self.k_session[:], msg[:])
  @hex.encode(tag[:])
}

///|
/// Hashes a human web admin/user password with Argon2id and a random 16-byte OS CSPRNG salt.
/// Encoded as PHC-compatible `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt_b64url>$<hash_b64url>`.
pub fn hash_password(
  password : String,
  params~ : @argon2.Params = default_password_params,
) -> String raise CryptoError {
  let salt = random_bytes(16)
  let pw_bytes = @utf8.encode(password[:])
  let derived = @argon2.key(
    pw_bytes[:],
    salt[:],
    kind=@argon2.Argon2id,
    params~,
    len=32,
  )
  let salt_b64 = @base64.encode(salt[:], padding=false, url_safe=true)
  let hash_b64 = @base64.encode(derived[:], padding=false, url_safe=true)
  "$argon2id$v=19$m=\{params.memory},t=\{params.passes},p=\{params.lanes}$\{salt_b64}$\{hash_b64}"
}

///|
fn parse_argon2_params(spec : StringView) -> @argon2.Params? {
  let mut memory : Int32? = None
  let mut passes : Int32? = None
  let mut lanes : Int32? = None
  for part in spec.split(",") {
    match part.split_once("=") {
      Some((k, v)) => {
        let num = @string.parse_int(v, radix=10) catch { _ => return None }
        match k {
          "m" => memory = Some(num)
          "t" => passes = Some(num)
          "p" => lanes = Some(num)
          _ => return None
        }
      }
      None => return None
    }
  }
  match (memory, passes, lanes) {
    (Some(m), Some(t), Some(p)) => {
      if p < 1 || p > 8 || t < 1 || t > 16 || m < 8 * p || m > 262144 {
        return None
      }
      Some(@argon2.Params::new(memory=m, passes=t, lanes=p))
    }
    _ => None
  }
}

///|
/// Verifies a human password against a PHC-formatted `$argon2id$...` hash in constant time.
pub fn verify_password(password : String, encoded : String) -> Bool {
  let parts : Array[StringView] = []
  for p in encoded.split("$") {
    parts.push(p)
  }
  // Expected: ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<hash>"]
  if parts.length() != 6 {
    return false
  }
  if !parts[0].is_empty() || parts[1] != "argon2id" || parts[2] != "v=19" {
    return false
  }
  let params = match parse_argon2_params(parts[3]) {
    Some(p) => p
    None => return false
  }
  let salt = @base64.decode(parts[4], ignore_whitespace=false, url_safe=true) catch {
    _ => return false
  }
  let expected = @base64.decode(
    parts[5],
    ignore_whitespace=false,
    url_safe=true,
  ) catch {
    _ => return false
  }
  if salt.length() < 8 || expected.length() < 16 || expected.length() > 64 {
    return false
  }
  let pw_bytes = @utf8.encode(password[:])
  let computed = @argon2.key(
    pw_bytes[:],
    salt[:],
    kind=@argon2.Argon2id,
    params~,
    len=expected.length(),
  )
  @spec.eq(computed[:], expected[:])
}
