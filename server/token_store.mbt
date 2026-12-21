///|
let rdk2_token_prefix : String = "rdk2."

///|
/// Server-side session record for a short-lived opaque `rdk2.` Bearer token.
#derive(Eq, @debug.Debug)
pub(all) struct TokenRecord {
  user_id : Int64
  key_id : Int64
  key_version : Int32
  cred_id : Int64?
  cred_version : Int32?
  grant_id : Int64?
  host_mode : @core.HostMode
  registry : String
  allowed_repos : Array[String]
  is_login_ping : Bool
  upstream_bearer : String?
  expires_at : Int64
  created_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum TokenValidation {
  Valid(TokenRecord)
  Invalid(String)
  Expired
  Revoked(String)
  DbError(String)
}

///|
/// Bounded in-memory opaque token store keyed by `sha256_hex(raw_token)`.
pub struct TokenStore {
  entries : Map[String, TokenRecord]
  max_entries : Int32
}

///|
pub fn TokenStore::new(max_entries~ : Int32 = 10000) -> TokenStore {
  let cap = if max_entries < 1 { 1 } else { max_entries }
  { entries: Map([]), max_entries: cap }
}

///|
pub fn TokenStore::length(self : TokenStore) -> Int32 {
  self.entries.length()
}

///|
fn hash_opaque_token(raw_token : String) -> String {
  @core.sha256_hex(@utf8.encode(raw_token[:])[:])
}

///|
/// Removes all expired tokens from memory.
pub fn TokenStore::sweep_expired(
  self : TokenStore,
  now~ : Int64 = now_sec(),
) -> Int32 {
  let to_remove : Array[String] = []
  for k, rec in self.entries {
    if rec.expires_at <= now {
      to_remove.push(k)
    }
  }
  for k in to_remove {
    self.entries.remove(k)
  }
  to_remove.length()
}

///|
fn TokenStore::evict_oldest_one(self : TokenStore) -> Unit {
  let mut oldest_key : String? = None
  let mut oldest_ts : Int64 = 0L
  for k, rec in self.entries {
    match oldest_key {
      None => {
        oldest_key = Some(k)
        oldest_ts = rec.created_at
      }
      Some(_) =>
        if rec.created_at < oldest_ts {
          oldest_key = Some(k)
          oldest_ts = rec.created_at
        }
    }
  }
  match oldest_key {
    Some(k) => self.entries.remove(k)
    None => ()
  }
}

///|
/// Issues a new `rdk2.<base64url(32B CSPRNG)>` opaque token and stores its record
/// under `sha256_hex(token)` while enforcing bounded capacity.
pub fn TokenStore::issue(
  self : TokenStore,
  record : TokenRecord,
  now~ : Int64 = now_sec(),
) -> String raise CryptoError {
  if self.entries.length() >= self.max_entries {
    ignore(self.sweep_expired(now~))
  }
  while self.entries.length() >= self.max_entries {
    self.evict_oldest_one()
  }
  let token = rdk2_token_prefix + random_token_b64url(32)
  let key = hash_opaque_token(token)
  self.entries[key] = record
  token
}

///|
/// Validates an opaque `rdk2.` token against memory expiry AND live SQLite state
/// (user enabled/not revoked, key enabled/not revoked/version/expiry, and bound
/// upstream credential enabled/not revoked/version + cred owner enabled).
pub fn TokenStore::validate(
  self : TokenStore,
  db : Db,
  raw_token : String,
  now~ : Int64 = now_sec(),
) -> TokenValidation {
  if raw_token.length() > 256 || !raw_token.has_prefix(rdk2_token_prefix[:]) {
    return Invalid("invalid token format")
  }
  let key_hash = hash_opaque_token(raw_token)
  let rec = match self.entries.get(key_hash) {
    Some(r) => r
    None => return Invalid("unknown token")
  }
  if rec.expires_at <= now {
    self.entries.remove(key_hash)
    return Expired
  }
  // 1. Live user check
  let user = match db.get_user_by_id(rec.user_id) {
    Err(e) => return DbError(e.to_string())
    Ok(None) => {
      self.entries.remove(key_hash)
      return Revoked("user no longer exists")
    }
    Ok(Some(u)) => u
  }
  if !user.enabled || user.revoked_at is Some(_) {
    self.entries.remove(key_hash)
    return Revoked("user disabled or revoked")
  }
  // 2. Live access key check
  let key = match db.get_access_key_by_id(rec.key_id) {
    Err(e) => return DbError(e.to_string())
    Ok(None) => {
      self.entries.remove(key_hash)
      return Revoked("access key no longer exists")
    }
    Ok(Some(k)) => k
  }
  if key.user_id != rec.user_id ||
    !key.enabled ||
    key.revoked_at is Some(_) ||
    key.version != rec.key_version {
    self.entries.remove(key_hash)
    return Revoked("access key disabled, revoked, or rotated")
  }
  match key.expires_at {
    Some(exp) if exp <= now => {
      self.entries.remove(key_hash)
      return Revoked("access key expired")
    }
    _ => ()
  }
  // 3. Live upstream credential check (when token uses a managed PAT)
  match rec.cred_id {
    Some(cid) => {
      let cred = match db.get_upstream_cred_by_id(cid) {
        Err(e) => return DbError(e.to_string())
        Ok(None) => {
          self.entries.remove(key_hash)
          return Revoked("upstream credential no longer exists")
        }
        Ok(Some(c)) => c
      }
      let ver_matches = match rec.cred_version {
        Some(v) => cred.version == v
        None => false
      }
      if !cred.enabled || cred.revoked_at is Some(_) || !ver_matches {
        self.entries.remove(key_hash)
        return Revoked("upstream credential disabled, revoked, or rotated")
      }
      if cred.user_id != rec.user_id {
        let owner = match db.get_user_by_id(cred.user_id) {
          Err(e) => return DbError(e.to_string())
          Ok(None) => {
            self.entries.remove(key_hash)
            return Revoked("credential owner no longer exists")
          }
          Ok(Some(u)) => u
        }
        if !owner.enabled || owner.revoked_at is Some(_) {
          self.entries.remove(key_hash)
          return Revoked("credential owner disabled or revoked")
        }
      }
    }
    None => ()
  }
  // 4. Live member credential grant check (when token uses an admin-to-member grant)
  match rec.grant_id {
    Some(gid) => {
      let grant = match db.get_cred_grant_by_id(gid) {
        Err(e) => return DbError(e.to_string())
        Ok(None) => {
          self.entries.remove(key_hash)
          return Revoked("credential grant no longer exists")
        }
        Ok(Some(g)) => g
      }
      if !grant.enabled ||
        grant.revoked_at is Some(_) ||
        grant.grantee_user_id != rec.user_id {
        self.entries.remove(key_hash)
        return Revoked("credential grant disabled or revoked")
      }
      match grant.expires_at {
        Some(exp) if exp <= now => {
          self.entries.remove(key_hash)
          return Revoked("credential grant expired")
        }
        _ => ()
      }
    }
    None => ()
  }
  Valid(rec)
}

///|
/// Immediately evicts all in-memory tokens owned by `user_id`.
pub fn TokenStore::evict_user(self : TokenStore, user_id : Int64) -> Unit {
  let remove : Array[String] = []
  for k, rec in self.entries {
    if rec.user_id == user_id {
      remove.push(k)
    }
  }
  for k in remove {
    self.entries.remove(k)
  }
}

///|
/// Immediately evicts all in-memory tokens issued for `key_id`.
pub fn TokenStore::evict_key(self : TokenStore, key_id : Int64) -> Unit {
  let remove : Array[String] = []
  for k, rec in self.entries {
    if rec.key_id == key_id {
      remove.push(k)
    }
  }
  for k in remove {
    self.entries.remove(k)
  }
}

///|
/// Immediately evicts all in-memory tokens bound to `cred_id`.
pub fn TokenStore::evict_cred(self : TokenStore, cred_id : Int64) -> Unit {
  let remove : Array[String] = []
  for k, rec in self.entries {
    if rec.cred_id == Some(cred_id) {
      remove.push(k)
    }
  }
  for k in remove {
    self.entries.remove(k)
  }
}

///|
/// Immediately evicts all in-memory tokens issued via `grant_id`.
pub fn TokenStore::evict_grant(self : TokenStore, grant_id : Int64) -> Unit {
  let remove : Array[String] = []
  for k, rec in self.entries {
    if rec.grant_id == Some(grant_id) {
      remove.push(k)
    }
  }
  for k in remove {
    self.entries.remove(k)
  }
}

// ============================================================================
// Bounded Sliding-Window Rate Limiter
// ============================================================================

///|
pub struct RateLimiter {
  max_requests : Int32
  window_sec : Int64
  max_buckets : Int32
  buckets : Map[String, Array[Int64]]
}

///|
pub fn RateLimiter::new(
  max_requests : Int32,
  window_sec : Int64,
  max_buckets~ : Int32 = 10000,
) -> RateLimiter {
  {
    max_requests: if max_requests < 1 { 1 } else { max_requests },
    window_sec: if window_sec < 1L { 1L } else { window_sec },
    max_buckets: if max_buckets < 1 { 1 } else { max_buckets },
    buckets: Map([]),
  }
}

///|
fn RateLimiter::prune_stale_buckets(self : RateLimiter, cutoff : Int64) -> Unit {
  let remove : Array[String] = []
  for key, stamps in self.buckets {
    let mut has_recent = false
    for ts in stamps {
      if ts > cutoff {
        has_recent = true
        break
      }
    }
    if !has_recent {
      remove.push(key)
    }
  }
  for k in remove {
    self.buckets.remove(k)
  }
}

///|
/// Returns `true` if `key` is within its sliding-window rate limit, `false` otherwise.
pub fn RateLimiter::allow(
  self : RateLimiter,
  key : String,
  now~ : Int64 = now_sec(),
) -> Bool {
  let cutoff = now - self.window_sec
  if !self.buckets.contains(key) && self.buckets.length() >= self.max_buckets {
    self.prune_stale_buckets(cutoff)
    if self.buckets.length() >= self.max_buckets {
      // Evict one arbitrary existing bucket to guarantee bounded memory.
      let mut drop_key : String? = None
      for k, _ in self.buckets {
        drop_key = Some(k)
        break
      }
      match drop_key {
        Some(k) => self.buckets.remove(k)
        None => ()
      }
    }
  }
  let kept : Array[Int64] = []
  match self.buckets.get(key) {
    Some(prev) =>
      for ts in prev {
        if ts > cutoff {
          kept.push(ts)
        }
      }
    None => ()
  }
  if kept.length() >= self.max_requests {
    self.buckets[key] = kept
    return false
  }
  kept.push(now)
  self.buckets[key] = kept
  true
}
