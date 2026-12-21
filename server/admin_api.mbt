///|
let admin_session_ttl_sec : Int64 = 604800L // 7 days

///|
let max_admin_json_body_bytes : Int32 = 65536 // 64 KiB

///|
let https_session_cookie_name : String = "__Host-rdk_session"

///|
let http_session_cookie_name : String = "rdk_session"

///|
let admin_csp_header : String = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

///|
fn admin_status_reason(code : Int32) -> String {
  match code {
    201 => "Created"
    409 => "Conflict"
    422 => "Unprocessable Entity"
    _ => status_reason(code)
  }
}

///|
fn pad2(n : Int64) -> String {
  if n < 10L {
    "0" + n.to_string()
  } else {
    n.to_string()
  }
}

///|
fn pad4(n : Int64) -> String {
  let s = n.to_string()
  if s.length() == 1 {
    "000" + s
  } else if s.length() == 2 {
    "00" + s
  } else if s.length() == 3 {
    "0" + s
  } else {
    s
  }
}

///|
/// Formats a Unix timestamp in seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_sec_to_iso8601(sec : Int64) -> String {
  let days = if sec >= 0L { sec / 86400L } else { (sec - 86399L) / 86400L }
  let rem = sec - days * 86400L
  let hour = rem / 3600L
  let minute = (rem % 3600L) / 60L
  let second = rem % 60L
  let z = days + 719468L
  let era = if z >= 0L { z / 146097L } else { (z - 146096L) / 146097L }
  let doe = z - era * 146097L
  let yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L
  let y = yoe + era * 400L
  let doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
  let mp = (5L * doy + 2L) / 153L
  let day = doy - (153L * mp + 2L) / 5L + 1L
  let month = if mp < 10L { mp + 3L } else { mp - 9L }
  let year = if month <= 2L { y + 1L } else { y }
  pad4(year) +
  "-" +
  pad2(month) +
  "-" +
  pad2(day) +
  "T" +
  pad2(hour) +
  ":" +
  pad2(minute) +
  ":" +
  pad2(second) +
  "Z"
}

///|
fn i64_json(v : Int64) -> Json {
  Json::number(v.to_double(), repr=v.to_string())
}

///|
fn opt_i64_json(v : Int64?) -> Json {
  match v {
    Some(n) => i64_json(n)
    None => Json::null()
  }
}

///|
fn opt_ts_json(v : Int64?) -> Json {
  match v {
    Some(ts) => Json::string(unix_sec_to_iso8601(ts))
    None => Json::string("")
  }
}

///|
fn build_admin_headers(
  is_https : Bool,
  is_api : Bool,
  content_type : String,
  content_length : Int32,
  extra : Array[(String, String)],
) -> @http.Headers {
  let headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Content-Type"), content_type),
    (
      @http.CaseInsensitiveString("Content-Length"),
      content_length.to_string(),
    ),
    (@http.CaseInsensitiveString("X-Content-Type-Options"), "nosniff"),
    (@http.CaseInsensitiveString("X-Frame-Options"), "DENY"),
    (@http.CaseInsensitiveString("Referrer-Policy"), "no-referrer"),
    (@http.CaseInsensitiveString("Content-Security-Policy"), admin_csp_header),
    (
      @http.CaseInsensitiveString("Cache-Control"),
      if is_api { "no-store" } else { "no-cache" },
    ),
  ])
  if is_https {
    headers[@http.CaseInsensitiveString("Strict-Transport-Security")] = "max-age=31536000"
  }
  for pair in extra {
    headers[@http.CaseInsensitiveString(pair.0)] = pair.1
  }
  headers
}

///|
async fn send_admin_bytes(
  conn : @http.ServerConnection,
  is_head : Bool,
  is_https : Bool,
  is_api : Bool,
  code : Int32,
  content_type : String,
  body : Bytes,
  extra~ : Array[(String, String)] = [],
  cookies~ : Array[@http.Cookie] = [],
) -> Unit {
  let headers = build_admin_headers(
    is_https,
    is_api,
    content_type,
    body.length(),
    extra,
  )
  conn.send_response(
    code,
    admin_status_reason(code),
    extra_headers=headers,
    cookies~,
  )
  if !is_head && !body.is_empty() {
    conn.write(body[:])
  }
  conn.end_response()
}

///|
async fn send_admin_json(
  conn : @http.ServerConnection,
  is_head : Bool,
  is_https : Bool,
  code : Int32,
  payload : Json,
  extra~ : Array[(String, String)] = [],
  cookies~ : Array[@http.Cookie] = [],
) -> Unit {
  let raw = payload.stringify()
  let body = @utf8.encode(raw[:])
  send_admin_bytes(
    conn,
    is_head,
    is_https,
    true,
    code,
    "application/json; charset=utf-8",
    body,
    extra~,
    cookies~,
  )
}

///|
async fn send_admin_error(
  conn : @http.ServerConnection,
  is_head : Bool,
  is_https : Bool,
  code : Int32,
  message : String,
  extra~ : Array[(String, String)] = [],
) -> Unit {
  let payload = Json::object(
    Map([("error", Json::string(message)), ("message", Json::string(message))]),
  )
  send_admin_json(conn, is_head, is_https, code, payload, extra~)
}

///|
fn build_session_cookie(
  token : String,
  is_https : Bool,
  max_age : Int64,
) -> @http.Cookie {
  let name = if is_https {
    https_session_cookie_name
  } else {
    http_session_cookie_name
  }
  @http.Cookie(
    name,
    token,
    path="/",
    max_age~,
    secure=is_https,
    http_only=true,
    extensions=["SameSite=Strict"],
  )
}

///|
/// Extracts the session token from the HTTP `Cookie` header.
/// Over HTTPS (`is_https == true`), ONLY `__Host-rdk_session` is accepted.
/// Over local non-HTTPS test mode, both `__Host-rdk_session` and `rdk_session`
/// are accepted (preferring `__Host-rdk_session`).
pub fn extract_session_cookie(cookie_header : String, is_https : Bool) -> String? {
  let mut host_tok : String? = None
  let mut plain_tok : String? = None
  for part in cookie_header.split(";") {
    let trimmed = part.trim()
    if trimmed.is_empty() {
      continue
    }
    match trimmed.split_once("=") {
      Some((raw_k, raw_v)) => {
        let k = raw_k.trim().to_owned()
        let v = raw_v.trim().to_owned()
        if v.is_empty() {
          continue
        }
        if k == https_session_cookie_name {
          host_tok = Some(v)
        } else if !is_https && k == http_session_cookie_name {
          plain_tok = Some(v)
        }
      }
      None => ()
    }
  }
  match host_tok {
    Some(t) => Some(t)
    None => plain_tok
  }
}

///|
fn constant_time_str_eq(a : String, b : String) -> Bool {
  if a.is_empty() || b.is_empty() {
    return false
  }
  let ab = @utf8.encode(a[:])
  let bb = @utf8.encode(b[:])
  if ab.length() != bb.length() {
    return false
  }
  @spec.eq(ab[:], bb[:])
}

///|
/// Verifies that when an `Origin` header is present, it strictly matches the
/// expected `admin.<BASE_DOMAIN>` origin (`scheme://host[:port]`).
pub fn verify_admin_origin(
  origin_header : String?,
  host_header : String,
  scheme : String,
) -> Bool {
  match origin_header {
    None => true
    Some(raw) => {
      let trimmed = raw.trim()
      if trimmed.is_empty() {
        return false
      }
      let expected = sanitize_origin(scheme, host_header)
      ascii_lower(trimmed) == expected
    }
  }
}

///|
fn authenticate_session(
  state : AppState,
  req : @http.RequestHeader,
  is_https : Bool,
) -> Result[(AdminSessionRow, UserRow), (Int32, String)] {
  let cookie_hdr = match req.headers.get(@http.CaseInsensitiveString("Cookie")) {
    Some(c) => c
    None => return Err((401, "authentication required"))
  }
  let raw_tok = match extract_session_cookie(cookie_hdr, is_https) {
    Some(t) => t
    None => return Err((401, "authentication required"))
  }
  let token_hash = state.crypto.hash_session_token(raw_tok)
  let session = match state.db.get_admin_session(token_hash) {
    Err(_) => return Err((503, "database error"))
    Ok(None) => return Err((401, "session expired or invalid"))
    Ok(Some(s)) => s
  }
  let user = match state.db.get_user_by_id(session.user_id) {
    Err(_) => return Err((503, "database error"))
    Ok(None) => {
      ignore(state.db.delete_admin_session(token_hash))
      return Err((401, "account no longer exists"))
    }
    Ok(Some(u)) => u
  }
  if !user.enabled || user.revoked_at is Some(_) {
    ignore(state.db.delete_admin_session(token_hash))
    return Err((401, "account disabled or revoked"))
  }
  Ok((session, user))
}

///|
fn verify_mutating_request(
  state : AppState,
  req : @http.RequestHeader,
  scheme : String,
  is_https : Bool,
) -> Result[(AdminSessionRow, UserRow), (Int32, String)] {
  let origin_hdr = req.headers.get(@http.CaseInsensitiveString("Origin"))
  let host_hdr = req.headers
    .get(@http.CaseInsensitiveString("Host"))
    .unwrap_or("")
  if !verify_admin_origin(origin_hdr, host_hdr, scheme) {
    return Err((403, "cross-origin request rejected"))
  }
  let (session, user) = match authenticate_session(state, req, is_https) {
    Ok(pair) => pair
    Err(e) => return Err(e)
  }
  let csrf_hdr = match
    req.headers.get(@http.CaseInsensitiveString("X-CSRF-Token")) {
    Some(v) => v.trim().to_owned()
    None => ""
  }
  if !constant_time_str_eq(csrf_hdr, session.csrf_token) {
    return Err((403, "invalid or missing CSRF token"))
  }
  Ok((session, user))
}

// ============================================================================
// JSON Body Parsing Helpers
// ============================================================================

///|
async fn read_json_object(
  conn : @http.ServerConnection,
) -> Result[Map[String, Json], (Int32, String)] {
  let raw = match read_bounded_server_body(conn, max_admin_json_body_bytes) {
    Ok(b) => b
    Err(_) => return Err((413, "request body too large"))
  }
  if raw.is_empty() {
    return Ok(Map([]))
  }
  let text = @utf8.decode(raw[:]) catch {
    _ => return Err((400, "request body must be valid UTF-8"))
  }
  if text.trim().is_empty() {
    return Ok(Map([]))
  }
  let parsed = @json.parse(text[:], preserve_number_repr=true) catch {
    _ => return Err((400, "invalid JSON body"))
  }
  match parsed {
    Object(m) => Ok(m)
    _ => Err((400, "JSON body must be an object"))
  }
}

///|
fn json_val_to_i64(val : Json) -> Int64? {
  match val {
    Number(n, repr~) =>
      match repr {
        Some(r) => {
          let trimmed = r.trim()
          let p : Int64? = try {
            Some(@string.parse_int64(trimmed, radix=10))
          } catch {
            _ => None
          }
          match p {
            Some(v) => Some(v)
            None => Some(n.to_int64())
          }
        }
        None => Some(n.to_int64())
      }
    String(s) => {
      let trimmed = s.trim()
      if trimmed.is_empty() {
        return None
      }
      try Some(@string.parse_int64(trimmed, radix=10)) catch {
        _ => None
      }
    }
    _ => None
  }
}

///|
fn json_str(obj : Map[String, Json], keys : Array[String]) -> String? {
  for k in keys {
    match obj.get(k) {
      Some(String(s)) => return Some(s)
      _ => ()
    }
  }
  None
}

///|
fn json_non_empty_str(obj : Map[String, Json], keys : Array[String]) -> String? {
  for k in keys {
    match obj.get(k) {
      Some(String(s)) => {
        let trimmed = s.trim().to_owned()
        if !trimmed.is_empty() {
          return Some(trimmed)
        }
      }
      _ => ()
    }
  }
  None
}

///|
fn json_opt_i64(obj : Map[String, Json], keys : Array[String]) -> Int64? {
  for k in keys {
    match obj.get(k) {
      Some(Null) | None => ()
      Some(v) =>
        match json_val_to_i64(v) {
          Some(n) => return Some(n)
          None => ()
        }
    }
  }
  None
}

///|
/// Parses an optional nullable quota field.
/// - `Ok(None)` = field omitted (do not change)
/// - `Ok(Some(None))` = explicitly cleared (`null` or `0`)
/// - `Ok(Some(Some(n)))` = positive quota `n` bytes
/// - `Err(msg)` = invalid or negative value
fn parse_quota_patch_field(
  obj : Map[String, Json],
  keys : Array[String],
) -> Result[Int64??, String] {
  for k in keys {
    match obj.get(k) {
      None => ()
      Some(Null) => return Ok(Some(None))
      Some(v) =>
        match json_val_to_i64(v) {
          Some(n) =>
            if n < 0L {
              return Err(k + " must be non-negative")
            } else if n == 0L {
              return Ok(Some(None))
            } else {
              return Ok(Some(Some(n)))
            }
          None => return Err(k + " must be an integer or null")
        }
    }
  }
  Ok(None)
}

///|
fn parse_path_id(raw : StringView) -> Int64? {
  if raw.is_empty() {
    return None
  }
  for c in raw {
    if c < '0' || c > '9' {
      return None
    }
  }
  let n : Int64? = try {
    Some(@string.parse_int64(raw, radix=10))
  } catch {
    _ => None
  }
  match n {
    Some(id) if id > 0L => Some(id)
    _ => None
  }
}

///|
fn is_valid_username(u : String) -> Bool {
  let len = u.length()
  if len < 1 || len > 64 {
    return false
  }
  for c in u {
    let ok = (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') ||
      c == '-' ||
      c == '_' ||
      c == '.' ||
      c == '@'
    if !ok {
      return false
    }
  }
  true
}

///|
fn is_valid_repo_prefix(prefix : String) -> Bool {
  if prefix.is_empty() {
    return true
  }
  if prefix.length() > 255 {
    return false
  }
  for c in prefix {
    let code = c.to_int()
    if code <= 0x20 ||
      code == 0x7F ||
      c == '\\' ||
      c == '?' ||
      c == '#' ||
      c == '%' ||
      c == ':' {
      return false
    }
  }
  for seg in prefix.split("/") {
    if seg.is_empty() || seg == "." || seg == ".." {
      return false
    }
  }
  true
}

///|
fn generate_prefixed_hex_id(
  prefix : String,
  num_bytes : Int32,
) -> String raise CryptoError {
  let raw = random_bytes(num_bytes)
  prefix + @hex.encode(raw[:])
}

// ============================================================================
// Domain Entity JSON Serializers
// ============================================================================

///|
fn user_to_json(u : UserRow) -> Json {
  Json::object(
    Map([
      ("id", i64_json(u.id)),
      ("username", Json::string(u.username)),
      ("role", Json::string(u.role)),
      ("enabled", Json::boolean(u.enabled && u.revoked_at is None)),
      ("monthly_quota_bytes", opt_i64_json(u.monthly_quota_bytes)),
      ("total_quota_bytes", opt_i64_json(u.total_quota_bytes)),
      ("created_at", Json::string(unix_sec_to_iso8601(u.created_at))),
      ("updated_at", Json::string(unix_sec_to_iso8601(u.updated_at))),
    ]),
  )
}

///|
fn auth_session_to_json(
  user : UserRow,
  csrf_token : String,
  base_domain : String,
) -> Json {
  Json::object(
    Map([
      ("user", user_to_json(user)),
      ("csrf_token", Json::string(csrf_token)),
      ("base_domain", Json::string(base_domain)),
    ]),
  )
}

///|
fn key_to_json(
  k : AccessKeyRow,
  owner_username : String,
  issuer_username : String,
) -> Json {
  let login_user = k.login_username.unwrap_or("")
  let slug = k.subdomain_slug.unwrap_or("")
  let m : Map[String, Json] = Map([
    ("id", i64_json(k.id)),
    ("user_id", i64_json(k.user_id)),
    ("username", Json::string(owner_username)),
    ("issued_by_username", Json::string(issuer_username)),
    ("kind", Json::string(key_kind_to_str(k.kind))),
    ("name", Json::string(k.name)),
    ("login_username", Json::string(login_user)),
    ("key_username", Json::string(login_user)),
    ("subdomain_slug", Json::string(slug)),
    ("slug", Json::string(slug)),
    ("bound_upstream_cred_id", opt_i64_json(k.bound_upstream_cred_id)),
    ("share_registry", Json::string(k.share_registry.unwrap_or(""))),
    ("share_repository", Json::string(k.share_repository.unwrap_or(""))),
    ("admin_quota_bytes", opt_i64_json(k.admin_quota_bytes)),
    ("user_quota_bytes", opt_i64_json(k.user_quota_bytes)),
    ("used_bytes", i64_json(k.used_bytes)),
    ("reserved_bytes", i64_json(k.reserved_bytes)),
    ("expires_at", opt_ts_json(k.expires_at)),
    ("enabled", Json::boolean(k.enabled && k.revoked_at is None)),
    ("last_used_at", opt_ts_json(k.last_used_at)),
    ("created_at", Json::string(unix_sec_to_iso8601(k.created_at))),
  ])
  Json::object(m)
}

///|
/// Serializes an upstream credential for API responses.
/// NEVER includes `secret_nonce`, `secret_ciphertext`, or plaintext PAT.
fn upstream_cred_to_json(c : UpstreamCredRow, owner_username : String) -> Json {
  let display_name = if !c.name.is_empty() {
    c.name
  } else if !c.repo_prefix.is_empty() {
    c.registry + "/" + c.repo_prefix
  } else {
    c.registry + " (" + c.username + ")"
  }
  Json::object(
    Map([
      ("id", i64_json(c.id)),
      ("user_id", i64_json(c.user_id)),
      ("username", Json::string(owner_username)),
      ("name", Json::string(display_name)),
      ("registry", Json::string(c.registry)),
      ("repo_prefix", Json::string(c.repo_prefix)),
      ("upstream_username", Json::string(c.username)),
      ("version", i64_json(c.version.to_int64())),
      ("enabled", Json::boolean(c.enabled && c.revoked_at is None)),
      ("created_at", Json::string(unix_sec_to_iso8601(c.created_at))),
      ("updated_at", Json::string(unix_sec_to_iso8601(c.updated_at))),
    ]),
  )
}

///|
fn normalize_event_outcome(raw : String, status_code : Int32) -> String {
  if status_code == 404 && (raw == "not_found" || raw == "upstream_error") {
    return "not_found"
  }
  match raw {
    "completed" | "head_ok" | "not_modified" => "ok"
    "not_found" => "not_found"
    "client_disconnected" | "aborted" => "client_abort"
    "upstream_timeout"
    | "upstream_truncated"
    | "upstream_cdn_unauthorized"
    | "upstream_unauthorized" => "upstream_error"
    other => other
  }
}

///|
fn build_username_map(db : Db) -> Map[Int64, String] {
  let m : Map[Int64, String] = Map([])
  match db.list_users() {
    Ok(users) =>
      for u in users {
        m[u.id] = u.username
      }
    Err(_) => ()
  }
  m
}

///|
fn build_key_name_map(db : Db) -> Map[Int64, String] {
  let m : Map[Int64, String] = Map([])
  match db.list_access_keys() {
    Ok(keys) =>
      for k in keys {
        m[k.id] = if !k.name.is_empty() {
          k.name
        } else {
          key_kind_to_str(k.kind) + "#" + k.id.to_string()
        }
      }
    Err(_) => ()
  }
  m
}

// ============================================================================
// Endpoint Handlers
// ============================================================================

///|
async fn handle_admin_login(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  client_ip : String,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let origin_hdr = req.headers.get(@http.CaseInsensitiveString("Origin"))
  let host_hdr = req.headers
    .get(@http.CaseInsensitiveString("Host"))
    .unwrap_or("")
  if !verify_admin_origin(origin_hdr, host_hdr, scheme) {
    send_admin_error(conn, false, is_https, 403, "cross-origin request rejected")
    return
  }
  let now = now_sec()
  if !state.admin_login_limiter.allow(client_ip, now~) {
    send_admin_error(
      conn, false, is_https, 429, "too many login attempts, please retry later",
    )
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let username = match json_non_empty_str(obj, ["username"]) {
    Some(u) => u
    None => {
      send_admin_error(conn, false, is_https, 400, "username is required")
      return
    }
  }
  let password = match json_str(obj, ["password"]) {
    Some(p) if !p.is_empty() => p
    _ => {
      send_admin_error(conn, false, is_https, 400, "password is required")
      return
    }
  }
  let user = match state.db.get_user_by_username(username) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 401, "invalid username or password")
      return
    }
    Ok(Some(u)) => u
  }
  if !user.enabled ||
    user.revoked_at is Some(_) ||
    !verify_password(password, user.password_hash) {
    send_admin_error(conn, false, is_https, 401, "invalid username or password")
    return
  }
  let raw_session_token = random_token_b64url(32) catch {
    _ => {
      send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
      return
    }
  }
  let csrf_token = random_token_b64url(32) catch {
    _ => {
      send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
      return
    }
  }
  let token_hash = state.crypto.hash_session_token(raw_session_token)
  ignore(state.db.prune_expired_sessions(now~))
  match
    state.db.create_admin_session(
      token_hash,
      user.id,
      csrf_token,
      now + admin_session_ttl_sec,
      now~,
    ) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to create session")
      return
    }
    Ok(_) => ()
  }
  let cookie = build_session_cookie(
    raw_session_token, is_https, admin_session_ttl_sec,
  )
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    auth_session_to_json(user, csrf_token, state.config.base_domain),
    extra=[("X-CSRF-Token", csrf_token)],
    cookies=[cookie],
  )
}

///|
async fn handle_admin_logout(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (session, _) = match verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  ignore(state.db.delete_admin_session(session.token_hash))
  let clear_cookie = build_session_cookie("", is_https, 0L)
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("ok", Json::boolean(true))])),
    cookies=[clear_cookie],
  )
}

///|
async fn handle_admin_get_me(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (session, user) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    auth_session_to_json(user, session.csrf_token, state.config.base_domain),
    extra=[("X-CSRF-Token", session.csrf_token)],
  )
}

///|
async fn handle_admin_change_password(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (session, user) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let current_pw = match json_str(obj, ["current_password", "currentPassword"]) {
    Some(p) if !p.is_empty() => p
    _ => {
      send_admin_error(conn, false, is_https, 400, "current_password is required")
      return
    }
  }
  let new_pw = match json_str(obj, ["new_password", "newPassword"]) {
    Some(p) if p.length() >= 6 => p
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "new_password must be at least 6 characters",
      )
      return
    }
  }
  if !verify_password(current_pw, user.password_hash) {
    send_admin_error(conn, false, is_https, 400, "current password is incorrect")
    return
  }
  let new_hash = hash_password(new_pw) catch {
    _ => {
      send_admin_error(conn, false, is_https, 500, "password hashing failed")
      return
    }
  }
  match state.db.update_user(user.id, password_hash=Some(new_hash)) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to update password")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "user not found")
      return
    }
    Ok(Some(_)) => ()
  }
  ignore(state.db.delete_other_admin_sessions(user.id, session.token_hash))
  match
    state.db.update_default_personal_key_secret(
      state.crypto,
      user.id,
      user.username,
      new_pw,
    ) {
    Ok(Some(kid)) => state.token_store.evict_key(kid)
    _ => ()
  }
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("ok", Json::boolean(true))])),
  )
}

///|
async fn handle_admin_stats_overview(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, user) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  let scope_uid : Int64? = if user.role == "admin" {
    None
  } else {
    Some(user.id)
  }
  let now = now_sec()
  let period = unix_sec_to_utc_ym(now)
  let utc_day_start = (now / 86400L) * 86400L
  let overview = match
    state.db.get_overview_stats(period~, user_id=scope_uid) {
    Ok(s) => s
    Err(_) => {
      send_admin_error(conn, is_head, is_https, 500, "failed to query stats")
      return
    }
  }
  let today_bytes = match
    state.db.get_today_bytes(utc_day_start, user_id=scope_uid) {
    Ok(n) => n
    Err(_) => 0L
  }
  let user_rows = match
    state.db.list_user_usage_summaries(period, user_id=scope_uid) {
    Ok(rows) => rows
    Err(_) => {
      send_admin_error(
        conn, is_head, is_https, 500, "failed to query user usage",
      )
      return
    }
  }
  let users_json : Array[Json] = []
  for row in user_rows {
    users_json.push(
      Json::object(
        Map([
          ("user_id", i64_json(row.user_id)),
          ("username", Json::string(row.username)),
          ("role", Json::string(row.role)),
          ("enabled", Json::boolean(row.enabled)),
          ("month_used_bytes", i64_json(row.month_used_bytes)),
          ("total_used_bytes", i64_json(row.total_used_bytes)),
          ("monthly_quota_bytes", opt_i64_json(row.monthly_quota_bytes)),
          ("total_quota_bytes", opt_i64_json(row.total_quota_bytes)),
        ]),
      ),
    )
  }
  let payload = Json::object(
    Map([
      ("today_bytes", i64_json(today_bytes)),
      ("month_bytes", i64_json(overview.month_used_bytes)),
      ("total_bytes", i64_json(overview.total_used_bytes)),
      ("total_users", i64_json(overview.total_users)),
      ("active_keys", i64_json(overview.active_keys)),
      ("active_transfers", i64_json(overview.active_transfers)),
      ("total_used_bytes", i64_json(overview.total_used_bytes)),
      ("month_used_bytes", i64_json(overview.month_used_bytes)),
      ("total_reserved_bytes", i64_json(overview.total_reserved_bytes)),
      ("total_events", i64_json(overview.total_events)),
      ("users", Json::array(users_json)),
    ]),
  )
  send_admin_json(conn, is_head, is_https, 200, payload)
}

///|
async fn handle_admin_get_events(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  raw_query : String,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, user) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  let mut limit : Int32 = 50
  for pair in parse_query_params(raw_query[:]) {
    if pair.0 == "limit" {
      let parsed : Int32? = try {
        Some(@string.parse_int(pair.1[:], radix=10))
      } catch {
        _ => None
      }
      match parsed {
        Some(n) =>
          if n < 1 {
            limit = 1
          } else if n > 200 {
            limit = 200
          } else {
            limit = n
          }
        None => ()
      }
    }
  }
  let scope_uid : Int64? = if user.role == "admin" {
    None
  } else {
    Some(user.id)
  }
  let rows = match state.db.list_pull_events(limit~, user_id=scope_uid) {
    Ok(r) => r
    Err(_) => {
      send_admin_error(conn, is_head, is_https, 500, "failed to load events")
      return
    }
  }
  let usernames = build_username_map(state.db)
  let key_names = build_key_name_map(state.db)
  let items : Array[Json] = []
  for ev in rows {
    let uname = match ev.user_id {
      Some(uid) => usernames.get(uid).unwrap_or("")
      None => ""
    }
    let kname = match ev.access_key_id {
      Some(kid) => key_names.get(kid).unwrap_or("")
      None => ""
    }
    items.push(
      Json::object(
        Map([
          ("id", i64_json(ev.id)),
          ("request_id", Json::string(ev.request_id)),
          ("username", Json::string(uname)),
          ("key_name", Json::string(kname)),
          ("registry", Json::string(ev.registry)),
          ("repo", Json::string(ev.repo)),
          ("kind", Json::string(ev.kind)),
          ("bytes", i64_json(ev.bytes)),
          ("status_code", i64_json(ev.status_code.to_int64())),
          ("upstream_status", i64_json(ev.upstream_status.to_int64())),
          (
            "outcome",
            Json::string(normalize_event_outcome(ev.outcome, ev.status_code)),
          ),
          ("duration_ms", i64_json(ev.duration_ms)),
          ("client_ip", Json::string(ev.client_ip)),
          ("created_at", Json::string(unix_sec_to_iso8601(ev.created_at))),
        ]),
      ),
    )
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    Json::object(Map([("events", Json::array(items))])),
  )
}

// ============================================================================
// Access Keys Endpoints
// ============================================================================

///|
async fn handle_admin_list_keys(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, user) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  let scope_uid : Int64? = if user.role == "admin" {
    None
  } else {
    Some(user.id)
  }
  let rows = match state.db.list_access_keys(user_id=scope_uid) {
    Ok(r) => r
    Err(_) => {
      send_admin_error(conn, is_head, is_https, 500, "failed to list keys")
      return
    }
  }
  let usernames = build_username_map(state.db)
  let items : Array[Json] = []
  for k in rows {
    if k.revoked_at is Some(_) {
      continue
    }
    let owner = usernames.get(k.user_id).unwrap_or("")
    let issuer = usernames.get(k.issued_by_user_id).unwrap_or("")
    items.push(key_to_json(k, owner, issuer))
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    Json::object(Map([("keys", Json::array(items))])),
  )
}

///|
async fn handle_admin_create_key(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let is_admin = actor.role == "admin"
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let kind_raw = match json_non_empty_str(obj, ["kind", "type"]) {
    Some(k) => k
    None => {
      send_admin_error(conn, false, is_https, 400, "kind is required")
      return
    }
  }
  let kind = match key_kind_from_str(kind_raw) {
    Some(k) => k
    None => {
      send_admin_error(
        conn, false, is_https, 400, "invalid key kind (expected personal, mirror, passthrough, or share)",
      )
      return
    }
  }
  if kind is Share && !is_admin {
    send_admin_error(
      conn, false, is_https, 403, "only administrators can create share keys",
    )
    return
  }
  if !is_admin && obj.contains("admin_quota_bytes") {
    send_admin_error(
      conn, false, is_https, 403, "only administrators can set admin_quota_bytes",
    )
    return
  }
  // Resolve target owner user_id
  let requested_uid = json_opt_i64(obj, ["user_id", "userId"])
  if !is_admin {
    match requested_uid {
      Some(uid) if uid != actor.id => {
        send_admin_error(
          conn, false, is_https, 403, "cannot create access key for another user",
        )
        return
      }
      _ => ()
    }
  }
  // Parse quotas
  let explicit_admin_q = match
    parse_quota_patch_field(obj, ["admin_quota_bytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let explicit_user_q = match
    parse_quota_patch_field(obj, ["user_quota_bytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let generic_q = match
    parse_quota_patch_field(obj, ["quota_bytes", "quotaBytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let admin_quota_bytes : Int64? = if is_admin {
    match explicit_admin_q {
      Some(q) => q
      None =>
        match generic_q {
          Some(q) => q
          None => None
        }
    }
  } else {
    None
  }
  let user_quota_bytes : Int64? = if is_admin {
    match explicit_user_q {
      Some(q) => q
      None => None
    }
  } else {
    match explicit_user_q {
      Some(q) => q
      None =>
        match generic_q {
          Some(q) => q
          None => None
        }
    }
  }
  let now = now_sec()
  let expires_at : Int64? = match
    json_opt_i64(obj, ["expires_in_seconds", "expiresInSeconds"]) {
    Some(secs) =>
      if secs <= 0L {
        send_admin_error(
          conn, false, is_https, 400, "expires_in_seconds must be positive",
        )
        return
      } else {
        Some(now + secs)
      }
    None =>
      match json_opt_i64(obj, ["expires_at", "expiresAt"]) {
        Some(ts) =>
          if ts <= now {
            send_admin_error(
              conn, false, is_https, 400, "expires_at must be in the future",
            )
            return
          } else {
            Some(ts)
          }
        None => None
      }
  }
  let mut target_user_id = requested_uid.unwrap_or(actor.id)
  let raw_name = json_non_empty_str(obj, ["name"]).unwrap_or("")
  let mut login_username : String? = None
  let mut login_secret : String? = None
  let mut subdomain_slug : String? = None
  let mut bound_upstream_cred_id : Int64? = None
  let mut share_registry : String? = None
  let mut share_repository : String? = None
  match kind {
    Personal => {
      let lu = generate_prefixed_hex_id("rdk_", 6) catch {
        _ => {
          send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
          return
        }
      }
      let sec = random_token_b64url(32) catch {
        _ => {
          send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
          return
        }
      }
      login_username = Some(lu)
      login_secret = Some(sec)
    }
    Share => {
      let cid = match
        json_opt_i64(obj, ["bound_upstream_cred_id", "boundUpstreamCredId"]) {
        Some(id) if id > 0L => id
        _ => {
          send_admin_error(
            conn, false, is_https, 400, "share key requires bound_upstream_cred_id",
          )
          return
        }
      }
      let cred = match state.db.get_upstream_cred_by_id(cid) {
        Err(_) => {
          send_admin_error(conn, false, is_https, 503, "database error")
          return
        }
        Ok(None) => {
          send_admin_error(
            conn, false, is_https, 404, "bound upstream credential not found",
          )
          return
        }
        Ok(Some(c)) => c
      }
      if !cred.enabled || cred.revoked_at is Some(_) {
        send_admin_error(
          conn, false, is_https, 400, "bound upstream credential is inactive or revoked",
        )
        return
      }
      if requested_uid is None {
        target_user_id = cred.user_id
      }
      if cred.user_id != actor.id && cred.user_id != target_user_id {
        send_admin_error(
          conn, false, is_https, 400, "bound upstream credential must belong to the issuing admin or target user",
        )
        return
      }
      let raw_reg = match
        json_non_empty_str(obj, ["share_registry", "shareRegistry", "registry"]) {
        Some(r) => r
        None => {
          send_admin_error(
            conn, false, is_https, 400, "share key requires share_registry",
          )
          return
        }
      }
      let raw_repo = match
        json_non_empty_str(
          obj, ["share_repository", "shareRepository", "repository"],
        ) {
        Some(r) => r.trim(chars=" \t\r\n").to_owned()
        None => {
          send_admin_error(
            conn, false, is_https, 400, "share key requires share_repository",
          )
          return
        }
      }
      let spec = match state.resolve_registry_spec(raw_reg) {
        Some(s) if s.allow_managed_private => s
        _ => {
          send_admin_error(
            conn, false, is_https, 400, "share_registry does not support managed private credentials",
          )
          return
        }
      }
      if @core.canonicalize_registry(cred.registry) != spec.canonical_host {
        send_admin_error(
          conn, false, is_https, 400, "share_registry does not match bound upstream credential registry",
        )
        return
      }
      let norm_repo = match @core.normalize_repo_scope(raw_repo) {
        Some(s) => s
        None => {
          send_admin_error(
            conn, false, is_https, 400, "invalid share_repository format (use org/repo, org/*, or comma-separated list; bare * is forbidden)",
          )
          return
        }
      }
      if !@core.repo_scope_within_prefix(cred.repo_prefix, norm_repo) {
        send_admin_error(
          conn, false, is_https, 400, "share_repository is outside bound upstream credential repo_prefix",
        )
        return
      }
      let lu = generate_prefixed_hex_id("share_", 6) catch {
        _ => {
          send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
          return
        }
      }
      let sec = random_token_b64url(32) catch {
        _ => {
          send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
          return
        }
      }
      bound_upstream_cred_id = Some(cid)
      share_registry = Some(spec.canonical_host)
      share_repository = Some(norm_repo)
      login_username = Some(lu)
      login_secret = Some(sec)
    }
    Mirror | Passthrough => {
      let slug_input = match
        json_non_empty_str(obj, ["subdomain_slug", "slug"]) {
        Some(s) => ascii_lower(s[:])
        None =>
          generate_prefixed_hex_id("k", 5) catch {
            _ => {
              send_admin_error(conn, false, is_https, 500, "CSPRNG unavailable")
              return
            }
          }
      }
      if !@core.is_valid_new_slug(slug_input) {
        send_admin_error(
          conn, false, is_https, 400, "invalid or reserved subdomain_slug",
        )
        return
      }
      match state.db.get_access_key_by_slug(slug_input) {
        Err(_) => {
          send_admin_error(conn, false, is_https, 503, "database error")
          return
        }
        Ok(Some(_)) => {
          send_admin_error(
            conn, false, is_https, 409, "subdomain_slug is already in use",
          )
          return
        }
        Ok(None) => ()
      }
      subdomain_slug = Some(slug_input)
    }
  }
  let target_user = match state.db.get_user_by_id(target_user_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "target user not found")
      return
    }
    Ok(Some(u)) => u
  }
  if !target_user.enabled || target_user.revoked_at is Some(_) {
    send_admin_error(
      conn, false, is_https, 400, "target user is disabled or revoked",
    )
    return
  }
  let final_name = if !raw_name.is_empty() {
    raw_name
  } else {
    match kind {
      Personal => login_username.unwrap_or("personal")
      Share => "share:" + share_repository.unwrap_or("")
      Mirror => "mirror:" + subdomain_slug.unwrap_or("")
      Passthrough => "passthrough:" + subdomain_slug.unwrap_or("")
    }
  }
  let created = match
    state.db.create_access_key(
      state.crypto,
      target_user.id,
      actor.id,
      kind,
      name=final_name,
      login_username~,
      login_secret~,
      subdomain_slug~,
      bound_upstream_cred_id~,
      share_registry~,
      share_repository~,
      admin_quota_bytes~,
      user_quota_bytes~,
      expires_at~,
      now~,
    ) {
    Ok(k) => k
    Err(e) => {
      let st : Int32 = if e.code == 19 { 400 } else { 500 }
      send_admin_error(conn, false, is_https, st, e.message)
      return
    }
  }
  let resp_map : Map[String, Json] = Map([
    ("key", key_to_json(created, target_user.username, actor.username)),
  ])
  match login_secret {
    Some(sec) => {
      resp_map["login_secret"] = Json::string(sec)
      resp_map["secret"] = Json::string(sec)
    }
    None => ()
  }
  match created.login_username {
    Some(lu) => resp_map["key_username"] = Json::string(lu)
    None => ()
  }
  send_admin_json(conn, false, is_https, 201, Json::object(resp_map))
}

///|
async fn handle_admin_patch_key(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  key_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let existing = match state.db.get_access_key_by_id(key_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "access key not found")
      return
    }
    Ok(Some(k)) => k
  }
  let is_admin = actor.role == "admin"
  if !is_admin && existing.user_id != actor.id {
    send_admin_error(conn, false, is_https, 403, "forbidden")
    return
  }
  if existing.revoked_at is Some(_) {
    send_admin_error(
      conn, false, is_https, 409, "revoked access key cannot be modified",
    )
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if !is_admin && obj.contains("admin_quota_bytes") {
    send_admin_error(
      conn, false, is_https, 403, "only administrators can modify admin_quota_bytes",
    )
    return
  }
  let enabled_opt : Bool? = match obj.get("enabled") {
    Some(True) => Some(true)
    Some(False) => Some(false)
    Some(_) => {
      send_admin_error(conn, false, is_https, 400, "enabled must be a boolean")
      return
    }
    None =>
      match obj.get("disabled") {
        Some(True) => Some(false)
        Some(False) => Some(true)
        _ => None
      }
  }
  let admin_q_opt = match parse_quota_patch_field(obj, ["admin_quota_bytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let user_q_opt = match parse_quota_patch_field(obj, ["user_quota_bytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let now = now_sec()
  let expires_opt : Int64?? = if obj.contains("expires_at") {
    match obj.get("expires_at") {
      Some(Null) => Some(None)
      Some(v) =>
        match json_val_to_i64(v) {
          Some(ts) if ts > now => Some(Some(ts))
          _ => {
            send_admin_error(
              conn, false, is_https, 400, "expires_at must be a future timestamp or null",
            )
            return
          }
        }
      None => None
    }
  } else if obj.contains("expires_in_seconds") {
    match obj.get("expires_in_seconds") {
      Some(Null) => Some(None)
      Some(v) =>
        match json_val_to_i64(v) {
          Some(s) if s > 0L => Some(Some(now + s))
          _ => {
            send_admin_error(
              conn, false, is_https, 400, "expires_in_seconds must be positive or null",
            )
            return
          }
        }
      None => None
    }
  } else {
    None
  }
  let updated = match
    state.db.update_access_key(
      key_id,
      enabled=enabled_opt,
      admin_quota_bytes=if is_admin { admin_q_opt } else { None },
      user_quota_bytes=user_q_opt,
      expires_at=expires_opt,
      now~,
    ) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to update access key")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "access key not found")
      return
    }
    Ok(Some(k)) => k
  }
  // Evict cached active tokens immediately on key changes (especially disable!)
  state.token_store.evict_key(key_id)
  let usernames = build_username_map(state.db)
  let owner = usernames.get(updated.user_id).unwrap_or("")
  let issuer = usernames.get(updated.issued_by_user_id).unwrap_or("")
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("key", key_to_json(updated, owner, issuer))])),
  )
}

///|
async fn handle_admin_delete_key(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  key_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let existing = match state.db.get_access_key_by_id(key_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "access key not found")
      return
    }
    Ok(Some(k)) => k
  }
  if actor.role != "admin" && existing.user_id != actor.id {
    send_admin_error(conn, false, is_https, 403, "forbidden")
    return
  }
  match state.db.revoke_access_key(key_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to revoke access key")
      return
    }
    Ok(false) => {
      send_admin_error(conn, false, is_https, 404, "access key not found")
      return
    }
    Ok(true) => ()
  }
  state.token_store.evict_key(key_id)
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("ok", Json::boolean(true))])),
  )
}

// ============================================================================
// Upstream Credentials (GHCR PATs) Endpoints
// ============================================================================

///|
async fn handle_admin_list_creds(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, user) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  let scope_uid : Int64? = if user.role == "admin" {
    None
  } else {
    Some(user.id)
  }
  let rows = match state.db.list_upstream_creds(user_id=scope_uid) {
    Ok(r) => r
    Err(_) => {
      send_admin_error(
        conn, is_head, is_https, 500, "failed to list upstream credentials",
      )
      return
    }
  }
  let usernames = build_username_map(state.db)
  let items : Array[Json] = []
  for c in rows {
    if c.revoked_at is Some(_) {
      continue
    }
    let owner = usernames.get(c.user_id).unwrap_or("")
    items.push(upstream_cred_to_json(c, owner))
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    Json::object(Map([("creds", Json::array(items))])),
  )
}

///|
async fn handle_admin_create_cred(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let is_admin = actor.role == "admin"
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let requested_uid = json_opt_i64(obj, ["user_id", "userId"])
  if !is_admin {
    match requested_uid {
      Some(uid) if uid != actor.id => {
        send_admin_error(
          conn, false, is_https, 403, "cannot create upstream credential for another user",
        )
        return
      }
      _ => ()
    }
  }
  let target_uid = requested_uid.unwrap_or(actor.id)
  let target_user = match state.db.get_user_by_id(target_uid) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "target user not found")
      return
    }
    Ok(Some(u)) => u
  }
  if !target_user.enabled || target_user.revoked_at is Some(_) {
    send_admin_error(
      conn, false, is_https, 400, "target user is disabled or revoked",
    )
    return
  }
  let raw_reg = json_non_empty_str(obj, ["registry"]).unwrap_or("ghcr.io")
  let spec = match state.resolve_registry_spec(raw_reg) {
    Some(s) if s.allow_managed_private => s
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "registry does not support managed private credentials",
      )
      return
    }
  }
  let raw_prefix = json_str(obj, ["repo_prefix", "repoPrefix"]).unwrap_or("")
  let clean_prefix = ascii_lower(raw_prefix.trim().trim(chars="/"))
  if !is_valid_repo_prefix(clean_prefix) {
    send_admin_error(conn, false, is_https, 400, "invalid repo_prefix")
    return
  }
  let up_user = match
    json_non_empty_str(obj, ["upstream_username", "username"]) {
    Some(u) => u
    None => {
      send_admin_error(
        conn, false, is_https, 400, "upstream_username is required",
      )
      return
    }
  }
  let pat = match
    json_non_empty_str(obj, ["password", "pat", "token", "secret"]) {
    Some(p) => p
    None => {
      send_admin_error(conn, false, is_https, 400, "password (PAT) is required")
      return
    }
  }
  let name = json_non_empty_str(obj, ["name"]).unwrap_or("")
  let created = match
    state.db.create_upstream_cred(
      state.crypto,
      target_user.id,
      spec.canonical_host,
      clean_prefix,
      up_user,
      pat,
      name~,
    ) {
    Ok(c) => c
    Err(e) => {
      send_admin_error(conn, false, is_https, 500, e.message)
      return
    }
  }
  send_admin_json(
    conn,
    false,
    is_https,
    201,
    Json::object(
      Map([("cred", upstream_cred_to_json(created, target_user.username))]),
    ),
  )
}

///|
async fn handle_admin_delete_cred(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  cred_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let existing = match state.db.get_upstream_cred_by_id(cred_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(
        conn, false, is_https, 404, "upstream credential not found",
      )
      return
    }
    Ok(Some(c)) => c
  }
  if actor.role != "admin" && existing.user_id != actor.id {
    send_admin_error(conn, false, is_https, 403, "forbidden")
    return
  }
  match state.db.revoke_upstream_cred(cred_id) {
    Err(_) => {
      send_admin_error(
        conn, false, is_https, 500, "failed to revoke upstream credential",
      )
      return
    }
    Ok(false) => {
      send_admin_error(
        conn, false, is_https, 404, "upstream credential not found",
      )
      return
    }
    Ok(true) => ()
  }
  state.token_store.evict_cred(cred_id)
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("ok", Json::boolean(true))])),
  )
}

///|
async fn handle_admin_test_cred(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  cred_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let cred = match state.db.get_upstream_cred_by_id(cred_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(
        conn, false, is_https, 404, "upstream credential not found",
      )
      return
    }
    Ok(Some(c)) => c
  }
  if actor.role != "admin" && cred.user_id != actor.id {
    send_admin_error(conn, false, is_https, 403, "forbidden")
    return
  }
  let pat = match decrypt_active_upstream_cred(state.crypto, cred) {
    Some(p) => p
    None => {
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(
          Map([
            ("ok", Json::boolean(false)),
            ("status_code", i64_json(400L)),
            ("message", Json::string("credential is inactive or revoked")),
          ]),
        ),
      )
      return
    }
  }
  let spec = match state.resolve_registry_spec(cred.registry) {
    Some(s) if !s.token_url.is_empty() => s
    _ => {
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(
          Map([
            ("ok", Json::boolean(false)),
            ("status_code", i64_json(400L)),
            ("message", Json::string("registry token endpoint is unavailable")),
          ]),
        ),
      )
      return
    }
  }
  let qs = StringBuilder()
  qs.write_string("service=")
  qs.write_string(url_encode_query(spec.service_name))
  if !cred.repo_prefix.is_empty() && cred.repo_prefix.contains_char('/') {
    qs.write_string("&scope=")
    qs.write_string(url_encode_query("repository:" + cred.repo_prefix + ":pull"))
  }
  let sep = if spec.token_url.contains_char('?') { "&" } else { "?" }
  let probe_url = spec.token_url + sep + qs.to_string()
  let parsed = match
    validate_outbound_url(
      probe_url,
      allow_private_upstream=state.config.allow_private_upstream,
    ) {
    Ok(u) => u
    Err(_) => {
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(
          Map([
            ("ok", Json::boolean(false)),
            ("status_code", i64_json(502L)),
            (
              "message",
              Json::string("upstream token URL blocked by SSRF policy"),
            ),
          ]),
        ),
      )
      return
    }
  }
  let up_conn = match
    open_pinned_upstream_conn(parsed, state.config.allow_private_upstream) {
    Ok(c) => c
    Err(_) => {
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(
          Map([
            ("ok", Json::boolean(false)),
            ("status_code", i64_json(502L)),
            (
              "message",
              Json::string("failed to connect to upstream token service"),
            ),
          ]),
        ),
      )
      return
    }
  }
  defer up_conn.close()
  let headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Accept"), "application/json"),
    (@http.CaseInsensitiveString("Accept-Encoding"), "identity"),
    (
      @http.CaseInsensitiveString("Authorization"),
      encode_basic_auth(cred.username, pat),
    ),
  ])
  let res = @async.with_timeout(header_timeout_ms, () => {
    up_conn.request(Get, parsed.path_and_query[:], extra_headers=headers)
    up_conn.end_request()
  }) catch {
    _ => {
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(
          Map([
            ("ok", Json::boolean(false)),
            ("status_code", i64_json(504L)),
            ("message", Json::string("upstream token probe timed out")),
          ]),
        ),
      )
      return
    }
  }
  let (ok, message) : (Bool, String) = if res.code == 200 {
    (true, "upstream authentication succeeded")
  } else if res.code >= 300 && res.code < 400 {
    (false, "upstream token endpoint returned disallowed redirect")
  } else if res.code == 401 || res.code == 403 {
    (false, "upstream rejected credentials")
  } else if res.code == 404 {
    (false, "upstream repository or token endpoint not found")
  } else {
    (false, "upstream returned HTTP " + res.code.to_string())
  }
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(
      Map([
        ("ok", Json::boolean(ok)),
        ("status_code", i64_json(res.code.to_int64())),
        ("message", Json::string(message)),
      ]),
    ),
  )
}

// ============================================================================
// Admin-Only Endpoints (Users & Settings)
// ============================================================================

///|
async fn handle_admin_list_users(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, actor) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, is_head, is_https, 403, "admin role required")
    return
  }
  let users = match state.db.list_users() {
    Ok(list) => list
    Err(_) => {
      send_admin_error(conn, is_head, is_https, 500, "failed to list users")
      return
    }
  }
  let items : Array[Json] = []
  for u in users {
    items.push(user_to_json(u))
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    Json::object(Map([("users", Json::array(items))])),
  )
}

///|
async fn handle_admin_create_user(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let username = match json_non_empty_str(obj, ["username"]) {
    Some(u) if is_valid_username(u) => u
    Some(_) => {
      send_admin_error(conn, false, is_https, 400, "invalid username format")
      return
    }
    None => {
      send_admin_error(conn, false, is_https, 400, "username is required")
      return
    }
  }
  let password = match json_str(obj, ["password"]) {
    Some(p) if p.length() >= 6 => p
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "password must be at least 6 characters",
      )
      return
    }
  }
  let role = match json_non_empty_str(obj, ["role"]) {
    None => "user"
    Some("user") => "user"
    Some("admin") => "admin"
    Some(_) => {
      send_admin_error(
        conn, false, is_https, 400, "role must be 'user' or 'admin'",
      )
      return
    }
  }
  let monthly_quota_bytes : Int64? = match
    parse_quota_patch_field(obj, ["monthly_quota_bytes", "monthlyQuotaBytes"]) {
    Ok(Some(v)) => v
    Ok(None) => None
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let total_quota_bytes : Int64? = match
    parse_quota_patch_field(obj, ["total_quota_bytes", "totalQuotaBytes"]) {
    Ok(Some(v)) => v
    Ok(None) => None
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  match state.db.get_user_by_username(username) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(Some(_)) => {
      send_admin_error(conn, false, is_https, 409, "username already exists")
      return
    }
    Ok(None) => ()
  }
  let pw_hash = hash_password(password) catch {
    _ => {
      send_admin_error(conn, false, is_https, 500, "password hashing failed")
      return
    }
  }
  let created = match
    state.db.create_user(
      username,
      pw_hash,
      role~,
      monthly_quota_bytes~,
      total_quota_bytes~,
    ) {
    Ok(u) => u
    Err(e) => {
      let st : Int32 = if e.code == 19 { 409 } else { 500 }
      send_admin_error(conn, false, is_https, st, e.message)
      return
    }
  }
  // Provision a default personal access key bound to (username, HMAC(password))
  // so `docker login` works immediately with fast HMAC verification (never Argon2id on /v2/auth).
  ignore(
    state.db.create_access_key(
      state.crypto,
      created.id,
      actor.id,
      @core.KeyKind::Personal,
      name="default",
      login_username=Some(created.username),
      login_secret=Some(password),
    ),
  )
  send_admin_json(
    conn,
    false,
    is_https,
    201,
    Json::object(Map([("user", user_to_json(created))])),
  )
}

///|
async fn handle_admin_patch_user(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  user_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  let existing = match state.db.get_user_by_id(user_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "user not found")
      return
    }
    Ok(Some(u)) => u
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let enabled_opt : Bool? = match obj.get("enabled") {
    Some(True) => Some(true)
    Some(False) => Some(false)
    Some(_) => {
      send_admin_error(conn, false, is_https, 400, "enabled must be a boolean")
      return
    }
    None => None
  }
  if user_id == actor.id && enabled_opt == Some(false) {
    send_admin_error(
      conn, false, is_https, 400, "cannot disable your own account",
    )
    return
  }
  if existing.revoked_at is Some(_) && enabled_opt == Some(true) {
    send_admin_error(
      conn, false, is_https, 409, "revoked user cannot be re-enabled",
    )
    return
  }
  let monthly_q = match
    parse_quota_patch_field(obj, ["monthly_quota_bytes", "monthlyQuotaBytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let total_q = match
    parse_quota_patch_field(obj, ["total_quota_bytes", "totalQuotaBytes"]) {
    Ok(v) => v
    Err(msg) => {
      send_admin_error(conn, false, is_https, 400, msg)
      return
    }
  }
  let new_pw_plain : String? = match json_str(obj, ["password"]) {
    Some(p) if !p.is_empty() =>
      if p.length() < 6 {
        send_admin_error(
          conn, false, is_https, 400, "password must be at least 6 characters",
        )
        return
      } else {
        Some(p)
      }
    _ => None
  }
  let new_pw_hash : String? = match new_pw_plain {
    Some(p) => {
      let h = hash_password(p) catch {
        _ => {
          send_admin_error(conn, false, is_https, 500, "password hashing failed")
          return
        }
      }
      Some(h)
    }
    None => None
  }
  let updated = match
    state.db.update_user(
      user_id,
      enabled=enabled_opt,
      monthly_quota_bytes=monthly_q,
      total_quota_bytes=total_q,
      password_hash=new_pw_hash,
    ) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to update user")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "user not found")
      return
    }
    Ok(Some(u)) => u
  }
  if enabled_opt == Some(false) {
    state.token_store.evict_user(user_id)
  }
  match new_pw_plain {
    Some(pw) => {
      if user_id == actor.id {
        ignore(state.db.delete_other_admin_sessions(user_id, session.token_hash))
      } else {
        ignore(state.db.delete_user_admin_sessions(user_id))
      }
      match
        state.db.update_default_personal_key_secret(
          state.crypto,
          user_id,
          updated.username,
          pw,
        ) {
        Ok(Some(kid)) => state.token_store.evict_key(kid)
        _ => ()
      }
    }
    None => ()
  }
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("user", user_to_json(updated))])),
  )
}

///|
async fn handle_admin_delete_user(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  user_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  if user_id == actor.id {
    send_admin_error(
      conn, false, is_https, 400, "cannot revoke your own account",
    )
    return
  }
  match state.db.revoke_user(user_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to revoke user")
      return
    }
    Ok(false) => {
      send_admin_error(conn, false, is_https, 404, "user not found")
      return
    }
    Ok(true) => ()
  }
  state.token_store.evict_user(user_id)
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(Map([("ok", Json::boolean(true))])),
  )
}

///|
async fn handle_admin_get_settings(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, actor) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, is_head, is_https, 403, "admin role required")
    return
  }
  let regs_json : Array[Json] = []
  for r in state.extra_registries {
    regs_json.push(Json::string(r))
  }
  let payload = Json::object(
    Map([
      ("base_domain", Json::string(state.config.base_domain)),
      ("extra_registries", Json::array(regs_json)),
      (
        "docker_hub_fallback_configured",
        Json::boolean(state.config.dockerhub_fallback is Some(_)),
      ),
    ]),
  )
  send_admin_json(conn, is_head, is_https, 200, payload)
}

///|
fn parse_and_validate_extra_registries_json(
  val : Json,
) -> Result[Array[String], String] {
  let raw_entries : Array[String] = []
  match val {
    Array(items) =>
      for item in items {
        match item {
          String(s) => {
            let trimmed = s.trim().to_owned()
            if !trimmed.is_empty() {
              raw_entries.push(trimmed)
            }
          }
          _ => return Err("extra_registries entries must be strings")
        }
      }
    String(s) => {
      let normalized = s
        .replace_all(old="\n", new=",")
        .replace_all(old="\r", new=",")
      for part in normalized.split(",") {
        let trimmed = part.trim().to_owned()
        if !trimmed.is_empty() {
          raw_entries.push(trimmed)
        }
      }
    }
    Null => ()
    _ =>
      return Err(
        "extra_registries must be an array of hostnames or a comma-separated string",
      )
  }
  let out : Array[String] = []
  for entry in raw_entries {
    if entry.contains_char(':') ||
      entry.contains_char('/') ||
      entry.contains_char(' ') {
      return Err("invalid registry hostname: " + entry)
    }
    match @core.normalize_host(entry) {
      Some(h) if h.contains_char('.') =>
        if !out.contains(h) {
          out.push(h)
        }
      _ => return Err("invalid registry hostname: " + entry)
    }
  }
  Ok(out)
}

///|
async fn handle_admin_put_settings(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let next_regs = match obj.get("extra_registries") {
    Some(val) =>
      match parse_and_validate_extra_registries_json(val) {
        Ok(list) => list
        Err(msg) => {
          send_admin_error(conn, false, is_https, 400, msg)
          return
        }
      }
    None => state.extra_registries
  }
  let csv = next_regs.join(",")
  match state.db.set_setting("extra_registries", csv) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 500, "failed to save settings")
      return
    }
    Ok(_) => ()
  }
  state.extra_registries = next_regs
  let regs_json : Array[Json] = []
  for r in next_regs {
    regs_json.push(Json::string(r))
  }
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(
      Map([
        ("ok", Json::boolean(true)),
        ("base_domain", Json::string(state.config.base_domain)),
        ("extra_registries", Json::array(regs_json)),
        (
          "docker_hub_fallback_configured",
          Json::boolean(state.config.dockerhub_fallback is Some(_)),
        ),
      ]),
    ),
  )
}

// ============================================================================
// Top-level Admin Host Dispatcher
// ============================================================================

///|
/// Handles all HTTP requests routed to `admin.<BASE_DOMAIN>`:
/// embedded Rabbita SPA assets (no auth required) and authenticated REST API.
// ============================================================================
// Upstream Credential Grants Endpoints (`/api/cred-grants`)
// ============================================================================

///|
fn cred_grant_to_json(
  g : CredGrantRow,
  users_map : Map[Int64, String],
  creds_map : Map[Int64, (String, Int64)],
) -> Json {
  let grantee_name = users_map.get(g.grantee_user_id).unwrap_or("")
  let granted_by_name = users_map.get(g.granted_by_id).unwrap_or("")
  let (cred_name, cred_owner_name) = match creds_map.get(g.upstream_cred_id) {
    Some((cn, owner_id)) => (cn, users_map.get(owner_id).unwrap_or(""))
    None => ("", "")
  }
  Json::object(
    Map([
      ("id", i64_json(g.id)),
      ("upstream_cred_id", i64_json(g.upstream_cred_id)),
      ("cred_name", Json::string(cred_name)),
      ("cred_owner_username", Json::string(cred_owner_name)),
      ("grantee_user_id", i64_json(g.grantee_user_id)),
      ("grantee_username", Json::string(grantee_name)),
      ("granted_by_id", i64_json(g.granted_by_id)),
      ("granted_by_username", Json::string(granted_by_name)),
      ("registry", Json::string(g.registry)),
      ("repo_scope", Json::string(g.repo_scope)),
      ("expires_at", opt_ts_json(g.expires_at)),
      ("enabled", Json::boolean(g.enabled)),
      ("created_at", Json::string(unix_sec_to_iso8601(g.created_at))),
      ("updated_at", Json::string(unix_sec_to_iso8601(g.updated_at))),
    ]),
  )
}

///|
fn build_cred_meta_map(db : Db) -> Map[Int64, (String, Int64)] {
  let m : Map[Int64, (String, Int64)] = Map([])
  match db.list_upstream_creds() {
    Ok(creds) =>
      for c in creds {
        m[c.id] = (c.name, c.user_id)
      }
    Err(_) => ()
  }
  m
}

///|
async fn handle_admin_list_cred_grants(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  is_https : Bool,
) -> Unit {
  let is_head = req.meth is Head
  let (_session, actor) = match authenticate_session(state, req, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, is_head, is_https, code, msg)
      return
    }
  }
  let filter_uid : Int64? = if actor.role == "admin" {
    None
  } else {
    Some(actor.id)
  }
  let rows = match state.db.list_cred_grants(grantee_user_id=filter_uid) {
    Ok(r) => r
    Err(_) => {
      send_admin_error(conn, is_head, is_https, 503, "database error")
      return
    }
  }
  let users_map = build_username_map(state.db)
  let creds_map = build_cred_meta_map(state.db)
  let items : Array[Json] = []
  for g in rows {
    items.push(cred_grant_to_json(g, users_map, creds_map))
  }
  send_admin_json(
    conn,
    is_head,
    is_https,
    200,
    Json::object(Map([("grants", Json::array(items))])),
  )
}

///|
async fn handle_admin_create_cred_grant(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let cred_id = match
    json_opt_i64(obj, ["upstream_cred_id", "cred_id", "upstreamCredId"]) {
    Some(id) if id > 0L => id
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "upstream_cred_id is required",
      )
      return
    }
  }
  let grantee_uid = match
    json_opt_i64(obj, ["grantee_user_id", "user_id", "granteeUserId"]) {
    Some(id) if id > 0L => id
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "grantee_user_id is required",
      )
      return
    }
  }
  let cred = match state.db.get_upstream_cred_by_id(cred_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(
        conn, false, is_https, 404, "upstream credential not found",
      )
      return
    }
    Ok(Some(c)) => c
  }
  if !cred.enabled || cred.revoked_at is Some(_) {
    send_admin_error(
      conn, false, is_https, 400, "upstream credential is inactive or revoked",
    )
    return
  }
  match state.db.get_user_by_id(grantee_uid) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "grantee user not found")
      return
    }
    Ok(Some(u)) =>
      if u.revoked_at is Some(_) {
        send_admin_error(
          conn, false, is_https, 400, "grantee user is revoked",
        )
        return
      }
  }
  let raw_reg = match json_non_empty_str(obj, ["registry"]) {
    Some(r) => r
    None => cred.registry
  }
  let spec = match state.resolve_registry_spec(raw_reg) {
    Some(s) if s.allow_managed_private => s
    _ => {
      send_admin_error(
        conn, false, is_https, 400, "registry does not support managed private credentials",
      )
      return
    }
  }
  if @core.canonicalize_registry(cred.registry) != spec.canonical_host {
    send_admin_error(
      conn, false, is_https, 400, "registry does not match upstream credential registry",
    )
    return
  }
  let raw_scope = match
    json_non_empty_str(obj, ["repo_scope", "repoScope", "scope"]) {
    Some(s) => s
    None => {
      send_admin_error(conn, false, is_https, 400, "repo_scope is required")
      return
    }
  }
  let norm_scope = match @core.normalize_repo_scope(raw_scope) {
    Some(s) => s
    None => {
      send_admin_error(
        conn, false, is_https, 400, "invalid repo_scope (use org/* or comma-separated org/repo; bare * is forbidden)",
      )
      return
    }
  }
  if !@core.repo_scope_within_prefix(cred.repo_prefix, norm_scope) {
    send_admin_error(
      conn, false, is_https, 400, "repo_scope is outside upstream credential repo_prefix",
    )
    return
  }
  let now = now_sec()
  let expires_at : Int64? = match
    json_opt_i64(obj, ["expires_in_seconds", "expiresInSeconds", "ttl_seconds"]) {
    Some(secs) if secs > 0L => Some(now + secs)
    Some(_) => {
      send_admin_error(
        conn, false, is_https, 400, "expires_in_seconds must be positive",
      )
      return
    }
    None =>
      match json_opt_i64(obj, ["expires_at", "expiresAt"]) {
        Some(ts) if ts > 0L => Some(ts)
        _ => None
      }
  }
  let row = match
    state.db.create_cred_grant(
      cred_id,
      grantee_uid,
      actor.id,
      spec.canonical_host,
      norm_scope,
      expires_at~,
      now~,
    ) {
    Ok(r) => r
    Err(e) => {
      send_admin_error(conn, false, is_https, 400, e.message)
      return
    }
  }
  let users_map = build_username_map(state.db)
  let creds_map = build_cred_meta_map(state.db)
  send_admin_json(
    conn,
    false,
    is_https,
    201,
    Json::object(
      Map([("grant", cred_grant_to_json(row, users_map, creds_map))]),
    ),
  )
}

///|
async fn handle_admin_patch_cred_grant(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  grant_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  let obj = match read_json_object(conn) {
    Ok(m) => m
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  let enabled = match obj.get("enabled") {
    Some(True) => true
    Some(False) => false
    _ => {
      send_admin_error(conn, false, is_https, 400, "enabled boolean is required")
      return
    }
  }
  let updated = match state.db.update_cred_grant_enabled(grant_id, enabled) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(None) => {
      send_admin_error(conn, false, is_https, 404, "credential grant not found")
      return
    }
    Ok(Some(g)) => g
  }
  if !enabled {
    state.token_store.evict_grant(grant_id)
  }
  let users_map = build_username_map(state.db)
  let creds_map = build_cred_meta_map(state.db)
  send_admin_json(
    conn,
    false,
    is_https,
    200,
    Json::object(
      Map([("grant", cred_grant_to_json(updated, users_map, creds_map))]),
    ),
  )
}

///|
async fn handle_admin_delete_cred_grant(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  grant_id : Int64,
  scheme : String,
  is_https : Bool,
) -> Unit {
  let (_session, actor) = match
    verify_mutating_request(state, req, scheme, is_https) {
    Ok(p) => p
    Err((code, msg)) => {
      send_admin_error(conn, false, is_https, code, msg)
      return
    }
  }
  if actor.role != "admin" {
    send_admin_error(conn, false, is_https, 403, "admin role required")
    return
  }
  match state.db.revoke_cred_grant(grant_id) {
    Err(_) => {
      send_admin_error(conn, false, is_https, 503, "database error")
      return
    }
    Ok(false) => {
      send_admin_error(conn, false, is_https, 404, "credential grant not found")
      return
    }
    Ok(true) => {
      state.token_store.evict_grant(grant_id)
      send_admin_json(
        conn,
        false,
        is_https,
        200,
        Json::object(Map([("ok", Json::boolean(true))])),
      )
    }
  }
}

///|
pub async fn handle_admin_request(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  pathname : String,
  raw_query : String,
  client_ip : String,
  scheme : String,
) -> Unit {
  let is_head = req.meth is Head
  let is_https = scheme == "https"
  // 1. REST API routes (`/api/...`)
  if pathname == "/api" || pathname.has_prefix("/api/") {
    match pathname {
      "/api/login" =>
        match req.meth {
          Post =>
            handle_admin_login(state, req, conn, client_ip, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "POST")],
            )
        }
      "/api/logout" =>
        match req.meth {
          Post => handle_admin_logout(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "POST")],
            )
        }
      "/api/me" =>
        match req.meth {
          Get | Head => handle_admin_get_me(state, req, conn, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD")],
            )
        }
      "/api/me/password" =>
        match req.meth {
          Post =>
            handle_admin_change_password(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "POST")],
            )
        }
      "/api/stats/overview" =>
        match req.meth {
          Get | Head => handle_admin_stats_overview(state, req, conn, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD")],
            )
        }
      "/api/events" =>
        match req.meth {
          Get | Head =>
            handle_admin_get_events(state, req, conn, raw_query, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD")],
            )
        }
      "/api/keys" =>
        match req.meth {
          Get | Head => handle_admin_list_keys(state, req, conn, is_https)
          Post => handle_admin_create_key(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD, POST")],
            )
        }
      "/api/upstream-creds" =>
        match req.meth {
          Get | Head => handle_admin_list_creds(state, req, conn, is_https)
          Post => handle_admin_create_cred(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD, POST")],
            )
        }
      "/api/cred-grants" =>
        match req.meth {
          Get | Head =>
            handle_admin_list_cred_grants(state, req, conn, is_https)
          Post =>
            handle_admin_create_cred_grant(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD, POST")],
            )
        }
      "/api/users" =>
        match req.meth {
          Get | Head => handle_admin_list_users(state, req, conn, is_https)
          Post => handle_admin_create_user(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD, POST")],
            )
        }
      "/api/settings" =>
        match req.meth {
          Get | Head => handle_admin_get_settings(state, req, conn, is_https)
          Put => handle_admin_put_settings(state, req, conn, scheme, is_https)
          _ =>
            send_admin_error(
              conn,
              is_head,
              is_https,
              405,
              "method not allowed",
              extra=[("Allow", "GET, HEAD, PUT")],
            )
        }
      _ => {
        // Dynamic resource routes: /api/keys/:id, /api/upstream-creds/:id[/test], /api/users/:id
        match pathname.strip_prefix("/api/keys/") {
          Some(id_raw) => {
            let key_id = match parse_path_id(id_raw) {
              Some(id) => id
              None => {
                send_admin_error(conn, is_head, is_https, 400, "invalid key id")
                return
              }
            }
            match req.meth {
              Patch =>
                handle_admin_patch_key(
                  state, req, conn, key_id, scheme, is_https,
                )
              Delete =>
                handle_admin_delete_key(
                  state, req, conn, key_id, scheme, is_https,
                )
              _ =>
                send_admin_error(
                  conn,
                  is_head,
                  is_https,
                  405,
                  "method not allowed",
                  extra=[("Allow", "PATCH, DELETE")],
                )
            }
            return
          }
          None => ()
        }
        match pathname.strip_prefix("/api/upstream-creds/") {
          Some(rest) => {
            match rest.strip_suffix("/test") {
              Some(id_raw) => {
                let cred_id = match parse_path_id(id_raw) {
                  Some(id) => id
                  None => {
                    send_admin_error(
                      conn, is_head, is_https, 400, "invalid credential id",
                    )
                    return
                  }
                }
                match req.meth {
                  Post =>
                    handle_admin_test_cred(
                      state, req, conn, cred_id, scheme, is_https,
                    )
                  _ =>
                    send_admin_error(
                      conn,
                      is_head,
                      is_https,
                      405,
                      "method not allowed",
                      extra=[("Allow", "POST")],
                    )
                }
                return
              }
              None => ()
            }
            let cred_id = match parse_path_id(rest) {
              Some(id) => id
              None => {
                send_admin_error(
                  conn, is_head, is_https, 400, "invalid credential id",
                )
                return
              }
            }
            match req.meth {
              Delete =>
                handle_admin_delete_cred(
                  state, req, conn, cred_id, scheme, is_https,
                )
              _ =>
                send_admin_error(
                  conn,
                  is_head,
                  is_https,
                  405,
                  "method not allowed",
                  extra=[("Allow", "DELETE")],
                )
            }
            return
          }
          None => ()
        }
        match pathname.strip_prefix("/api/cred-grants/") {
          Some(id_raw) => {
            let grant_id = match parse_path_id(id_raw) {
              Some(id) => id
              None => {
                send_admin_error(
                  conn, is_head, is_https, 400, "invalid grant id",
                )
                return
              }
            }
            match req.meth {
              Patch =>
                handle_admin_patch_cred_grant(
                  state, req, conn, grant_id, scheme, is_https,
                )
              Delete =>
                handle_admin_delete_cred_grant(
                  state, req, conn, grant_id, scheme, is_https,
                )
              _ =>
                send_admin_error(
                  conn,
                  is_head,
                  is_https,
                  405,
                  "method not allowed",
                  extra=[("Allow", "PATCH, DELETE")],
                )
            }
            return
          }
          None => ()
        }
        match pathname.strip_prefix("/api/users/") {
          Some(id_raw) => {
            let user_id = match parse_path_id(id_raw) {
              Some(id) => id
              None => {
                send_admin_error(
                  conn, is_head, is_https, 400, "invalid user id",
                )
                return
              }
            }
            match req.meth {
              Patch =>
                handle_admin_patch_user(
                  state, req, conn, user_id, scheme, is_https,
                )
              Delete =>
                handle_admin_delete_user(
                  state, req, conn, user_id, scheme, is_https,
                )
              _ =>
                send_admin_error(
                  conn,
                  is_head,
                  is_https,
                  405,
                  "method not allowed",
                  extra=[("Allow", "PATCH, DELETE")],
                )
            }
            return
          }
          None => ()
        }
        send_admin_error(conn, is_head, is_https, 404, "not found")
      }
    }
    return
  }
  // 2. Embedded static assets & SPA fallback (GET / HEAD, no auth required)
  if !(req.meth is (Get | Head)) {
    send_admin_error(
      conn,
      false,
      is_https,
      405,
      "method not allowed",
      extra=[("Allow", "GET, HEAD")],
    )
    return
  }
  match pathname {
    "/styles.css" =>
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        200,
        "text/css; charset=utf-8",
        @utf8.encode(styles_css[:]),
      )
    "/app.js" =>
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        200,
        "application/javascript; charset=utf-8",
        @utf8.encode(app_js[:]),
      )
    "/llms.txt" => {
      let body = render_llms_txt(
        state.config.base_domain,
        state.extra_registries,
      )
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        200,
        "text/plain; charset=utf-8",
        @utf8.encode(body[:]),
      )
    }
    "/robots.txt" =>
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        200,
        "text/plain; charset=utf-8",
        @utf8.encode(robots_txt_body[:]),
      )
    "/favicon.ico" =>
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        204,
        "image/x-icon",
        b"",
      )
    _ =>
      send_admin_bytes(
        conn,
        is_head,
        is_https,
        false,
        200,
        "text/html; charset=utf-8",
        @utf8.encode(index_html[:]),
      )
  }
}
