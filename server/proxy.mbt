///|
let max_auth_body_bytes : Int32 = 16384

///|
let max_error_body_bytes : Int32 = 65536

///|
let max_redirect_hops : Int32 = 5

///|
let chunk_reserve_step_bytes : Int64 = 2097152L // 2 MiB

///|
let connect_timeout_ms : Int32 = 10000

///|
let header_timeout_ms : Int32 = 30000

///|
let stream_idle_timeout_ms : Int32 = 60000

///|
let semaphore_wait_timeout_ms : Int32 = 30000

///|
fn status_reason(code : Int32) -> String {
  match code {
    200 => "OK"
    204 => "No Content"
    206 => "Partial Content"
    301 => "Moved Permanently"
    302 => "Found"
    303 => "See Other"
    304 => "Not Modified"
    307 => "Temporary Redirect"
    308 => "Permanent Redirect"
    400 => "Bad Request"
    401 => "Unauthorized"
    403 => "Forbidden"
    404 => "Not Found"
    405 => "Method Not Allowed"
    413 => "Payload Too Large"
    416 => "Range Not Satisfiable"
    429 => "Too Many Requests"
    500 => "Internal Server Error"
    501 => "Not Implemented"
    502 => "Bad Gateway"
    503 => "Service Unavailable"
    504 => "Gateway Timeout"
    _ => "Status"
  }
}

///|
fn method_to_str(meth : @http.RequestMethod) -> String {
  match meth {
    Get => "GET"
    Head => "HEAD"
    Post => "POST"
    Put => "PUT"
    Delete => "DELETE"
    Connect => "CONNECT"
    Options => "OPTIONS"
    Trace => "TRACE"
    Patch => "PATCH"
    Extension(s) => ascii_upper(s[:])
  }
}

///|
fn split_path_and_query(raw_path : String) -> (String, String) {
  match raw_path.split_once("?") {
    Some((p, q)) => (p.to_owned(), q.to_owned())
    None => (raw_path, "")
  }
}

///|
fn hex_nibble(c : Byte) -> Int32? {
  let v = c.to_int()
  if v >= '0'.to_int() && v <= '9'.to_int() {
    Some(v - '0'.to_int())
  } else if v >= 'a'.to_int() && v <= 'f'.to_int() {
    Some(v - 'a'.to_int() + 10)
  } else if v >= 'A'.to_int() && v <= 'F'.to_int() {
    Some(v - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
/// Decodes an `application/x-www-form-urlencoded` or query component (`+` -> space, `%XX`).
pub fn decode_form_component(raw : StringView) -> String {
  let bytes = @utf8.encode(raw)
  let buf = @buffer.Buffer(capacity=bytes.length())
  let mut i = 0
  let n = bytes.length()
  while i < n {
    let b = bytes[i]
    if b == b'+' {
      buf.write_byte(b' ')
      i += 1
    } else if b == b'%' && i + 2 < n {
      match (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
        (Some(hi), Some(lo)) => {
          buf.write_byte(((hi << 4) | lo).to_byte())
          i += 3
        }
        _ => {
          buf.write_byte(b)
          i += 1
        }
      }
    } else {
      buf.write_byte(b)
      i += 1
    }
  }
  @utf8.decode_lossy(buf.contents()[:])
}

///|
/// Parses a URL query string or `application/x-www-form-urlencoded` body.
pub fn parse_query_params(raw : StringView) -> Array[(String, String)] {
  let out : Array[(String, String)] = []
  if raw.is_empty() {
    return out
  }
  for pair in raw.split("&") {
    if pair.is_empty() {
      continue
    }
    match pair.split_once("=") {
      Some((k, v)) =>
        out.push((decode_form_component(k), decode_form_component(v)))
      None => out.push((decode_form_component(pair), ""))
    }
  }
  out
}

///|
fn is_url_unreserved(b : Byte) -> Bool {
  let v = b.to_int()
  (v >= 'A'.to_int() && v <= 'Z'.to_int()) ||
  (v >= 'a'.to_int() && v <= 'z'.to_int()) ||
  (v >= '0'.to_int() && v <= '9'.to_int()) ||
  b == b'-' ||
  b == b'_' ||
  b == b'.' ||
  b == b'~'
}

///|
fn upper_hex_char(n : Int32) -> Char {
  if n < 10 {
    Int32::unsafe_to_char('0'.to_int() + n)
  } else {
    Int32::unsafe_to_char('A'.to_int() + (n - 10))
  }
}

///|
/// Percent-encodes a query parameter value according to RFC 3986.
pub fn url_encode_query(s : String) -> String {
  let bytes = @utf8.encode(s[:])
  let buf = StringBuilder(capacity=bytes.length() * 2)
  for b in bytes {
    if is_url_unreserved(b) {
      buf.write_char(Int32::unsafe_to_char(b.to_int()))
    } else {
      let v = b.to_int()
      buf.write_char('%')
      buf.write_char(upper_hex_char((v >> 4) & 0xF))
      buf.write_char(upper_hex_char(v & 0xF))
    }
  }
  buf.to_string()
}

///|
/// Parses an `Authorization: Basic <b64>` header into `(username, password)`.
pub fn parse_basic_auth(header : String) -> (String, String)? {
  let trimmed = header.trim().to_owned()
  let lower = ascii_lower(trimmed[:])
  if !lower.has_prefix("basic ") {
    return None
  }
  let b64_part = trimmed[6:].trim().to_owned()
  if b64_part.is_empty() {
    return None
  }
  let decoded = @base64.decode(
    b64_part[:],
    ignore_whitespace=false,
    url_safe=false,
  ) catch {
    _ => return None
  }
  let text = @utf8.decode(decoded[:]) catch { _ => return None }
  match text.split_once(":") {
    Some((u, p)) => Some((u.to_owned(), p.to_owned()))
    None => None
  }
}

///|
pub fn encode_basic_auth(username : String, password : String) -> String {
  let raw = @utf8.encode((username + ":" + password)[:])
  "Basic " + @base64.encode(raw[:], padding=true, url_safe=false)
}

///|
/// Parses an `Authorization: Bearer <token>` header.
pub fn parse_bearer_token(header : String) -> String? {
  let trimmed = header.trim().to_owned()
  let lower = ascii_lower(trimmed[:])
  if !lower.has_prefix("bearer ") {
    return None
  }
  let tok = trimmed[7:].trim().to_owned()
  if tok.is_empty() {
    return None
  }
  for c in tok {
    let code = c.to_int()
    if code <= 0x20 || code == 0x7F {
      return None
    }
  }
  Some(tok)
}

///|
fn sanitize_origin(scheme : String, raw_host : String) -> String {
  let (host_part, port_part) : (StringView, StringView?) = match
    raw_host.split_once(":") {
    Some((h, p)) => (h, Some(p))
    None => (raw_host[:], None)
  }
  let norm_host = @core.normalize_host(host_part.to_owned()).unwrap_or(
    "localhost",
  )
  match port_part {
    Some(p) => {
      let port_num = @string.parse_int(p, radix=10) catch { _ => -1 }
      if port_num >= 1 && port_num <= 65535 {
        let is_default = (scheme == "https" && port_num == 443) ||
          (scheme == "http" && port_num == 80)
        if is_default {
          scheme + "://" + norm_host
        } else {
          scheme + "://" + norm_host + ":" + port_num.to_string()
        }
      } else {
        scheme + "://" + norm_host
      }
    }
    None => scheme + "://" + norm_host
  }
}

///|
/// Extracts real `(client_ip, scheme)` respecting `REDOCKER_TRUSTED_PROXIES`.
fn resolve_client_context(
  config : Config,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
) -> (String, String) {
  let peer_ip = conn.remote_addr().ip
  if !config.is_trusted_proxy(peer_ip) {
    return (peer_ip.to_string(), "http")
  }
  let scheme = match req.headers.get(@http.CaseInsensitiveString("X-Forwarded-Proto")) {
    Some(proto) =>
      match ascii_lower(proto.trim()) {
        "https" => "https"
        _ => "http"
      }
    None => "http"
  }
  let client_ip = match
    req.headers.get(@http.CaseInsensitiveString("X-Forwarded-For")) {
    Some(xff) => {
      let parts : Array[String] = []
      for seg in xff.split(",") {
        let s = seg.trim().to_owned()
        if !s.is_empty() {
          parts.push(s)
        }
      }
      let mut chosen : String? = None
      let mut idx = parts.length() - 1
      while idx >= 0 {
        let cand = parts[idx]
        let parsed_opt : @socket.IpAddr? = try {
          Some(@socket.IpAddr::parse(cand[:]))
        } catch {
          _ => None
        }
        match parsed_opt {
          Some(ip) =>
            if !config.is_trusted_proxy(ip) {
              chosen = Some(cand)
              break
            }
          None => ()
        }
        idx -= 1
      }
      match chosen {
        Some(ip) => ip
        None =>
          if !parts.is_empty() {
            parts[0]
          } else {
            peer_ip.to_string()
          }
      }
    }
    None => peer_ip.to_string()
  }
  let clean_ip = if client_ip.length() > 64 {
    client_ip[:64].to_owned()
  } else {
    client_ip
  }
  (clean_ip, scheme)
}

///|
async fn send_bytes_response(
  conn : @http.ServerConnection,
  is_head : Bool,
  code : Int32,
  content_type : String,
  body : Bytes,
  extra~ : Array[(String, String)] = [],
) -> Unit {
  let headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Content-Type"), content_type),
    (
      @http.CaseInsensitiveString("Content-Length"),
      body.length().to_string(),
    ),
  ])
  for pair in extra {
    headers[@http.CaseInsensitiveString(pair.0)] = pair.1
  }
  conn.send_response(code, status_reason(code), extra_headers=headers)
  if !is_head && !body.is_empty() {
    conn.write(body[:])
  }
  conn.end_response()
}

///|
async fn send_oci_error(
  conn : @http.ServerConnection,
  is_head : Bool,
  status : Int32,
  code : String,
  message : String,
  extra~ : Array[(String, String)] = [],
) -> Unit {
  let json = @core.oci_error_json(code, message)
  let body = @utf8.encode(json[:])
  let hdrs : Array[(String, String)] = [
    ("Docker-Distribution-Api-Version", "registry/2.0"),
    ("Cache-Control", "no-store"),
  ]
  for pair in extra {
    hdrs.push(pair)
  }
  send_bytes_response(conn, is_head, status, "application/json", body, extra=hdrs)
}

///|
async fn send_minimal_404(
  conn : @http.ServerConnection,
  is_head : Bool,
) -> Unit {
  send_bytes_response(conn, is_head, 404, "text/plain; charset=utf-8", b"not found")
}

///|
fn new_request_id() -> String {
  random_token_b64url(12) catch {
    _ => "req-" + now_ms().to_string()
  }
}

///|
/// Opens an outbound `@http.ClientConnection` pinned to a validated resolved IP
/// address so DNS rebinding cannot bypass SSRF checks while preserving TLS SNI
/// and certificate verification for `url.host`.
async fn open_pinned_upstream_conn(
  url : ParsedUrl,
  allow_private_upstream : Bool,
) -> Result[@http.ClientConnection, String] {
  let addr_res = @async.with_timeout(connect_timeout_ms, () => {
    resolve_and_validate_addr(url, allow_private_upstream~)
  }) catch {
    err => return Err("upstream DNS timeout/error: " + @debug.to_string(err))
  }
  let addr = match addr_res {
    Ok(a) => a
    Err(e) => return Err("SSRF validation rejected target: " + @debug.to_string(e))
  }
  let tcp_uri = "http://" + addr.to_string()
  let pinned_proxy = @http.Proxy::custom_tunnel(async fn(_h, _p) {
    let raw_conn = @http.ClientConnection(tcp_uri[:])
    errdefer raw_conn.close()
    raw_conn.enter_passthrough_mode()
    raw_conn
  })
  let conn = @async.with_timeout(connect_timeout_ms, () => {
    @http.ClientConnection(url.origin[:], proxy=pinned_proxy)
  }) catch {
    err => return Err("upstream connect failed: " + @debug.to_string(err))
  }
  Ok(conn)
}

///|
/// Fetches an upstream OCI Bearer token from `spec.token_url`.
/// NEVER follows redirects on token fetches so Basic credentials cannot leak.
async fn fetch_upstream_bearer_token(
  spec : @core.RegistrySpec,
  repos : Array[String],
  upstream_basic_auth : String?,
  allow_private_upstream : Bool,
) -> Result[(String, Int64), (Int32, String)] {
  // Build query string: service=...&scope=repository:<repo>:pull...
  let qs = StringBuilder()
  qs.write_string("service=")
  qs.write_string(url_encode_query(spec.service_name))
  for sc in @core.format_pull_scopes(repos) {
    qs.write_string("&scope=")
    qs.write_string(url_encode_query(sc))
  }
  let sep = if spec.token_url.contains_char('?') { "&" } else { "?" }
  let full_url = spec.token_url + sep + qs.to_string()
  let parsed = match validate_outbound_url(full_url, allow_private_upstream~) {
    Ok(u) => u
    Err(_) => return Err((502, "upstream token URL failed SSRF validation"))
  }
  let conn = match open_pinned_upstream_conn(parsed, allow_private_upstream) {
    Ok(c) => c
    Err(_) => return Err((502, "failed to connect to upstream token service"))
  }
  defer conn.close()
  let headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Accept"), "application/json"),
    (@http.CaseInsensitiveString("Accept-Encoding"), "identity"),
  ])
  match upstream_basic_auth {
    Some(auth_val) =>
      headers[@http.CaseInsensitiveString("Authorization")] = auth_val
    None => ()
  }
  let res = @async.with_timeout(header_timeout_ms, () => {
    conn.request(Get, parsed.path_and_query[:], extra_headers=headers)
    conn.end_request()
  }) catch {
    _ => return Err((502, "upstream token request timed out or failed"))
  }
  // Reject redirects on token fetch to prevent credential leakage.
  if res.code >= 300 && res.code < 400 {
    return Err((502, "upstream token endpoint returned disallowed redirect"))
  }
  if res.code == 401 || res.code == 403 {
    return Err((res.code, "upstream authentication failed"))
  }
  if res.code == 404 {
    return Err((404, "repository not found upstream"))
  }
  if res.code != 200 {
    return Err((502, "upstream token endpoint returned HTTP " + res.code.to_string()))
  }
  let body = @async.with_timeout(connect_timeout_ms, () => {
    read_bounded_client_body(conn, 65536)
  }) catch {
    _ => return Err((502, "failed reading upstream token response"))
  }
  let text = @utf8.decode(body[:]) catch {
    _ => return Err((502, "upstream token response is not valid UTF-8"))
  }
  let json = @json.parse(text[:]) catch {
    _ => return Err((502, "upstream token response is not valid JSON"))
  }
  let obj = match json {
    Object(m) => m
    _ => return Err((502, "upstream token response must be a JSON object"))
  }
  let tok = match obj.get("token") {
    Some(String(s)) if !s.is_empty() => s
    _ =>
      match obj.get("access_token") {
        Some(String(s)) if !s.is_empty() => s
        _ => return Err((502, "upstream token response missing token field"))
      }
  }
  let raw_ttl : Int64 = match obj.get("expires_in") {
    Some(Number(n, ..)) => {
      let i = n.to_int64()
      if i > 0L { i } else { 300L }
    }
    _ => 300L
  }
  Ok((tok, raw_ttl))
}

///|
async fn read_bounded_client_body(
  conn : @http.ClientConnection,
  max_bytes : Int32,
) -> Bytes {
  let buf = @buffer.Buffer()
  for ;; {
    match conn.read() {
      None => break
      Some(chunk) => {
        let remaining = max_bytes - buf.length()
        if remaining <= 0 {
          break
        }
        if chunk.length() <= remaining {
          buf.write_bytesview(chunk[:])
        } else {
          buf.write_bytesview(chunk[:remaining])
          break
        }
      }
    }
  }
  buf.contents()
}

///|
async fn read_bounded_server_body(
  conn : @http.ServerConnection,
  max_bytes : Int32,
) -> Result[Bytes, Unit] {
  let buf = @buffer.Buffer()
  for ;; {
    match conn.read() {
      None => break
      Some(chunk) => {
        if buf.length() + chunk.length() > max_bytes {
          return Err(())
        }
        buf.write_bytesview(chunk[:])
      }
    }
  }
  Ok(buf.contents())
}

///|
fn clamp_token_ttl(
  upstream_ttl : Int64?,
  key_expires_at : Int64?,
  now : Int64,
) -> Int64? {
  let mut ttl : Int64 = 600L
  match upstream_ttl {
    Some(ut) => {
      let safe_ut = if ut > 15L { ut - 15L } else { 1L }
      if safe_ut < ttl {
        ttl = safe_ut
      }
    }
    None => ()
  }
  match key_expires_at {
    Some(exp) => {
      let rem = exp - now
      if rem <= 0L {
        return None
      }
      if rem < ttl {
        ttl = rem
      }
    }
    None => ()
  }
  if ttl < 1L {
    ttl = 1L
  }
  Some(ttl)
}

///|
fn challenge_scope_for_route(
  host_mode : @core.HostMode,
  registry : String,
  repo : String,
) -> String {
  match host_mode {
    PassthroughSubdomain(..) => "repository:" + repo + ":pull"
    _ =>
      if registry == "docker.io" {
        "repository:" + repo + ":pull"
      } else {
        "repository:" + registry + "/" + repo + ":pull"
      }
  }
}

///|
/// Handles `GET /v2/` and `HEAD /v2/` without contacting any upstream.
async fn handle_v2_ping(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  host_mode : @core.HostMode,
  origin : String,
) -> Unit {
  let is_head = req.meth is Head
  let auth_hdr = req.headers.get(@http.CaseInsensitiveString("Authorization"))
  let raw_tok = match auth_hdr {
    Some(h) => parse_bearer_token(h)
    None => None
  }
  let challenge = @core.build_www_authenticate(origin, scope=None)
  match raw_tok {
    None => {
      send_oci_error(
        conn,
        is_head,
        401,
        "UNAUTHORIZED",
        "authentication required",
        extra=[("WWW-Authenticate", challenge)],
      )
      return
    }
    Some(tok) =>
      match state.token_store.validate(state.db, tok) {
        Valid(rec) if rec.host_mode == host_mode => {
          send_bytes_response(
            conn,
            is_head,
            200,
            "application/json",
            b"{}",
            extra=[("Docker-Distribution-Api-Version", "registry/2.0")],
          )
          return
        }
        DbError(_) => {
          send_oci_error(conn, is_head, 503, "UNAVAILABLE", "database error")
          return
        }
        _ => {
          send_oci_error(
            conn,
            is_head,
            401,
            "UNAUTHORIZED",
            "invalid or expired token",
            extra=[("WWW-Authenticate", challenge)],
          )
          return
        }
      }
  }
}

///|
/// Handles `GET /v2/auth` (Basic Auth) and containerd `POST /v2/auth` (form password grant).
async fn handle_v2_auth(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  host_mode : @core.HostMode,
  raw_query : String,
  client_ip : String,
) -> Unit {
  let now = now_sec()
  // 1. Per-IP sliding-window rate limit
  if !state.ip_limiter.allow(client_ip, now~) {
    send_oci_error(conn, false, 429, "TOOMANYREQUESTS", "rate limit exceeded")
    return
  }
  // 2. Parse query & optional POST form body
  let query_params = parse_query_params(raw_query[:])
  let form_params : Array[(String, String)] = []
  if req.meth is Post {
    let raw_body = match read_bounded_server_body(conn, max_auth_body_bytes) {
      Ok(b) => b
      Err(_) => {
        send_oci_error(conn, false, 413, "DENIED", "request body too large")
        return
      }
    }
    let body_str = @utf8.decode(raw_body[:]) catch {
      _ => {
        send_oci_error(conn, false, 400, "UNSUPPORTED", "invalid UTF-8 form body")
        return
      }
    }
    for pair in parse_query_params(body_str[:]) {
      form_params.push(pair)
    }
    // Check OAuth2 grant_type: explicitly reject refresh_token!
    for pair in form_params {
      if pair.0 == "grant_type" {
        if pair.1 == "refresh_token" {
          send_oci_error(
            conn,
            false,
            400,
            "UNSUPPORTED",
            "refresh_token grant is not supported",
          )
          return
        }
        if !pair.1.is_empty() && pair.1 != "password" {
          send_oci_error(
            conn,
            false,
            400,
            "UNSUPPORTED",
            "unsupported grant_type",
          )
          return
        }
      }
    }
  }
  // Collect scopes from form body + query params
  let raw_scopes : Array[String] = []
  for pair in form_params {
    if pair.0 == "scope" && !pair.1.is_empty() {
      raw_scopes.push(pair.1)
    }
  }
  for pair in query_params {
    if pair.0 == "scope" && !pair.1.is_empty() {
      raw_scopes.push(pair.1)
    }
  }
  // Extract client credentials (Basic header or POST form username/password)
  let raw_auth_header = req.headers.get(
    @http.CaseInsensitiveString("Authorization"),
  )
  let mut basic_creds : (String, String)? = match raw_auth_header {
    Some(h) => parse_basic_auth(h)
    None => None
  }
  let mut passthrough_basic_hdr : String? = match raw_auth_header {
    Some(h) if parse_basic_auth(h) is Some(_) => Some(h.trim().to_owned())
    _ => None
  }
  if basic_creds is None && req.meth is Post {
    let mut f_user : String? = None
    let mut f_pass : String? = None
    for pair in form_params {
      if pair.0 == "username" {
        f_user = Some(pair.1)
      } else if pair.0 == "password" {
        f_pass = Some(pair.1)
      }
    }
    match (f_user, f_pass) {
      (Some(u), Some(p)) if !u.is_empty() => {
        basic_creds = Some((u, p))
        passthrough_basic_hdr = Some(encode_basic_auth(u, p))
      }
      _ => ()
    }
  }
  // 3. Authenticate key & user based on HostMode
  let (key_row, user_row) : (AccessKeyRow, UserRow) = match host_mode {
    Apex => {
      let (login_u, login_s) = match basic_creds {
        Some(pair) => pair
        None => {
          send_oci_error(
            conn,
            false,
            401,
            "UNAUTHORIZED",
            "missing Basic credentials",
          )
          return
        }
      }
      let key = match state.db.get_access_key_by_login_username(login_u) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid credentials")
          return
        }
        Ok(Some(k)) => k
      }
      if !(key.kind is (Personal | Share)) ||
        !key.enabled ||
        key.revoked_at is Some(_) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid credentials")
        return
      }
      match key.expires_at {
        Some(exp) if exp <= now => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "access key expired")
          return
        }
        _ => ()
      }
      let stored_hmac = match key.login_secret_hmac {
        Some(h) => h
        None => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid credentials")
          return
        }
      }
      // Fast microsecond HMAC-SHA256 verification (NEVER Argon2id on /v2/auth!)
      if !state.crypto.verify_key_secret_hmac(login_s, stored_hmac[:]) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid credentials")
        return
      }
      let user = match state.db.get_user_by_id(key.user_id) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid credentials")
          return
        }
        Ok(Some(u)) => u
      }
      if !user.enabled || user.revoked_at is Some(_) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "account disabled")
        return
      }
      (key, user)
    }
    MirrorSubdomain(slug~) => {
      // Mirror subdomains IGNORE/DROP any Basic Authorization header from client!
      passthrough_basic_hdr = None
      let key = match state.db.get_access_key_by_slug(slug) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "unknown mirror slug")
          return
        }
        Ok(Some(k)) => k
      }
      if !(key.kind is Mirror) || !key.enabled || key.revoked_at is Some(_) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "mirror key disabled")
        return
      }
      match key.expires_at {
        Some(exp) if exp <= now => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "mirror key expired")
          return
        }
        _ => ()
      }
      let user = match state.db.get_user_by_id(key.user_id) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid owner")
          return
        }
        Ok(Some(u)) => u
      }
      if !user.enabled || user.revoked_at is Some(_) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "account disabled")
        return
      }
      (key, user)
    }
    PassthroughSubdomain(slug~, ..) => {
      let key = match state.db.get_access_key_by_slug(slug) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(
            conn,
            false,
            401,
            "UNAUTHORIZED",
            "unknown passthrough slug",
          )
          return
        }
        Ok(Some(k)) => k
      }
      if !(key.kind is Passthrough) ||
        !key.enabled ||
        key.revoked_at is Some(_) {
        send_oci_error(
          conn,
          false,
          401,
          "UNAUTHORIZED",
          "passthrough key disabled",
        )
        return
      }
      match key.expires_at {
        Some(exp) if exp <= now => {
          send_oci_error(
            conn,
            false,
            401,
            "UNAUTHORIZED",
            "passthrough key expired",
          )
          return
        }
        _ => ()
      }
      let user = match state.db.get_user_by_id(key.user_id) {
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
        Ok(None) => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "invalid owner")
          return
        }
        Ok(Some(u)) => u
      }
      if !user.enabled || user.revoked_at is Some(_) {
        send_oci_error(conn, false, 401, "UNAUTHORIZED", "account disabled")
        return
      }
      (key, user)
    }
    _ => {
      send_minimal_404(conn, false)
      return
    }
  }
  // Per-user sliding-window rate limit
  if !state.user_limiter.allow("u:" + user_row.id.to_string(), now~) {
    send_oci_error(conn, false, 429, "TOOMANYREQUESTS", "user rate limit exceeded")
    return
  }
  // 4. Parse scopes with pull-only intersection
  let parsed_scopes = @core.parse_scopes_for_host(
    raw_scopes,
    host_mode,
    extra_registries=state.extra_registries,
  )
  match parsed_scopes {
    ScopeError(err) => {
      let status : Int32 = match err {
        DisallowedRegistry(_) | UnsupportedResourceType(_) | EmptyActions(_) =>
          403
        _ => 400
      }
      let code = if status == 403 { "DENIED" } else { "UNSUPPORTED" }
      send_oci_error(conn, false, status, code, "invalid or disallowed scope")
      return
    }
    LoginPing => {
      // No upstream call for docker login ping!
      let ttl = match clamp_token_ttl(None, key_row.expires_at, now) {
        Some(t) => t
        None => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "access key expired")
          return
        }
      }
      let tok = state.token_store.issue(
        {
          user_id: user_row.id,
          key_id: key_row.id,
          key_version: key_row.version,
          cred_id: None,
          cred_version: None,
          grant_id: None,
          host_mode,
          registry: "",
          allowed_repos: [],
          is_login_ping: true,
          upstream_bearer: None,
          expires_at: now + ttl,
          created_at: now,
        },
        now~,
      ) catch {
        _ => {
          send_oci_error(
            conn,
            false,
            500,
            "UNKNOWN",
            "token generation failed",
          )
          return
        }
      }
      let payload = Json::object(
        Map([
          ("token", Json::string(tok)),
          ("access_token", Json::string(tok)),
          ("expires_in", Json::number(ttl.to_double())),
        ]),
      ).stringify()
      send_bytes_response(
        conn,
        false,
        200,
        "application/json",
        @utf8.encode(payload[:]),
        extra=[("Cache-Control", "no-store")],
      )
      return
    }
    PullRepos(registry~, repos~) => {
      let spec = match state.resolve_registry_spec(registry) {
        Some(s) => s
        None => {
          send_oci_error(
            conn,
            false,
            403,
            "DENIED",
            "registry not allowed: " + registry,
          )
          return
        }
      }
      let user_creds = match state.db.list_user_cred_records(user_row.id) {
        Ok(list) => list
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
      }
      // For cross-user Share keys (admin -> member), also include the bound
      // credential record if its owner account is active.
      if key_row.kind is Share {
        match key_row.bound_upstream_cred_id {
          Some(cid) => {
            let mut already = false
            for uc in user_creds {
              if uc.cred_id == cid {
                already = true
              }
            }
            if !already {
              match state.db.get_upstream_cred_by_id(cid) {
                Ok(Some(bc)) => {
                  let owner_active = match state.db.get_user_by_id(bc.user_id) {
                    Ok(Some(ou)) => ou.enabled && ou.revoked_at is None
                    _ => false
                  }
                  user_creds.push({
                    cred_id: bc.id,
                    user_id: bc.user_id,
                    registry: bc.registry,
                    repo_prefix: bc.repo_prefix,
                    enabled: bc.enabled && bc.revoked_at is None && owner_active,
                  })
                }
                _ => ()
              }
            }
          }
          None => ()
        }
      }
      let granted_creds = match
        state.db.list_active_grant_records_for_user(user_row.id, now~) {
        Ok(list) => list
        Err(_) => {
          send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
          return
        }
      }
      let key_ctx = key_row.to_key_context(
        user_row.enabled && user_row.revoked_at is None,
      )
      let policy = @core.decide_upstream_policy_multi(
        host_mode,
        key_ctx,
        registry,
        repos,
        user_creds,
        state.config.dockerhub_fallback is Some(_),
        granted_creds~,
      )
      let mut upstream_basic : String? = None
      let mut bound_cred_id : Int64? = None
      let mut bound_cred_version : Int32? = None
      let mut bound_grant_id : Int64? = None
      let mut grant_expires_at : Int64? = None
      match policy {
        Deny(code~, reason~) => {
          let st : Int32 = if code == "UNAUTHORIZED" { 401 } else { 403 }
          send_oci_error(conn, false, st, code, reason)
          return
        }
        ManagedCred(cred_id~) => {
          let cred_row = match state.db.get_upstream_cred_by_id(cred_id) {
            Err(_) => {
              send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
              return
            }
            Ok(None) => {
              send_oci_error(
                conn,
                false,
                403,
                "DENIED",
                "upstream credential unavailable",
              )
              return
            }
            Ok(Some(c)) => c
          }
          let allowed_owner = cred_row.user_id == user_row.id ||
            (key_row.kind is Share && cred_row.user_id == key_row.issued_by_user_id)
          let owner_active = if cred_row.user_id == user_row.id {
            true
          } else {
            match state.db.get_user_by_id(cred_row.user_id) {
              Ok(Some(ou)) => ou.enabled && ou.revoked_at is None
              _ => false
            }
          }
          if !allowed_owner ||
            !owner_active ||
            !cred_row.enabled ||
            cred_row.revoked_at is Some(_) {
            send_oci_error(
              conn,
              false,
              403,
              "DENIED",
              "upstream credential revoked or disabled",
            )
            return
          }
          let pat = match decrypt_active_upstream_cred(state.crypto, cred_row) {
            Some(p) => p
            None => {
              send_oci_error(
                conn,
                false,
                500,
                "UNKNOWN",
                "failed to decrypt upstream credential",
              )
              return
            }
          }
          upstream_basic = Some(encode_basic_auth(cred_row.username, pat))
          bound_cred_id = Some(cred_row.id)
          bound_cred_version = Some(cred_row.version)
        }
        GrantedCred(cred_id~, grant_id~) => {
          let grant_row = match state.db.get_cred_grant_by_id(grant_id) {
            Err(_) => {
              send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
              return
            }
            Ok(None) => {
              send_oci_error(
                conn,
                false,
                403,
                "DENIED",
                "credential grant unavailable",
              )
              return
            }
            Ok(Some(g)) => g
          }
          if !grant_row.enabled ||
            grant_row.revoked_at is Some(_) ||
            grant_row.grantee_user_id != user_row.id ||
            grant_row.upstream_cred_id != cred_id {
            send_oci_error(
              conn,
              false,
              403,
              "DENIED",
              "credential grant disabled or revoked",
            )
            return
          }
          let cred_row = match state.db.get_upstream_cred_by_id(cred_id) {
            Err(_) => {
              send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
              return
            }
            Ok(None) => {
              send_oci_error(
                conn,
                false,
                403,
                "DENIED",
                "granted upstream credential unavailable",
              )
              return
            }
            Ok(Some(c)) => c
          }
          let owner_active = match state.db.get_user_by_id(cred_row.user_id) {
            Ok(Some(ou)) => ou.enabled && ou.revoked_at is None
            _ => false
          }
          if !owner_active || !cred_row.enabled || cred_row.revoked_at is Some(_) {
            send_oci_error(
              conn,
              false,
              403,
              "DENIED",
              "granted upstream credential revoked or disabled",
            )
            return
          }
          let pat = match decrypt_active_upstream_cred(state.crypto, cred_row) {
            Some(p) => p
            None => {
              send_oci_error(
                conn,
                false,
                500,
                "UNKNOWN",
                "failed to decrypt granted upstream credential",
              )
              return
            }
          }
          upstream_basic = Some(encode_basic_auth(cred_row.username, pat))
          bound_cred_id = Some(cred_row.id)
          bound_cred_version = Some(cred_row.version)
          bound_grant_id = Some(grant_row.id)
          grant_expires_at = grant_row.expires_at
        }
        GlobalDockerHubFallback =>
          match state.config.dockerhub_fallback {
            Some((u, p)) => upstream_basic = Some(encode_basic_auth(u, p))
            None => upstream_basic = None
          }
        ClientPassthrough => upstream_basic = passthrough_basic_hdr
        Anonymous => upstream_basic = None
      }
      let (upstream_bearer, upstream_ttl) : (String?, Int64?) = if spec.token_url.is_empty() {
        (None, None)
      } else {
        match
          fetch_upstream_bearer_token(
            spec,
            repos,
            upstream_basic,
            state.config.allow_private_upstream,
          ) {
          Ok((btok, ttl_s)) => (Some(btok), Some(ttl_s))
          Err((code, msg)) => {
            let oci_code = match code {
              401 => "UNAUTHORIZED"
              403 => "DENIED"
              404 => "NAME_UNKNOWN"
              _ => "UNAVAILABLE"
            }
            send_oci_error(conn, false, code, oci_code, msg)
            return
          }
        }
      }
      let effective_exp : Int64? = match (key_row.expires_at, grant_expires_at) {
        (Some(a), Some(b)) => Some(if a < b { a } else { b })
        (Some(a), None) => Some(a)
        (None, Some(b)) => Some(b)
        (None, None) => None
      }
      let final_ttl = match
        clamp_token_ttl(upstream_ttl, effective_exp, now) {
        Some(t) => t
        None => {
          send_oci_error(conn, false, 401, "UNAUTHORIZED", "access key or grant expired")
          return
        }
      }
      let tok = state.token_store.issue(
        {
          user_id: user_row.id,
          key_id: key_row.id,
          key_version: key_row.version,
          cred_id: bound_cred_id,
          cred_version: bound_cred_version,
          grant_id: bound_grant_id,
          host_mode,
          registry,
          allowed_repos: repos,
          is_login_ping: false,
          upstream_bearer,
          expires_at: now + final_ttl,
          created_at: now,
        },
        now~,
      ) catch {
        _ => {
          send_oci_error(
            conn,
            false,
            500,
            "UNKNOWN",
            "token generation failed",
          )
          return
        }
      }
      let payload = Json::object(
        Map([
          ("token", Json::string(tok)),
          ("access_token", Json::string(tok)),
          ("expires_in", Json::number(final_ttl.to_double())),
        ]),
      ).stringify()
      send_bytes_response(
        conn,
        false,
        200,
        "application/json",
        @utf8.encode(payload[:]),
        extra=[("Cache-Control", "no-store")],
      )
    }
  }
}

///|
fn build_safe_upstream_query(
  route : @core.V2Route,
  raw_query : String,
) -> String {
  if raw_query.is_empty() {
    return ""
  }
  let params = parse_query_params(raw_query[:])
  let out = StringBuilder()
  let mut first = true
  for pair in params {
    let allowed = match route {
      TagsList(..) => pair.0 == "n" || pair.0 == "last"
      Referrers(..) => pair.0 == "artifactType"
      _ => false
    }
    if allowed {
      out.write_char(if first { '?' } else { '&' })
      first = false
      out.write_string(url_encode_query(pair.0))
      out.write_char('=')
      out.write_string(url_encode_query(pair.1))
    }
  }
  out.to_string()
}

///|
fn parse_non_negative_content_length(headers : @http.Headers) -> Int64? {
  match headers.get(@http.CaseInsensitiveString("Content-Length")) {
    None => None
    Some(raw) => {
      let trimmed = raw.trim()
      if trimmed.is_empty() {
        return None
      }
      let n = @string.parse_int64(trimmed, radix=10) catch { _ => return None }
      if n < 0L { None } else { Some(n) }
    }
  }
}

///|
fn strip_cross_origin_headers(headers : @http.Headers) -> @http.Headers {
  let next : @http.Headers = Map([])
  for k, v in headers {
    if !@core.should_strip_on_cross_origin_redirect(k.0) {
      next[k] = v
    }
  }
  next
}

///|
/// Acquires global and per-user concurrency permits and runs `f`, releasing both in `defer`.
async fn with_concurrency_permits(
  state : AppState,
  user_id : Int64,
  f : async () -> Unit,
) -> Bool {
  let ok_global = @async.with_timeout_opt(semaphore_wait_timeout_ms, () => {
    state.global_sem.acquire()
  })
  if ok_global is None {
    return false
  }
  defer state.global_sem.release()
  let user_sem = state.get_user_semaphore(user_id)
  let ok_user = @async.with_timeout_opt(semaphore_wait_timeout_ms, () => {
    user_sem.acquire()
  })
  if ok_user is None {
    return false
  }
  defer user_sem.release()
  f()
  true
}

///|
/// Handles authenticated registry data routes: manifests, blobs, tags/list, referrers.
async fn handle_v2_proxy(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  host_mode : @core.HostMode,
  route : @core.V2Route,
  raw_query : String,
  origin : String,
  client_ip : String,
) -> Unit {
  let start_ms = now_ms()
  let request_id = new_request_id()
  let is_head = req.meth is Head
  let (registry, repo, upstream_path, route_kind) : (
    String,
    String,
    String,
    String,
  ) = match route {
    Manifest(registry~, repo~, reference~) =>
      (registry, repo, "/v2/" + repo + "/manifests/" + reference, "manifest")
    Blob(registry~, repo~, digest~) =>
      (registry, repo, "/v2/" + repo + "/blobs/" + digest, "blob")
    TagsList(registry~, repo~) =>
      (registry, repo, "/v2/" + repo + "/tags/list", "tags")
    Referrers(registry~, repo~, digest~) =>
      (registry, repo, "/v2/" + repo + "/referrers/" + digest, "referrers")
    _ => {
      send_minimal_404(conn, is_head)
      return
    }
  }
  let challenge_scope = challenge_scope_for_route(host_mode, registry, repo)
  let challenge = @core.build_www_authenticate(
    origin,
    scope=Some(challenge_scope),
  )
  // 1. Validate rdk2. Bearer token (including live DB user/key/cred checks)
  let raw_tok = match
    req.headers.get(@http.CaseInsensitiveString("Authorization")) {
    Some(h) => parse_bearer_token(h)
    None => None
  }
  let token_str = match raw_tok {
    Some(t) => t
    None => {
      send_oci_error(
        conn,
        is_head,
        401,
        "UNAUTHORIZED",
        "authentication required",
        extra=[("WWW-Authenticate", challenge)],
      )
      return
    }
  }
  let rec = match state.token_store.validate(state.db, token_str) {
    Valid(r) => r
    DbError(_) => {
      send_oci_error(conn, is_head, 503, "UNAVAILABLE", "database error")
      return
    }
    _ => {
      send_oci_error(
        conn,
        is_head,
        401,
        "UNAUTHORIZED",
        "invalid, expired, or revoked token",
        extra=[("WWW-Authenticate", challenge)],
      )
      return
    }
  }
  // Reject login-only ping tokens, host-mode mismatches, and out-of-scope repos!
  if rec.is_login_ping ||
    rec.host_mode != host_mode ||
    rec.registry != registry ||
    !rec.allowed_repos.contains(repo) {
    send_oci_error(
      conn,
      is_head,
      401,
      "UNAUTHORIZED",
      "token is not authorized for this repository",
      extra=[("WWW-Authenticate", challenge)],
    )
    return
  }
  let spec = match state.resolve_registry_spec(registry) {
    Some(s) => s
    None => {
      send_oci_error(
        conn,
        is_head,
        403,
        "DENIED",
        "registry not allowed: " + registry,
      )
      return
    }
  }
  // 2. Enforce global (32) and per-user (6) concurrency limits
  let acquired = with_concurrency_permits(state, rec.user_id, async fn() {
    // 3. Build allowlisted upstream request headers (force Accept-Encoding: identity!)
    let mut up_headers : @http.Headers = Map([
      (@http.CaseInsensitiveString("Accept-Encoding"), "identity"),
    ])
    let allowlist = [
      "Accept", "Range", "If-Range", "If-None-Match", "If-Modified-Since",
    ]
    for name in allowlist {
      let key = @http.CaseInsensitiveString(name)
      match req.headers.get(key) {
        Some(v) if !v.is_empty() => up_headers[key] = v
        _ => ()
      }
    }
    match rec.upstream_bearer {
      Some(btok) =>
        up_headers[@http.CaseInsensitiveString("Authorization")] = "Bearer " +
          btok
      None => ()
    }
    // 4. Execute upstream request with manual redirect following (up to 5 hops)
    let safe_qs = build_safe_upstream_query(route, raw_query)
    let init_url_str = spec.api_base + upstream_path + safe_qs
    let mut current_url = match
      validate_outbound_url(
        init_url_str,
        allow_private_upstream=state.config.allow_private_upstream,
      ) {
      Ok(u) => u
      Err(_) => {
        send_oci_error(
          conn,
          is_head,
          502,
          "UNAVAILABLE",
          "upstream URL rejected by SSRF guard",
        )
        return
      }
    }
    let up_method : @http.RequestMethod = if is_head { Head } else { Get }
    let mut final_res_and_conn : (@http.ResponseHeader, @http.ClientConnection, Int32)? = None
    for hop = 0; hop <= max_redirect_hops; hop = hop + 1 {
      let up_conn = match
        open_pinned_upstream_conn(
          current_url,
          state.config.allow_private_upstream,
        ) {
        Ok(c) => c
        Err(_) => {
          send_oci_error(
            conn,
            is_head,
            502,
            "UNAVAILABLE",
            "upstream connection failed",
          )
          return
        }
      }
      let res = @async.with_timeout(header_timeout_ms, () => {
        up_conn.request(
          up_method,
          current_url.path_and_query[:],
          extra_headers=up_headers,
        )
        up_conn.end_request()
      }) catch {
        _ => {
          up_conn.close()
          send_oci_error(
            conn,
            is_head,
            504,
            "UNAVAILABLE",
            "upstream response header timeout",
          )
          return
        }
      }
      if res.code == 301 ||
        res.code == 302 ||
        res.code == 303 ||
        res.code == 307 ||
        res.code == 308 {
        up_conn.close()
        if hop == max_redirect_hops {
          send_oci_error(
            conn,
            is_head,
            502,
            "UNAVAILABLE",
            "too many upstream redirects",
          )
          return
        }
        let loc = match
          res.headers.get(@http.CaseInsensitiveString("Location")) {
          Some(l) if !l.trim().is_empty() => l
          _ => {
            send_oci_error(
              conn,
              is_head,
              502,
              "UNAVAILABLE",
              "upstream redirect missing Location",
            )
            return
          }
        }
        let next_url = match
          resolve_redirect_url(
            current_url,
            loc,
            allow_private_upstream=state.config.allow_private_upstream,
          ) {
          Ok(u) => u
          Err(_) => {
            send_oci_error(
              conn,
              is_head,
              502,
              "UNAVAILABLE",
              "upstream redirect blocked by SSRF policy",
            )
            return
          }
        }
        // Strip Authorization, Cookie, Proxy-Authorization, X-Api-Key on origin change!
        if next_url.origin != current_url.origin {
          up_headers = strip_cross_origin_headers(up_headers)
        }
        current_url = next_url
        continue
      }
      final_res_and_conn = Some((res, up_conn, hop))
      break
    }
    let (up_res, up_conn, hops_taken) = match final_res_and_conn {
      Some(t) => t
      None => {
        send_oci_error(conn, is_head, 502, "UNAVAILABLE", "upstream failed")
        return
      }
    }
    defer up_conn.close()
    // Never expose upstream CDN 401 challenges or upstream registry realms!
    if up_res.code == 401 {
      let dur = now_ms() - start_ms
      if hops_taken > 0 {
        ignore(
          state.db.insert_pull_event({
            request_id,
            user_id: Some(rec.user_id),
            access_key_id: Some(rec.key_id),
            registry,
            repo,
            kind: route_kind,
            bytes: 0L,
            status_code: 502,
            upstream_status: 401,
            outcome: "upstream_cdn_unauthorized",
            duration_ms: dur,
            client_ip,
          }),
        )
        send_oci_error(
          conn,
          is_head,
          502,
          "UNAVAILABLE",
          "upstream storage rejected signed redirect",
        )
        return
      }
      ignore(
        state.db.insert_pull_event({
          request_id,
          user_id: Some(rec.user_id),
          access_key_id: Some(rec.key_id),
          registry,
          repo,
          kind: route_kind,
          bytes: 0L,
          status_code: 401,
          upstream_status: 401,
          outcome: "upstream_unauthorized",
          duration_ms: dur,
          client_ip,
        }),
      )
      send_oci_error(
        conn,
        is_head,
        401,
        "UNAUTHORIZED",
        "upstream authentication required",
        extra=[("WWW-Authenticate", challenge)],
      )
      return
    }
    // 5. Filter upstream response headers safely
    let has_content_encoding = match
      up_res.headers.get(@http.CaseInsensitiveString("Content-Encoding")) {
      Some(ce) => {
        let low = ascii_lower(ce.trim())
        !low.is_empty() && low != "identity"
      }
      None => false
    }
    let out_headers : @http.Headers = Map([])
    for k, v in up_res.headers {
      let low = ascii_lower(k.0[:])
      if @core.should_drop_response_header(k.0, has_content_encoding) {
        continue
      }
      if low == "www-authenticate" || low == "location" || low == "set-cookie" {
        continue
      }
      out_headers[k] = v
    }
    let api_ver_key = @http.CaseInsensitiveString(
      "Docker-Distribution-Api-Version",
    )
    if !out_headers.contains(api_ver_key) {
      out_headers[api_ver_key] = "registry/2.0"
    }
    // 6. Unmetered paths: HEAD, 304, 204, 4xx, 5xx (0 bytes metered!)
    let is_metered = !is_head && (up_res.code == 200 || up_res.code == 206)
    if !is_metered {
      if is_head || up_res.code == 304 || up_res.code == 204 {
        conn.send_response(
          up_res.code,
          status_reason(up_res.code),
          extra_headers=out_headers,
        )
        conn.end_response()
      } else {
        let err_body = @async.with_timeout(connect_timeout_ms, () => {
          read_bounded_client_body(up_conn, max_error_body_bytes)
        }) catch {
          _ => b""
        }
        out_headers[@http.CaseInsensitiveString("Content-Length")] = err_body.length().to_string()
        conn.send_response(
          up_res.code,
          status_reason(up_res.code),
          extra_headers=out_headers,
        )
        if !err_body.is_empty() {
          conn.write(err_body[:])
        }
        conn.end_response()
      }
      let dur = now_ms() - start_ms
      let ev_outcome = if up_res.code < 400 {
        if is_head { "head_ok" } else { "not_modified" }
      } else if up_res.code == 404 {
        "not_found"
      } else {
        "upstream_error"
      }
      ignore(
        state.db.insert_pull_event({
          request_id,
          user_id: Some(rec.user_id),
          access_key_id: Some(rec.key_id),
          registry,
          repo,
          kind: route_kind,
          bytes: 0L,
          status_code: up_res.code,
          upstream_status: up_res.code,
          outcome: ev_outcome,
          duration_ms: dur,
          client_ip,
        }),
      )
      return
    }
    // 7. Metered GET (200 / 206): transactional reserve BEFORE sending headers!
    let expected_cl = parse_non_negative_content_length(out_headers)
    let period = unix_sec_to_utc_ym(now_sec())
    let transfer_id = new_request_id()
    let reserve_res = match expected_cl {
      Some(cl) =>
        state.db.reserve_quota(transfer_id, rec.user_id, rec.key_id, period, cl)
      None =>
        state.db.reserve_quota_chunked(
          transfer_id,
          rec.user_id,
          rec.key_id,
          period,
          chunk_reserve_step_bytes,
        )
    }
    let initial_reserved = match reserve_res {
      Reserved(amount) => amount
      QuotaExceeded(reason) => {
        let dur = now_ms() - start_ms
        ignore(
          state.db.insert_pull_event({
            request_id,
            user_id: Some(rec.user_id),
            access_key_id: Some(rec.key_id),
            registry,
            repo,
            kind: route_kind,
            bytes: 0L,
            status_code: 429,
            upstream_status: up_res.code,
            outcome: "quota_exceeded",
            duration_ms: dur,
            client_ip,
          }),
        )
        send_oci_error(conn, false, 429, "TOOMANYREQUESTS", reason)
        return
      }
      Denied(reason) => {
        let dur = now_ms() - start_ms
        ignore(
          state.db.insert_pull_event({
            request_id,
            user_id: Some(rec.user_id),
            access_key_id: Some(rec.key_id),
            registry,
            repo,
            kind: route_kind,
            bytes: 0L,
            status_code: 401,
            upstream_status: up_res.code,
            outcome: "denied",
            duration_ms: dur,
            client_ip,
          }),
        )
        send_oci_error(conn, false, 401, "UNAUTHORIZED", reason)
        return
      }
      DbFailure(_) => {
        send_oci_error(conn, false, 503, "UNAVAILABLE", "database error")
        return
      }
    }
    // 8. Stream chunk-by-chunk with cancel-protected quota settlement!
    let mut transferred : Int64 = 0L
    let mut current_reserved : Int64 = initial_reserved
    let mut outcome : String = "aborted"
    let mut settled = false
    fn settle_now() -> Unit {
      if settled {
        return
      }
      settled = true
      let dur = now_ms() - start_ms
      ignore(
        state.db.settle_transfer(
          transfer_id,
          transferred,
          outcome,
          Some({
            request_id,
            user_id: Some(rec.user_id),
            access_key_id: Some(rec.key_id),
            registry,
            repo,
            kind: route_kind,
            bytes: transferred,
            status_code: up_res.code,
            upstream_status: up_res.code,
            outcome,
            duration_ms: dur,
            client_ip,
          }),
        ),
      )
    }
    @async.with_task_group(group => {
      group.add_defer(() => {
        @async.protect_from_cancel(() => {
          @async.pause()
          settle_now()
        })
      })
      conn.send_response(
        up_res.code,
        status_reason(up_res.code),
        extra_headers=out_headers,
      )
      for ;; {
        let chunk_opt = @async.with_timeout(stream_idle_timeout_ms, () => {
          up_conn.read()
        }) catch {
          _ => {
            outcome = "upstream_timeout"
            settle_now()
            conn.close()
            return
          }
        }
        match chunk_opt {
          None => break
          Some(chunk) => {
            let chunk_len = chunk.length().to_int64()
            if chunk_len == 0L {
              continue
            }
            // Dynamically extend reservation before emitting bytes beyond current_reserved
            if transferred + chunk_len > current_reserved {
              let needed = transferred + chunk_len - current_reserved
              let pref = if needed > chunk_reserve_step_bytes {
                needed
              } else {
                chunk_reserve_step_bytes
              }
              match
                state.db.extend_reservation_range(transfer_id, needed, pref) {
                Reserved(added) => current_reserved += added
                QuotaExceeded(_) => {
                  outcome = "quota_exceeded"
                  settle_now()
                  conn.close()
                  return
                }
                _ => {
                  outcome = "aborted"
                  settle_now()
                  conn.close()
                  return
                }
              }
            }
            @async.with_timeout(stream_idle_timeout_ms, () => {
              conn.write(chunk[:])
            }) catch {
              _ => {
                outcome = "client_disconnected"
                settle_now()
                conn.close()
                return
              }
            }
            transferred += chunk_len
          }
        }
      }
      match expected_cl {
        Some(cl) if transferred != cl => {
          outcome = "upstream_truncated"
          settle_now()
          conn.close()
        }
        _ => {
          outcome = "completed"
          // Settle BEFORE flushing final response bytes so stats are already
          // committed by the time the client observes EOF.
          settle_now()
          conn.end_response()
        }
      }
    })
  })
  if !acquired {
    send_oci_error(
      conn,
      is_head,
      429,
      "TOOMANYREQUESTS",
      "too many concurrent transfers",
    )
  }
}

///|
/// Top-level HTTP request dispatcher for all hosts (`healthz`, `Admin`, `Apex`,
/// `MirrorSubdomain`, `PassthroughSubdomain`, `Reserved`, `NotFound`).
pub async fn handle_request(
  state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
) -> Unit {
  let is_head = req.meth is Head
  let (pathname, raw_query) = split_path_and_query(req.path)
  // /healthz works on any Host with zero auth (used by Docker/Caddy healthcheck).
  if pathname == "/healthz" {
    if req.meth is (Get | Head) {
      send_bytes_response(
        conn,
        is_head,
        200,
        "application/json",
        b"{\"status\":\"ok\"}",
        extra=[("Cache-Control", "no-store")],
      )
    } else {
      send_bytes_response(
        conn,
        false,
        405,
        "application/json",
        b"{\"error\":\"method_not_allowed\"}",
        extra=[("Allow", "GET, HEAD")],
      )
    }
    return
  }
  let (client_ip, scheme) = resolve_client_context(state.config, req, conn)
  let host_header = req.headers
    .get(@http.CaseInsensitiveString("Host"))
    .unwrap_or("")
  let host_mode = @core.parse_host_mode(host_header, state.config.base_domain)
  match host_mode {
    NotFound | Reserved => {
      send_minimal_404(conn, is_head)
      return
    }
    Admin => {
      handle_admin_request(
        state, req, conn, pathname, raw_query, client_ip, scheme,
      )
      return
    }
    Apex | MirrorSubdomain(_) | PassthroughSubdomain(_) => ()
  }
  if host_mode is Apex && (req.meth is (Get | Head)) {
    if pathname == "/" {
      let html = render_landing_html(
        state.config.base_domain,
        state.extra_registries,
      )
      send_bytes_response(
        conn,
        is_head,
        200,
        "text/html; charset=utf-8",
        @utf8.encode(html[:]),
        extra=[
          ("X-Content-Type-Options", "nosniff"),
          ("X-Frame-Options", "DENY"),
          ("X-Robots-Tag", "noindex, nofollow"),
          ("Cache-Control", "public, max-age=300"),
        ],
      )
      return
    }
    if pathname == "/llms.txt" {
      let body = render_llms_txt(
        state.config.base_domain,
        state.extra_registries,
      )
      send_bytes_response(
        conn,
        is_head,
        200,
        "text/plain; charset=utf-8",
        @utf8.encode(body[:]),
        extra=[
          ("X-Content-Type-Options", "nosniff"),
          ("X-Robots-Tag", "noindex, nofollow"),
          ("Cache-Control", "public, max-age=300"),
        ],
      )
      return
    }
    if pathname == "/robots.txt" {
      send_bytes_response(
        conn,
        is_head,
        200,
        "text/plain; charset=utf-8",
        @utf8.encode(robots_txt_body[:]),
        extra=[
          ("X-Content-Type-Options", "nosniff"),
          ("Cache-Control", "public, max-age=3600"),
        ],
      )
      return
    }
  }
  if pathname == "/" {
    send_minimal_404(conn, is_head)
    return
  }
  let origin = sanitize_origin(scheme, host_header)
  let route = @core.route_v2_request(
    method_to_str(req.meth),
    pathname,
    host_mode,
    extra_registries=state.extra_registries,
  )
  match route {
    NotFound => send_minimal_404(conn, is_head)
    DisallowedRegistry(host~) =>
      send_oci_error(
        conn,
        is_head,
        403,
        "DENIED",
        "registry not allowed: " + host,
      )
    RejectedMethod => {
      let allow = if pathname == "/v2/auth" { "GET, POST" } else { "GET, HEAD" }
      send_oci_error(
        conn,
        is_head,
        405,
        "UNSUPPORTED",
        "read-only registry proxy: method not allowed",
        extra=[("Allow", allow)],
      )
    }
    Ping => handle_v2_ping(state, req, conn, host_mode, origin)
    Auth => handle_v2_auth(state, req, conn, host_mode, raw_query, client_ip)
    Manifest(..) | Blob(..) | TagsList(..) | Referrers(..) =>
      handle_v2_proxy(
        state, req, conn, host_mode, route, raw_query, origin, client_ip,
      )
  }
}
