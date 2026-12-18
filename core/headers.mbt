///|
/// Returns true for RFC 9110 / RFC 7230 hop-by-hop HTTP headers that must never
/// be forwarded across a proxy boundary.
pub fn is_hop_by_hop_header(name : String) -> Bool {
  match ascii_to_lower(name[:]) {
    "connection"
    | "keep-alive"
    | "proxy-authenticate"
    | "proxy-authorization"
    | "te"
    | "trailer"
    | "trailers"
    | "transfer-encoding"
    | "upgrade" => true
    _ => false
  }
}

///|
/// Request headers that MUST be stripped before forwarding to an upstream registry:
/// hop-by-hop headers plus `host`, `cookie`, `x-forwarded-*`, `x-vercel-*`, `proxy-*`.
pub fn should_drop_request_header(name : String) -> Bool {
  let lower = ascii_to_lower(name[:])
  if is_hop_by_hop_header(lower) {
    return true
  }
  lower == "host" ||
  lower == "cookie" ||
  lower.has_prefix("x-forwarded-") ||
  lower.has_prefix("x-vercel-") ||
  lower.has_prefix("proxy-")
}

///|
/// Response headers that MUST be stripped before relaying upstream responses:
/// hop-by-hop headers, `set-cookie`, and `content-encoding`/`content-length`
/// when `has_content_encoding` is true (to avoid length mismatch after transparent
/// decompression).
pub fn should_drop_response_header(
  name : String,
  has_content_encoding : Bool,
) -> Bool {
  let lower = ascii_to_lower(name[:])
  if is_hop_by_hop_header(lower) || lower == "set-cookie" {
    return true
  }
  if has_content_encoding &&
    (lower == "content-encoding" || lower == "content-length") {
    return true
  }
  false
}

///|
/// Sensitive headers that MUST be stripped when following a cross-origin redirect
/// (e.g. blob 307 redirect from a registry to its CDN/object storage).
pub fn should_strip_on_cross_origin_redirect(name : String) -> Bool {
  match ascii_to_lower(name[:]) {
    "authorization" | "cookie" | "proxy-authorization" | "x-api-key" => true
    _ => false
  }
}

///|
fn sanitize_quoted_header_param(s : String) -> String {
  let buf = StringBuilder(capacity=s.length())
  for c in s {
    let code = c.to_int()
    // Drop CR/LF and other control characters to prevent header injection.
    if code < 0x20 || code == 0x7F {
      continue
    }
    if c == '"' || c == '\\' {
      buf.write_char('\\')
    }
    buf.write_char(c)
  }
  buf.to_string()
}

///|
/// Builds the OCI `WWW-Authenticate` Bearer challenge header.
/// ALWAYS uses fixed `realm="<origin>/v2/auth",service="redocker"` (+ optional `,scope="..."`),
/// never exposing upstream realms or service names.
pub fn build_www_authenticate(
  origin : String,
  scope~ : String? = None,
) -> String {
  let clean_origin = match origin.strip_suffix("/") {
    Some(o) => sanitize_quoted_header_param(o.to_owned())
    None => sanitize_quoted_header_param(origin)
  }
  let base = "Bearer realm=\"" +
    clean_origin +
    "/v2/auth\",service=\"redocker\""
  match scope {
    Some(s) =>
      if s.is_empty() {
        base
      } else {
        base + ",scope=\"" + sanitize_quoted_header_param(s) + "\""
      }
    None => base
  }
}

///|
/// Encodes a standard OCI Distribution error payload:
/// `{"errors":[{"code":"...","message":"..."}]}`.
pub fn oci_error_json(code : String, message : String) -> String {
  let err_obj = Json::object(
    Map([("code", Json::string(code)), ("message", Json::string(message))]),
  )
  let root = Json::object(Map([("errors", Json::array([err_obj]))]))
  root.stringify()
}
