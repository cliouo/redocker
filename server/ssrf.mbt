///|
#derive(Eq, @debug.Debug)
pub(all) enum SsrfError {
  InvalidUrl(String)
  SchemeNotAllowed(String)
  HttpsDowngrade
  BlockedHost(String)
  BlockedIp(String)
  DnsResolutionFailed(String)
}

///|
/// Validated outbound HTTP/HTTPS URL components.
#derive(Eq, @debug.Debug)
pub(all) struct ParsedUrl {
  scheme : String
  host : String
  port : UInt16
  origin : String
  path_and_query : String
}

///|
pub fn ParsedUrl::to_url_string(self : ParsedUrl) -> String {
  self.origin + self.path_and_query
}

///|
/// Strips query string and fragment so signed CDN credentials are never logged.
pub fn redact_url_for_log(raw : String) -> String {
  let no_frag : StringView = match raw.split_once("#") {
    Some((before, _)) => before
    None => raw[:]
  }
  let no_query : StringView = match no_frag.split_once("?") {
    Some((before, _)) => before
    None => no_frag
  }
  no_query.to_owned()
}

///|
fn has_url_control_char(s : StringView) -> Bool {
  for c in s {
    let code = c.to_int()
    if code <= 0x20 || code == 0x7F {
      return true
    }
  }
  false
}

///|
/// Checks whether an IPv4 address (big-endian `UInt32`) belongs to a non-public,
/// loopback, private, link-local, CGNAT, multicast, or reserved range.
fn is_blocked_ipv4_u32(v : UInt32) -> Bool {
  let a = v >> 24
  let b = (v >> 16) & 0xFFU
  let c = (v >> 8) & 0xFFU
  // 0.0.0.0/8 ("this network")
  if a == 0U {
    return true
  }
  // 10.0.0.0/8 (RFC 1918)
  if a == 10U {
    return true
  }
  // 100.64.0.0/10 (RFC 6598 CGNAT)
  if a == 100U && (b & 0xC0U) == 64U {
    return true
  }
  // 127.0.0.0/8 (loopback)
  if a == 127U {
    return true
  }
  // 169.254.0.0/16 (link-local / cloud metadata IMDS)
  if a == 169U && b == 254U {
    return true
  }
  // 172.16.0.0/12 (RFC 1918)
  if a == 172U && b >= 16U && b <= 31U {
    return true
  }
  // 192.0.0.0/24 (IETF protocol assignments)
  if a == 192U && b == 0U && c == 0U {
    return true
  }
  // 192.0.2.0/24 (TEST-NET-1)
  if a == 192U && b == 0U && c == 2U {
    return true
  }
  // 192.168.0.0/16 (RFC 1918)
  if a == 192U && b == 168U {
    return true
  }
  // 198.18.0.0/15 (benchmarking)
  if a == 198U && (b == 18U || b == 19U) {
    return true
  }
  // 198.51.100.0/24 (TEST-NET-2)
  if a == 198U && b == 51U && c == 100U {
    return true
  }
  // 203.0.113.0/24 (TEST-NET-3)
  if a == 203U && b == 0U && c == 113U {
    return true
  }
  // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
  if a >= 224U {
    return true
  }
  false
}

///|
/// Checks whether an IPv4 or IPv6 address is private, loopback, link-local,
/// ULA, CGNAT, multicast, reserved, or an IPv4-mapped/NAT64 form of one.
pub fn is_blocked_ip(ip : @socket.IpAddr) -> Bool {
  match ip {
    Ipv4(v) => is_blocked_ipv4_u32(v)
    Ipv6(bytes, ..) => {
      if bytes.length() != 16 {
        return true
      }
      // ::/128 (unspecified) and ::1/128 (loopback)
      let mut first15_zero = true
      for i in 0..<15 {
        if bytes[i] != b'\x00' {
          first15_zero = false
          break
        }
      }
      if first15_zero && (bytes[15] == b'\x00' || bytes[15] == b'\x01') {
        return true
      }
      // ::ffff:0:0/96 (IPv4-mapped IPv6)
      match extract_ipv4_mapped(bytes) {
        Some(v4) => return is_blocked_ipv4_u32(v4)
        None => ()
      }
      // 64:ff9b::/96 (NAT64 well-known prefix)
      if bytes[0] == b'\x00' &&
        bytes[1] == b'\x64' &&
        bytes[2] == b'\xff' &&
        bytes[3] == b'\x9b' &&
        bytes[4] == b'\x00' &&
        bytes[5] == b'\x00' &&
        bytes[6] == b'\x00' &&
        bytes[7] == b'\x00' &&
        bytes[8] == b'\x00' &&
        bytes[9] == b'\x00' &&
        bytes[10] == b'\x00' &&
        bytes[11] == b'\x00' {
        let v4 = (bytes[12].to_uint() << 24) |
          (bytes[13].to_uint() << 16) |
          (bytes[14].to_uint() << 8) |
          bytes[15].to_uint()
        return is_blocked_ipv4_u32(v4)
      }
      let b0 = bytes[0].to_int()
      let b1 = bytes[1].to_int()
      // fc00::/7 (Unique Local Address)
      if (b0 & 0xFE) == 0xFC {
        return true
      }
      // fe80::/10 (link-local) and fec0::/10 (deprecated site-local)
      if b0 == 0xFE && ((b1 & 0xC0) == 0x80 || (b1 & 0xC0) == 0xC0) {
        return true
      }
      // ff00::/8 (multicast)
      if b0 == 0xFF {
        return true
      }
      // 100::/64 (discard-only)
      if b0 == 0x01 &&
        b1 == 0x00 &&
        bytes[2] == b'\x00' &&
        bytes[3] == b'\x00' &&
        bytes[4] == b'\x00' &&
        bytes[5] == b'\x00' &&
        bytes[6] == b'\x00' &&
        bytes[7] == b'\x00' {
        return true
      }
      // 2001:db8::/32 (documentation)
      if b0 == 0x20 && b1 == 0x01 && bytes[2] == b'\x0d' && bytes[3] == b'\xb8' {
        return true
      }
      false
    }
  }
}

///|
/// Rejects obfuscated numeric IPv4 forms (decimal `2130706433`, hex `0x7f000001`,
/// octal `0177.0.0.1`, shorthand `127.1`).
fn is_obfuscated_numeric_host(host : String) -> Bool {
  if host.is_empty() {
    return true
  }
  let labels : Array[StringView] = []
  for seg in host.split(".") {
    labels.push(seg)
  }
  if labels.is_empty() {
    return true
  }
  // Check if all labels look numeric (decimal, 0x-hex, or leading-zero octal)
  let mut all_numeric = true
  let mut has_non_standard = false
  for seg in labels {
    if seg.is_empty() {
      return true
    }
    if seg.has_prefix("0x") || seg.has_prefix("0X") {
      let mut all_hex = seg.length() > 2
      let mut idx = 0
      for c in seg {
        if idx >= 2 {
          let is_hex = (c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F')
          if !is_hex {
            all_hex = false
            break
          }
        }
        idx += 1
      }
      if all_hex {
        has_non_standard = true
        continue
      }
    }
    let mut digits_only = true
    for c in seg {
      if c < '0' || c > '9' {
        digits_only = false
        break
      }
    }
    if !digits_only {
      all_numeric = false
      break
    }
    if seg.length() > 1 && seg.has_prefix("0") {
      has_non_standard = true
    }
  }
  if all_numeric && (labels.length() != 4 || has_non_standard) {
    return true
  }
  false
}

///|
fn parse_authority(
  authority : StringView,
  default_port : UInt16,
) -> Result[(String, UInt16), SsrfError] {
  if authority.is_empty() {
    return Err(InvalidUrl("empty authority"))
  }
  // Never allow userinfo (`user:pass@host`) in outbound URLs.
  if authority.contains_char('@') || authority.contains_char('\\') {
    return Err(InvalidUrl("userinfo or backslash in authority not allowed"))
  }
  if authority.has_prefix("[") {
    match authority.split_once("]") {
      None => return Err(InvalidUrl("unclosed IPv6 bracket"))
      Some((inside_bracket, rest)) => {
        let ipv6_inner = match inside_bracket.strip_prefix("[") {
          Some(s) => s
          None => return Err(InvalidUrl("invalid IPv6 literal"))
        }
        let host = ascii_lower(ipv6_inner)
        let _ = @socket.IpAddr::parse(host[:]) catch {
          _ => return Err(InvalidUrl("invalid IPv6 address: " + host))
        }
        if rest.is_empty() {
          return Ok((host, default_port))
        }
        let port_str = match rest.strip_prefix(":") {
          Some(p) => p
          None => return Err(InvalidUrl("invalid characters after IPv6 host"))
        }
        let p = @string.parse_int(port_str, radix=10) catch {
          _ => return Err(InvalidUrl("invalid port"))
        }
        if p < 1 || p > 65535 {
          return Err(InvalidUrl("port out of range"))
        }
        return Ok((host, p.to_uint16()))
      }
    }
  }
  let (raw_host, port) : (StringView, UInt16) = match
    authority.split_once(":") {
    Some((h, port_str)) => {
      if port_str.contains_char(':') || port_str.is_empty() {
        return Err(InvalidUrl("invalid host:port"))
      }
      let p = @string.parse_int(port_str, radix=10) catch {
        _ => return Err(InvalidUrl("invalid port"))
      }
      if p < 1 || p > 65535 {
        return Err(InvalidUrl("port out of range"))
      }
      (h, p.to_uint16())
    }
    None => (authority, default_port)
  }
  if raw_host.is_empty() {
    return Err(InvalidUrl("empty host"))
  }
  let lower_host = ascii_lower(raw_host)
  let clean_host : String = match lower_host.strip_suffix(".") {
    Some(s) => s.to_owned()
    None => lower_host
  }
  if clean_host.is_empty() {
    return Err(InvalidUrl("empty host"))
  }
  Ok((clean_host, port))
}

///|
fn format_origin(scheme : String, host : String, port : UInt16) -> String {
  let host_fmt = if host.contains_char(':') { "[" + host + "]" } else { host }
  let is_default = (scheme == "https" && port == (443 : UInt16)) ||
    (scheme == "http" && port == (80 : UInt16))
  if is_default {
    scheme + "://" + host_fmt
  } else {
    scheme + "://" + host_fmt + ":" + port.to_int().to_string()
  }
}

///|
/// Parses an HTTP/HTTPS URL without yet checking private IP rules.
pub fn parse_http_url(raw_url : String) -> Result[ParsedUrl, SsrfError] {
  if raw_url.is_empty() || has_url_control_char(raw_url[:]) {
    return Err(InvalidUrl("empty or control characters in URL"))
  }
  // Drop any fragment `#...` before sending over HTTP.
  let no_frag : StringView = match raw_url.split_once("#") {
    Some((before, _)) => before
    None => raw_url[:]
  }
  let (raw_scheme, after_scheme) = match no_frag.split_once("://") {
    Some(p) => p
    None => return Err(InvalidUrl("missing scheme"))
  }
  let scheme = ascii_lower(raw_scheme)
  let default_port : UInt16 = match scheme {
    "https" => 443
    "http" => 80
    _ => return Err(SchemeNotAllowed(scheme))
  }
  // Split authority from path/query at the first `/` or `?`.
  let mut split_idx : Int32 = -1
  let mut idx : Int32 = 0
  for c in after_scheme {
    if c == '/' || c == '?' {
      split_idx = idx
      break
    }
    idx += 1
  }
  let (authority, path_and_query) : (StringView, String) = if split_idx < 0 {
    (after_scheme, "/")
  } else {
    let auth = after_scheme[:split_idx]
    let rest = after_scheme[split_idx:]
    let pq = if rest.has_prefix("?") {
      "/" + rest.to_owned()
    } else {
      rest.to_owned()
    }
    (auth, pq)
  }
  let (host, port) = match parse_authority(authority, default_port) {
    Ok(hp) => hp
    Err(e) => return Err(e)
  }
  let origin = format_origin(scheme, host, port)
  Ok({ scheme, host, port, origin, path_and_query })
}

///|
/// Validates an outbound URL against SSRF rules (scheme, host syntax, private IPs).
/// When `allow_private_upstream` is false (production default), requires `https://`
/// and blocks loopback, private, link-local, ULA, CGNAT, multicast, `.local`, and `.internal`.
pub fn validate_outbound_url(
  raw_url : String,
  allow_private_upstream~ : Bool = false,
) -> Result[ParsedUrl, SsrfError] {
  let parsed = match parse_http_url(raw_url) {
    Ok(u) => u
    Err(e) => return Err(e)
  }
  if !allow_private_upstream {
    if parsed.scheme != "https" {
      return Err(SchemeNotAllowed(parsed.scheme))
    }
    if parsed.host == "localhost" ||
      parsed.host.has_suffix(".localhost") ||
      parsed.host.has_suffix(".local") ||
      parsed.host.has_suffix(".internal") {
      return Err(BlockedHost(parsed.host))
    }
    if is_obfuscated_numeric_host(parsed.host) {
      return Err(BlockedHost(parsed.host))
    }
    let ip_opt : @socket.IpAddr? = try {
      Some(@socket.IpAddr::parse(parsed.host[:]))
    } catch {
      _ => None
    }
    match ip_opt {
      Some(ip) =>
        if is_blocked_ip(ip) {
          return Err(BlockedIp(parsed.host))
        }
      None =>
        match @core.normalize_host(parsed.host) {
          None => return Err(BlockedHost(parsed.host))
          Some(_) => ()
        }
    }
  }
  Ok(parsed)
}

///|
fn parent_dir_of_path(path_and_query : String) -> String {
  let path_only : StringView = match path_and_query.split_once("?") {
    Some((p, _)) => p
    None => path_and_query[:]
  }
  match path_only.rev_split_once("/") {
    Some((dir, _)) => dir.to_owned() + "/"
    None => "/"
  }
}

///|
/// Resolves a redirect `Location` header against `current` and validates SSRF rules.
/// ALWAYS rejects `https` -> `http` downgrade.
pub fn resolve_redirect_url(
  current : ParsedUrl,
  location : String,
  allow_private_upstream~ : Bool = false,
) -> Result[ParsedUrl, SsrfError] {
  let loc = location.trim().to_owned()
  if loc.is_empty() || has_url_control_char(loc[:]) {
    return Err(InvalidUrl("empty or invalid Location header"))
  }
  let resolved_raw = if loc.has_prefix("http://") ||
    loc.has_prefix("https://") ||
    loc.has_prefix("HTTP://") ||
    loc.has_prefix("HTTPS://") {
    loc
  } else if loc.has_prefix("//") {
    current.scheme + ":" + loc
  } else if loc.has_prefix("/") {
    current.origin + loc
  } else if loc.has_prefix("?") {
    let path_only : StringView = match current.path_and_query.split_once("?") {
      Some((p, _)) => p
      None => current.path_and_query[:]
    }
    current.origin + path_only.to_owned() + loc
  } else if loc.contains("://") {
    // Any other scheme like file://, ftp://, gopher://
    loc
  } else {
    current.origin + parent_dir_of_path(current.path_and_query) + loc
  }
  let parsed = match parse_http_url(resolved_raw) {
    Ok(u) => u
    Err(e) => return Err(e)
  }
  // Always forbid HTTPS -> HTTP downgrade on redirects!
  if current.scheme == "https" && parsed.scheme == "http" {
    return Err(HttpsDowngrade)
  }
  validate_outbound_url(parsed.to_url_string(), allow_private_upstream~)
}

///|
/// Resolves `url.host` via DNS and verifies the resolved IP is not blocked.
pub async fn resolve_and_validate_addr(
  url : ParsedUrl,
  allow_private_upstream~ : Bool = false,
) -> Result[@socket.Addr, SsrfError] {
  let addr = @socket.Addr::resolve(url.host[:], port=url.port) catch {
    err => return Err(DnsResolutionFailed(err.to_string()))
  }
  if !allow_private_upstream && is_blocked_ip(addr.ip) {
    return Err(BlockedIp(addr.ip.to_string()))
  }
  Ok(addr)
}
