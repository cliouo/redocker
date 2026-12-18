///|
/// Parsed host routing mode derived from the HTTP `Host` header and `BASE_DOMAIN`.
#derive(Eq, @debug.Debug)
pub(all) enum HostMode {
  Apex
  Admin
  MirrorSubdomain(slug~ : String)
  PassthroughSubdomain(registry~ : String, slug~ : String)
  Reserved
  NotFound
}

///|
fn is_ascii_lower_alpha(c : Char) -> Bool {
  c >= 'a' && c <= 'z'
}

///|
fn is_ascii_digit(c : Char) -> Bool {
  c >= '0' && c <= '9'
}

///|
fn is_ascii_lower_alnum(c : Char) -> Bool {
  is_ascii_lower_alpha(c) || is_ascii_digit(c)
}

///|
fn ascii_to_lower(s : StringView) -> String {
  let buf = StringBuilder(capacity=s.length())
  for c in s {
    if c >= 'A' && c <= 'Z' {
      let lower = Int32::unsafe_to_char(c.to_int() + 32)
      buf.write_char(lower)
    } else {
      buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn ascii_to_upper(s : StringView) -> String {
  let buf = StringBuilder(capacity=s.length())
  for c in s {
    if c >= 'a' && c <= 'z' {
      let upper = Int32::unsafe_to_char(c.to_int() - 32)
      buf.write_char(upper)
    } else {
      buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn is_valid_port(port : StringView) -> Bool {
  if port.is_empty() || port.length() > 5 {
    return false
  }
  let mut val = 0
  for c in port {
    if !is_ascii_digit(c) {
      return false
    }
    val = val * 10 + (c.to_int() - '0'.to_int())
  }
  val >= 1 && val <= 65535
}

///|
/// Validates a single lowercase DNS label (`[a-z0-9-]`, len 1..63, starts/ends alphanumeric)
/// and rejects punycode (`xn--`) labels.
pub fn is_valid_dns_label(label : StringView) -> Bool {
  let len = label.length()
  if len < 1 || len > 63 {
    return false
  }
  if label.has_prefix("xn--") {
    return false
  }
  let mut first : Char = '\u{0}'
  let mut last : Char = '\u{0}'
  let mut idx = 0
  for c in label {
    if !(is_ascii_lower_alnum(c) || c == '-') {
      return false
    }
    if idx == 0 {
      first = c
    }
    last = c
    idx += 1
  }
  idx == len && is_ascii_lower_alnum(first) && is_ascii_lower_alnum(last)
}

///|
/// Normalizes an HTTP `Host` value (strips optional `:port`, lowercases ASCII,
/// strips at most one optional trailing `.`) and validates every DNS label
/// (rejecting punycode `xn--`, empty labels, invalid chars, or invalid ports).
pub fn normalize_host(raw : String) -> String? {
  if raw.is_empty() {
    return None
  }
  let host_part : StringView = match raw.split_once(":") {
    Some((h, port)) => {
      // Reject IPv6 / multiple colons or invalid port
      if port.contains_char(':') || !is_valid_port(port) {
        return None
      }
      h
    }
    None => raw[:]
  }
  if host_part.is_empty() {
    return None
  }
  let lowered = ascii_to_lower(host_part)
  let without_dot : StringView = match lowered.strip_suffix(".") {
    Some(stripped) => stripped
    None => lowered[:]
  }
  if without_dot.is_empty() || without_dot.length() > 253 {
    return None
  }
  let mut label_count = 0
  for label in without_dot.split(".") {
    if !is_valid_dns_label(label) {
      return None
    }
    label_count += 1
  }
  if label_count == 0 {
    return None
  }
  Some(without_dot.to_owned())
}

///|
fn is_reserved_single_label(label : StringView) -> Bool {
  match label {
    "admin"
    | "www"
    | "api"
    | "ghcr"
    | "docker"
    | "dockerhub"
    | "quay"
    | "gcr"
    | "k8s"
    | "mcr"
    | "ecr"
    | "gitlab"
    | "nvcr" => true
    _ => false
  }
}

///|
fn has_reserved_passthrough_prefix(label : StringView) -> Bool {
  label.has_prefix("ghcr-") ||
  label.has_prefix("docker-") ||
  label.has_prefix("quay-") ||
  label.has_prefix("gcr-") ||
  label.has_prefix("k8s-") ||
  label.has_prefix("mcr-") ||
  label.has_prefix("ecr-") ||
  label.has_prefix("gitlab-") ||
  label.has_prefix("nvcr-")
}

///|
/// Checks whether `slug` is acceptable for newly allocated mirror/passthrough slugs.
/// Enforces valid lowercase DNS label syntax and blocks all reserved labels and
/// passthrough prefixes (`ghcr-`, `docker-`, `quay-`, `gcr-`, `k8s-`, `mcr-`,
/// `ecr-`, `gitlab-`, `nvcr-`, `xn--`, and reserved single labels).
pub fn is_valid_new_slug(slug : String) -> Bool {
  let v = slug[:]
  if !is_valid_dns_label(v) {
    return false
  }
  if is_reserved_single_label(v) || has_reserved_passthrough_prefix(v) {
    return false
  }
  true
}

///|
/// Classifies an incoming HTTP `Host` header against the configured `base_domain`.
/// Exact `host == base_domain` is matched FIRST so base domains like
/// `docker.mirror.example.com` are always treated as `Apex`.
pub fn parse_host_mode(host : String, base_domain : String) -> HostMode {
  let norm_host = match normalize_host(host) {
    Some(h) => h
    None => return NotFound
  }
  let norm_base = match normalize_host(base_domain) {
    Some(b) => b
    None => return NotFound
  }
  // Exact match FIRST (prevents prefix collision on e.g. docker.mirror.example.com).
  if norm_host == norm_base {
    return Apex
  }
  let suffix = "." + norm_base
  let prefix = match norm_host.strip_suffix(suffix[:]) {
    Some(p) => p
    None => return NotFound
  }
  // Only single-level subdomains are allowed (reject multi-level a.b.<base>).
  if prefix.is_empty() || prefix.contains_char('.') {
    return NotFound
  }
  if !is_valid_dns_label(prefix) {
    return NotFound
  }
  if prefix == "admin" {
    return Admin
  }
  // Active v2 MVP passthrough prefix: `ghcr-<slug>`.
  match prefix.strip_prefix("ghcr-") {
    Some(rest) => {
      let rest_str = rest.to_owned()
      if is_valid_new_slug(rest_str) {
        return PassthroughSubdomain(registry="ghcr.io", slug=rest_str)
      }
      if is_reserved_single_label(rest) || has_reserved_passthrough_prefix(rest) {
        return Reserved
      }
      return NotFound
    }
    None => ()
  }
  if is_reserved_single_label(prefix) || has_reserved_passthrough_prefix(prefix) {
    return Reserved
  }
  MirrorSubdomain(slug=prefix.to_owned())
}
