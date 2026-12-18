///|
/// SQLite `PRAGMA synchronous` mode.
#derive(Eq, @debug.Debug)
pub(all) enum SqliteSyncMode {
  Normal
  Full
}

///|
pub fn SqliteSyncMode::to_pragma_value(self : SqliteSyncMode) -> String {
  match self {
    Normal => "NORMAL"
    Full => "FULL"
  }
}

///|
/// Parsed IP/CIDR block used for `REDOCKER_TRUSTED_PROXIES`.
#derive(Eq, @debug.Debug)
pub(all) enum CidrBlock {
  Ipv4(network~ : UInt32, mask~ : UInt32)
  Ipv6(bytes~ : Bytes, prefix_len~ : Int32)
}

///|
/// Optional per-registry upstream endpoint override (used by E2E harness).
#derive(Eq, @debug.Debug)
pub(all) struct UpstreamOverride {
  api_base : String
  token_url : String
  service_name : String?
}

///|
/// Validated runtime configuration loaded from environment variables.
pub struct Config {
  listen_addr : @socket.Addr
  db_path : String
  base_domain : String
  master_key : Bytes
  init_admin_user : String?
  init_admin_pass : String?
  sqlite_sync : SqliteSyncMode
  trusted_proxies : Array[CidrBlock]
  extra_registries : Array[String]
  dockerhub_fallback : (String, String)?
  upstream_overrides : Map[String, UpstreamOverride]
  allow_private_upstream : Bool
}

///|
fn ascii_lower(s : StringView) -> String {
  let buf = StringBuilder(capacity=s.length())
  for c in s {
    if c >= 'A' && c <= 'Z' {
      buf.write_char(Int32::unsafe_to_char(c.to_int() + 32))
    } else {
      buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn ascii_upper(s : StringView) -> String {
  let buf = StringBuilder(capacity=s.length())
  for c in s {
    if c >= 'a' && c <= 'z' {
      buf.write_char(Int32::unsafe_to_char(c.to_int() - 32))
    } else {
      buf.write_char(c)
    }
  }
  buf.to_string()
}

///|
fn trim_trailing_slashes(s : String) -> String {
  let mut view = s[:]
  while view.has_suffix("/") {
    match view.strip_suffix("/") {
      Some(v) => view = v
      None => break
    }
  }
  view.to_owned()
}

///|
fn ipv4_mask(prefix_len : Int32) -> UInt32 {
  if prefix_len <= 0 {
    0U
  } else if prefix_len >= 32 {
    0xFFFF_FFFFU
  } else {
    0xFFFF_FFFFU << (32 - prefix_len)
  }
}

///|
/// Extracts an embedded IPv4 address if `bytes` is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
fn extract_ipv4_mapped(bytes : Bytes) -> UInt32? {
  if bytes.length() != 16 {
    return None
  }
  for i in 0..<10 {
    if bytes[i] != b'\x00' {
      return None
    }
  }
  if bytes[10] != b'\xff' || bytes[11] != b'\xff' {
    return None
  }
  let v = (bytes[12].to_uint() << 24) |
    (bytes[13].to_uint() << 16) |
    (bytes[14].to_uint() << 8) |
    bytes[15].to_uint()
  Some(v)
}

///|
pub fn parse_cidr_block(raw : String) -> Result[CidrBlock, String] {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() {
    return Err("empty CIDR entry")
  }
  let (ip_str, prefix_opt) : (StringView, StringView?) = match
    trimmed.split_once("/") {
    Some((ip, pfx)) => (ip, Some(pfx))
    None => (trimmed[:], None)
  }
  let ip = @socket.IpAddr::parse(ip_str) catch {
    _ => return Err("invalid IP address in trusted proxy: " + trimmed)
  }
  match ip {
    Ipv4(v) => {
      let pfx = match prefix_opt {
        None => 32
        Some(p) => {
          let n = @string.parse_int(p, radix=10) catch {
            _ => return Err("invalid IPv4 CIDR prefix: " + trimmed)
          }
          if n < 0 || n > 32 {
            return Err("IPv4 CIDR prefix out of range: " + trimmed)
          }
          n
        }
      }
      let mask = ipv4_mask(pfx)
      Ok(CidrBlock::Ipv4(network=v & mask, mask~))
    }
    Ipv6(bytes, ..) => {
      let pfx = match prefix_opt {
        None => 128
        Some(p) => {
          let n = @string.parse_int(p, radix=10) catch {
            _ => return Err("invalid IPv6 CIDR prefix: " + trimmed)
          }
          if n < 0 || n > 128 {
            return Err("IPv6 CIDR prefix out of range: " + trimmed)
          }
          n
        }
      }
      Ok(CidrBlock::Ipv6(bytes~, prefix_len=pfx))
    }
  }
}

///|
pub fn parse_trusted_proxies(csv : String) -> Result[Array[CidrBlock], String] {
  let out : Array[CidrBlock] = []
  if csv.trim().is_empty() {
    return Ok(out)
  }
  for part in csv.split(",") {
    let trimmed = part.trim().to_owned()
    if trimmed.is_empty() {
      continue
    }
    match parse_cidr_block(trimmed) {
      Ok(block) => out.push(block)
      Err(e) => return Err(e)
    }
  }
  Ok(out)
}

///|
fn ipv6_prefix_matches(a : Bytes, b : Bytes, prefix_len : Int32) -> Bool {
  if a.length() != 16 || b.length() != 16 {
    return false
  }
  let full_bytes = prefix_len / 8
  let rem_bits = prefix_len % 8
  for i in 0..<full_bytes {
    if a[i] != b[i] {
      return false
    }
  }
  if rem_bits > 0 {
    let mask = (0xFF << (8 - rem_bits)) & 0xFF
    if (a[full_bytes].to_int() & mask) != (b[full_bytes].to_int() & mask) {
      return false
    }
  }
  true
}

///|
pub fn CidrBlock::matches(self : CidrBlock, ip : @socket.IpAddr) -> Bool {
  match (self, ip) {
    (Ipv4(network~, mask~), Ipv4(v)) => (v & mask) == network
    (Ipv4(network~, mask~), Ipv6(bytes, ..)) =>
      match extract_ipv4_mapped(bytes) {
        Some(v) => (v & mask) == network
        None => false
      }
    (Ipv6(bytes=cidr_bytes, prefix_len~), Ipv6(ip_bytes, ..)) =>
      ipv6_prefix_matches(cidr_bytes, ip_bytes, prefix_len)
    (Ipv6(bytes=cidr_bytes, prefix_len~), Ipv4(v)) =>
      match extract_ipv4_mapped(cidr_bytes) {
        Some(cv) if prefix_len >= 96 => {
          let mask = ipv4_mask(prefix_len - 96)
          (v & mask) == (cv & mask)
        }
        _ => false
      }
  }
}

///|
pub fn Config::is_trusted_proxy(self : Config, ip : @socket.IpAddr) -> Bool {
  for block in self.trusted_proxies {
    if block.matches(ip) {
      return true
    }
  }
  false
}

///|
fn parse_upstream_overrides(
  raw : String,
) -> Result[Map[String, UpstreamOverride], String] {
  let out : Map[String, UpstreamOverride] = Map([])
  if raw.trim().is_empty() {
    return Ok(out)
  }
  let parsed = @json.parse(raw[:]) catch {
    err => return Err("invalid REDOCKER_UPSTREAM_OVERRIDES JSON: " + err.to_string())
  }
  let root_obj = match parsed {
    Object(m) => m
    _ => return Err("REDOCKER_UPSTREAM_OVERRIDES must be a JSON object")
  }
  for key, val in root_obj {
    let canon = @core.canonicalize_registry(key)
    let entry_obj = match val {
      Object(m) => m
      _ =>
        return Err(
          "REDOCKER_UPSTREAM_OVERRIDES[" + key + "] must be a JSON object",
        )
    }
    let api_raw = match entry_obj.get("api") {
      Some(String(s)) => s
      _ =>
        match entry_obj.get("api_base") {
          Some(String(s)) => s
          _ =>
            return Err(
              "REDOCKER_UPSTREAM_OVERRIDES[" +
              key +
              "] missing string field 'api' or 'api_base'",
            )
        }
    }
    let token_raw = match entry_obj.get("token") {
      Some(String(s)) => s
      _ =>
        match entry_obj.get("token_url") {
          Some(String(s)) => s
          _ => ""
        }
    }
    let service_opt : String? = match entry_obj.get("service") {
      Some(String(s)) if !s.is_empty() => Some(s)
      _ =>
        match entry_obj.get("service_name") {
          Some(String(s)) if !s.is_empty() => Some(s)
          _ => None
        }
    }
    let api_base = trim_trailing_slashes(api_raw.trim().to_owned())
    if api_base.is_empty() {
      return Err("REDOCKER_UPSTREAM_OVERRIDES[" + key + "] has empty api base")
    }
    out[canon] = {
      api_base,
      token_url: token_raw.trim().to_owned(),
      service_name: service_opt,
    }
  }
  Ok(out)
}

///|
fn parse_master_key_hex(raw : String) -> Result[Bytes, String] {
  let trimmed = raw.trim().to_owned()
  if trimmed.length() != 64 {
    return Err(
      "REDOCKER_MASTER_KEY must be exactly 64 hex characters (32 bytes)",
    )
  }
  let decoded = @hex.decode(trimmed[:]) catch {
    _ => return Err("REDOCKER_MASTER_KEY contains invalid hex characters")
  }
  if decoded.length() != 32 {
    return Err("REDOCKER_MASTER_KEY must decode to exactly 32 bytes")
  }
  Ok(decoded)
}

///|
fn get_non_empty(env : Map[String, String], key : String) -> String? {
  match env.get(key) {
    Some(v) => {
      let t = v.trim().to_owned()
      if t.is_empty() {
        None
      } else {
        Some(t)
      }
    }
    None => None
  }
}

///|
/// Parses and validates configuration from an explicit key-value map.
pub fn Config::from_env_map(
  env : Map[String, String],
) -> Result[Config, String] {
  let listen_raw = get_non_empty(env, "REDOCKER_LISTEN").unwrap_or(
    "0.0.0.0:8787",
  )
  let listen_addr = @socket.Addr::parse(listen_raw[:]) catch {
    _ => return Err("invalid REDOCKER_LISTEN address: " + listen_raw)
  }
  let db_path = get_non_empty(env, "REDOCKER_DB").unwrap_or("./redocker.db")
  let base_raw = match get_non_empty(env, "REDOCKER_BASE_DOMAIN") {
    Some(v) => v
    None => return Err("REDOCKER_BASE_DOMAIN is required")
  }
  let base_domain = match @core.normalize_host(base_raw) {
    Some(norm) => norm
    None => return Err("invalid REDOCKER_BASE_DOMAIN: " + base_raw)
  }
  let master_raw = match get_non_empty(env, "REDOCKER_MASTER_KEY") {
    Some(v) => v
    None => return Err("REDOCKER_MASTER_KEY is required (64 hex chars)")
  }
  let master_key = match parse_master_key_hex(master_raw) {
    Ok(k) => k
    Err(e) => return Err(e)
  }
  let init_admin_user = get_non_empty(env, "REDOCKER_INIT_ADMIN_USER")
  let init_admin_pass = get_non_empty(env, "REDOCKER_INIT_ADMIN_PASS")
  let sqlite_sync = match get_non_empty(env, "REDOCKER_SQLITE_SYNC") {
    None => SqliteSyncMode::Normal
    Some(s) =>
      match ascii_upper(s[:]) {
        "NORMAL" => SqliteSyncMode::Normal
        "FULL" => SqliteSyncMode::Full
        _ =>
          return Err(
            "invalid REDOCKER_SQLITE_SYNC (expected NORMAL or FULL): " + s,
          )
      }
  }
  let trusted_proxies = match get_non_empty(env, "REDOCKER_TRUSTED_PROXIES") {
    None => []
    Some(csv) =>
      match parse_trusted_proxies(csv) {
        Ok(list) => list
        Err(e) => return Err(e)
      }
  }
  let extra_registries = match get_non_empty(env, "REDOCKER_EXTRA_REGISTRIES") {
    None => []
    Some(csv) => @core.parse_extra_registries(csv)
  }
  let dockerhub_fallback = match
    (
      get_non_empty(env, "DOCKER_HUB_FALLBACK_USER"),
      get_non_empty(env, "DOCKER_HUB_FALLBACK_PAT"),
    ) {
    (Some(u), Some(p)) => Some((u, p))
    _ => None
  }
  let upstream_overrides = match
    get_non_empty(env, "REDOCKER_UPSTREAM_OVERRIDES") {
    None => Map([])
    Some(raw) =>
      match parse_upstream_overrides(raw) {
        Ok(m) => m
        Err(e) => return Err(e)
      }
  }
  let allow_private_upstream = match
    get_non_empty(env, "REDOCKER_ALLOW_PRIVATE_UPSTREAM") {
    Some("1") => true
    _ => false
  }
  Ok({
    listen_addr,
    db_path,
    base_domain,
    master_key,
    init_admin_user,
    init_admin_pass,
    sqlite_sync,
    trusted_proxies,
    extra_registries,
    dockerhub_fallback,
    upstream_overrides,
    allow_private_upstream,
  })
}

///|
/// Loads configuration from process environment variables.
pub fn Config::from_env() -> Result[Config, String] {
  Config::from_env_map(@env.get_env_vars())
}

///|
/// Looks up a registry spec and applies any configured test-only upstream override.
pub fn Config::resolve_registry_spec(
  self : Config,
  registry : String,
) -> @core.RegistrySpec? {
  let base = match
    @core.lookup_registry(registry, extra_registries=self.extra_registries) {
    Some(s) => s
    None => return None
  }
  match self.upstream_overrides.get(base.canonical_host) {
    Some(ov) =>
      Some({
        canonical_host: base.canonical_host,
        api_base: ov.api_base,
        token_url: ov.token_url,
        service_name: ov.service_name.unwrap_or(base.service_name),
        allow_managed_private: base.allow_managed_private,
        allow_passthrough: base.allow_passthrough,
      })
    None => Some(base)
  }
}
