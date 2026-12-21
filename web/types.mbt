///|
/// Domain models, JSON codecs, formatting helpers, presets, and command builders
/// for the redocker v2 admin console.

///|
pub let kib_bytes : Int64 = 1024L

///|
pub let mib_bytes : Int64 = 1048576L

///|
pub let gib_bytes : Int64 = 1073741824L

///|
pub let tib_bytes : Int64 = 1099511627776L

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserInfo {
  id : Int64
  username : String
  role : String
  enabled : Bool
  monthly_quota_bytes : Int64?
  total_quota_bytes : Int64?
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct AuthSession {
  user : UserInfo
  csrf_token : String
  base_domain : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserUsageRow {
  user_id : Int64
  username : String
  role : String
  enabled : Bool
  month_used_bytes : Int64
  total_used_bytes : Int64
  monthly_quota_bytes : Int64?
  total_quota_bytes : Int64?
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct OverviewStats {
  today_bytes : Int64
  month_bytes : Int64
  total_bytes : Int64
  users : Array[UserUsageRow]
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct PullEvent {
  id : Int64
  request_id : String
  username : String
  key_name : String
  registry : String
  repo : String
  kind : String
  bytes : Int64
  status_code : Int32
  outcome : String
  duration_ms : Int64
  client_ip : String
  created_at : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct AccessKey {
  id : Int64
  user_id : Int64
  username : String
  issued_by_username : String
  kind : String
  name : String
  login_username : String
  subdomain_slug : String
  bound_upstream_cred_id : Int64?
  share_registry : String
  share_repository : String
  admin_quota_bytes : Int64?
  user_quota_bytes : Int64?
  used_bytes : Int64
  reserved_bytes : Int64
  expires_at : String
  enabled : Bool
  last_used_at : String
  created_at : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CreateKeyResult {
  key : AccessKey
  login_secret : String?
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UpstreamCred {
  id : Int64
  user_id : Int64
  username : String
  name : String
  registry : String
  repo_prefix : String
  upstream_username : String
  version : Int32
  created_at : String
  updated_at : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CredGrant {
  id : Int64
  upstream_cred_id : Int64
  cred_name : String
  cred_owner_username : String
  grantee_user_id : Int64
  grantee_username : String
  granted_by_username : String
  registry : String
  repo_scope : String
  expires_at : String?
  enabled : Bool
  created_at : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct TestCredResult {
  ok : Bool
  status_code : Int32
  message : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct SettingsInfo {
  base_domain : String
  extra_registries : Array[String]
  extra_registries_as_string : Bool
  docker_hub_fallback_configured : Bool
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CommandBlock {
  title : String
  subtitle : String
  code : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum KeyPresetTtl {
  OneHour
  OneDay
  SevenDays
  Forever
}

///|
#derive(Eq, @debug.Debug)
pub(all) enum KeyPresetQuota {
  FiveGiB
  TwentyGiB
  Unlimited
  Custom
}

///|
pub fn UserInfo::is_admin(self : UserInfo) -> Bool {
  self.role == "admin"
}

///|
pub fn empty_overview() -> OverviewStats {
  { today_bytes: 0L, month_bytes: 0L, total_bytes: 0L, users: [] }
}

///|
pub fn empty_settings(base_domain : String) -> SettingsInfo {
  {
    base_domain,
    extra_registries: [],
    extra_registries_as_string: false,
    docker_hub_fallback_configured: false,
  }
}

// ============================================================================
// Safe JSON parsing helpers (handles 64-bit integers as number OR string)
// ============================================================================

///|
pub fn parse_json_preserve(raw : String) -> Result[Json, String] {
  try @json.parse(raw[:], preserve_number_repr=true) catch {
    err => Err("JSON 解析失败: \{err}")
  } noraise {
    value => Ok(value)
  }
}

///|
fn parse_i64_str(raw : String) -> Int64? {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() {
    return None
  }
  try @string.parse_int64(trimmed[:]) catch {
    _ =>
      try @string.parse_double(trimmed[:]) catch {
        _ => None
      } noraise {
        d => Some(d.to_int64())
      }
  } noraise {
    v => Some(v)
  }
}

///|
pub fn json_to_i64(val : Json) -> Int64? {
  match val {
    Number(n, repr~) =>
      match repr {
        Some(r) =>
          match parse_i64_str(r) {
            Some(v) => Some(v)
            None => Some(n.to_int64())
          }
        None => Some(n.to_int64())
      }
    String(s) => parse_i64_str(s)
    _ => None
  }
}

///|
fn json_to_i32(val : Json) -> Int32? {
  match json_to_i64(val) {
    Some(v) => Some(v.to_int())
    None => None
  }
}

///|
fn json_to_bool(val : Json, default_val : Bool) -> Bool {
  match val {
    True => true
    False => false
    Number(n, ..) => n != 0.0
    String(s) => {
      let lower = s.trim().to_owned().to_lower()
      if lower == "true" || lower == "1" {
        true
      } else if lower == "false" || lower == "0" {
        false
      } else {
        default_val
      }
    }
    _ => default_val
  }
}

///|
fn json_to_string(val : Json) -> String {
  match val {
    String(s) => s
    Number(n, repr~) =>
      match repr {
        Some(r) => r
        None => n.to_int64().to_string()
      }
    True => "true"
    False => "false"
    _ => ""
  }
}

///|
fn obj_get(obj : Map[String, Json], key : String) -> Json? {
  obj.get(key)
}

///|
fn obj_str(obj : Map[String, Json], key : String) -> String {
  match obj_get(obj, key) {
    Some(v) => json_to_string(v)
    None => ""
  }
}

///|
fn obj_opt_str(obj : Map[String, Json], key : String) -> String? {
  match obj_get(obj, key) {
    Some(Null) | None => None
    Some(v) => {
      let s = json_to_string(v)
      if s.is_empty() {
        None
      } else {
        Some(s)
      }
    }
  }
}

///|
fn obj_i64(obj : Map[String, Json], key : String) -> Int64 {
  match obj_get(obj, key) {
    Some(v) => json_to_i64(v).unwrap_or(0L)
    None => 0L
  }
}

///|
fn obj_opt_i64(obj : Map[String, Json], key : String) -> Int64? {
  match obj_get(obj, key) {
    Some(Null) | None => None
    Some(v) => json_to_i64(v)
  }
}

///|
fn obj_opt_quota(obj : Map[String, Json], key : String) -> Int64? {
  match obj_opt_i64(obj, key) {
    Some(v) if v > 0L => Some(v)
    _ => None
  }
}

///|
fn obj_i32(obj : Map[String, Json], key : String) -> Int32 {
  match obj_get(obj, key) {
    Some(v) => json_to_i32(v).unwrap_or(0)
    None => 0
  }
}

///|
fn obj_bool(obj : Map[String, Json], key : String, default_val : Bool) -> Bool {
  match obj_get(obj, key) {
    Some(v) => json_to_bool(v, default_val)
    None => default_val
  }
}

///|
fn expect_object(json : Json, ctx : String) -> Result[Map[String, Json], String] {
  match json {
    Object(m) => Ok(m)
    _ => Err("\{ctx}: 响应不是 JSON 对象")
  }
}

///|
pub fn extract_error_message(raw : String, status : Int32) -> String {
  if raw.trim().is_empty() {
    return "请求失败 (HTTP \{status})"
  }
  match parse_json_preserve(raw) {
    Ok(Object(m)) => {
      let msg = obj_str(m, "error")
      if !msg.is_empty() {
        return msg
      }
      let msg2 = obj_str(m, "message")
      if !msg2.is_empty() {
        return msg2
      }
      let msg3 = obj_str(m, "detail")
      if !msg3.is_empty() {
        return msg3
      }
      "请求失败 (HTTP \{status})"
    }
    _ => {
      let trimmed = raw.trim().to_owned()
      if trimmed.length() > 160 {
        "请求失败 (HTTP \{status})"
      } else {
        trimmed
      }
    }
  }
}

// ============================================================================
// Response Decoders
// ============================================================================

///|
pub fn decode_user_info(json : Json) -> Result[UserInfo, String] {
  let m = match expect_object(json, "user") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let id = match obj_opt_i64(m, "id") {
    Some(v) => v
    None => obj_i64(m, "user_id")
  }
  let username = obj_str(m, "username")
  if username.is_empty() {
    return Err("user: 缺少 username 字段")
  }
  let role_raw = obj_str(m, "role")
  let role = if role_raw.is_empty() { "user" } else { role_raw }
  Ok({
    id,
    username,
    role,
    enabled: obj_bool(m, "enabled", true),
    monthly_quota_bytes: obj_opt_quota(m, "monthly_quota_bytes"),
    total_quota_bytes: obj_opt_quota(m, "total_quota_bytes"),
  })
}

///|
pub fn decode_auth_session(raw : String) -> Result[AuthSession, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "auth") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let user_json = match obj_get(m, "user") {
    Some(v) => v
    None => return Err("auth: 缺少 user 字段")
  }
  let user = match decode_user_info(user_json) {
    Ok(u) => u
    Err(e) => return Err(e)
  }
  Ok({
    user,
    csrf_token: obj_str(m, "csrf_token"),
    base_domain: obj_str(m, "base_domain"),
  })
}

///|
pub fn decode_overview_stats(raw : String) -> Result[OverviewStats, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "overview") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let users : Array[UserUsageRow] = []
  match obj_get(m, "users") {
    Some(Array(items)) =>
      for item in items {
        match item {
          Object(um) => {
            let uid = match obj_opt_i64(um, "user_id") {
              Some(v) => v
              None => obj_i64(um, "id")
            }
            let role_raw = obj_str(um, "role")
            users.push({
              user_id: uid,
              username: obj_str(um, "username"),
              role: if role_raw.is_empty() { "user" } else { role_raw },
              enabled: obj_bool(um, "enabled", true),
              month_used_bytes: obj_i64(um, "month_used_bytes"),
              total_used_bytes: obj_i64(um, "total_used_bytes"),
              monthly_quota_bytes: obj_opt_quota(um, "monthly_quota_bytes"),
              total_quota_bytes: obj_opt_quota(um, "total_quota_bytes"),
            })
          }
          _ => ()
        }
      }
    _ => ()
  }
  Ok({
    today_bytes: obj_i64(m, "today_bytes"),
    month_bytes: obj_i64(m, "month_bytes"),
    total_bytes: obj_i64(m, "total_bytes"),
    users,
  })
}

///|
pub fn decode_pull_events(raw : String) -> Result[Array[PullEvent], String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "events") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let out : Array[PullEvent] = []
  match obj_get(m, "events") {
    Some(Array(items)) =>
      for item in items {
        match item {
          Object(em) =>
            out.push({
              id: obj_i64(em, "id"),
              request_id: obj_str(em, "request_id"),
              username: obj_str(em, "username"),
              key_name: obj_str(em, "key_name"),
              registry: obj_str(em, "registry"),
              repo: obj_str(em, "repo"),
              kind: obj_str(em, "kind"),
              bytes: obj_i64(em, "bytes"),
              status_code: obj_i32(em, "status_code"),
              outcome: obj_str(em, "outcome"),
              duration_ms: obj_i64(em, "duration_ms"),
              client_ip: obj_str(em, "client_ip"),
              created_at: obj_str(em, "created_at"),
            })
          _ => ()
        }
      }
    _ => ()
  }
  Ok(out)
}

///|
pub fn decode_access_key(json : Json) -> Result[AccessKey, String] {
  let m = match expect_object(json, "key") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let slug = {
    let s1 = obj_str(m, "subdomain_slug")
    if s1.is_empty() { obj_str(m, "slug") } else { s1 }
  }
  Ok({
    id: obj_i64(m, "id"),
    user_id: obj_i64(m, "user_id"),
    username: obj_str(m, "username"),
    issued_by_username: obj_str(m, "issued_by_username"),
    kind: obj_str(m, "kind"),
    name: obj_str(m, "name"),
    login_username: obj_str(m, "login_username"),
    subdomain_slug: slug,
    bound_upstream_cred_id: obj_opt_i64(m, "bound_upstream_cred_id"),
    share_registry: obj_str(m, "share_registry"),
    share_repository: obj_str(m, "share_repository"),
    admin_quota_bytes: obj_opt_quota(m, "admin_quota_bytes"),
    user_quota_bytes: obj_opt_quota(m, "user_quota_bytes"),
    used_bytes: obj_i64(m, "used_bytes"),
    reserved_bytes: obj_i64(m, "reserved_bytes"),
    expires_at: obj_str(m, "expires_at"),
    enabled: obj_bool(m, "enabled", true),
    last_used_at: obj_str(m, "last_used_at"),
    created_at: obj_str(m, "created_at"),
  })
}

///|
pub fn decode_keys_list(raw : String) -> Result[Array[AccessKey], String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "keys") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let out : Array[AccessKey] = []
  match obj_get(m, "keys") {
    Some(Array(items)) =>
      for item in items {
        match decode_access_key(item) {
          Ok(k) => out.push(k)
          Err(e) => return Err(e)
        }
      }
    _ => ()
  }
  Ok(out)
}

///|
pub fn decode_key_wrapper(raw : String) -> Result[AccessKey, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "key_response") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  match obj_get(m, "key") {
    Some(k) => decode_access_key(k)
    None => decode_access_key(json)
  }
}

///|
pub fn decode_create_key_result(raw : String) -> Result[CreateKeyResult, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "create_key") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let key_json = match obj_get(m, "key") {
    Some(v) => v
    None => json
  }
  let key = match decode_access_key(key_json) {
    Ok(k) => k
    Err(e) => return Err(e)
  }
  let secret = obj_opt_str(m, "login_secret")
  Ok({ key, login_secret: secret })
}

///|
pub fn decode_upstream_cred(json : Json) -> Result[UpstreamCred, String] {
  let m = match expect_object(json, "upstream_cred") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  Ok({
    id: obj_i64(m, "id"),
    user_id: obj_i64(m, "user_id"),
    username: obj_str(m, "username"),
    name: obj_str(m, "name"),
    registry: obj_str(m, "registry"),
    repo_prefix: obj_str(m, "repo_prefix"),
    upstream_username: obj_str(m, "upstream_username"),
    version: obj_i32(m, "version"),
    created_at: obj_str(m, "created_at"),
    updated_at: obj_str(m, "updated_at"),
  })
}

///|
pub fn decode_upstream_creds_list(
  raw : String,
) -> Result[Array[UpstreamCred], String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "upstream_creds") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let out : Array[UpstreamCred] = []
  match obj_get(m, "creds") {
    Some(Array(items)) =>
      for item in items {
        match decode_upstream_cred(item) {
          Ok(c) => out.push(c)
          Err(e) => return Err(e)
        }
      }
    _ => ()
  }
  Ok(out)
}

///|
pub fn decode_upstream_cred_wrapper(
  raw : String,
) -> Result[UpstreamCred, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "upstream_cred_response") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  match obj_get(m, "cred") {
    Some(c) => decode_upstream_cred(c)
    None => decode_upstream_cred(json)
  }
}

///|
pub fn decode_cred_grant(json : Json) -> Result[CredGrant, String] {
  let m = match expect_object(json, "cred_grant") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  Ok({
    id: obj_i64(m, "id"),
    upstream_cred_id: obj_i64(m, "upstream_cred_id"),
    cred_name: obj_str(m, "cred_name"),
    cred_owner_username: obj_str(m, "cred_owner_username"),
    grantee_user_id: obj_i64(m, "grantee_user_id"),
    grantee_username: obj_str(m, "grantee_username"),
    granted_by_username: obj_str(m, "granted_by_username"),
    registry: obj_str(m, "registry"),
    repo_scope: obj_str(m, "repo_scope"),
    expires_at: obj_opt_str(m, "expires_at"),
    enabled: obj_bool(m, "enabled", true),
    created_at: obj_str(m, "created_at"),
  })
}

///|
pub fn decode_cred_grants_list(
  raw : String,
) -> Result[Array[CredGrant], String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "cred_grants") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let out : Array[CredGrant] = []
  match obj_get(m, "grants") {
    Some(Array(items)) =>
      for item in items {
        match decode_cred_grant(item) {
          Ok(g) => out.push(g)
          Err(e) => return Err(e)
        }
      }
    _ => ()
  }
  Ok(out)
}

///|
pub fn decode_cred_grant_wrapper(raw : String) -> Result[CredGrant, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "cred_grant_response") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  match obj_get(m, "grant") {
    Some(g) => decode_cred_grant(g)
    None => decode_cred_grant(json)
  }
}

///|
pub fn encode_create_cred_grant_payload(
  upstream_cred_id~ : Int64,
  grantee_user_id~ : Int64,
  registry~ : String,
  repo_scope~ : String,
  expires_in_seconds~ : Int64? = None,
) -> String {
  let m : Map[String, Json] = Map([
    ("upstream_cred_id", Json::number(upstream_cred_id.to_double())),
    ("grantee_user_id", Json::number(grantee_user_id.to_double())),
    ("registry", Json::string(registry)),
    ("repo_scope", Json::string(repo_scope)),
  ])
  match expires_in_seconds {
    Some(s) => m["expires_in_seconds"] = Json::number(s.to_double())
    None => ()
  }
  Json::object(m).stringify()
}

///|
pub fn decode_test_cred_result(raw : String) -> Result[TestCredResult, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "test_cred") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  Ok({
    ok: obj_bool(m, "ok", false),
    status_code: obj_i32(m, "status_code"),
    message: obj_str(m, "message"),
  })
}

///|
pub fn decode_users_list(raw : String) -> Result[Array[UserInfo], String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "users") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let out : Array[UserInfo] = []
  match obj_get(m, "users") {
    Some(Array(items)) =>
      for item in items {
        match decode_user_info(item) {
          Ok(u) => out.push(u)
          Err(e) => return Err(e)
        }
      }
    _ => ()
  }
  Ok(out)
}

///|
pub fn decode_user_wrapper(raw : String) -> Result[UserInfo, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "user_response") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  match obj_get(m, "user") {
    Some(u) => decode_user_info(u)
    None => decode_user_info(json)
  }
}

///|
pub fn parse_extra_registries_input(raw : String) -> Array[String] {
  let out : Array[String] = []
  let normalized = raw.replace_all(old="\n", new=",").replace_all(old="\r", new=",")
  for part in normalized.split(",") {
    let trimmed = part.trim().to_owned().to_lower()
    if !trimmed.is_empty() && !out.contains(trimmed) {
      out.push(trimmed)
    }
  }
  out
}

///|
pub fn decode_settings(raw : String) -> Result[SettingsInfo, String] {
  let json = match parse_json_preserve(raw) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let m = match expect_object(json, "settings") {
    Ok(m) => m
    Err(e) => return Err(e)
  }
  let (extra_registries, as_string) = match obj_get(m, "extra_registries") {
    Some(Array(items)) => {
      let arr : Array[String] = []
      for item in items {
        let s = json_to_string(item).trim().to_owned()
        if !s.is_empty() && !arr.contains(s) {
          arr.push(s)
        }
      }
      (arr, false)
    }
    Some(String(s)) => (parse_extra_registries_input(s), true)
    _ => ([], false)
  }
  Ok({
    base_domain: obj_str(m, "base_domain"),
    extra_registries,
    extra_registries_as_string: as_string,
    docker_hub_fallback_configured: obj_bool(
      m,
      "docker_hub_fallback_configured",
      false,
    ),
  })
}

///|
pub fn decode_ok_flag(raw : String) -> Result[Bool, String] {
  if raw.trim().is_empty() {
    return Ok(true)
  }
  match parse_json_preserve(raw) {
    Ok(Object(m)) => Ok(obj_bool(m, "ok", true))
    Ok(_) => Ok(true)
    Err(e) => Err(e)
  }
}

// ============================================================================
// Request JSON payload encoders
// ============================================================================

///|
pub fn i64_to_json(v : Int64) -> Json {
  Json::number(v.to_double(), repr=v.to_string())
}

///|
pub fn encode_login_payload(username : String, password : String) -> String {
  Json::object(
    Map([
      ("username", Json::string(username)),
      ("password", Json::string(password)),
    ]),
  ).stringify()
}

///|
pub fn encode_change_password_payload(
  current_password : String,
  new_password : String,
) -> String {
  Json::object(
    Map([
      ("current_password", Json::string(current_password)),
      ("new_password", Json::string(new_password)),
    ]),
  ).stringify()
}

///|
pub fn encode_create_key_payload(
  kind~ : String,
  name~ : String,
  user_id? : Int64?,
  subdomain_slug? : String?,
  expires_in_seconds? : Int64?,
  quota_bytes? : Int64?,
  bound_upstream_cred_id? : Int64?,
  share_registry? : String?,
  share_repository? : String?,
) -> String {
  let m : Map[String, Json] = Map([
    ("kind", Json::string(kind)),
    ("name", Json::string(name)),
  ])
  match user_id {
    Some(Some(uid)) => m["user_id"] = i64_to_json(uid)
    _ => ()
  }
  match subdomain_slug {
    Some(Some(slug)) if !slug.is_empty() =>
      m["subdomain_slug"] = Json::string(slug)
    _ => ()
  }
  match expires_in_seconds {
    Some(Some(sec)) if sec > 0L => m["expires_in_seconds"] = i64_to_json(sec)
    _ => ()
  }
  match quota_bytes {
    Some(Some(q)) if q > 0L => m["quota_bytes"] = i64_to_json(q)
    _ => ()
  }
  match bound_upstream_cred_id {
    Some(Some(cid)) => m["bound_upstream_cred_id"] = i64_to_json(cid)
    _ => ()
  }
  match share_registry {
    Some(Some(reg)) if !reg.is_empty() =>
      m["share_registry"] = Json::string(reg)
    _ => ()
  }
  match share_repository {
    Some(Some(repo)) if !repo.is_empty() =>
      m["share_repository"] = Json::string(repo)
    _ => ()
  }
  Json::object(m).stringify()
}

///|
pub fn encode_patch_key_enabled_payload(enabled : Bool) -> String {
  Json::object(Map([("enabled", Json::boolean(enabled))])).stringify()
}

///|
pub fn encode_patch_key_quota_payload(
  is_admin_quota : Bool,
  quota_bytes : Int64?,
) -> String {
  let field = if is_admin_quota {
    "admin_quota_bytes"
  } else {
    "user_quota_bytes"
  }
  let val = match quota_bytes {
    Some(q) if q > 0L => i64_to_json(q)
    _ => Json::null()
  }
  Json::object(Map([(field, val)])).stringify()
}

///|
pub fn encode_create_cred_payload(
  name~ : String,
  registry~ : String,
  repo_prefix~ : String,
  upstream_username~ : String,
  password~ : String,
) -> String {
  Json::object(
    Map([
      ("name", Json::string(name)),
      ("registry", Json::string(registry)),
      ("repo_prefix", Json::string(repo_prefix)),
      ("upstream_username", Json::string(upstream_username)),
      ("password", Json::string(password)),
    ]),
  ).stringify()
}

///|
pub fn encode_create_user_payload(
  username~ : String,
  password~ : String,
  role~ : String,
  monthly_quota_bytes? : Int64?,
  total_quota_bytes? : Int64?,
) -> String {
  let m : Map[String, Json] = Map([
    ("username", Json::string(username)),
    ("password", Json::string(password)),
    ("role", Json::string(role)),
  ])
  match monthly_quota_bytes {
    Some(Some(q)) if q > 0L => m["monthly_quota_bytes"] = i64_to_json(q)
    _ => ()
  }
  match total_quota_bytes {
    Some(Some(q)) if q > 0L => m["total_quota_bytes"] = i64_to_json(q)
    _ => ()
  }
  Json::object(m).stringify()
}

///|
pub fn encode_patch_user_payload(
  enabled? : Bool?,
  update_monthly_quota~ : Bool = false,
  monthly_quota_bytes? : Int64?,
  update_total_quota~ : Bool = false,
  total_quota_bytes? : Int64?,
  password? : String?,
) -> String {
  let m : Map[String, Json] = Map([])
  match enabled {
    Some(Some(v)) => m["enabled"] = Json::boolean(v)
    _ => ()
  }
  if update_monthly_quota {
    m["monthly_quota_bytes"] = match monthly_quota_bytes {
      Some(Some(q)) if q > 0L => i64_to_json(q)
      _ => Json::null()
    }
  }
  if update_total_quota {
    m["total_quota_bytes"] = match total_quota_bytes {
      Some(Some(q)) if q > 0L => i64_to_json(q)
      _ => Json::null()
    }
  }
  match password {
    Some(Some(pw)) if !pw.is_empty() => m["password"] = Json::string(pw)
    _ => ()
  }
  Json::object(m).stringify()
}

///|
pub fn encode_put_settings_payload(
  extra_registries : Array[String],
  as_string~ : Bool = false,
) -> String {
  let value = if as_string {
    Json::string(extra_registries.join(","))
  } else {
    let items : Array[Json] = []
    for r in extra_registries {
      items.push(Json::string(r))
    }
    Json::array(items)
  }
  Json::object(Map([("extra_registries", value)])).stringify()
}

// ============================================================================
// Pure formatting & quota calculations
// ============================================================================

///|
fn format_scaled_two_decimals(value : Int64, unit_bytes : Int64) -> String {
  // Round (value * 100) / unit_bytes using half-up integer arithmetic.
  let scaled = (value * 100L + unit_bytes / 2L) / unit_bytes
  let whole = scaled / 100L
  let frac = scaled % 100L
  let frac_str = if frac < 10L {
    "0\{frac}"
  } else {
    frac.to_string()
  }
  "\{whole}.\{frac_str}"
}

///|
/// Formats a 64-bit byte count cleanly as B / KiB / MiB / GiB / TiB.
pub fn format_bytes(bytes : Int64) -> String {
  if bytes <= 0L {
    return "0 B"
  }
  if bytes < kib_bytes {
    return "\{bytes} B"
  }
  if bytes < mib_bytes {
    return "\{format_scaled_two_decimals(bytes, kib_bytes)} KiB"
  }
  if bytes < gib_bytes {
    return "\{format_scaled_two_decimals(bytes, mib_bytes)} MiB"
  }
  if bytes < tib_bytes {
    return "\{format_scaled_two_decimals(bytes, gib_bytes)} GiB"
  }
  "\{format_scaled_two_decimals(bytes, tib_bytes)} TiB"
}

///|
pub fn format_quota(quota : Int64?) -> String {
  match quota {
    Some(q) if q > 0L => format_bytes(q)
    _ => "不限"
  }
}

///|
pub fn effective_key_quota(key : AccessKey) -> Int64? {
  match (key.admin_quota_bytes, key.user_quota_bytes) {
    (Some(a), Some(u)) => Some(if a < u { a } else { u })
    (Some(a), None) => Some(a)
    (None, Some(u)) => Some(u)
    (None, None) => None
  }
}

///|
pub fn quota_percent(used : Int64, quota : Int64?) -> Int32 {
  match quota {
    Some(q) if q > 0L => {
      if used <= 0L {
        return 0
      }
      if used >= q {
        return 100
      }
      let pct = (used * 100L) / q
      let p = pct.to_int()
      if p < 0 {
        0
      } else if p > 100 {
        100
      } else {
        p
      }
    }
    _ => 0
  }
}

///|
pub fn quota_level_class(used : Int64, quota : Int64?) -> String {
  match quota {
    None => "meter-unlimited"
    Some(q) if q <= 0L => "meter-unlimited"
    Some(_) => {
      let pct = quota_percent(used, quota)
      if pct >= 95 {
        "meter-danger"
      } else if pct >= 80 {
        "meter-warn"
      } else {
        "meter-ok"
      }
    }
  }
}

///|
pub fn parse_gib_to_bytes(raw : String) -> Result[Int64?, String] {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() {
    return Ok(None)
  }
  let parsed = try @string.parse_double(trimmed[:]) catch {
    _ => return Err("配额必须为正数（单位 GiB），留空表示不限")
  } noraise {
    v => v
  }
  if parsed <= 0.0 || parsed > 1048576.0 {
    return Err("配额必须大于 0 且不超过 1048576 GiB")
  }
  let bytes = (parsed * gib_bytes.to_double() + 0.5).to_int64()
  if bytes <= 0L {
    return Err("配额过小，请重新输入")
  }
  Ok(Some(bytes))
}

///|
pub fn bytes_to_gib_input(quota : Int64?) -> String {
  match quota {
    None => ""
    Some(q) if q <= 0L => ""
    Some(q) =>
      if q % gib_bytes == 0L {
        (q / gib_bytes).to_string()
      } else {
        format_scaled_two_decimals(q, gib_bytes)
      }
  }
}

///|
pub fn format_duration_ms(ms : Int64) -> String {
  if ms < 0L {
    return "0 ms"
  }
  if ms < 1000L {
    return "\{ms} ms"
  }
  if ms < 60000L {
    return "\{format_scaled_two_decimals(ms, 1000L)} s"
  }
  let total_sec = ms / 1000L
  let mins = total_sec / 60L
  let secs = total_sec % 60L
  "\{mins}m \{secs}s"
}

///|
pub fn format_timestamp_short(raw : String) -> String {
  let trimmed = raw.trim().to_owned()
  if trimmed.is_empty() {
    return "-"
  }
  let replaced = trimmed.replace_all(old="T", new=" ").replace_all(old="Z", new="")
  match replaced.split_once(".") {
    Some((head, _)) => head.to_owned()
    None => replaced
  }
}

///|
pub fn key_kind_label(kind : String) -> String {
  match kind {
    "personal" => "个人登录 (personal)"
    "mirror" => "公开加速子域 (mirror)"
    "passthrough" => "GHCR 透传子域 (passthrough)"
    "share" => "受限私仓分享 (share)"
    other => other
  }
}

///|
pub fn key_kind_short_label(kind : String) -> String {
  match kind {
    "personal" => "个人登录"
    "mirror" => "公开加速子域"
    "passthrough" => "GHCR 透传子域"
    "share" => "受限私仓分享"
    other => other
  }
}

///|
pub fn key_kind_badge_class(kind : String) -> String {
  match kind {
    "personal" => "pill pill-personal"
    "mirror" => "pill pill-mirror"
    "passthrough" => "pill pill-passthrough"
    "share" => "pill pill-share"
    _ => "pill pill-neutral"
  }
}

///|
pub fn outcome_label(outcome : String) -> String {
  match outcome {
    "ok" => "成功 ok"
    "not_found" => "未命中 404"
    "client_abort" => "客户端中止"
    "quota_exceeded" => "配额超限"
    "upstream_error" => "上游错误"
    "" => "未知"
    other => other
  }
}

///|
pub fn outcome_badge_class(outcome : String) -> String {
  match outcome {
    "ok" => "pill pill-ok"
    "not_found" => "pill pill-neutral"
    "client_abort" => "pill pill-warn"
    "quota_exceeded" => "pill pill-danger"
    "upstream_error" => "pill pill-danger"
    _ => "pill pill-neutral"
  }
}

///|
pub fn role_label(role : String) -> String {
  if role == "admin" { "管理员" } else { "成员" }
}

///|
pub fn preset_ttl_seconds(preset : KeyPresetTtl) -> Int64? {
  match preset {
    OneHour => Some(3600L)
    OneDay => Some(86400L)
    SevenDays => Some(604800L)
    Forever => None
  }
}

///|
pub fn preset_ttl_label(preset : KeyPresetTtl) -> String {
  match preset {
    OneHour => "1小时"
    OneDay => "24小时"
    SevenDays => "7天"
    Forever => "永久"
  }
}

///|
pub fn preset_quota_bytes(
  preset : KeyPresetQuota,
  custom_gib : String,
) -> Result[Int64?, String] {
  match preset {
    FiveGiB => Ok(Some(5L * gib_bytes))
    TwentyGiB => Ok(Some(20L * gib_bytes))
    Unlimited => Ok(None)
    Custom => parse_gib_to_bytes(custom_gib)
  }
}

///|
pub fn preset_quota_label(preset : KeyPresetQuota) -> String {
  match preset {
    FiveGiB => "5 GiB"
    TwentyGiB => "20 GiB"
    Unlimited => "不限"
    Custom => "自定义"
  }
}

///|
pub fn is_valid_slug_input(slug : String) -> Bool {
  let len = slug.length()
  if len < 2 || len > 32 {
    return false
  }
  let mut idx = 0
  let mut first = '\u{0}'
  let mut last = '\u{0}'
  for c in slug {
    let ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
    if !ok {
      return false
    }
    if idx == 0 {
      first = c
    }
    last = c
    idx += 1
  }
  first != '-' && last != '-'
}

///|
pub fn build_key_commands(
  key : AccessKey,
  base_domain : String,
  login_secret : String?,
) -> Array[CommandBlock] {
  let domain = if base_domain.trim().is_empty() {
    "mirror.example.com"
  } else {
    base_domain.trim().to_owned()
  }
  let secret_val = match login_secret {
    Some(s) if !s.is_empty() => s
    _ => "<你的密钥>"
  }
  match key.kind {
    "personal" => {
      let login_user = if key.login_username.is_empty() {
        key.username
      } else {
        key.login_username
      }
      let login_cmd = "docker login \{domain} -u \{login_user} -p \{secret_val}"
      let pull_cmd = "docker pull \{domain}/library/alpine:latest\ndocker pull \{domain}/ghcr.io/<owner>/<repo>:<tag>"
      [
        {
          title: "1. 登录镜像加速站",
          subtitle: "在本地终端执行一次即可保存登录凭据",
          code: login_cmd,
        },
        {
          title: "2. 拉取公共镜像或你已绑定 PAT 的 GHCR 私仓",
          subtitle: "拉取公开镜像或通过已配置的私有仓库 Key 拉取 GHCR 镜像",
          code: pull_cmd,
        },
      ]
    }
    "share" => {
      let login_user = if key.login_username.is_empty() {
        key.username
      } else {
        key.login_username
      }
      let reg = if key.share_registry.is_empty() {
        "ghcr.io"
      } else {
        key.share_registry
      }
      let repo = if key.share_repository.is_empty() {
        "<owner>/<repo>"
      } else {
        key.share_repository
      }
      let login_cmd = "docker login \{domain} -u \{login_user} -p \{secret_val}"
      let pull_cmd = "docker pull \{domain}/\{reg}/\{repo}:latest"
      [
        {
          title: "1. 使用受限分享凭据登录",
          subtitle: "此凭据仅授权拉取 \{reg}/\{repo}，无权访问其他私有仓库",
          code: login_cmd,
        },
        {
          title: "2. 拉取指定私有镜像",
          subtitle: "可将 :latest 替换为具体版本号或 @sha256:... 摘要",
          code: pull_cmd,
        },
      ]
    }
    "mirror" => {
      let slug = if key.subdomain_slug.is_empty() {
        "<slug>"
      } else {
        key.subdomain_slug
      }
      let daemon_json = "{\n  \"registry-mirrors\": [\"https://\{slug}.\{domain}\"]\n}"
      let reload_cmd = "sudo systemctl daemon-reload && sudo systemctl restart docker"
      [
        {
          title: "1. 写入 /etc/docker/daemon.json",
          subtitle: "为 Docker Hub 公共镜像配置免登录加速子域",
          code: daemon_json,
        },
        {
          title: "2. 重载 Docker 服务生效",
          subtitle: "之后直接使用 docker pull nginx:alpine 即可自动走加速通道",
          code: reload_cmd,
        },
      ]
    }
    "passthrough" => {
      let slug = if key.subdomain_slug.is_empty() {
        "<slug>"
      } else {
        key.subdomain_slug
      }
      let host = "ghcr-\{slug}.\{domain}"
      let login_cmd = "docker login \{host} -u <github_user> --password-stdin"
      let pull_cmd = "docker pull \{host}/owner/repo:tag"
      [
        {
          title: "1. 使用自己的 GitHub 凭据透传登录",
          subtitle: "服务端不存储你的 PAT，仅将认证头透传到 GHCR 并按此子域计量",
          code: login_cmd,
        },
        {
          title: "2. 通过透传子域拉取私有镜像",
          subtitle: "直接替换 owner/repo:tag 为目标 GHCR 仓库",
          code: pull_cmd,
        },
      ]
    }
    _ => []
  }
}
