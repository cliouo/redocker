///|
#derive(Eq, @debug.Debug)
pub(all) struct DbError {
  code : Int32
  message : String
}

///|
pub fn DbError::to_string(self : DbError) -> String {
  "sqlite error (\{self.code}): \{self.message}"
}

///|
/// Current Unix timestamp in seconds.
pub fn now_sec() -> Int64 {
  (@env.now() / 1000UL).reinterpret_as_int64()
}

///|
/// Current Unix timestamp in milliseconds.
pub fn now_ms() -> Int64 {
  @env.now().reinterpret_as_int64()
}

///|
/// Converts a Unix timestamp in seconds to UTC `YYYY-MM` period string
/// using Howard Hinnant's civil-from-days algorithm.
pub fn unix_sec_to_utc_ym(sec : Int64) -> String {
  let days = if sec >= 0L { sec / 86400L } else { (sec - 86399L) / 86400L }
  let z = days + 719468L
  let era = if z >= 0L { z / 146097L } else { (z - 146096L) / 146097L }
  let doe = z - era * 146097L
  let yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L
  let y = yoe + era * 400L
  let doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
  let mp = (5L * doy + 2L) / 153L
  let m = if mp < 10L { mp + 3L } else { mp - 9L }
  let year = if m <= 2L { y + 1L } else { y }
  let y_str = year.to_string()
  let y_padded = if y_str.length() == 1 {
    "000" + y_str
  } else if y_str.length() == 2 {
    "00" + y_str
  } else if y_str.length() == 3 {
    "0" + y_str
  } else {
    y_str
  }
  let m_str = if m < 10L { "0" + m.to_string() } else { m.to_string() }
  y_padded + "-" + m_str
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserRow {
  id : Int64
  username : String
  password_hash : String
  role : String
  enabled : Bool
  monthly_quota_bytes : Int64?
  total_quota_bytes : Int64?
  revoked_at : Int64?
  created_at : Int64
  updated_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UpstreamCredRow {
  id : Int64
  user_id : Int64
  name : String
  registry : String
  repo_prefix : String
  username : String
  secret_nonce : Bytes
  secret_ciphertext : Bytes
  enabled : Bool
  version : Int32
  revoked_at : Int64?
  created_at : Int64
  updated_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct AccessKeyRow {
  id : Int64
  user_id : Int64
  issued_by_user_id : Int64
  name : String
  kind : @core.KeyKind
  login_username : String?
  login_secret_hmac : Bytes?
  subdomain_slug : String?
  bound_upstream_cred_id : Int64?
  share_registry : String?
  share_repository : String?
  admin_quota_bytes : Int64?
  user_quota_bytes : Int64?
  used_bytes : Int64
  reserved_bytes : Int64
  version : Int32
  expires_at : Int64?
  enabled : Bool
  revoked_at : Int64?
  last_used_at : Int64?
  created_at : Int64
  updated_at : Int64
}

///|
pub fn AccessKeyRow::to_key_context(
  self : AccessKeyRow,
  owner_enabled : Bool,
) -> @core.KeyContext {
  let bound_owner : Int64? = match self.kind {
    Share => Some(self.issued_by_user_id)
    _ => None
  }
  {
    key_id: self.id,
    user_id: self.user_id,
    kind: self.kind,
    enabled: self.enabled && self.revoked_at is None,
    owner_enabled,
    slug: self.subdomain_slug,
    share_registry: self.share_registry,
    share_repository: self.share_repository,
    bound_upstream_cred_id: self.bound_upstream_cred_id,
    bound_cred_owner_user_id: bound_owner,
  }
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct CredGrantRow {
  id : Int64
  upstream_cred_id : Int64
  grantee_user_id : Int64
  granted_by_id : Int64
  registry : String
  repo_scope : String
  expires_at : Int64?
  enabled : Bool
  revoked_at : Int64?
  created_at : Int64
  updated_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UsageCounterRow {
  user_id : Int64
  period : String
  used_bytes : Int64
  reserved_bytes : Int64
  updated_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct TransferRow {
  transfer_id : String
  user_id : Int64
  access_key_id : Int64
  period : String
  reserved_bytes : Int64
  transferred_bytes : Int64
  state : String
  started_at : Int64
  updated_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct PullEventMeta {
  request_id : String
  user_id : Int64?
  access_key_id : Int64?
  registry : String
  repo : String
  kind : String
  bytes : Int64
  status_code : Int32
  upstream_status : Int32
  outcome : String
  duration_ms : Int64
  client_ip : String
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct PullEventRow {
  id : Int64
  request_id : String
  user_id : Int64?
  access_key_id : Int64?
  registry : String
  repo : String
  kind : String
  bytes : Int64
  status_code : Int32
  upstream_status : Int32
  outcome : String
  duration_ms : Int64
  client_ip : String
  created_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct AdminSessionRow {
  token_hash : String
  user_id : Int64
  csrf_token : String
  expires_at : Int64
  created_at : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct OverviewStats {
  total_users : Int64
  active_keys : Int64
  active_transfers : Int64
  total_used_bytes : Int64
  month_used_bytes : Int64
  total_reserved_bytes : Int64
  total_events : Int64
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct UserUsageSummary {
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
pub(all) enum ReserveResult {
  Reserved(Int64)
  QuotaExceeded(String)
  Denied(String)
  DbFailure(String)
}

///|
/// SQLite v2 database wrapper with checked transactions and error propagation.
pub struct Db {
  raw : @sqlite.Database
}

///|
pub fn Db::close(self : Db) -> Unit {
  self.raw.close()
}

///|
fn Db::last_error(self : Db) -> DbError {
  let code = self.raw.errcode()
  let msg = @utf8.decode_lossy(self.raw.errmsg()[:])
  { code, message: msg }
}

///|
/// Executes raw SQL and returns an error if SQLite reports failure.
pub fn Db::exec_checked(self : Db, sql : String) -> Result[Unit, DbError] {
  if self.raw.exec(sql) {
    Ok(())
  } else {
    Err(self.last_error())
  }
}

///|
fn sql_text(s : String) -> @sqlite.SqlValue {
  @sqlite.SqlValue::Text(@utf8.encode(s[:]))
}

///|
fn sql_opt_text(s : String?) -> @sqlite.SqlValue {
  match s {
    Some(v) => sql_text(v)
    None => @sqlite.SqlValue::Null
  }
}

///|
fn sql_opt_int64(v : Int64?) -> @sqlite.SqlValue {
  match v {
    Some(n) => @sqlite.SqlValue::Int64(n)
    None => @sqlite.SqlValue::Null
  }
}

///|
fn sql_opt_blob(b : Bytes?) -> @sqlite.SqlValue {
  match b {
    Some(v) => @sqlite.SqlValue::Blob(v)
    None => @sqlite.SqlValue::Null
  }
}

///|
fn col_int64(stmt : @sqlite.Statement, col : Int32) -> Int64 {
  match stmt.column(col) {
    Int64(v) => v
    Int(v) => v.to_int64()
    _ => 0L
  }
}

///|
fn col_opt_int64(stmt : @sqlite.Statement, col : Int32) -> Int64? {
  match stmt.column(col) {
    Null => None
    Int64(v) => Some(v)
    Int(v) => Some(v.to_int64())
    _ => None
  }
}

///|
fn col_int32(stmt : @sqlite.Statement, col : Int32) -> Int32 {
  match stmt.column(col) {
    Int64(v) => v.to_int()
    Int(v) => v
    _ => 0
  }
}

///|
fn col_bool(stmt : @sqlite.Statement, col : Int32) -> Bool {
  col_int64(stmt, col) != 0L
}

///|
fn col_string(stmt : @sqlite.Statement, col : Int32) -> String {
  match stmt.column(col) {
    Text(b) | Blob(b) => @utf8.decode_lossy(b[:])
    _ => ""
  }
}

///|
fn col_opt_string(stmt : @sqlite.Statement, col : Int32) -> String? {
  match stmt.column(col) {
    Null => None
    Text(b) | Blob(b) => Some(@utf8.decode_lossy(b[:]))
    _ => None
  }
}

///|
fn col_bytes(stmt : @sqlite.Statement, col : Int32) -> Bytes {
  match stmt.column(col) {
    Blob(b) | Text(b) => b
    _ => b""
  }
}

///|
fn col_opt_bytes(stmt : @sqlite.Statement, col : Int32) -> Bytes? {
  match stmt.column(col) {
    Null => None
    Blob(b) | Text(b) => Some(b)
    _ => None
  }
}

///|
fn Db::step_checked(
  self : Db,
  stmt : @sqlite.Statement,
) -> Result[Bool, DbError] {
  if stmt.step() {
    Ok(true)
  } else {
    let rc = self.raw.errcode()
    if rc != 0 && rc != @sqlite.SQLITE_ROW && rc != @sqlite.SQLITE_DONE {
      Err(self.last_error())
    } else {
      Ok(false)
    }
  }
}

///|
fn Db::run_stmt(
  self : Db,
  sql : String,
  params : Array[@sqlite.SqlValue],
) -> Result[Unit, DbError] {
  let stmt = match self.raw.prepare(sql) {
    Some(s) => s
    None => return Err(self.last_error())
  }
  defer stmt.finalize()
  if !stmt.bind_all(params) {
    return Err(self.last_error())
  }
  if !stmt.execute() {
    return Err(self.last_error())
  }
  Ok(())
}

///|
fn[T] Db::query_one(
  self : Db,
  sql : String,
  params : Array[@sqlite.SqlValue],
  mapper : (@sqlite.Statement) -> T,
) -> Result[T?, DbError] {
  let stmt = match self.raw.prepare(sql) {
    Some(s) => s
    None => return Err(self.last_error())
  }
  defer stmt.finalize()
  if !stmt.bind_all(params) {
    return Err(self.last_error())
  }
  match self.step_checked(stmt) {
    Err(e) => Err(e)
    Ok(false) => Ok(None)
    Ok(true) => Ok(Some(mapper(stmt)))
  }
}

///|
fn[T] Db::query_all(
  self : Db,
  sql : String,
  params : Array[@sqlite.SqlValue],
  mapper : (@sqlite.Statement) -> T,
) -> Result[Array[T], DbError] {
  let stmt = match self.raw.prepare(sql) {
    Some(s) => s
    None => return Err(self.last_error())
  }
  defer stmt.finalize()
  if !stmt.bind_all(params) {
    return Err(self.last_error())
  }
  let rows : Array[T] = []
  for ;; {
    match self.step_checked(stmt) {
      Err(e) => return Err(e)
      Ok(false) => break
      Ok(true) => rows.push(mapper(stmt))
    }
  }
  Ok(rows)
}

///|
fn[T] Db::with_immediate_tx(
  self : Db,
  body : () -> Result[T, DbError],
) -> Result[T, DbError] {
  if !self.raw.begin_immediate() {
    return Err(self.last_error())
  }
  match body() {
    Ok(val) =>
      if self.raw.commit() {
        Ok(val)
      } else {
        let err = self.last_error()
        ignore(self.raw.rollback())
        Err(err)
      }
    Err(e) => {
      ignore(self.raw.rollback())
      Err(e)
    }
  }
}

///|
pub fn key_kind_to_str(kind : @core.KeyKind) -> String {
  match kind {
    Personal => "personal"
    Share => "share"
    Mirror => "mirror"
    Passthrough => "passthrough"
  }
}

///|
pub fn key_kind_from_str(s : String) -> @core.KeyKind? {
  match ascii_lower(s[:]) {
    "personal" => Some(@core.KeyKind::Personal)
    "share" => Some(@core.KeyKind::Share)
    "mirror" => Some(@core.KeyKind::Mirror)
    "passthrough" => Some(@core.KeyKind::Passthrough)
    _ => None
  }
}

///|
/// Opens the SQLite database, enables WAL + foreign keys + busy timeout + sync mode,
/// and applies DDL v2 schema.
pub fn Db::open(
  path : String,
  sync_mode~ : SqliteSyncMode = SqliteSyncMode::Normal,
) -> Result[Db, DbError] {
  let raw = match @sqlite.Database::open(path) {
    Some(d) => d
    None => return Err({ code: 14, message: "failed to open sqlite database: " + path })
  }
  let db : Db = { raw, }
  ignore(db.raw.busy_timeout(1000))
  let pragmas = [
    "PRAGMA journal_mode=WAL;",
    "PRAGMA foreign_keys=ON;",
    "PRAGMA busy_timeout=1000;",
    "PRAGMA synchronous=" + sync_mode.to_pragma_value() + ";",
  ]
  for p in pragmas {
    match db.exec_checked(p) {
      Ok(_) => ()
      Err(e) => {
        db.close()
        return Err(e)
      }
    }
  }
  match db.init_schema() {
    Ok(_) => Ok(db)
    Err(e) => {
      db.close()
      Err(e)
    }
  }
}

///|
fn Db::init_schema(self : Db) -> Result[Unit, DbError] {
  let ddls : Array[String] = [
    (
      #|CREATE TABLE IF NOT EXISTS users (
      #|  id INTEGER PRIMARY KEY AUTOINCREMENT,
      #|  username TEXT NOT NULL UNIQUE CHECK (length(username) > 0),
      #|  password_hash TEXT NOT NULL CHECK (length(password_hash) > 0),
      #|  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
      #|  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      #|  monthly_quota_bytes INTEGER CHECK (monthly_quota_bytes IS NULL OR monthly_quota_bytes >= 0),
      #|  total_quota_bytes INTEGER CHECK (total_quota_bytes IS NULL OR total_quota_bytes >= 0),
      #|  revoked_at INTEGER,
      #|  created_at INTEGER NOT NULL,
      #|  updated_at INTEGER NOT NULL
      #|);
    ),
    (
      #|CREATE TABLE IF NOT EXISTS upstream_creds (
      #|  id INTEGER PRIMARY KEY AUTOINCREMENT,
      #|  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  name TEXT NOT NULL DEFAULT '',
      #|  registry TEXT NOT NULL CHECK (length(registry) > 0),
      #|  repo_prefix TEXT NOT NULL DEFAULT '',
      #|  username TEXT NOT NULL CHECK (length(username) > 0),
      #|  secret_nonce BLOB NOT NULL CHECK (length(secret_nonce) = 12),
      #|  secret_ciphertext BLOB NOT NULL CHECK (length(secret_ciphertext) >= 16),
      #|  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      #|  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
      #|  revoked_at INTEGER,
      #|  created_at INTEGER NOT NULL,
      #|  updated_at INTEGER NOT NULL
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_upstream_creds_user_reg ON upstream_creds(user_id, registry);",
    (
      #|CREATE TABLE IF NOT EXISTS access_keys (
      #|  id INTEGER PRIMARY KEY AUTOINCREMENT,
      #|  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  issued_by_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  name TEXT NOT NULL DEFAULT '',
      #|  kind TEXT NOT NULL CHECK (kind IN ('personal', 'share', 'mirror', 'passthrough')),
      #|  login_username TEXT UNIQUE,
      #|  login_secret_hmac BLOB,
      #|  subdomain_slug TEXT UNIQUE,
      #|  bound_upstream_cred_id INTEGER REFERENCES upstream_creds(id) ON DELETE RESTRICT,
      #|  share_registry TEXT,
      #|  share_repository TEXT,
      #|  admin_quota_bytes INTEGER CHECK (admin_quota_bytes IS NULL OR admin_quota_bytes >= 0),
      #|  user_quota_bytes INTEGER CHECK (user_quota_bytes IS NULL OR user_quota_bytes >= 0),
      #|  used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
      #|  reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
      #|  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
      #|  expires_at INTEGER,
      #|  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      #|  revoked_at INTEGER,
      #|  last_used_at INTEGER,
      #|  created_at INTEGER NOT NULL,
      #|  updated_at INTEGER NOT NULL,
      #|  CHECK (
      #|    (kind = 'personal'
      #|      AND login_username IS NOT NULL AND length(login_username) > 0
      #|      AND login_secret_hmac IS NOT NULL AND length(login_secret_hmac) = 32
      #|      AND subdomain_slug IS NULL
      #|      AND bound_upstream_cred_id IS NULL
      #|      AND share_registry IS NULL
      #|      AND share_repository IS NULL)
      #|    OR
      #|    (kind = 'share'
      #|      AND login_username IS NOT NULL AND length(login_username) > 0
      #|      AND login_secret_hmac IS NOT NULL AND length(login_secret_hmac) = 32
      #|      AND subdomain_slug IS NULL
      #|      AND bound_upstream_cred_id IS NOT NULL
      #|      AND share_registry IS NOT NULL AND length(share_registry) > 0
      #|      AND share_repository IS NOT NULL AND length(share_repository) > 0)
      #|    OR
      #|    (kind IN ('mirror', 'passthrough')
      #|      AND subdomain_slug IS NOT NULL AND length(subdomain_slug) > 0
      #|      AND login_username IS NULL
      #|      AND login_secret_hmac IS NULL
      #|      AND bound_upstream_cred_id IS NULL
      #|      AND share_registry IS NULL
      #|      AND share_repository IS NULL)
      #|  )
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_access_keys_user ON access_keys(user_id);",
    "CREATE INDEX IF NOT EXISTS idx_access_keys_bound_cred ON access_keys(bound_upstream_cred_id);",
    (
      #|CREATE TABLE IF NOT EXISTS usage_counters (
      #|  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  period TEXT NOT NULL CHECK (period = 'all' OR length(period) = 7),
      #|  used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
      #|  reserved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
      #|  updated_at INTEGER NOT NULL,
      #|  PRIMARY KEY (user_id, period)
      #|);
    ),
    (
      #|CREATE TABLE IF NOT EXISTS transfers (
      #|  transfer_id TEXT PRIMARY KEY,
      #|  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  access_key_id INTEGER NOT NULL REFERENCES access_keys(id) ON DELETE RESTRICT,
      #|  period TEXT NOT NULL CHECK (length(period) = 7),
      #|  reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes >= 0),
      #|  transferred_bytes INTEGER NOT NULL DEFAULT 0 CHECK (transferred_bytes >= 0),
      #|  state TEXT NOT NULL CHECK (state IN ('active', 'settled', 'aborted')),
      #|  started_at INTEGER NOT NULL,
      #|  updated_at INTEGER NOT NULL
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_transfers_state ON transfers(state);",
    "CREATE INDEX IF NOT EXISTS idx_transfers_user_state ON transfers(user_id, state);",
    (
      #|CREATE TABLE IF NOT EXISTS pull_events (
      #|  id INTEGER PRIMARY KEY AUTOINCREMENT,
      #|  request_id TEXT NOT NULL,
      #|  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      #|  access_key_id INTEGER REFERENCES access_keys(id) ON DELETE SET NULL,
      #|  registry TEXT NOT NULL,
      #|  repo TEXT NOT NULL,
      #|  kind TEXT NOT NULL,
      #|  bytes INTEGER NOT NULL DEFAULT 0 CHECK (bytes >= 0),
      #|  status_code INTEGER NOT NULL,
      #|  upstream_status INTEGER NOT NULL DEFAULT 0,
      #|  outcome TEXT NOT NULL,
      #|  duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
      #|  client_ip TEXT NOT NULL DEFAULT '',
      #|  created_at INTEGER NOT NULL
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_pull_events_created ON pull_events(created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_pull_events_user ON pull_events(user_id, created_at DESC);",
    (
      #|CREATE TABLE IF NOT EXISTS admin_sessions (
      #|  token_hash TEXT PRIMARY KEY,
      #|  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      #|  csrf_token TEXT NOT NULL,
      #|  expires_at INTEGER NOT NULL,
      #|  created_at INTEGER NOT NULL
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);",
    (
      #|CREATE TABLE IF NOT EXISTS settings (
      #|  key TEXT PRIMARY KEY,
      #|  value TEXT NOT NULL,
      #|  updated_at INTEGER NOT NULL
      #|);
    ),
    (
      #|CREATE TABLE IF NOT EXISTS upstream_cred_grants (
      #|  id INTEGER PRIMARY KEY AUTOINCREMENT,
      #|  upstream_cred_id INTEGER NOT NULL REFERENCES upstream_creds(id) ON DELETE RESTRICT,
      #|  grantee_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  granted_by_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
      #|  registry TEXT NOT NULL,
      #|  repo_scope TEXT NOT NULL,
      #|  expires_at INTEGER,
      #|  enabled INTEGER NOT NULL DEFAULT 1,
      #|  revoked_at INTEGER,
      #|  created_at INTEGER NOT NULL,
      #|  updated_at INTEGER NOT NULL,
      #|  CHECK (length(trim(repo_scope)) > 0)
      #|);
    ),
    "CREATE INDEX IF NOT EXISTS idx_cred_grants_grantee ON upstream_cred_grants(grantee_user_id, registry);",
    "CREATE INDEX IF NOT EXISTS idx_cred_grants_cred ON upstream_cred_grants(upstream_cred_id);",
  ]
  for sql in ddls {
    match self.exec_checked(sql) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
  }
  // Idempotent migration for pre-T7 databases missing upstream_creds.name
  let cols = match
    self.query_all("PRAGMA table_info(upstream_creds);", [], stmt => {
      col_string(stmt, 1)
    }) {
    Ok(c) => c
    Err(e) => return Err(e)
  }
  if !cols.contains("name") {
    match
      self.exec_checked(
        "ALTER TABLE upstream_creds ADD COLUMN name TEXT NOT NULL DEFAULT '';",
      ) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
  }
  Ok(())
}

// ============================================================================
// Row mappers
// ============================================================================

///|
fn map_user_row(stmt : @sqlite.Statement) -> UserRow {
  {
    id: col_int64(stmt, 0),
    username: col_string(stmt, 1),
    password_hash: col_string(stmt, 2),
    role: col_string(stmt, 3),
    enabled: col_bool(stmt, 4),
    monthly_quota_bytes: col_opt_int64(stmt, 5),
    total_quota_bytes: col_opt_int64(stmt, 6),
    revoked_at: col_opt_int64(stmt, 7),
    created_at: col_int64(stmt, 8),
    updated_at: col_int64(stmt, 9),
  }
}

///|
fn map_upstream_cred_row(stmt : @sqlite.Statement) -> UpstreamCredRow {
  {
    id: col_int64(stmt, 0),
    user_id: col_int64(stmt, 1),
    name: col_string(stmt, 2),
    registry: col_string(stmt, 3),
    repo_prefix: col_string(stmt, 4),
    username: col_string(stmt, 5),
    secret_nonce: col_bytes(stmt, 6),
    secret_ciphertext: col_bytes(stmt, 7),
    enabled: col_bool(stmt, 8),
    version: col_int32(stmt, 9),
    revoked_at: col_opt_int64(stmt, 10),
    created_at: col_int64(stmt, 11),
    updated_at: col_int64(stmt, 12),
  }
}

///|
fn map_access_key_row(stmt : @sqlite.Statement) -> AccessKeyRow {
  let kind_str = col_string(stmt, 4)
  let kind = key_kind_from_str(kind_str).unwrap_or(@core.KeyKind::Personal)
  {
    id: col_int64(stmt, 0),
    user_id: col_int64(stmt, 1),
    issued_by_user_id: col_int64(stmt, 2),
    name: col_string(stmt, 3),
    kind,
    login_username: col_opt_string(stmt, 5),
    login_secret_hmac: col_opt_bytes(stmt, 6),
    subdomain_slug: col_opt_string(stmt, 7),
    bound_upstream_cred_id: col_opt_int64(stmt, 8),
    share_registry: col_opt_string(stmt, 9),
    share_repository: col_opt_string(stmt, 10),
    admin_quota_bytes: col_opt_int64(stmt, 11),
    user_quota_bytes: col_opt_int64(stmt, 12),
    used_bytes: col_int64(stmt, 13),
    reserved_bytes: col_int64(stmt, 14),
    version: col_int32(stmt, 15),
    expires_at: col_opt_int64(stmt, 16),
    enabled: col_bool(stmt, 17),
    revoked_at: col_opt_int64(stmt, 18),
    last_used_at: col_opt_int64(stmt, 19),
    created_at: col_int64(stmt, 20),
    updated_at: col_int64(stmt, 21),
  }
}

///|
let select_user_cols : String = "SELECT id, username, password_hash, role, enabled, monthly_quota_bytes, total_quota_bytes, revoked_at, created_at, updated_at FROM users"

///|
let select_cred_cols : String = "SELECT id, user_id, name, registry, repo_prefix, username, secret_nonce, secret_ciphertext, enabled, version, revoked_at, created_at, updated_at FROM upstream_creds"

///|
let select_key_cols : String = "SELECT id, user_id, issued_by_user_id, name, kind, login_username, login_secret_hmac, subdomain_slug, bound_upstream_cred_id, share_registry, share_repository, admin_quota_bytes, user_quota_bytes, used_bytes, reserved_bytes, version, expires_at, enabled, revoked_at, last_used_at, created_at, updated_at FROM access_keys"

// ============================================================================
// Users CRUD + Bootstrap
// ============================================================================

///|
pub fn Db::count_users(self : Db) -> Result[Int64, DbError] {
  match
    self.query_one("SELECT COUNT(*) FROM users;", [], stmt => col_int64(stmt, 0)) {
    Ok(Some(n)) => Ok(n)
    Ok(None) => Ok(0L)
    Err(e) => Err(e)
  }
}

///|
pub fn Db::get_user_by_id(self : Db, id : Int64) -> Result[UserRow?, DbError] {
  self.query_one(
    select_user_cols + " WHERE id = ?;",
    [Int64(id)],
    map_user_row,
  )
}

///|
pub fn Db::get_user_by_username(
  self : Db,
  username : String,
) -> Result[UserRow?, DbError] {
  self.query_one(
    select_user_cols + " WHERE username = ?;",
    [sql_text(username)],
    map_user_row,
  )
}

///|
pub fn Db::list_users(self : Db) -> Result[Array[UserRow], DbError] {
  self.query_all(select_user_cols + " ORDER BY id ASC;", [], map_user_row)
}

///|
pub fn Db::create_user(
  self : Db,
  username : String,
  password_hash : String,
  role~ : String = "user",
  monthly_quota_bytes~ : Int64? = None,
  total_quota_bytes~ : Int64? = None,
  now~ : Int64 = now_sec(),
) -> Result[UserRow, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "INSERT INTO users (username, password_hash, role, enabled, monthly_quota_bytes, total_quota_bytes, revoked_at, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, NULL, ?, ?);",
        [
          sql_text(username),
          sql_text(password_hash),
          sql_text(role),
          sql_opt_int64(monthly_quota_bytes),
          sql_opt_int64(total_quota_bytes),
          Int64(now),
          Int64(now),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let id = self.raw.last_insert_rowid()
    match self.get_user_by_id(id) {
      Ok(Some(u)) => Ok(u)
      Ok(None) => Err({ code: 1, message: "created user disappeared" })
      Err(e) => Err(e)
    }
  })
}

///|
/// Bootstraps the initial admin user ONLY if the `users` table is completely empty.
/// Returns `Ok(Some(user))` when created, `Ok(None)` when users already exist.
pub fn Db::bootstrap_admin_if_empty(
  self : Db,
  username : String,
  password_hash : String,
  now~ : Int64 = now_sec(),
) -> Result[UserRow?, DbError] {
  self.with_immediate_tx(() => {
    let count = match self.count_users() {
      Ok(n) => n
      Err(e) => return Err(e)
    }
    if count > 0L {
      return Ok(None)
    }
    match
      self.run_stmt(
        "INSERT INTO users (username, password_hash, role, enabled, monthly_quota_bytes, total_quota_bytes, revoked_at, created_at, updated_at) VALUES (?, ?, 'admin', 1, NULL, NULL, NULL, ?, ?);",
        [sql_text(username), sql_text(password_hash), Int64(now), Int64(now)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let id = self.raw.last_insert_rowid()
    match self.get_user_by_id(id) {
      Ok(u) => Ok(u)
      Err(e) => Err(e)
    }
  })
}

///|
pub fn Db::update_user(
  self : Db,
  id : Int64,
  enabled~ : Bool? = None,
  monthly_quota_bytes~ : Int64?? = None,
  total_quota_bytes~ : Int64?? = None,
  password_hash~ : String? = None,
  now~ : Int64 = now_sec(),
) -> Result[UserRow?, DbError] {
  self.with_immediate_tx(() => {
    let existing = match self.get_user_by_id(id) {
      Ok(Some(u)) => u
      Ok(None) => return Ok(None)
      Err(e) => return Err(e)
    }
    let new_enabled = enabled.unwrap_or(existing.enabled)
    let new_monthly = match monthly_quota_bytes {
      Some(v) => v
      None => existing.monthly_quota_bytes
    }
    let new_total = match total_quota_bytes {
      Some(v) => v
      None => existing.total_quota_bytes
    }
    let new_hash = password_hash.unwrap_or(existing.password_hash)
    match
      self.run_stmt(
        "UPDATE users SET password_hash = ?, enabled = ?, monthly_quota_bytes = ?, total_quota_bytes = ?, updated_at = ? WHERE id = ?;",
        [
          sql_text(new_hash),
          Int64(if new_enabled { 1L } else { 0L }),
          sql_opt_int64(new_monthly),
          sql_opt_int64(new_total),
          Int64(now),
          Int64(id),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    if !new_enabled {
      match
        self.run_stmt(
          "DELETE FROM admin_sessions WHERE user_id = ?;",
          [Int64(id)],
        ) {
        Err(e) => return Err(e)
        Ok(_) => ()
      }
    }
    self.get_user_by_id(id)
  })
}

///|
/// Atomically disables and revokes a user, revokes all their keys (bumping version),
/// revokes all their upstream creds (bumping version), and deletes their web sessions.
pub fn Db::revoke_user(
  self : Db,
  id : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Bool, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "UPDATE users SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE id = ?;",
        [Int64(now), Int64(now), Int64(id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let changed = self.raw.changes() > 0
    if !changed {
      return Ok(false)
    }
    match
      self.run_stmt(
        "UPDATE upstream_creds SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), version = version + 1, updated_at = ? WHERE user_id = ?;",
        [Int64(now), Int64(now), Int64(id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt(
        "UPDATE access_keys SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), version = version + 1, updated_at = ? WHERE user_id = ?;",
        [Int64(now), Int64(now), Int64(id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt("DELETE FROM admin_sessions WHERE user_id = ?;", [Int64(id)]) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    Ok(true)
  })
}

// ============================================================================
// Upstream Credentials CRUD (ChaCha20-Poly1305 with AAD)
// ============================================================================

///|
/// Creates an encrypted upstream credential atomically so the ChaCha20-Poly1305
/// AAD binds `user_id:cred_id:registry:1`.
pub fn Db::create_upstream_cred(
  self : Db,
  crypto : CryptoKeys,
  user_id : Int64,
  registry : String,
  repo_prefix : String,
  username : String,
  secret_plaintext : String,
  name~ : String = "",
  now~ : Int64 = now_sec(),
) -> Result[UpstreamCredRow, DbError] {
  let canon_reg = @core.canonicalize_registry(registry)
  let clean_prefix = repo_prefix.trim(chars="/").to_owned()
  self.with_immediate_tx(() => {
    let placeholder_nonce = Bytes::make(12, b'\x00')
    let placeholder_cipher = Bytes::make(16, b'\x00')
    match
      self.run_stmt(
        "INSERT INTO upstream_creds (user_id, name, registry, repo_prefix, username, secret_nonce, secret_ciphertext, enabled, version, revoked_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, NULL, ?, ?);",
        [
          Int64(user_id),
          sql_text(name),
          sql_text(canon_reg),
          sql_text(clean_prefix),
          sql_text(username),
          Blob(placeholder_nonce),
          Blob(placeholder_cipher),
          Int64(now),
          Int64(now),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let cred_id = self.raw.last_insert_rowid()
    let (nonce, cipher) = crypto.encrypt_upstream_secret(
      user_id, cred_id, canon_reg, 1, secret_plaintext,
    ) catch {
      _ => return Err({ code: 1, message: "CSPRNG failed encrypting PAT" })
    }
    match
      self.run_stmt(
        "UPDATE upstream_creds SET secret_nonce = ?, secret_ciphertext = ? WHERE id = ?;",
        [Blob(nonce), Blob(cipher), Int64(cred_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match self.get_upstream_cred_by_id(cred_id) {
      Ok(Some(row)) => Ok(row)
      Ok(None) => Err({ code: 1, message: "created upstream cred disappeared" })
      Err(e) => Err(e)
    }
  })
}

///|
pub fn Db::get_upstream_cred_by_id(
  self : Db,
  cred_id : Int64,
) -> Result[UpstreamCredRow?, DbError] {
  self.query_one(
    select_cred_cols + " WHERE id = ?;",
    [Int64(cred_id)],
    map_upstream_cred_row,
  )
}

///|
pub fn Db::list_upstream_creds(
  self : Db,
  user_id~ : Int64? = None,
) -> Result[Array[UpstreamCredRow], DbError] {
  match user_id {
    Some(uid) =>
      self.query_all(
        select_cred_cols + " WHERE user_id = ? ORDER BY id ASC;",
        [Int64(uid)],
        map_upstream_cred_row,
      )
    None =>
      self.query_all(
        select_cred_cols + " ORDER BY id ASC;",
        [],
        map_upstream_cred_row,
      )
  }
}

///|
/// Lists `UserCredRecord` metadata (no secrets) for policy evaluation in `@core`.
pub fn Db::list_user_cred_records(
  self : Db,
  user_id : Int64,
) -> Result[Array[@core.UserCredRecord], DbError] {
  self.query_all(
    "SELECT id, user_id, registry, repo_prefix, enabled, revoked_at FROM upstream_creds WHERE user_id = ? ORDER BY id ASC;",
    [Int64(user_id)],
    stmt => {
      let enabled = col_bool(stmt, 4) && col_opt_int64(stmt, 5) is None
      {
        cred_id: col_int64(stmt, 0),
        user_id: col_int64(stmt, 1),
        registry: col_string(stmt, 2),
        repo_prefix: col_string(stmt, 3),
        enabled,
      }
    },
  )
}

///|
/// Decrypts an active, non-revoked upstream credential using AAD verification.
pub fn decrypt_active_upstream_cred(
  crypto : CryptoKeys,
  cred : UpstreamCredRow,
) -> String? {
  if !cred.enabled || cred.revoked_at is Some(_) {
    return None
  }
  crypto.decrypt_upstream_secret(
    cred.user_id,
    cred.id,
    cred.registry,
    cred.version,
    cred.secret_nonce[:],
    cred.secret_ciphertext[:],
  )
}

///|
/// Rotates an upstream PAT secret, incrementing `version` and binding the new AAD.
pub fn Db::rotate_upstream_cred_secret(
  self : Db,
  crypto : CryptoKeys,
  cred_id : Int64,
  new_plaintext : String,
  now~ : Int64 = now_sec(),
) -> Result[UpstreamCredRow?, DbError] {
  self.with_immediate_tx(() => {
    let existing = match self.get_upstream_cred_by_id(cred_id) {
      Ok(Some(c)) => c
      Ok(None) => return Ok(None)
      Err(e) => return Err(e)
    }
    let next_ver = existing.version + 1
    let (nonce, cipher) = crypto.encrypt_upstream_secret(
      existing.user_id,
      existing.id,
      existing.registry,
      next_ver,
      new_plaintext,
    ) catch {
      _ => return Err({ code: 1, message: "CSPRNG failed rotating PAT" })
    }
    match
      self.run_stmt(
        "UPDATE upstream_creds SET secret_nonce = ?, secret_ciphertext = ?, version = ?, updated_at = ? WHERE id = ?;",
        [
          Blob(nonce),
          Blob(cipher),
          Int64(next_ver.to_int64()),
          Int64(now),
          Int64(cred_id),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    self.get_upstream_cred_by_id(cred_id)
  })
}

///|
/// Atomically revokes an upstream credential (disabling it, setting `revoked_at`,
/// incrementing `version`) AND disables/revokes all dependent `share` keys
/// (incrementing their `version` too so already-issued tokens invalidate immediately!).
pub fn Db::revoke_upstream_cred(
  self : Db,
  cred_id : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Bool, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "UPDATE upstream_creds SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), version = version + 1, updated_at = ? WHERE id = ?;",
        [Int64(now), Int64(now), Int64(cred_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let changed = self.raw.changes() > 0
    if !changed {
      return Ok(false)
    }
    match
      self.run_stmt(
        "UPDATE access_keys SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), version = version + 1, updated_at = ? WHERE bound_upstream_cred_id = ?;",
        [Int64(now), Int64(now), Int64(cred_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt(
        "UPDATE upstream_cred_grants SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE upstream_cred_id = ?;",
        [Int64(now), Int64(now), Int64(cred_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    Ok(true)
  })
}

// ============================================================================
// Upstream Credential Grants CRUD (Admin -> Member scoped private repo grants)
// ============================================================================

///|
fn row_to_cred_grant(stmt : @sqlite.Statement) -> CredGrantRow {
  {
    id: col_int64(stmt, 0),
    upstream_cred_id: col_int64(stmt, 1),
    grantee_user_id: col_int64(stmt, 2),
    granted_by_id: col_int64(stmt, 3),
    registry: col_string(stmt, 4),
    repo_scope: col_string(stmt, 5),
    expires_at: col_opt_int64(stmt, 6),
    enabled: col_bool(stmt, 7),
    revoked_at: col_opt_int64(stmt, 8),
    created_at: col_int64(stmt, 9),
    updated_at: col_int64(stmt, 10),
  }
}

///|
let cred_grant_select_cols : String = "id, upstream_cred_id, grantee_user_id, granted_by_id, registry, repo_scope, expires_at, enabled, revoked_at, created_at, updated_at"

///|
pub fn Db::create_cred_grant(
  self : Db,
  upstream_cred_id : Int64,
  grantee_user_id : Int64,
  granted_by_id : Int64,
  registry : String,
  repo_scope : String,
  expires_at~ : Int64? = None,
  now~ : Int64 = now_sec(),
) -> Result[CredGrantRow, DbError] {
  let norm_reg = @core.canonicalize_registry(registry)
  let norm_scope = match @core.normalize_repo_scope(repo_scope) {
    Some(s) => s
    None =>
      return Err({
        code: 19,
        message: "invalid repo_scope (use org/* or comma-separated org/repo)",
      })
  }
  self.with_immediate_tx(() => {
    match self.get_upstream_cred_by_id(upstream_cred_id) {
      Ok(Some(c)) => {
        if !c.enabled || c.revoked_at is Some(_) {
          return Err({
            code: 19,
            message: "upstream credential is inactive or revoked",
          })
        }
        if @core.canonicalize_registry(c.registry) != norm_reg {
          return Err({
            code: 19,
            message: "grant registry does not match upstream credential registry",
          })
        }
        if !@core.repo_scope_within_prefix(c.repo_prefix, norm_scope) {
          return Err({
            code: 19,
            message: "grant repo_scope is outside upstream credential repo_prefix",
          })
        }
      }
      Ok(None) =>
        return Err({ code: 19, message: "upstream credential does not exist" })
      Err(e) => return Err(e)
    }
    match
      self.run_stmt(
        "INSERT INTO upstream_cred_grants (upstream_cred_id, grantee_user_id, granted_by_id, registry, repo_scope, expires_at, enabled, revoked_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, NULL, ?, ?);",
        [
          Int64(upstream_cred_id),
          Int64(grantee_user_id),
          Int64(granted_by_id),
          sql_text(norm_reg),
          sql_text(norm_scope),
          sql_opt_int64(expires_at),
          Int64(now),
          Int64(now),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let gid = self.raw.last_insert_rowid()
    match self.get_cred_grant_by_id(gid) {
      Ok(Some(row)) => Ok(row)
      Ok(None) => Err({ code: 1, message: "inserted cred grant disappeared" })
      Err(e) => Err(e)
    }
  })
}

///|
pub fn Db::get_cred_grant_by_id(
  self : Db,
  grant_id : Int64,
) -> Result[CredGrantRow?, DbError] {
  self.query_one(
    "SELECT " +
    cred_grant_select_cols +
    " FROM upstream_cred_grants WHERE id = ?;",
    [Int64(grant_id)],
    row_to_cred_grant,
  )
}

///|
pub fn Db::list_cred_grants(
  self : Db,
  grantee_user_id~ : Int64? = None,
) -> Result[Array[CredGrantRow], DbError] {
  match grantee_user_id {
    Some(uid) =>
      self.query_all(
        "SELECT " +
        cred_grant_select_cols +
        " FROM upstream_cred_grants WHERE grantee_user_id = ? AND revoked_at IS NULL ORDER BY id DESC;",
        [Int64(uid)],
        row_to_cred_grant,
      )
    None =>
      self.query_all(
        "SELECT " +
        cred_grant_select_cols +
        " FROM upstream_cred_grants WHERE revoked_at IS NULL ORDER BY id DESC;",
        [],
        row_to_cred_grant,
      )
  }
}

///|
/// Lists active, non-expired `CredGrantRecord` entries for `grantee_user_id`
/// for `@core.decide_upstream_policy`.
pub fn Db::list_active_grant_records_for_user(
  self : Db,
  grantee_user_id : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Array[@core.CredGrantRecord], DbError] {
  self.query_all(
    "SELECT g.id, g.upstream_cred_id, c.user_id, u.enabled, u.revoked_at, c.enabled, c.revoked_at, c.registry, c.repo_prefix, g.grantee_user_id, g.registry, g.repo_scope, g.enabled, g.revoked_at, g.expires_at FROM upstream_cred_grants g JOIN upstream_creds c ON c.id = g.upstream_cred_id JOIN users u ON u.id = c.user_id WHERE g.grantee_user_id = ? AND g.revoked_at IS NULL ORDER BY g.id ASC;",
    [Int64(grantee_user_id)],
    stmt => {
      let owner_enabled = col_bool(stmt, 3) && col_opt_int64(stmt, 4) is None
      let cred_enabled = col_bool(stmt, 5) && col_opt_int64(stmt, 6) is None
      let exp = col_opt_int64(stmt, 14)
      let not_expired = match exp {
        Some(t) => t > now
        None => true
      }
      let grant_enabled = col_bool(stmt, 12) &&
        col_opt_int64(stmt, 13) is None &&
        not_expired
      {
        grant_id: col_int64(stmt, 0),
        cred_id: col_int64(stmt, 1),
        cred_owner_user_id: col_int64(stmt, 2),
        cred_owner_enabled: owner_enabled,
        cred_enabled,
        cred_registry: col_string(stmt, 7),
        cred_repo_prefix: col_string(stmt, 8),
        grantee_user_id: col_int64(stmt, 9),
        registry: col_string(stmt, 10),
        repo_scope: col_string(stmt, 11),
        enabled: grant_enabled,
      }
    },
  )
}

///|
pub fn Db::update_cred_grant_enabled(
  self : Db,
  grant_id : Int64,
  enabled : Bool,
  now~ : Int64 = now_sec(),
) -> Result[CredGrantRow?, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "UPDATE upstream_cred_grants SET enabled = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL;",
        [Int64(if enabled { 1L } else { 0L }), Int64(now), Int64(grant_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    if self.raw.changes() == 0 {
      return Ok(None)
    }
    self.get_cred_grant_by_id(grant_id)
  })
}

///|
pub fn Db::revoke_cred_grant(
  self : Db,
  grant_id : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Bool, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "UPDATE upstream_cred_grants SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE id = ?;",
        [Int64(now), Int64(now), Int64(grant_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    Ok(self.raw.changes() > 0)
  })
}

// ============================================================================
// Access Keys CRUD
// ============================================================================

///|
/// Creates an access key (`personal`, `share`, `mirror`, or `passthrough`).
/// For `personal`/`share`, computes HMAC-SHA256 of `login_secret` (no Argon2id).
/// For `mirror`/`passthrough`, validates `subdomain_slug` via `@core.is_valid_new_slug`.
pub fn Db::create_access_key(
  self : Db,
  crypto : CryptoKeys,
  user_id : Int64,
  issued_by_user_id : Int64,
  kind : @core.KeyKind,
  name~ : String = "",
  login_username~ : String? = None,
  login_secret~ : String? = None,
  subdomain_slug~ : String? = None,
  bound_upstream_cred_id~ : Int64? = None,
  share_registry~ : String? = None,
  share_repository~ : String? = None,
  admin_quota_bytes~ : Int64? = None,
  user_quota_bytes~ : Int64? = None,
  expires_at~ : Int64? = None,
  now~ : Int64 = now_sec(),
) -> Result[AccessKeyRow, DbError] {
  match kind {
    Mirror | Passthrough =>
      match subdomain_slug {
        Some(slug) if @core.is_valid_new_slug(slug) => ()
        _ =>
          return Err({
            code: 19,
            message: "invalid or reserved subdomain_slug for mirror/passthrough key",
          })
      }
    _ => ()
  }
  let secret_hmac : Bytes? = match login_secret {
    Some(sec) => Some(crypto.compute_key_secret_hmac(sec))
    None => None
  }
  let norm_share_reg : String? = match share_registry {
    Some(r) if !r.is_empty() => Some(@core.canonicalize_registry(r))
    _ => None
  }
  self.with_immediate_tx(() => {
    // For share keys, verify bound_upstream_cred_id belongs to user_id and is active.
    if kind is Share {
      let cid = match bound_upstream_cred_id {
        Some(id) => id
        None =>
          return Err({
            code: 19,
            message: "share key requires bound_upstream_cred_id",
          })
      }
      match self.get_upstream_cred_by_id(cid) {
        Ok(Some(c)) =>
          if (c.user_id != issued_by_user_id && c.user_id != user_id) ||
            !c.enabled ||
            c.revoked_at is Some(_) {
            return Err({
              code: 19,
              message: "bound upstream cred must belong to issuer/owner and be active",
            })
          }
        Ok(None) =>
          return Err({ code: 19, message: "bound upstream cred does not exist" })
        Err(e) => return Err(e)
      }
    }
    match
      self.run_stmt(
        "INSERT INTO access_keys (user_id, issued_by_user_id, name, kind, login_username, login_secret_hmac, subdomain_slug, bound_upstream_cred_id, share_registry, share_repository, admin_quota_bytes, user_quota_bytes, used_bytes, reserved_bytes, version, expires_at, enabled, revoked_at, last_used_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, ?, 1, NULL, NULL, ?, ?);",
        [
          Int64(user_id),
          Int64(issued_by_user_id),
          sql_text(name),
          sql_text(key_kind_to_str(kind)),
          sql_opt_text(login_username),
          sql_opt_blob(secret_hmac),
          sql_opt_text(subdomain_slug),
          sql_opt_int64(bound_upstream_cred_id),
          sql_opt_text(norm_share_reg),
          sql_opt_text(share_repository),
          sql_opt_int64(admin_quota_bytes),
          sql_opt_int64(user_quota_bytes),
          sql_opt_int64(expires_at),
          Int64(now),
          Int64(now),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    let id = self.raw.last_insert_rowid()
    match self.get_access_key_by_id(id) {
      Ok(Some(row)) => Ok(row)
      Ok(None) => Err({ code: 1, message: "created access key disappeared" })
      Err(e) => Err(e)
    }
  })
}

///|
pub fn Db::get_access_key_by_id(
  self : Db,
  id : Int64,
) -> Result[AccessKeyRow?, DbError] {
  self.query_one(
    select_key_cols + " WHERE id = ?;",
    [Int64(id)],
    map_access_key_row,
  )
}

///|
pub fn Db::get_access_key_by_login_username(
  self : Db,
  login_username : String,
) -> Result[AccessKeyRow?, DbError] {
  self.query_one(
    select_key_cols + " WHERE login_username = ?;",
    [sql_text(login_username)],
    map_access_key_row,
  )
}

///|
pub fn Db::get_access_key_by_slug(
  self : Db,
  slug : String,
) -> Result[AccessKeyRow?, DbError] {
  self.query_one(
    select_key_cols + " WHERE subdomain_slug = ?;",
    [sql_text(slug)],
    map_access_key_row,
  )
}

///|
pub fn Db::list_access_keys(
  self : Db,
  user_id~ : Int64? = None,
) -> Result[Array[AccessKeyRow], DbError] {
  match user_id {
    Some(uid) =>
      self.query_all(
        select_key_cols + " WHERE user_id = ? ORDER BY id ASC;",
        [Int64(uid)],
        map_access_key_row,
      )
    None =>
      self.query_all(
        select_key_cols + " ORDER BY id ASC;",
        [],
        map_access_key_row,
      )
  }
}

///|
/// Updates an access key's enabled flag, quotas, or expiration, incrementing
/// `version` on every change so active tokens re-check or invalidate cleanly.
pub fn Db::update_access_key(
  self : Db,
  id : Int64,
  enabled~ : Bool? = None,
  admin_quota_bytes~ : Int64?? = None,
  user_quota_bytes~ : Int64?? = None,
  expires_at~ : Int64?? = None,
  now~ : Int64 = now_sec(),
) -> Result[AccessKeyRow?, DbError] {
  self.with_immediate_tx(() => {
    let existing = match self.get_access_key_by_id(id) {
      Ok(Some(k)) => k
      Ok(None) => return Ok(None)
      Err(e) => return Err(e)
    }
    let new_enabled = enabled.unwrap_or(existing.enabled)
    let new_admin_q = match admin_quota_bytes {
      Some(v) => v
      None => existing.admin_quota_bytes
    }
    let new_user_q = match user_quota_bytes {
      Some(v) => v
      None => existing.user_quota_bytes
    }
    let new_expires = match expires_at {
      Some(v) => v
      None => existing.expires_at
    }
    match
      self.run_stmt(
        "UPDATE access_keys SET enabled = ?, admin_quota_bytes = ?, user_quota_bytes = ?, expires_at = ?, version = version + 1, updated_at = ? WHERE id = ?;",
        [
          Int64(if new_enabled { 1L } else { 0L }),
          sql_opt_int64(new_admin_q),
          sql_opt_int64(new_user_q),
          sql_opt_int64(new_expires),
          Int64(now),
          Int64(id),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    self.get_access_key_by_id(id)
  })
}

///|
/// Disables and permanently revokes an access key, incrementing `version`.
pub fn Db::revoke_access_key(
  self : Db,
  id : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Bool, DbError] {
  self.with_immediate_tx(() => {
    match
      self.run_stmt(
        "UPDATE access_keys SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), version = version + 1, updated_at = ? WHERE id = ?;",
        [Int64(now), Int64(now), Int64(id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    Ok(self.raw.changes() > 0)
  })
}

// ============================================================================
// Transactional Quota Reservation & Settlement Engine
// ============================================================================

///|
pub fn effective_key_quota(
  admin_quota_bytes : Int64?,
  user_quota_bytes : Int64?,
) -> Int64? {
  match (admin_quota_bytes, user_quota_bytes) {
    (None, None) => None
    (Some(a), None) => Some(a)
    (None, Some(u)) => Some(u)
    (Some(a), Some(u)) => Some(if a < u { a } else { u })
  }
}

///|
/// Overflow-safe remaining quota calculation: `max(0, limit - used - reserved)`.
fn remaining_under_limit(
  limit : Int64?,
  used : Int64,
  reserved : Int64,
) -> Int64? {
  match limit {
    None => None
    Some(lim) =>
      if used >= lim {
        Some(0L)
      } else {
        let after_used = lim - used
        if reserved >= after_used {
          Some(0L)
        } else {
          Some(after_used - reserved)
        }
      }
  }
}

///|
fn Db::ensure_usage_counter_row(
  self : Db,
  user_id : Int64,
  period : String,
  now : Int64,
) -> Result[Unit, DbError] {
  self.run_stmt(
    "INSERT OR IGNORE INTO usage_counters (user_id, period, used_bytes, reserved_bytes, updated_at) VALUES (?, ?, 0, 0, ?);",
    [Int64(user_id), sql_text(period), Int64(now)],
  )
}

///|
fn Db::get_usage_counter_pair(
  self : Db,
  user_id : Int64,
  period : String,
) -> Result[(Int64, Int64), DbError] {
  match
    self.query_one(
      "SELECT used_bytes, reserved_bytes FROM usage_counters WHERE user_id = ? AND period = ?;",
      [Int64(user_id), sql_text(period)],
      stmt => (col_int64(stmt, 0), col_int64(stmt, 1)),
    ) {
    Ok(Some(pair)) => Ok(pair)
    Ok(None) => Ok((0L, 0L))
    Err(e) => Err(e)
  }
}

///|
/// Releases `reserved_bytes` of any leftover `'active'` transfers after a crash
/// and marks them `'aborted'`. Must run once on server startup.
pub fn Db::recover_stale_transfers(
  self : Db,
  now~ : Int64 = now_sec(),
) -> Result[Int32, DbError] {
  self.with_immediate_tx(() => {
    let stale = match
      self.query_all(
        "SELECT transfer_id, user_id, access_key_id, period, reserved_bytes FROM transfers WHERE state = 'active';",
        [],
        stmt => (
          col_string(stmt, 0),
          col_int64(stmt, 1),
          col_int64(stmt, 2),
          col_string(stmt, 3),
          col_int64(stmt, 4),
        ),
      ) {
      Ok(rows) => rows
      Err(e) => return Err(e)
    }
    let mut recovered : Int32 = 0
    for row in stale {
      let (tid, uid, kid, period, rbytes) = row
      if rbytes > 0L {
        match
          self.run_stmt(
            "UPDATE access_keys SET reserved_bytes = MAX(0, reserved_bytes - ?), updated_at = ? WHERE id = ?;",
            [Int64(rbytes), Int64(now), Int64(kid)],
          ) {
          Err(e) => return Err(e)
          Ok(_) => ()
        }
        match
          self.run_stmt(
            "UPDATE usage_counters SET reserved_bytes = MAX(0, reserved_bytes - ?), updated_at = ? WHERE user_id = ? AND period = 'all';",
            [Int64(rbytes), Int64(now), Int64(uid)],
          ) {
          Err(e) => return Err(e)
          Ok(_) => ()
        }
        match
          self.run_stmt(
            "UPDATE usage_counters SET reserved_bytes = MAX(0, reserved_bytes - ?), updated_at = ? WHERE user_id = ? AND period = ?;",
            [Int64(rbytes), Int64(now), Int64(uid), sql_text(period)],
          ) {
          Err(e) => return Err(e)
          Ok(_) => ()
        }
      }
      match
        self.run_stmt(
          "UPDATE transfers SET state = 'aborted', reserved_bytes = 0, updated_at = ? WHERE transfer_id = ? AND state = 'active';",
          [Int64(now), sql_text(tid)],
        ) {
        Err(e) => return Err(e)
        Ok(_) => ()
      }
      recovered += 1
    }
    Ok(recovered)
  })
}

///|
/// Core transactional quota reservation inside `BEGIN IMMEDIATE`.
/// When `clamp_to_remaining` is false, requires exact `reserve_bytes` capacity.
/// When `clamp_to_remaining` is true (unknown-length chunked stream), reserves
/// `min(reserve_bytes, min_remaining_quota)` as long as remaining > 0.
fn Db::reserve_quota_impl(
  self : Db,
  transfer_id : String,
  user_id : Int64,
  key_id : Int64,
  period : String,
  reserve_bytes : Int64,
  clamp_to_remaining : Bool,
  now : Int64,
) -> ReserveResult {
  if reserve_bytes < 0L {
    return Denied("negative reservation bytes")
  }
  if !self.raw.begin_immediate() {
    return DbFailure(self.last_error().to_string())
  }
  let mut committed = false
  defer {
    if !committed {
      ignore(self.raw.rollback())
    }
  }
  // 1. Check user status & quotas
  let user = match self.get_user_by_id(user_id) {
    Err(e) => return DbFailure(e.to_string())
    Ok(None) => return Denied("user not found")
    Ok(Some(u)) => u
  }
  if !user.enabled || user.revoked_at is Some(_) {
    return Denied("user account disabled or revoked")
  }
  // 2. Check access key status & quotas
  let key = match self.get_access_key_by_id(key_id) {
    Err(e) => return DbFailure(e.to_string())
    Ok(None) => return Denied("access key not found")
    Ok(Some(k)) => k
  }
  if key.user_id != user_id || !key.enabled || key.revoked_at is Some(_) {
    return Denied("access key disabled or revoked")
  }
  match key.expires_at {
    Some(exp) if exp <= now => return Denied("access key expired")
    _ => ()
  }
  // 3. Ensure usage_counters exist for ('all') and (period)
  match self.ensure_usage_counter_row(user_id, "all", now) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match self.ensure_usage_counter_row(user_id, period, now) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  let (all_used, all_reserved) = match
    self.get_usage_counter_pair(user_id, "all") {
    Err(e) => return DbFailure(e.to_string())
    Ok(p) => p
  }
  let (month_used, month_reserved) = match
    self.get_usage_counter_pair(user_id, period) {
    Err(e) => return DbFailure(e.to_string())
    Ok(p) => p
  }
  // 4. Compute remaining under all 3 limits
  let rem_total = remaining_under_limit(
    user.total_quota_bytes,
    all_used,
    all_reserved,
  )
  let rem_month = remaining_under_limit(
    user.monthly_quota_bytes,
    month_used,
    month_reserved,
  )
  let key_limit = effective_key_quota(
    key.admin_quota_bytes,
    key.user_quota_bytes,
  )
  let rem_key = remaining_under_limit(
    key_limit,
    key.used_bytes,
    key.reserved_bytes,
  )
  let actual_reserve = if clamp_to_remaining {
    let mut cap = reserve_bytes
    match rem_total {
      Some(r) =>
        if r <= 0L {
          return QuotaExceeded("user total quota exceeded")
        } else if r < cap {
          cap = r
        }
      None => ()
    }
    match rem_month {
      Some(r) =>
        if r <= 0L {
          return QuotaExceeded("user monthly quota exceeded")
        } else if r < cap {
          cap = r
        }
      None => ()
    }
    match rem_key {
      Some(r) =>
        if r <= 0L {
          return QuotaExceeded("access key quota exceeded")
        } else if r < cap {
          cap = r
        }
      None => ()
    }
    cap
  } else {
    match rem_total {
      Some(r) if reserve_bytes > r =>
        return QuotaExceeded("user total quota exceeded")
      _ => ()
    }
    match rem_month {
      Some(r) if reserve_bytes > r =>
        return QuotaExceeded("user monthly quota exceeded")
      _ => ()
    }
    match rem_key {
      Some(r) if reserve_bytes > r =>
        return QuotaExceeded("access key quota exceeded")
      _ => ()
    }
    reserve_bytes
  }
  // 5. Increment all 3 reserved_bytes + insert active transfer
  match
    self.run_stmt(
      "UPDATE access_keys SET reserved_bytes = reserved_bytes + ?, last_used_at = ?, updated_at = ? WHERE id = ?;",
      [Int64(actual_reserve), Int64(now), Int64(now), Int64(key_id)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "UPDATE usage_counters SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE user_id = ? AND period = 'all';",
      [Int64(actual_reserve), Int64(now), Int64(user_id)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "UPDATE usage_counters SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE user_id = ? AND period = ?;",
      [Int64(actual_reserve), Int64(now), Int64(user_id), sql_text(period)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "INSERT INTO transfers (transfer_id, user_id, access_key_id, period, reserved_bytes, transferred_bytes, state, started_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?);",
      [
        sql_text(transfer_id),
        Int64(user_id),
        Int64(key_id),
        sql_text(period),
        Int64(actual_reserve),
        Int64(now),
        Int64(now),
      ],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  if !self.raw.commit() {
    return DbFailure(self.last_error().to_string())
  }
  committed = true
  Reserved(actual_reserve)
}

///|
/// Atomically reserves exact `reserve_bytes` across user total, user monthly,
/// and access-key quotas inside `BEGIN IMMEDIATE`.
pub fn Db::reserve_quota(
  self : Db,
  transfer_id : String,
  user_id : Int64,
  key_id : Int64,
  period : String,
  reserve_bytes : Int64,
  now~ : Int64 = now_sec(),
) -> ReserveResult {
  self.reserve_quota_impl(
    transfer_id, user_id, key_id, period, reserve_bytes, false, now,
  )
}

///|
/// Atomically reserves up to `max_chunk_bytes` for an unknown-length chunked
/// stream, clamping to the remaining quota when remaining > 0.
pub fn Db::reserve_quota_chunked(
  self : Db,
  transfer_id : String,
  user_id : Int64,
  key_id : Int64,
  period : String,
  max_chunk_bytes : Int64,
  now~ : Int64 = now_sec(),
) -> ReserveResult {
  self.reserve_quota_impl(
    transfer_id, user_id, key_id, period, max_chunk_bytes, true, now,
  )
}

///|
/// Extends an active transfer's reservation by `extra_bytes` inside `BEGIN IMMEDIATE`.
pub fn Db::extend_reservation(
  self : Db,
  transfer_id : String,
  extra_bytes : Int64,
  now~ : Int64 = now_sec(),
) -> ReserveResult {
  self.extend_reservation_range(transfer_id, extra_bytes, extra_bytes, now~)
}

///|
/// Extends an active transfer's reservation by at least `min_bytes` and up to
/// `preferred_bytes` (clamped to remaining quota) inside `BEGIN IMMEDIATE`.
pub fn Db::extend_reservation_range(
  self : Db,
  transfer_id : String,
  min_bytes : Int64,
  preferred_bytes : Int64,
  now~ : Int64 = now_sec(),
) -> ReserveResult {
  let req_min = if min_bytes < 0L { 0L } else { min_bytes }
  let req_pref = if preferred_bytes < req_min { req_min } else { preferred_bytes }
  if req_pref <= 0L {
    return Reserved(0L)
  }
  if !self.raw.begin_immediate() {
    return DbFailure(self.last_error().to_string())
  }
  let mut committed = false
  defer {
    if !committed {
      ignore(self.raw.rollback())
    }
  }
  let transfer = match
    self.query_one(
      "SELECT user_id, access_key_id, period, reserved_bytes, state FROM transfers WHERE transfer_id = ?;",
      [sql_text(transfer_id)],
      stmt => (
        col_int64(stmt, 0),
        col_int64(stmt, 1),
        col_string(stmt, 2),
        col_int64(stmt, 3),
        col_string(stmt, 4),
      ),
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(None) => return Denied("transfer not found")
    Ok(Some(t)) => t
  }
  let (user_id, key_id, period, _cur_res, state) = transfer
  if state != "active" {
    return Denied("transfer is no longer active")
  }
  let user = match self.get_user_by_id(user_id) {
    Err(e) => return DbFailure(e.to_string())
    Ok(None) => return Denied("user not found")
    Ok(Some(u)) => u
  }
  if !user.enabled || user.revoked_at is Some(_) {
    return Denied("user disabled or revoked")
  }
  let key = match self.get_access_key_by_id(key_id) {
    Err(e) => return DbFailure(e.to_string())
    Ok(None) => return Denied("access key not found")
    Ok(Some(k)) => k
  }
  if !key.enabled || key.revoked_at is Some(_) {
    return Denied("access key disabled or revoked")
  }
  match key.expires_at {
    Some(exp) if exp <= now => return Denied("access key expired")
    _ => ()
  }
  let (all_used, all_reserved) = match
    self.get_usage_counter_pair(user_id, "all") {
    Err(e) => return DbFailure(e.to_string())
    Ok(p) => p
  }
  let (month_used, month_reserved) = match
    self.get_usage_counter_pair(user_id, period) {
    Err(e) => return DbFailure(e.to_string())
    Ok(p) => p
  }
  let mut grant = req_pref
  match remaining_under_limit(user.total_quota_bytes, all_used, all_reserved) {
    Some(r) =>
      if r < req_min {
        return QuotaExceeded("user total quota exceeded")
      } else if r < grant {
        grant = r
      }
    None => ()
  }
  match
    remaining_under_limit(user.monthly_quota_bytes, month_used, month_reserved) {
    Some(r) =>
      if r < req_min {
        return QuotaExceeded("user monthly quota exceeded")
      } else if r < grant {
        grant = r
      }
    None => ()
  }
  let key_limit = effective_key_quota(
    key.admin_quota_bytes,
    key.user_quota_bytes,
  )
  match remaining_under_limit(key_limit, key.used_bytes, key.reserved_bytes) {
    Some(r) =>
      if r < req_min {
        return QuotaExceeded("access key quota exceeded")
      } else if r < grant {
        grant = r
      }
    None => ()
  }
  match
    self.run_stmt(
      "UPDATE access_keys SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE id = ?;",
      [Int64(grant), Int64(now), Int64(key_id)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "UPDATE usage_counters SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE user_id = ? AND period = 'all';",
      [Int64(grant), Int64(now), Int64(user_id)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "UPDATE usage_counters SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE user_id = ? AND period = ?;",
      [Int64(grant), Int64(now), Int64(user_id), sql_text(period)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  match
    self.run_stmt(
      "UPDATE transfers SET reserved_bytes = reserved_bytes + ?, updated_at = ? WHERE transfer_id = ? AND state = 'active';",
      [Int64(grant), Int64(now), sql_text(transfer_id)],
    ) {
    Err(e) => return DbFailure(e.to_string())
    Ok(_) => ()
  }
  if !self.raw.commit() {
    return DbFailure(self.last_error().to_string())
  }
  committed = true
  Reserved(grant)
}

///|
/// Idempotently settles an active transfer inside `BEGIN IMMEDIATE`:
/// releases the full `reserved_bytes`, adds `actual_bytes` to all 3 `used_bytes`,
/// transitions state to `'settled'` (or `'aborted'`), and optionally inserts a `pull_events` row.
/// Returns `Ok(true)` if settled now, `Ok(false)` if already settled/aborted.
pub fn Db::settle_transfer(
  self : Db,
  transfer_id : String,
  actual_bytes : Int64,
  outcome : String,
  event_meta : PullEventMeta?,
  now~ : Int64 = now_sec(),
) -> Result[Bool, DbError] {
  let clean_actual = if actual_bytes < 0L { 0L } else { actual_bytes }
  self.with_immediate_tx(() => {
    let transfer = match
      self.query_one(
        "SELECT user_id, access_key_id, period, reserved_bytes, state FROM transfers WHERE transfer_id = ?;",
        [sql_text(transfer_id)],
        stmt => (
          col_int64(stmt, 0),
          col_int64(stmt, 1),
          col_string(stmt, 2),
          col_int64(stmt, 3),
          col_string(stmt, 4),
        ),
      ) {
      Err(e) => return Err(e)
      Ok(None) => return Ok(false)
      Ok(Some(t)) => t
    }
    let (user_id, key_id, period, reserved_bytes, state) = transfer
    if state != "active" {
      return Ok(false)
    }
    let final_state = if outcome == "completed" || outcome == "ok" {
      "settled"
    } else {
      "aborted"
    }
    match
      self.run_stmt(
        "UPDATE access_keys SET reserved_bytes = MAX(0, reserved_bytes - ?), used_bytes = used_bytes + ?, updated_at = ? WHERE id = ?;",
        [Int64(reserved_bytes), Int64(clean_actual), Int64(now), Int64(key_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt(
        "UPDATE usage_counters SET reserved_bytes = MAX(0, reserved_bytes - ?), used_bytes = used_bytes + ?, updated_at = ? WHERE user_id = ? AND period = 'all';",
        [Int64(reserved_bytes), Int64(clean_actual), Int64(now), Int64(user_id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt(
        "UPDATE usage_counters SET reserved_bytes = MAX(0, reserved_bytes - ?), used_bytes = used_bytes + ?, updated_at = ? WHERE user_id = ? AND period = ?;",
        [
          Int64(reserved_bytes),
          Int64(clean_actual),
          Int64(now),
          Int64(user_id),
          sql_text(period),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match
      self.run_stmt(
        "UPDATE transfers SET state = ?, reserved_bytes = 0, transferred_bytes = ?, updated_at = ? WHERE transfer_id = ? AND state = 'active';",
        [
          sql_text(final_state),
          Int64(clean_actual),
          Int64(now),
          sql_text(transfer_id),
        ],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    match event_meta {
      Some(meta) =>
        match
          self.run_stmt(
            "INSERT INTO pull_events (request_id, user_id, access_key_id, registry, repo, kind, bytes, status_code, upstream_status, outcome, duration_ms, client_ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
            [
              sql_text(meta.request_id),
              sql_opt_int64(meta.user_id),
              sql_opt_int64(meta.access_key_id),
              sql_text(meta.registry),
              sql_text(meta.repo),
              sql_text(meta.kind),
              Int64(clean_actual),
              Int64(meta.status_code.to_int64()),
              Int64(meta.upstream_status.to_int64()),
              sql_text(outcome),
              Int64(if meta.duration_ms < 0L { 0L } else { meta.duration_ms }),
              sql_text(meta.client_ip),
              Int64(now),
            ],
          ) {
          Err(e) => return Err(e)
          Ok(_) => ()
        }
      None => ()
    }
    Ok(true)
  })
}

///|
pub fn Db::get_transfer(
  self : Db,
  transfer_id : String,
) -> Result[TransferRow?, DbError] {
  self.query_one(
    "SELECT transfer_id, user_id, access_key_id, period, reserved_bytes, transferred_bytes, state, started_at, updated_at FROM transfers WHERE transfer_id = ?;",
    [sql_text(transfer_id)],
    stmt => {
      transfer_id: col_string(stmt, 0),
      user_id: col_int64(stmt, 1),
      access_key_id: col_int64(stmt, 2),
      period: col_string(stmt, 3),
      reserved_bytes: col_int64(stmt, 4),
      transferred_bytes: col_int64(stmt, 5),
      state: col_string(stmt, 6),
      started_at: col_int64(stmt, 7),
      updated_at: col_int64(stmt, 8),
    },
  )
}

///|
pub fn Db::get_user_usage(
  self : Db,
  user_id : Int64,
  period : String,
) -> Result[UsageCounterRow?, DbError] {
  self.query_one(
    "SELECT user_id, period, used_bytes, reserved_bytes, updated_at FROM usage_counters WHERE user_id = ? AND period = ?;",
    [Int64(user_id), sql_text(period)],
    stmt => {
      user_id: col_int64(stmt, 0),
      period: col_string(stmt, 1),
      used_bytes: col_int64(stmt, 2),
      reserved_bytes: col_int64(stmt, 3),
      updated_at: col_int64(stmt, 4),
    },
  )
}

// ============================================================================
// Admin Sessions, Pull Events, Stats & Settings
// ============================================================================

///|
pub fn Db::create_admin_session(
  self : Db,
  token_hash : String,
  user_id : Int64,
  csrf_token : String,
  expires_at : Int64,
  now~ : Int64 = now_sec(),
) -> Result[Unit, DbError] {
  self.run_stmt(
    "INSERT INTO admin_sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?);",
    [
      sql_text(token_hash),
      Int64(user_id),
      sql_text(csrf_token),
      Int64(expires_at),
      Int64(now),
    ],
  )
}

///|
pub fn Db::get_admin_session(
  self : Db,
  token_hash : String,
  now~ : Int64 = now_sec(),
) -> Result[AdminSessionRow?, DbError] {
  self.query_one(
    "SELECT token_hash, user_id, csrf_token, expires_at, created_at FROM admin_sessions WHERE token_hash = ? AND expires_at > ?;",
    [sql_text(token_hash), Int64(now)],
    stmt => {
      token_hash: col_string(stmt, 0),
      user_id: col_int64(stmt, 1),
      csrf_token: col_string(stmt, 2),
      expires_at: col_int64(stmt, 3),
      created_at: col_int64(stmt, 4),
    },
  )
}

///|
pub fn Db::delete_admin_session(
  self : Db,
  token_hash : String,
) -> Result[Unit, DbError] {
  self.run_stmt(
    "DELETE FROM admin_sessions WHERE token_hash = ?;",
    [sql_text(token_hash)],
  )
}

///|
pub fn Db::delete_other_admin_sessions(
  self : Db,
  user_id : Int64,
  keep_token_hash : String,
) -> Result[Unit, DbError] {
  self.run_stmt(
    "DELETE FROM admin_sessions WHERE user_id = ? AND token_hash != ?;",
    [Int64(user_id), sql_text(keep_token_hash)],
  )
}

///|
pub fn Db::delete_user_admin_sessions(
  self : Db,
  user_id : Int64,
) -> Result[Unit, DbError] {
  self.run_stmt(
    "DELETE FROM admin_sessions WHERE user_id = ?;",
    [Int64(user_id)],
  )
}

///|
/// Updates the HMAC secret on a user's default personal key (if one matches
/// `login_username == user.username`) and increments its version.
pub fn Db::update_default_personal_key_secret(
  self : Db,
  crypto : CryptoKeys,
  user_id : Int64,
  login_username : String,
  new_secret : String,
  now~ : Int64 = now_sec(),
) -> Result[Int64?, DbError] {
  self.with_immediate_tx(() => {
    let existing = match self.get_access_key_by_login_username(login_username) {
      Ok(Some(k)) if k.user_id == user_id &&
        k.kind is Personal &&
        k.revoked_at is None => k
      Ok(_) => return Ok(None)
      Err(e) => return Err(e)
    }
    let hmac = crypto.compute_key_secret_hmac(new_secret)
    match
      self.run_stmt(
        "UPDATE access_keys SET login_secret_hmac = ?, version = version + 1, updated_at = ? WHERE id = ?;",
        [Blob(hmac), Int64(now), Int64(existing.id)],
      ) {
      Err(e) => return Err(e)
      Ok(_) => ()
    }
    Ok(Some(existing.id))
  })
}

///|
pub fn Db::get_today_bytes(
  self : Db,
  utc_day_start : Int64,
  user_id~ : Int64? = None,
) -> Result[Int64, DbError] {
  match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(bytes), 0) FROM pull_events WHERE created_at >= ? AND user_id = ?;",
          [Int64(utc_day_start), Int64(uid)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => Ok(n)
        Ok(None) => Ok(0L)
        Err(e) => Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(bytes), 0) FROM pull_events WHERE created_at >= ?;",
          [Int64(utc_day_start)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => Ok(n)
        Ok(None) => Ok(0L)
        Err(e) => Err(e)
      }
  }
}

///|
pub fn Db::list_user_usage_summaries(
  self : Db,
  period : String,
  user_id~ : Int64? = None,
) -> Result[Array[UserUsageSummary], DbError] {
  let mapper = (stmt : @sqlite.Statement) => {
    user_id: col_int64(stmt, 0),
    username: col_string(stmt, 1),
    role: col_string(stmt, 2),
    enabled: col_bool(stmt, 3) && col_opt_int64(stmt, 4) is None,
    month_used_bytes: col_int64(stmt, 5),
    total_used_bytes: col_int64(stmt, 6),
    monthly_quota_bytes: col_opt_int64(stmt, 7),
    total_quota_bytes: col_opt_int64(stmt, 8),
  }
  match user_id {
    Some(uid) =>
      self.query_all(
        "SELECT u.id, u.username, u.role, u.enabled, u.revoked_at, COALESCE(um.used_bytes, 0), COALESCE(ua.used_bytes, 0), u.monthly_quota_bytes, u.total_quota_bytes FROM users u LEFT JOIN usage_counters um ON um.user_id = u.id AND um.period = ? LEFT JOIN usage_counters ua ON ua.user_id = u.id AND ua.period = 'all' WHERE u.id = ? ORDER BY u.id ASC;",
        [sql_text(period), Int64(uid)],
        mapper,
      )
    None =>
      self.query_all(
        "SELECT u.id, u.username, u.role, u.enabled, u.revoked_at, COALESCE(um.used_bytes, 0), COALESCE(ua.used_bytes, 0), u.monthly_quota_bytes, u.total_quota_bytes FROM users u LEFT JOIN usage_counters um ON um.user_id = u.id AND um.period = ? LEFT JOIN usage_counters ua ON ua.user_id = u.id AND ua.period = 'all' ORDER BY u.id ASC;",
        [sql_text(period)],
        mapper,
      )
  }
}

///|
pub fn Db::prune_expired_sessions(
  self : Db,
  now~ : Int64 = now_sec(),
) -> Result[Int32, DbError] {
  match
    self.run_stmt(
      "DELETE FROM admin_sessions WHERE expires_at <= ?;",
      [Int64(now)],
    ) {
    Ok(_) => Ok(self.raw.changes())
    Err(e) => Err(e)
  }
}

///|
pub fn Db::insert_pull_event(
  self : Db,
  meta : PullEventMeta,
  now~ : Int64 = now_sec(),
) -> Result[Unit, DbError] {
  self.run_stmt(
    "INSERT INTO pull_events (request_id, user_id, access_key_id, registry, repo, kind, bytes, status_code, upstream_status, outcome, duration_ms, client_ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
    [
      sql_text(meta.request_id),
      sql_opt_int64(meta.user_id),
      sql_opt_int64(meta.access_key_id),
      sql_text(meta.registry),
      sql_text(meta.repo),
      sql_text(meta.kind),
      Int64(if meta.bytes < 0L { 0L } else { meta.bytes }),
      Int64(meta.status_code.to_int64()),
      Int64(meta.upstream_status.to_int64()),
      sql_text(meta.outcome),
      Int64(if meta.duration_ms < 0L { 0L } else { meta.duration_ms }),
      sql_text(meta.client_ip),
      Int64(now),
    ],
  )
}

///|
pub fn Db::list_pull_events(
  self : Db,
  limit~ : Int32 = 100,
  user_id~ : Int64? = None,
) -> Result[Array[PullEventRow], DbError] {
  let clamped = if limit < 1 {
    1
  } else if limit > 1000 {
    1000
  } else {
    limit
  }
  let mapper = (stmt : @sqlite.Statement) => {
    id: col_int64(stmt, 0),
    request_id: col_string(stmt, 1),
    user_id: col_opt_int64(stmt, 2),
    access_key_id: col_opt_int64(stmt, 3),
    registry: col_string(stmt, 4),
    repo: col_string(stmt, 5),
    kind: col_string(stmt, 6),
    bytes: col_int64(stmt, 7),
    status_code: col_int32(stmt, 8),
    upstream_status: col_int32(stmt, 9),
    outcome: col_string(stmt, 10),
    duration_ms: col_int64(stmt, 11),
    client_ip: col_string(stmt, 12),
    created_at: col_int64(stmt, 13),
  }
  match user_id {
    Some(uid) =>
      self.query_all(
        "SELECT id, request_id, user_id, access_key_id, registry, repo, kind, bytes, status_code, upstream_status, outcome, duration_ms, client_ip, created_at FROM pull_events WHERE user_id = ? ORDER BY id DESC LIMIT ?;",
        [Int64(uid), Int64(clamped.to_int64())],
        mapper,
      )
    None =>
      self.query_all(
        "SELECT id, request_id, user_id, access_key_id, registry, repo, kind, bytes, status_code, upstream_status, outcome, duration_ms, client_ip, created_at FROM pull_events ORDER BY id DESC LIMIT ?;",
        [Int64(clamped.to_int64())],
        mapper,
      )
  }
}

///|
pub fn Db::get_overview_stats(
  self : Db,
  period~ : String = unix_sec_to_utc_ym(now_sec()),
  user_id~ : Int64? = None,
) -> Result[OverviewStats, DbError] {
  let total_users = match user_id {
    Some(_) => 1L
    None =>
      match self.count_users() {
        Ok(n) => n
        Err(e) => return Err(e)
      }
  }
  let active_keys = match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM access_keys WHERE user_id = ? AND enabled = 1 AND revoked_at IS NULL;",
          [Int64(uid)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM access_keys WHERE enabled = 1 AND revoked_at IS NULL;",
          [],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
  }
  let active_transfers = match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM transfers WHERE user_id = ? AND state = 'active';",
          [Int64(uid)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM transfers WHERE state = 'active';",
          [],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
  }
  let (total_used_bytes, total_reserved_bytes) = match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(used_bytes), 0), COALESCE(SUM(reserved_bytes), 0) FROM usage_counters WHERE user_id = ? AND period = 'all';",
          [Int64(uid)],
          stmt => (col_int64(stmt, 0), col_int64(stmt, 1)),
        ) {
        Ok(Some(p)) => p
        Ok(None) => (0L, 0L)
        Err(e) => return Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(used_bytes), 0), COALESCE(SUM(reserved_bytes), 0) FROM usage_counters WHERE period = 'all';",
          [],
          stmt => (col_int64(stmt, 0), col_int64(stmt, 1)),
        ) {
        Ok(Some(p)) => p
        Ok(None) => (0L, 0L)
        Err(e) => return Err(e)
      }
  }
  let month_used_bytes = match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(used_bytes), 0) FROM usage_counters WHERE user_id = ? AND period = ?;",
          [Int64(uid), sql_text(period)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COALESCE(SUM(used_bytes), 0) FROM usage_counters WHERE period = ?;",
          [sql_text(period)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
  }
  let total_events = match user_id {
    Some(uid) =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM pull_events WHERE user_id = ?;",
          [Int64(uid)],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
    None =>
      match
        self.query_one(
          "SELECT COUNT(*) FROM pull_events;",
          [],
          stmt => col_int64(stmt, 0),
        ) {
        Ok(Some(n)) => n
        Ok(None) => 0L
        Err(e) => return Err(e)
      }
  }
  Ok({
    total_users,
    active_keys,
    active_transfers,
    total_used_bytes,
    month_used_bytes,
    total_reserved_bytes,
    total_events,
  })
}

///|
pub fn Db::get_setting(self : Db, key : String) -> Result[String?, DbError] {
  self.query_one(
    "SELECT value FROM settings WHERE key = ?;",
    [sql_text(key)],
    stmt => col_string(stmt, 0),
  )
}

///|
pub fn Db::set_setting(
  self : Db,
  key : String,
  value : String,
  now~ : Int64 = now_sec(),
) -> Result[Unit, DbError] {
  self.run_stmt(
    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
    [sql_text(key), sql_text(value), Int64(now)],
  )
}
