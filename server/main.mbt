///|
let global_concurrency_limit : Int32 = 32

///|
let per_user_concurrency_limit : Int32 = 6

///|
let auth_ip_rate_limit : Int32 = 200

///|
let auth_user_rate_limit : Int32 = 120

///|
let auth_rate_window_sec : Int64 = 60L

///|
let admin_login_ip_rate_limit : Int32 = 30

///|
/// Shared runtime state for the redocker v2 native server.
pub struct AppState {
  config : Config
  crypto : CryptoKeys
  db : Db
  token_store : TokenStore
  ip_limiter : RateLimiter
  user_limiter : RateLimiter
  admin_login_limiter : RateLimiter
  global_sem : @semaphore.Semaphore
  user_sems : Map[Int64, @semaphore.Semaphore]
  mut extra_registries : Array[String]
}

///|
pub fn AppState::new(
  config : Config,
  crypto : CryptoKeys,
  db : Db,
) -> AppState {
  let effective_extra = match db.get_setting("extra_registries") {
    Ok(Some(csv)) => @core.parse_extra_registries(csv)
    _ => config.extra_registries
  }
  {
    config,
    crypto,
    db,
    token_store: TokenStore::new(max_entries=10000),
    ip_limiter: RateLimiter::new(auth_ip_rate_limit, auth_rate_window_sec),
    user_limiter: RateLimiter::new(auth_user_rate_limit, auth_rate_window_sec),
    admin_login_limiter: RateLimiter::new(
      admin_login_ip_rate_limit, auth_rate_window_sec,
    ),
    global_sem: @semaphore.Semaphore(global_concurrency_limit),
    user_sems: Map([]),
    extra_registries: effective_extra,
  }
}

///|
pub fn AppState::resolve_registry_spec(
  self : AppState,
  registry : String,
) -> @core.RegistrySpec? {
  let base = match
    @core.lookup_registry(registry, extra_registries=self.extra_registries) {
    Some(s) => s
    None => return None
  }
  match self.config.upstream_overrides.get(base.canonical_host) {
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

///|
pub fn AppState::get_user_semaphore(
  self : AppState,
  user_id : Int64,
) -> @semaphore.Semaphore {
  match self.user_sems.get(user_id) {
    Some(sem) => sem
    None => {
      let sem = @semaphore.Semaphore(per_user_concurrency_limit)
      self.user_sems[user_id] = sem
      sem
    }
  }
}

///|
async fn main {
  @signal.set_global_cancellation_signals([SIGINT, SIGTERM])
  let config = match Config::from_env() {
    Ok(c) => c
    Err(msg) => {
      println("redocker-server config error: " + msg)
      @env.exit(1)
    }
  }
  let crypto = CryptoKeys::from_master_key(config.master_key[:]) catch {
    _ => {
      println("redocker-server crypto initialization failed")
      @env.exit(1)
    }
  }
  let db = match Db::open(config.db_path, sync_mode=config.sqlite_sync) {
    Ok(d) => d
    Err(e) => {
      println("redocker-server database error: " + e.to_string())
      @env.exit(1)
    }
  }
  defer db.close()
  match db.recover_stale_transfers() {
    Ok(n) =>
      if n > 0 {
        println(
          "redocker-server recovered " +
          n.to_string() +
          " stale active transfer(s)",
        )
      }
    Err(e) => {
      println("redocker-server stale transfer recovery failed: " + e.to_string())
      @env.exit(1)
    }
  }
  // Bootstrap initial admin user ONLY if users table is empty.
  match (config.init_admin_user, config.init_admin_pass) {
    (Some(admin_user), Some(admin_pass)) => {
      let count = match db.count_users() {
        Ok(n) => n
        Err(e) => {
          println("redocker-server failed checking users: " + e.to_string())
          @env.exit(1)
        }
      }
      if count == 0L {
        let pw_hash = hash_password(admin_pass) catch {
          _ => {
            println("redocker-server failed hashing initial admin password")
            @env.exit(1)
          }
        }
        match db.bootstrap_admin_if_empty(admin_user, pw_hash) {
          Ok(Some(u)) => {
            ignore(
              db.create_access_key(
                crypto,
                u.id,
                u.id,
                @core.KeyKind::Personal,
                name="default",
                login_username=Some(u.username),
                login_secret=Some(admin_pass),
              ),
            )
            println(
              "redocker-server bootstrapped initial admin user: " + u.username,
            )
          }
          Ok(None) => ()
          Err(e) => {
            println(
              "redocker-server failed bootstrapping initial admin: " +
              e.to_string(),
            )
            @env.exit(1)
          }
        }
      }
    }
    _ => ()
  }
  let state = AppState::new(config, crypto, db)
  let server = @http.Server(config.listen_addr, reuse_addr=true)
  println(
    "redocker-server listening on " +
    server.local_addr().to_string() +
    " (base_domain=" +
    config.base_domain +
    ")",
  )
  server.run_forever(
    async fn(req, conn) { handle_request(state, req, conn) },
    allow_failure=true,
    max_connections=256,
  )
}
