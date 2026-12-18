///|
/// Access key category. Enforces strict separation between personal, single-repo
/// share, public mirror, and passthrough subdomain keys.
#derive(Eq, @debug.Debug)
pub(all) enum KeyKind {
  Personal
  Share
  Mirror
  Passthrough
}

///|
/// Authenticated key context resolved from storage/token before policy evaluation.
#derive(Eq, @debug.Debug)
pub(all) struct KeyContext {
  key_id : Int64
  user_id : Int64
  kind : KeyKind
  enabled : Bool
  owner_enabled : Bool
  slug : String?
  share_registry : String?
  share_repository : String?
  bound_upstream_cred_id : Int64?
}

///|
/// Metadata of a user-owned managed upstream credential (never contains raw PATs).
#derive(Eq, @debug.Debug)
pub(all) struct UserCredRecord {
  cred_id : Int64
  user_id : Int64
  registry : String
  repo_prefix : String
  enabled : Bool
}

///|
/// Compile-time enforced upstream credential decision.
#derive(Eq, @debug.Debug)
pub(all) enum UpstreamCredPolicy {
  ClientPassthrough
  ManagedCred(cred_id~ : Int64)
  GlobalDockerHubFallback
  Anonymous
  Deny(code~ : String, reason~ : String)
}

///|
/// Trims optional leading/trailing slashes from a stored `repo_prefix`.
fn clean_repo_prefix(prefix : String) -> String {
  let trimmed = prefix.trim(chars="/")
  trimmed.to_owned()
}

///|
/// Matches `repo_prefix` against a normalized `target_repo` on `/` segment
/// boundaries so `"myorg"` matches `"myorg"` and `"myorg/app"`, but NEVER
/// `"myorg2/app"` or `"myorg-other/app"`. Empty prefix `""` is the registry default.
fn repo_prefix_match_len(prefix : String, target_repo : String) -> Int32? {
  let clean = clean_repo_prefix(prefix)
  if clean.is_empty() {
    return Some(0)
  }
  if target_repo == clean {
    return Some(clean.length())
  }
  if target_repo.has_prefix((clean + "/")[:]) {
    return Some(clean.length())
  }
  None
}

///|
fn find_best_personal_cred(
  user_id : Int64,
  target_registry : String,
  target_repo : String,
  user_creds : Array[UserCredRecord],
) -> Int64? {
  let mut best_id : Int64? = None
  let mut best_len = -1
  for cred in user_creds {
    if !cred.enabled {
      continue
    }
    if cred.user_id != user_id {
      continue
    }
    if canonicalize_registry(cred.registry) != target_registry {
      continue
    }
    match repo_prefix_match_len(cred.repo_prefix, target_repo) {
      Some(match_len) =>
        match best_id {
          None => {
            best_id = Some(cred.cred_id)
            best_len = match_len
          }
          Some(prev_id) =>
            if match_len > best_len ||
              (match_len == best_len && cred.cred_id < prev_id) {
              best_id = Some(cred.cred_id)
              best_len = match_len
            }
        }
      None => ()
    }
  }
  best_id
}

///|
fn find_active_bound_cred(
  cred_id : Int64,
  owner_user_id : Int64,
  target_registry : String,
  target_repo : String,
  user_creds : Array[UserCredRecord],
) -> Bool {
  for cred in user_creds {
    if cred.cred_id != cred_id {
      continue
    }
    if !cred.enabled {
      return false
    }
    if cred.user_id != owner_user_id {
      return false
    }
    if canonicalize_registry(cred.registry) != target_registry {
      return false
    }
    return repo_prefix_match_len(cred.repo_prefix, target_repo) is Some(_)
  }
  false
}

///|
/// Decides which upstream credential (if any) may be used for a request.
///
/// Security invariants enforced by construction:
/// 1. `PassthroughSubdomain` + `Passthrough` -> `ClientPassthrough` ONLY when slug
///    matches and `target_registry` equals the pinned passthrough registry.
/// 2. `MirrorSubdomain` + `Mirror` -> NEVER returns `ManagedCred`; only
///    `GlobalDockerHubFallback` (for `docker.io` when enabled) or `Anonymous`.
/// 3. `Apex` + `Share` -> MUST match exact `(share_registry, share_repository)`
///    AND have an active owner-owned `bound_upstream_cred_id`, else `Deny`.
///    NEVER falls back to personal PATs, global Docker Hub PAT, or Anonymous.
/// 4. `Apex` + `Personal` -> looks up ONLY enabled creds belonging to
///    `key_ctx.user_id` for `target_registry` (longest boundary-checked
///    `repo_prefix` first, then empty default). Never touches another user's cred.
pub fn decide_upstream_policy(
  host_mode : HostMode,
  key_ctx : KeyContext,
  target_registry : String,
  target_repo : String,
  user_creds : Array[UserCredRecord],
  global_dockerhub_enabled : Bool,
) -> UpstreamCredPolicy {
  if !key_ctx.enabled {
    return Deny(code="UNAUTHORIZED", reason="key is disabled")
  }
  if !key_ctx.owner_enabled {
    return Deny(code="UNAUTHORIZED", reason="owner account is disabled")
  }
  if target_registry.is_empty() || target_repo.is_empty() {
    return Deny(code="DENIED", reason="invalid target repository")
  }
  let norm_reg = canonicalize_registry(target_registry)
  match (host_mode, key_ctx.kind) {
    (PassthroughSubdomain(registry=pinned_reg, slug=host_slug), Passthrough) => {
      match key_ctx.slug {
        Some(key_slug) if key_slug == host_slug => ()
        _ => return Deny(code="DENIED", reason="passthrough slug mismatch")
      }
      let norm_pinned = canonicalize_registry(pinned_reg)
      if norm_reg != norm_pinned {
        return Deny(
          code="DENIED",
          reason="target registry does not match passthrough subdomain",
        )
      }
      match lookup_registry(norm_pinned) {
        Some(spec) if spec.allow_passthrough => ClientPassthrough
        _ => Deny(code="DENIED", reason="passthrough not allowed for registry")
      }
    }
    (MirrorSubdomain(slug=host_slug), Mirror) => {
      match key_ctx.slug {
        Some(key_slug) if key_slug == host_slug => ()
        _ => return Deny(code="DENIED", reason="mirror slug mismatch")
      }
      // Mirror keys NEVER access managed private credentials.
      if norm_reg == "docker.io" && global_dockerhub_enabled {
        GlobalDockerHubFallback
      } else {
        Anonymous
      }
    }
    (Apex, Share) => {
      let share_reg = match key_ctx.share_registry {
        Some(r) => canonicalize_registry(r)
        None => return Deny(code="DENIED", reason="share key missing registry")
      }
      let share_repo = match key_ctx.share_repository {
        Some(r) => r
        None =>
          return Deny(code="DENIED", reason="share key missing repository")
      }
      if share_reg != norm_reg || share_repo != target_repo {
        return Deny(
          code="DENIED",
          reason="share key is not authorized for target repository",
        )
      }
      let bound_id = match key_ctx.bound_upstream_cred_id {
        Some(id) => id
        None =>
          return Deny(
            code="DENIED",
            reason="share key has no bound upstream credential",
          )
      }
      if find_active_bound_cred(
          bound_id,
          key_ctx.user_id,
          norm_reg,
          target_repo,
          user_creds,
        ) {
        ManagedCred(cred_id=bound_id)
      } else {
        Deny(
          code="DENIED",
          reason="bound upstream credential is inactive or unavailable",
        )
      }
    }
    (Apex, Personal) =>
      match
        find_best_personal_cred(
          key_ctx.user_id,
          norm_reg,
          target_repo,
          user_creds,
        ) {
        Some(cred_id) => ManagedCred(cred_id~)
        None =>
          if norm_reg == "docker.io" && global_dockerhub_enabled {
            GlobalDockerHubFallback
          } else {
            Anonymous
          }
      }
    _ => Deny(code="DENIED", reason="key kind is not allowed on this host")
  }
}

///|
/// Evaluates `decide_upstream_policy` across multiple repositories in a single
/// `/v2/auth` token request. Succeeds only if every repository is permitted AND
/// resolves to the exact same `UpstreamCredPolicy`.
pub fn decide_upstream_policy_multi(
  host_mode : HostMode,
  key_ctx : KeyContext,
  target_registry : String,
  target_repos : Array[String],
  user_creds : Array[UserCredRecord],
  global_dockerhub_enabled : Bool,
) -> UpstreamCredPolicy {
  if target_repos.is_empty() {
    return Deny(code="DENIED", reason="no target repositories")
  }
  let mut agreed : UpstreamCredPolicy? = None
  for repo in target_repos {
    let decision = decide_upstream_policy(
      host_mode, key_ctx, target_registry, repo, user_creds, global_dockerhub_enabled,
    )
    match decision {
      Deny(..) => return decision
      _ =>
        match agreed {
          None => agreed = Some(decision)
          Some(prev) =>
            if prev != decision {
              return Deny(
                code="DENIED",
                reason="conflicting upstream credentials across requested scopes",
              )
            }
        }
    }
  }
  match agreed {
    Some(p) => p
    None => Deny(code="DENIED", reason="no target repositories")
  }
}
