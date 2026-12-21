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
  bound_cred_owner_user_id : Int64?
}

///|
/// Metadata of an explicit admin-to-member upstream credential grant
/// (e.g. admin grants `zoomgod` permanent access to `ghcr.io` `gameomen/*`).
#derive(Eq, @debug.Debug)
pub(all) struct CredGrantRecord {
  grant_id : Int64
  cred_id : Int64
  cred_owner_user_id : Int64
  cred_owner_enabled : Bool
  cred_enabled : Bool
  cred_registry : String
  cred_repo_prefix : String
  grantee_user_id : Int64
  registry : String
  repo_scope : String
  enabled : Bool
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
  GrantedCred(cred_id~ : Int64, grant_id~ : Int64)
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
fn is_valid_scope_segment(seg : String) -> Bool {
  if seg.is_empty() || seg == "." || seg == ".." {
    return false
  }
  let mut has_alnum = false
  for ch in seg {
    if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
      has_alnum = true
    } else if ch == '_' || ch == '-' || ch == '.' {
      ()
    } else {
      return false
    }
  }
  has_alnum
}

///|
fn normalize_single_scope_rule(raw_rule : String) -> String? {
  let s = raw_rule.trim(chars=" \t\r\n/").to_owned().to_lower()
  if s.is_empty() || s == "*" {
    return None
  }
  let is_wildcard = s.has_suffix("/*")
  let body = if is_wildcard {
    s[:s.length() - 2].to_owned()
  } else {
    s
  }
  if body.is_empty() || body.contains("*") {
    return None
  }
  let segs : Array[String] = []
  for part in body.split("/") {
    let seg = part.to_owned()
    if !is_valid_scope_segment(seg) {
      return None
    }
    segs.push(seg)
  }
  if segs.is_empty() {
    return None
  }
  // Exact repos require at least one segment; org/* requires at least one org segment.
  let joined = segs.join("/")
  if is_wildcard {
    Some(joined + "/*")
  } else {
    Some(joined)
  }
}

///|
/// Validates and canonicalizes a share/grant `repo_scope` string.
/// Accepts comma- or newline-separated rules, where each rule is either:
/// - `<org>/*` (or `<org>/<sub...>/*`): strict segment-boundary prefix wildcard
/// - `<org>/<repo>` (exact repository path)
/// Strictly rejects empty scopes, bare `*`, or invalid path segments.
pub fn normalize_repo_scope(raw : String) -> String? {
  let out : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  for line in raw.split("\n") {
    for part in line.split(",") {
      let trimmed = part.trim(chars=" \t\r\n").to_owned()
      if trimmed.is_empty() {
        continue
      }
      if out.length() >= 32 {
        return None
      }
      match normalize_single_scope_rule(trimmed) {
        Some(norm) =>
          if !seen.contains(norm) {
            seen[norm] = true
            out.push(norm)
          }
        None => return None
      }
    }
  }
  if out.is_empty() {
    None
  } else {
    Some(out.join(","))
  }
}

///|
/// Matches a normalized `target_repo` against a `repo_scope` (`org/*` and/or
/// comma-separated exact repositories). Never allows bare `*`.
pub fn repo_scope_matches(scope : String, target_repo : String) -> Bool {
  if target_repo.is_empty() {
    return false
  }
  let norm_target = target_repo.to_lower()
  for part in scope.split(",") {
    match normalize_single_scope_rule(part.to_owned()) {
      None => ()
      Some(rule) =>
        if rule.has_suffix("/*") {
          let prefix = rule[:rule.length() - 2].to_owned()
          if norm_target.has_prefix((prefix + "/")[:]) {
            return true
          }
        } else if norm_target == rule {
          return true
        }
    }
  }
  false
}

///|
/// Checks whether every rule in `repo_scope` stays within `cred_repo_prefix`.
pub fn repo_scope_within_prefix(
  cred_repo_prefix : String,
  repo_scope : String,
) -> Bool {
  let clean_pref = clean_repo_prefix(cred_repo_prefix).to_lower()
  if clean_pref.is_empty() {
    return true
  }
  let norm_scope = match normalize_repo_scope(repo_scope) {
    Some(s) => s
    None => return false
  }
  for part in norm_scope.split(",") {
    let rule = part.to_owned()
    let rule_base = if rule.has_suffix("/*") {
      rule[:rule.length() - 2].to_owned()
    } else {
      rule
    }
    if repo_prefix_match_len(clean_pref, rule_base) is None {
      return false
    }
  }
  true
}

///|
fn find_best_granted_cred(
  user_id : Int64,
  target_registry : String,
  target_repo : String,
  granted_creds : Array[CredGrantRecord],
) -> (Int64, Int64)? {
  let mut best : (Int64, Int64)? = None
  for grant in granted_creds {
    if !grant.enabled || !grant.cred_enabled || !grant.cred_owner_enabled {
      continue
    }
    if grant.grantee_user_id != user_id {
      continue
    }
    if canonicalize_registry(grant.registry) != target_registry ||
      canonicalize_registry(grant.cred_registry) != target_registry {
      continue
    }
    if repo_prefix_match_len(grant.cred_repo_prefix, target_repo) is None {
      continue
    }
    if !repo_scope_matches(grant.repo_scope, target_repo) {
      continue
    }
    match best {
      None => best = Some((grant.cred_id, grant.grant_id))
      Some((_, prev_gid)) =>
        if grant.grant_id < prev_gid {
          best = Some((grant.cred_id, grant.grant_id))
        }
    }
  }
  best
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
  granted_creds? : Array[CredGrantRecord] = [],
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
      if share_reg != norm_reg || !repo_scope_matches(share_repo, target_repo) {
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
      let expected_cred_owner = match key_ctx.bound_cred_owner_user_id {
        Some(owner_id) => owner_id
        None => key_ctx.user_id
      }
      if find_active_bound_cred(
          bound_id,
          expected_cred_owner,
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
          match
            find_best_granted_cred(
              key_ctx.user_id,
              norm_reg,
              target_repo,
              granted_creds,
            ) {
            Some((cred_id, grant_id)) => GrantedCred(cred_id~, grant_id~)
            None =>
              if norm_reg == "docker.io" && global_dockerhub_enabled {
                GlobalDockerHubFallback
              } else {
                Anonymous
              }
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
  granted_creds? : Array[CredGrantRecord] = [],
) -> UpstreamCredPolicy {
  if target_repos.is_empty() {
    return Deny(code="DENIED", reason="no target repositories")
  }
  let mut agreed : UpstreamCredPolicy? = None
  for repo in target_repos {
    let decision = decide_upstream_policy(
      host_mode,
      key_ctx,
      target_registry,
      repo,
      user_creds,
      global_dockerhub_enabled,
      granted_creds~,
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
