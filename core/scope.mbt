///|
/// Maximum number of individual scope entries accepted per token request.
pub let max_scope_count : Int32 = 16

///|
/// Maximum total length (in UTF-16 code units / bytes for ASCII) of all raw scope inputs.
pub let max_scope_total_len : Int32 = 2048

///|
/// Detailed reason why scope parsing failed.
#derive(Eq, @debug.Debug)
pub(all) enum ScopeErrorKind {
  TooManyScopes
  ScopeTooLong
  InvalidSyntax(String)
  UnsupportedResourceType(String)
  EmptyActions(String)
  MixedRegistries(first~ : String, other~ : String)
  DisallowedRegistry(String)
  InvalidRepo(String)
}

///|
/// Result of parsing `/v2/auth` scope query parameters with pull-only trimming.
#derive(Eq, @debug.Debug)
pub(all) enum ParsedScopes {
  LoginPing
  PullRepos(registry~ : String, repos~ : Array[String])
  ScopeError(ScopeErrorKind)
}

///|
fn has_scope_control_char(s : StringView) -> Bool {
  for c in s {
    let code = c.to_int()
    if code < 0x20 || code == 0x7F {
      return true
    }
  }
  false
}

///|
/// Parses repeated `scope` query params and space-separated scope strings,
/// normalizes repository names, deduplicates them, and intersects actions with
/// `["pull"]` ONLY (stripping `push`, `delete`, `*`; rejecting `registry:catalog:*`
/// or unknown resource types).
pub fn parse_scopes(
  raw_scopes : Array[String],
  pinned_registry~ : String? = None,
  extra_registries~ : Array[String] = [],
) -> ParsedScopes {
  let mut total_len = 0
  let tokens : Array[StringView] = []
  for raw in raw_scopes {
    total_len += raw.length()
    if total_len > max_scope_total_len {
      return ScopeError(ScopeTooLong)
    }
    if has_scope_control_char(raw[:]) {
      return ScopeError(InvalidSyntax(raw))
    }
    for tok in raw.split(" ") {
      if tok.is_empty() {
        continue
      }
      tokens.push(tok)
      if tokens.length() > max_scope_count {
        return ScopeError(TooManyScopes)
      }
    }
  }
  if tokens.is_empty() {
    return LoginPing
  }
  let mut resolved_registry : String? = None
  let repos : Array[String] = []
  let seen : Map[String, Bool] = Map([])
  for tok in tokens {
    let tok_str = tok.to_owned()
    // Split on FIRST ':' for resource type, and LAST ':' for actions.
    let (res_type, after_first) = match tok.split_once(":") {
      Some(p) => p
      None => return ScopeError(InvalidSyntax(tok_str))
    }
    let (raw_name, raw_actions) = match after_first.rev_split_once(":") {
      Some(p) => p
      None => return ScopeError(InvalidSyntax(tok_str))
    }
    if res_type != "repository" {
      return ScopeError(UnsupportedResourceType(res_type.to_owned()))
    }
    if raw_name.is_empty() {
      return ScopeError(InvalidSyntax(tok_str))
    }
    if raw_actions.is_empty() {
      return ScopeError(EmptyActions(tok_str))
    }
    // Intersect actions with ["pull"] ONLY. Strip push, delete, *, etc.
    let mut has_pull = false
    for action in raw_actions.split(",") {
      if action.is_empty() {
        return ScopeError(InvalidSyntax(tok_str))
      }
      if action == "pull" {
        has_pull = true
      }
    }
    if !has_pull {
      return ScopeError(EmptyActions(tok_str))
    }
    let norm = match
      normalize_repo(raw_name.to_owned(), pinned_registry~, extra_registries~) {
      Ok(n) => n
      Err(DisallowedRegistry(h)) => return ScopeError(DisallowedRegistry(h))
      Err(RegistryMismatch(got~, ..)) =>
        return ScopeError(DisallowedRegistry(got))
      Err(_) => return ScopeError(InvalidRepo(raw_name.to_owned()))
    }
    match resolved_registry {
      None => resolved_registry = Some(norm.registry)
      Some(first_reg) =>
        if first_reg != norm.registry {
          return ScopeError(
            MixedRegistries(first=first_reg, other=norm.registry),
          )
        }
    }
    if !seen.contains(norm.repo) {
      seen[norm.repo] = true
      repos.push(norm.repo)
    }
  }
  match resolved_registry {
    Some(reg) => PullRepos(registry=reg, repos~)
    None => LoginPing
  }
}

///|
/// Convenience wrapper that derives `pinned_registry` from `host_mode`.
pub fn parse_scopes_for_host(
  raw_scopes : Array[String],
  host_mode : HostMode,
  extra_registries~ : Array[String] = [],
) -> ParsedScopes {
  match pinned_registry_for_host_mode(host_mode) {
    Ok(pinned_registry) =>
      parse_scopes(raw_scopes, pinned_registry~, extra_registries~)
    Err(_) => ScopeError(InvalidSyntax("disallowed host mode"))
  }
}

///|
/// Formats normalized repository names into canonical pull-only OCI scope strings.
pub fn format_pull_scopes(repos : Array[String]) -> Array[String] {
  let out : Array[String] = []
  for repo in repos {
    out.push("repository:" + repo + ":pull")
  }
  out
}
