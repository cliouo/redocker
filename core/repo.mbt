///|
/// Trusted upstream registry specification.
#derive(Eq, @debug.Debug)
pub(all) struct RegistrySpec {
  canonical_host : String
  api_base : String
  token_url : String
  service_name : String
  allow_managed_private : Bool
  allow_passthrough : Bool
}

///|
/// Canonical `(registry, repo)` pair produced by `normalize_repo`.
#derive(Eq, @debug.Debug)
pub(all) struct NormalizedRepo {
  registry : String
  repo : String
}

///|
/// Errors returned by `normalize_repo`.
#derive(Eq, @debug.Debug)
pub(all) enum RepoError {
  EmptyRepo
  InvalidSegment(String)
  DisallowedRegistry(String)
  RegistryMismatch(expected~ : String, got~ : String)
}

///|
/// Parsed OCI Distribution `/v2/...` route.
#derive(Eq, @debug.Debug)
pub(all) enum V2Route {
  Ping
  Auth
  Manifest(registry~ : String, repo~ : String, reference~ : String)
  Blob(registry~ : String, repo~ : String, digest~ : String)
  TagsList(registry~ : String, repo~ : String)
  Referrers(registry~ : String, repo~ : String, digest~ : String)
  RejectedMethod
  DisallowedRegistry(host~ : String)
  NotFound
}

///|
/// Parses a comma-separated `EXTRA_REGISTRIES` list into normalized valid hostnames.
pub fn parse_extra_registries(csv : String) -> Array[String] {
  let out : Array[String] = []
  if csv.is_empty() {
    return out
  }
  for raw_part in csv.split(",") {
    let trimmed = raw_part.trim().to_owned()
    if trimmed.is_empty() {
      continue
    }
    // Disallow ports in extra registry hostnames to prevent internal port SSRF.
    if trimmed.contains_char(':') {
      continue
    }
    match normalize_host(trimmed) {
      Some(h) => if h.contains_char('.') && !out.contains(h) { out.push(h) }
      None => ()
    }
  }
  out
}

///|
fn is_valid_pkg_dev_host(host : String) -> Bool {
  match host.strip_suffix(".pkg.dev") {
    Some(prefix) => {
      if prefix.is_empty() {
        return false
      }
      for label in prefix.split(".") {
        if !is_valid_dns_label(label) {
          return false
        }
      }
      true
    }
    None => false
  }
}

///|
/// Looks up an upstream registry in the trusted built-in allowlist, `*.pkg.dev`,
/// or caller-provided `extra_registries`.
pub fn lookup_registry(
  host : String,
  extra_registries~ : Array[String] = [],
) -> RegistrySpec? {
  if host.is_empty() || host.contains_char(':') {
    return None
  }
  let norm = match normalize_host(host) {
    Some(h) => h
    None => return None
  }
  match norm {
    "docker.io" | "registry-1.docker.io" | "index.docker.io" =>
      Some({
        canonical_host: "docker.io",
        api_base: "https://registry-1.docker.io",
        token_url: "https://auth.docker.io/token",
        service_name: "registry.docker.io",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "ghcr.io" =>
      Some({
        canonical_host: "ghcr.io",
        api_base: "https://ghcr.io",
        token_url: "https://ghcr.io/token",
        service_name: "ghcr.io",
        allow_managed_private: true,
        allow_passthrough: true,
      })
    "quay.io" =>
      Some({
        canonical_host: "quay.io",
        api_base: "https://quay.io",
        token_url: "https://quay.io/v2/auth",
        service_name: "quay.io",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "registry.k8s.io" =>
      Some({
        canonical_host: "registry.k8s.io",
        api_base: "https://registry.k8s.io",
        token_url: "",
        service_name: "registry.k8s.io",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "k8s.gcr.io" =>
      Some({
        canonical_host: "k8s.gcr.io",
        api_base: "https://k8s.gcr.io",
        token_url: "https://k8s.gcr.io/v2/token",
        service_name: "k8s.gcr.io",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "mcr.microsoft.com" =>
      Some({
        canonical_host: "mcr.microsoft.com",
        api_base: "https://mcr.microsoft.com",
        token_url: "",
        service_name: "mcr.microsoft.com",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "gcr.io" =>
      Some({
        canonical_host: "gcr.io",
        api_base: "https://gcr.io",
        token_url: "https://gcr.io/v2/token",
        service_name: "gcr.io",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "public.ecr.aws" =>
      Some({
        canonical_host: "public.ecr.aws",
        api_base: "https://public.ecr.aws",
        token_url: "https://public.ecr.aws/token/",
        service_name: "public.ecr.aws",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "registry.gitlab.com" =>
      Some({
        canonical_host: "registry.gitlab.com",
        api_base: "https://registry.gitlab.com",
        token_url: "https://gitlab.com/jwt/auth",
        service_name: "container_registry",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    "nvcr.io" =>
      Some({
        canonical_host: "nvcr.io",
        api_base: "https://nvcr.io",
        token_url: "https://nvcr.io/proxy_auth",
        service_name: "registry.nvidia.com",
        allow_managed_private: false,
        allow_passthrough: false,
      })
    _ => {
      if is_valid_pkg_dev_host(norm) {
        return Some({
          canonical_host: norm,
          api_base: "https://" + norm,
          token_url: "https://" + norm + "/v2/token",
          service_name: norm,
          allow_managed_private: false,
          allow_passthrough: false,
        })
      }
      for extra in extra_registries {
        if extra.contains_char(':') {
          continue
        }
        match normalize_host(extra) {
          Some(eh) =>
            if eh == norm && eh.contains_char('.') {
              return Some({
                canonical_host: norm,
                api_base: "https://" + norm,
                token_url: "",
                service_name: norm,
                allow_managed_private: false,
                allow_passthrough: false,
              })
            }
          None => ()
        }
      }
      None
    }
  }
}

///|
/// Canonicalizes known registry aliases (e.g. `registry-1.docker.io` -> `docker.io`).
pub fn canonicalize_registry(host : String) -> String {
  let lowered = ascii_to_lower(host[:])
  match lowered {
    "docker.io" | "registry-1.docker.io" | "index.docker.io" => "docker.io"
    _ => lowered
  }
}

///|
/// Validates one OCI repository path component against the OCI distribution spec:
/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`.
/// Rejects empty strings, `.`, `..`, leading/trailing separators, control chars,
/// percent-encoding, uppercase, and whitespace.
fn is_valid_repo_segment(seg : StringView) -> Bool {
  if seg.is_empty() || seg.length() > 128 {
    return false
  }
  // State machine:
  // 0 = start (expect alnum)
  // 1 = after alnum (expect alnum or separator: '.', '_', '-')
  // 2 = after '.' (expect alnum)
  // 3 = after single '_' (expect alnum or second '_')
  // 4 = after '__' (expect alnum)
  // 5 = after '-' (expect alnum or '-')
  let mut state = 0
  for c in seg {
    if is_ascii_lower_alnum(c) {
      state = 1
    } else if c == '.' {
      if state == 1 {
        state = 2
      } else {
        return false
      }
    } else if c == '_' {
      if state == 1 {
        state = 3
      } else if state == 3 {
        state = 4
      } else {
        return false
      }
    } else if c == '-' {
      if state == 1 || state == 5 {
        state = 5
      } else {
        return false
      }
    } else {
      return false
    }
  }
  state == 1
}

///|
fn contains_control_or_bad_path_char(s : StringView) -> Bool {
  for c in s {
    let code = c.to_int()
    if code <= 0x20 ||
      code == 0x7F ||
      c == '\\' ||
      c == '?' ||
      c == '#' ||
      c == '%' {
      return true
    }
  }
  false
}

///|
fn validate_and_join_repo_segments(
  registry : String,
  segs : ArrayView[StringView],
) -> Result[NormalizedRepo, RepoError] {
  if segs.is_empty() {
    return Err(EmptyRepo)
  }
  if segs.length() > 16 {
    return Err(InvalidSegment("too many repository segments"))
  }
  let buf = StringBuilder()
  let mut total_len = 0
  if registry == "docker.io" && segs.length() == 1 {
    buf.write_string("library/")
    total_len += 8
  }
  for i, seg in segs {
    if !is_valid_repo_segment(seg) {
      return Err(InvalidSegment(seg.to_owned()))
    }
    if i > 0 {
      buf.write_char('/')
      total_len += 1
    }
    buf.write_view(seg)
    total_len += seg.length()
    if total_len > 255 {
      return Err(InvalidSegment("repository name too long"))
    }
  }
  Ok({ registry, repo: buf.to_string(), })
}

///|
/// Normalizes a raw repository path (optionally pinned to a single registry host)
/// into canonical `(registry, repo)` without issuing 301 redirects.
///
/// Examples:
/// - `nginx` -> `("docker.io", "library/nginx")`
/// - `library/nginx` -> `("docker.io", "library/nginx")`
/// - `docker.io/nginx` -> `("docker.io", "library/nginx")`
/// - `docker.io/library/nginx` -> `("docker.io", "library/nginx")`
/// - `myuser/myimg` -> `("docker.io", "myuser/myimg")`
/// - `ghcr.io/owner/app` -> `("ghcr.io", "owner/app")`
pub fn normalize_repo(
  raw_repo : String,
  pinned_registry~ : String? = None,
  extra_registries~ : Array[String] = [],
) -> Result[NormalizedRepo, RepoError] {
  if raw_repo.is_empty() {
    return Err(EmptyRepo)
  }
  if contains_control_or_bad_path_char(raw_repo[:]) {
    return Err(InvalidSegment(raw_repo))
  }
  let segs : Array[StringView] = []
  for seg in raw_repo.split("/") {
    if seg.is_empty() {
      return Err(InvalidSegment(""))
    }
    if seg == "." || seg == ".." {
      return Err(InvalidSegment(seg.to_owned()))
    }
    segs.push(seg)
  }
  if segs.is_empty() {
    return Err(EmptyRepo)
  }
  match pinned_registry {
    Some(pinned) => {
      let spec = match lookup_registry(pinned, extra_registries~) {
        Some(s) => s
        None => return Err(DisallowedRegistry(pinned))
      }
      let canon = spec.canonical_host
      let first = segs[0]
      if first.contains_char('.') || first.contains_char(':') {
        let first_str = first.to_owned()
        match lookup_registry(first_str, extra_registries~) {
          Some(spec2) =>
            if spec2.canonical_host == canon {
              if segs.length() < 2 {
                return Err(EmptyRepo)
              }
              return validate_and_join_repo_segments(canon, segs[1:])
            } else {
              return Err(
                RegistryMismatch(expected=canon, got=spec2.canonical_host),
              )
            }
          None =>
            // Docker Hub and GHCR namespaces cannot contain dots/colons; treat
            // dotted/colon first segment as a disallowed registry host.
            if canon == "docker.io" ||
              canon == "ghcr.io" ||
              first.contains_char(':') {
              return Err(DisallowedRegistry(first_str))
            }
        }
      }
      validate_and_join_repo_segments(canon, segs[:])
    }
    None => {
      let first = segs[0]
      if first.contains_char('.') || first.contains_char(':') {
        let first_str = first.to_owned()
        let spec = match lookup_registry(first_str, extra_registries~) {
          Some(s) => s
          None => return Err(DisallowedRegistry(first_str))
        }
        if segs.length() < 2 {
          return Err(EmptyRepo)
        }
        return validate_and_join_repo_segments(spec.canonical_host, segs[1:])
      }
      validate_and_join_repo_segments("docker.io", segs[:])
    }
  }
}

///|
fn is_ascii_alpha(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

///|
fn is_ascii_hex(c : Char) -> Bool {
  is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

///|
/// Validates an OCI digest (`algorithm:encoded`, e.g. `sha256:<hex>`).
pub fn is_valid_digest(s : StringView) -> Bool {
  if s.is_empty() || s.length() > 256 {
    return false
  }
  let (alg, encoded) = match s.split_once(":") {
    Some(pair) => pair
    None => return false
  }
  if alg.is_empty() ||
    alg.length() > 32 ||
    encoded.is_empty() ||
    encoded.contains_char(':') {
    return false
  }
  // algorithm ::= [a-z0-9]+ ([+._-][a-z0-9]+)*
  let mut state = 0
  for c in alg {
    if is_ascii_lower_alnum(c) {
      state = 1
    } else if c == '+' || c == '.' || c == '_' || c == '-' {
      if state == 1 {
        state = 2
      } else {
        return false
      }
    } else {
      return false
    }
  }
  if state != 1 {
    return false
  }
  if alg == "sha256" || alg == "sha384" || alg == "sha512" {
    for c in encoded {
      if !is_ascii_hex(c) {
        return false
      }
    }
    return true
  }
  for c in encoded {
    if !(is_ascii_alpha(c) ||
      is_ascii_digit(c) ||
      c == '=' ||
      c == '_' ||
      c == '-') {
      return false
    }
  }
  true
}

///|
/// Validates an OCI tag (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`).
pub fn is_valid_tag(s : StringView) -> Bool {
  let len = s.length()
  if len < 1 || len > 128 {
    return false
  }
  let mut idx = 0
  for c in s {
    if idx == 0 {
      if !(is_ascii_alpha(c) || is_ascii_digit(c) || c == '_') {
        return false
      }
    } else if !(is_ascii_alpha(c) ||
      is_ascii_digit(c) ||
      c == '.' ||
      c == '_' ||
      c == '-') {
      return false
    }
    idx += 1
  }
  idx == len
}

///|
/// Validates an OCI manifest reference (either a tag or a digest).
pub fn is_valid_reference(s : StringView) -> Bool {
  is_valid_digest(s) || is_valid_tag(s)
}

///|
fn pinned_registry_for_host_mode(host_mode : HostMode) -> Result[String?, Unit] {
  match host_mode {
    Apex | MirrorSubdomain(_) => Ok(None)
    PassthroughSubdomain(registry~, ..) => Ok(Some(registry))
    Admin | Reserved | NotFound => Err(())
  }
}

///|
/// Parses a Registry v2 HTTP pathname given the classified `HostMode` and
/// optional `extra_registries`. Performs inline `library/` normalization (NO 301).
pub fn parse_v2_path(
  pathname : String,
  host_mode : HostMode,
  extra_registries~ : Array[String] = [],
) -> V2Route {
  let pinned_registry = match pinned_registry_for_host_mode(host_mode) {
    Ok(p) => p
    Err(_) => return NotFound
  }
  if contains_control_or_bad_path_char(pathname[:]) {
    return NotFound
  }
  if pathname == "/v2" || pathname == "/v2/" {
    return Ping
  }
  if pathname == "/v2/auth" {
    return Auth
  }
  let rest = match pathname.strip_prefix("/v2/") {
    Some(r) => r
    None => return NotFound
  }
  if rest.is_empty() {
    return Ping
  }
  let segs : Array[StringView] = []
  for seg in rest.split("/") {
    if seg.is_empty() {
      return NotFound
    }
    segs.push(seg)
  }
  let n = segs.length()
  if n < 3 {
    return NotFound
  }
  let verb = segs[n - 2]
  let arg = segs[n - 1]
  // Build raw repo string from segs[0 : n - 2]
  let repo_buf = StringBuilder()
  for i in 0..<(n - 2) {
    if i > 0 {
      repo_buf.write_char('/')
    }
    repo_buf.write_view(segs[i])
  }
  let raw_repo = repo_buf.to_string()
  match verb {
    "manifests" => {
      if !is_valid_reference(arg) {
        return NotFound
      }
      match normalize_repo(raw_repo, pinned_registry~, extra_registries~) {
        Ok(norm) =>
          Manifest(
            registry=norm.registry,
            repo=norm.repo,
            reference=arg.to_owned(),
          )
        Err(DisallowedRegistry(h)) => DisallowedRegistry(host=h)
        Err(RegistryMismatch(got~, ..)) => DisallowedRegistry(host=got)
        Err(_) => NotFound
      }
    }
    "blobs" => {
      if !is_valid_digest(arg) {
        return NotFound
      }
      match normalize_repo(raw_repo, pinned_registry~, extra_registries~) {
        Ok(norm) =>
          Blob(registry=norm.registry, repo=norm.repo, digest=arg.to_owned())
        Err(DisallowedRegistry(h)) => DisallowedRegistry(host=h)
        Err(RegistryMismatch(got~, ..)) => DisallowedRegistry(host=got)
        Err(_) => NotFound
      }
    }
    "tags" => {
      if arg != "list" {
        return NotFound
      }
      match normalize_repo(raw_repo, pinned_registry~, extra_registries~) {
        Ok(norm) => TagsList(registry=norm.registry, repo=norm.repo)
        Err(DisallowedRegistry(h)) => DisallowedRegistry(host=h)
        Err(RegistryMismatch(got~, ..)) => DisallowedRegistry(host=got)
        Err(_) => NotFound
      }
    }
    "referrers" => {
      if !is_valid_digest(arg) {
        return NotFound
      }
      match normalize_repo(raw_repo, pinned_registry~, extra_registries~) {
        Ok(norm) =>
          Referrers(
            registry=norm.registry,
            repo=norm.repo,
            digest=arg.to_owned(),
          )
        Err(DisallowedRegistry(h)) => DisallowedRegistry(host=h)
        Err(RegistryMismatch(got~, ..)) => DisallowedRegistry(host=got)
        Err(_) => NotFound
      }
    }
    _ => NotFound
  }
}

///|
/// Read-only enforcement for Registry v2 endpoints:
/// - ONLY `GET` and `HEAD` for registry routes (`Ping`, `Manifest`, `Blob`, `TagsList`, `Referrers`)
/// - ONLY `GET` and `POST` for `/v2/auth`
/// - Rejects `POST`/`PUT`/`PATCH`/`DELETE` on all registry endpoints.
pub fn is_allowed_v2_method(http_method : String, route : V2Route) -> Bool {
  let m = ascii_to_upper(http_method[:])
  match route {
    Auth => m == "GET" || m == "POST"
    Ping | Manifest(..) | Blob(..) | TagsList(..) | Referrers(..) =>
      m == "GET" || m == "HEAD"
    RejectedMethod | DisallowedRegistry(..) | NotFound => false
  }
}

///|
/// Combines `parse_v2_path` with `is_allowed_v2_method`, returning `RejectedMethod`
/// when a valid `/v2/...` endpoint is called with a disallowed HTTP method.
pub fn route_v2_request(
  http_method : String,
  pathname : String,
  host_mode : HostMode,
  extra_registries~ : Array[String] = [],
) -> V2Route {
  let route = parse_v2_path(pathname, host_mode, extra_registries~)
  match route {
    NotFound | DisallowedRegistry(..) | RejectedMethod => route
    _ =>
      if is_allowed_v2_method(http_method, route) {
        route
      } else {
        RejectedMethod
      }
  }
}
