///|
fn host_mode_to_json(mode : @core.HostMode) -> Json {
  match mode {
    Apex => Json::object(Map([("mode", Json::string("apex"))]))
    Admin => Json::object(Map([("mode", Json::string("admin"))]))
    MirrorSubdomain(slug~) =>
      Json::object(
        Map([
          ("mode", Json::string("mirror_subdomain")),
          ("slug", Json::string(slug)),
        ]),
      )
    PassthroughSubdomain(registry~, slug~) =>
      Json::object(
        Map([
          ("mode", Json::string("passthrough_subdomain")),
          ("registry", Json::string(registry)),
          ("slug", Json::string(slug)),
        ]),
      )
    Reserved => Json::object(Map([("mode", Json::string("reserved"))]))
    NotFound => Json::object(Map([("mode", Json::string("not_found"))]))
  }
}

///|
fn attach_registry_meta(
  fields : Map[String, Json],
  registry : String,
  extra_registries : Array[String],
) -> Unit {
  match @core.lookup_registry(registry, extra_registries~) {
    Some(spec) => {
      fields["api_base"] = Json::string(spec.api_base)
      fields["token_url"] = Json::string(spec.token_url)
      fields["service_name"] = Json::string(spec.service_name)
    }
    None => ()
  }
}

///|
fn scope_error_to_json(err : @core.ScopeErrorKind) -> Json {
  let (code, detail) = match err {
    TooManyScopes => ("too_many_scopes", "exceeded maximum scope count")
    ScopeTooLong => ("scope_too_long", "exceeded maximum scope length")
    InvalidSyntax(s) => ("invalid_syntax", s)
    UnsupportedResourceType(t) => ("unsupported_resource_type", t)
    EmptyActions(s) => ("empty_actions", s)
    MixedRegistries(first~, other~) =>
      ("mixed_registries", first + " vs " + other)
    DisallowedRegistry(h) => ("disallowed_registry", h)
    InvalidRepo(r) => ("invalid_repo", r)
  }
  Json::object(
    Map([
      ("kind", Json::string("error")),
      ("error", Json::string(code)),
      ("detail", Json::string(detail)),
    ]),
  )
}

///|
#export_name("parse_host_mode_json")
pub fn parse_host_mode_json(host : String, base_domain : String) -> String {
  host_mode_to_json(@core.parse_host_mode(host, base_domain)).stringify()
}

///|
#export_name("parse_v2_route_json")
pub fn parse_v2_route_json(
  pathname : String,
  host : String,
  base_domain : String,
  extra_registries : String,
) -> String {
  let host_mode = @core.parse_host_mode(host, base_domain)
  let extras = @core.parse_extra_registries(extra_registries)
  let route = @core.parse_v2_path(pathname, host_mode, extra_registries=extras)
  let obj = match route {
    Ping => Json::object(Map([("kind", Json::string("ping"))]))
    Auth => Json::object(Map([("kind", Json::string("auth"))]))
    Manifest(registry~, repo~, reference~) => {
      let m : Map[String, Json] = Map([
        ("kind", Json::string("manifest")),
        ("registry", Json::string(registry)),
        ("repo", Json::string(repo)),
        ("reference", Json::string(reference)),
      ])
      attach_registry_meta(m, registry, extras)
      Json::object(m)
    }
    Blob(registry~, repo~, digest~) => {
      let m : Map[String, Json] = Map([
        ("kind", Json::string("blob")),
        ("registry", Json::string(registry)),
        ("repo", Json::string(repo)),
        ("digest", Json::string(digest)),
      ])
      attach_registry_meta(m, registry, extras)
      Json::object(m)
    }
    TagsList(registry~, repo~) => {
      let m : Map[String, Json] = Map([
        ("kind", Json::string("tags_list")),
        ("registry", Json::string(registry)),
        ("repo", Json::string(repo)),
      ])
      attach_registry_meta(m, registry, extras)
      Json::object(m)
    }
    Referrers(registry~, repo~, digest~) => {
      let m : Map[String, Json] = Map([
        ("kind", Json::string("referrers")),
        ("registry", Json::string(registry)),
        ("repo", Json::string(repo)),
        ("digest", Json::string(digest)),
      ])
      attach_registry_meta(m, registry, extras)
      Json::object(m)
    }
    RejectedMethod =>
      Json::object(Map([("kind", Json::string("rejected_method"))]))
    DisallowedRegistry(host~) =>
      Json::object(
        Map([
          ("kind", Json::string("disallowed_registry")),
          ("host", Json::string(host)),
        ]),
      )
    NotFound => Json::object(Map([("kind", Json::string("not_found"))]))
  }
  obj.stringify()
}

///|
#export_name("parse_scopes_json")
pub fn parse_scopes_json(
  raw_scopes_json : String,
  host : String,
  base_domain : String,
  extra_registries : String,
) -> String {
  let host_mode = @core.parse_host_mode(host, base_domain)
  let extras = @core.parse_extra_registries(extra_registries)
  let parsed_json = @json.parse(raw_scopes_json[:]) catch {
    _ =>
      return Json::object(
        Map([
          ("kind", Json::string("error")),
          ("error", Json::string("invalid_json")),
          ("detail", Json::string("failed to parse raw_scopes_json")),
        ]),
      ).stringify()
  }
  let raw_scopes : Array[String] = match parsed_json {
    Array(items) => {
      let out : Array[String] = []
      for item in items {
        match item {
          String(s) => out.push(s)
          _ =>
            return Json::object(
              Map([
                ("kind", Json::string("error")),
                ("error", Json::string("invalid_json")),
                ("detail", Json::string("scope array entries must be strings")),
              ]),
            ).stringify()
        }
      }
      out
    }
    String(s) => [s]
    _ =>
      return Json::object(
        Map([
          ("kind", Json::string("error")),
          ("error", Json::string("invalid_json")),
          (
            "detail",
            Json::string("raw_scopes_json must be a JSON string array"),
          ),
        ]),
      ).stringify()
  }
  let result = @core.parse_scopes_for_host(
    raw_scopes,
    host_mode,
    extra_registries=extras,
  )
  let obj = match result {
    LoginPing => Json::object(Map([("kind", Json::string("login_ping"))]))
    PullRepos(registry~, repos~) => {
      let repo_jsons : Array[Json] = []
      for r in repos {
        repo_jsons.push(Json::string(r))
      }
      let scope_jsons : Array[Json] = []
      for s in @core.format_pull_scopes(repos) {
        scope_jsons.push(Json::string(s))
      }
      let m : Map[String, Json] = Map([
        ("kind", Json::string("pull_repos")),
        ("registry", Json::string(registry)),
        ("repos", Json::array(repo_jsons)),
        ("scopes", Json::array(scope_jsons)),
      ])
      attach_registry_meta(m, registry, extras)
      Json::object(m)
    }
    ScopeError(err) => scope_error_to_json(err)
  }
  obj.stringify()
}

///|
#export_name("build_www_authenticate_js")
pub fn build_www_authenticate_js(origin : String, scope : String) -> String {
  if scope.is_empty() {
    @core.build_www_authenticate(origin)
  } else {
    @core.build_www_authenticate(origin, scope=Some(scope))
  }
}

///|
#export_name("oci_error_json_js")
pub fn oci_error_json_js(code : String, message : String) -> String {
  @core.oci_error_json(code, message)
}

///|
#export_name("seal_vercel_token_js")
pub fn seal_vercel_token_js(
  secret_utf8 : String,
  nonce_hex24 : String,
  payload_json : String,
) -> String {
  if secret_utf8.is_empty() || nonce_hex24.length() != 24 {
    return ""
  }
  let nonce = @hex.decode(nonce_hex24[:]) catch { _ => return "" }
  if nonce.length() != 12 {
    return ""
  }
  let secret = @utf8.encode(secret_utf8[:])
  let payload = @utf8.encode(payload_json[:])
  match @core.seal_vercel_token(secret[:], nonce[:], payload[:]) {
    Some(tok) => tok
    None => ""
  }
}

///|
#export_name("open_vercel_token_js")
pub fn open_vercel_token_js(secret_utf8 : String, token : String) -> String {
  if secret_utf8.is_empty() || token.is_empty() {
    return ""
  }
  let secret = @utf8.encode(secret_utf8[:])
  match @core.open_vercel_token(secret[:], token) {
    Some(plain) => @utf8.decode(plain[:]) catch { _ => "" }
    None => ""
  }
}

///|
#export_name("should_drop_request_header_js")
pub fn should_drop_request_header_js(name : String) -> Bool {
  @core.should_drop_request_header(name)
}

///|
#export_name("should_drop_response_header_js")
pub fn should_drop_response_header_js(
  name : String,
  has_content_encoding : Bool,
) -> Bool {
  @core.should_drop_response_header(name, has_content_encoding)
}

///|
#export_name("should_strip_on_cross_origin_redirect_js")
pub fn should_strip_on_cross_origin_redirect_js(name : String) -> Bool {
  @core.should_strip_on_cross_origin_redirect(name)
}

///|
#export_name("is_allowed_v2_method_js")
pub fn is_allowed_v2_method_js(
  http_method : String,
  pathname : String,
  host : String,
  base_domain : String,
  extra_registries : String,
) -> Bool {
  let host_mode = @core.parse_host_mode(host, base_domain)
  let extras = @core.parse_extra_registries(extra_registries)
  let route = @core.parse_v2_path(pathname, host_mode, extra_registries=extras)
  @core.is_allowed_v2_method(http_method, route)
}
