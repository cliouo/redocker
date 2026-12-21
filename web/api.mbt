///|
/// Same-origin authenticated REST API client for admin.<BASE_DOMAIN>.
/// Always sends `credentials: "include"` and attaches `X-CSRF-Token` on all
/// mutating requests except `POST /api/login`.

///|
#derive(Eq, @debug.Debug)
pub(all) enum ApiOutcome[T] {
  ApiOk(T)
  ApiUnauthorized(String)
  ApiErr(Int32, String)
}

///|
#derive(Eq, @debug.Debug)
pub(all) struct RawHttpResponse {
  ok : Bool
  status : Int32
  body : String
  network_error : String
}

///|
/// Returns true iff `X-CSRF-Token` MUST be sent for this HTTP method + path.
pub fn should_attach_csrf(http_method : String, path : String) -> Bool {
  match http_method {
    "POST" => path != "/api/login"
    "PATCH" | "PUT" | "DELETE" => true
    _ => false
  }
}

///|
pub fn encode_path_id(id : Int64) -> String {
  id.to_string()
}

///|
pub fn parse_fetch_envelope(raw : String) -> RawHttpResponse {
  match parse_json_preserve(raw) {
    Ok(Object(m)) =>
      {
        ok: obj_bool(m, "ok", false),
        status: obj_i32(m, "status"),
        body: obj_str(m, "body"),
        network_error: obj_str(m, "network_error"),
      }
    _ =>
      {
        ok: false,
        status: 0,
        body: "",
        network_error: "无法解析浏览器网络响应信封",
      }
  }
}

///|
pub fn[T] interpret_raw_response(
  resp : RawHttpResponse,
  decoder : (String) -> Result[T, String],
) -> ApiOutcome[T] {
  if !resp.network_error.is_empty() {
    return ApiErr(0, "网络请求失败: \{resp.network_error}")
  }
  if resp.status == 401 {
    return ApiUnauthorized(extract_error_message(resp.body, 401))
  }
  if resp.status < 200 || resp.status >= 300 {
    return ApiErr(resp.status, extract_error_message(resp.body, resp.status))
  }
  match decoder(resp.body) {
    Ok(value) => ApiOk(value)
    Err(msg) => ApiErr(resp.status, msg)
  }
}

///|
extern "js" fn js_fetch_envelope_cb(
  http_method : String,
  url : String,
  body_json : String,
  csrf_token : String,
  on_resolve : (String) -> Unit,
) -> Unit =
  #| (httpMethod, url, bodyJson, csrfToken, onResolve) => {
  #|   const headers = { Accept: "application/json" };
  #|   if (csrfToken && csrfToken.length > 0) {
  #|     headers["X-CSRF-Token"] = csrfToken;
  #|   }
  #|   const init = {
  #|     method: httpMethod,
  #|     credentials: "include",
  #|     headers,
  #|   };
  #|   if (bodyJson && bodyJson.length > 0) {
  #|     headers["Content-Type"] = "application/json";
  #|     init.body = bodyJson;
  #|   }
  #|   fetch(url, init)
  #|     .then((resp) =>
  #|       resp.text().then((text) =>
  #|         onResolve(
  #|           JSON.stringify({
  #|             ok: resp.ok,
  #|             status: resp.status,
  #|             body: text,
  #|             network_error: "",
  #|           }),
  #|         ),
  #|       ),
  #|     )
  #|     .catch((err) => {
  #|       const message = err && err.message ? String(err.message) : String(err);
  #|       onResolve(
  #|         JSON.stringify({
  #|           ok: false,
  #|           status: 0,
  #|           body: "",
  #|           network_error: message,
  #|         }),
  #|       );
  #|     });
  #| }

///|
fn[T] api_request(
  http_method : String,
  path : String,
  body_json : String,
  csrf_token : String,
  decoder : (String) -> Result[T, String],
  on_done : (ApiOutcome[T]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  let effective_csrf = if should_attach_csrf(http_method, path) {
    csrf_token
  } else {
    ""
  }
  @cmd.custom_cmd(scheduler => {
    js_fetch_envelope_cb(http_method, path, body_json, effective_csrf, raw => {
      let outcome = interpret_raw_response(parse_fetch_envelope(raw), decoder)
      scheduler.add(on_done(outcome))
    })
  })
}

// ============================================================================
// 1. Auth Endpoints
// ============================================================================

///|
pub fn api_get_me(
  on_done : (ApiOutcome[AuthSession]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request("GET", "/api/me", "", "", decode_auth_session, on_done)
}

///|
pub fn api_login(
  username : String,
  password : String,
  on_done : (ApiOutcome[AuthSession]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/login",
    encode_login_payload(username, password),
    "",
    decode_auth_session,
    on_done,
  )
}

///|
pub fn api_logout(
  csrf_token : String,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request("POST", "/api/logout", "{}", csrf_token, decode_ok_flag, on_done)
}

///|
pub fn api_change_password(
  csrf_token : String,
  current_password : String,
  new_password : String,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/me/password",
    encode_change_password_payload(current_password, new_password),
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}

// ============================================================================
// 2. Overview & Events Endpoints
// ============================================================================

///|
pub fn api_get_overview(
  on_done : (ApiOutcome[OverviewStats]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "GET",
    "/api/stats/overview",
    "",
    "",
    decode_overview_stats,
    on_done,
  )
}

///|
pub fn api_get_events(
  limit : Int32,
  on_done : (ApiOutcome[Array[PullEvent]]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "GET",
    "/api/events?limit=\{limit}",
    "",
    "",
    decode_pull_events,
    on_done,
  )
}

// ============================================================================
// 3. Access Keys Endpoints
// ============================================================================

///|
pub fn api_get_keys(
  on_done : (ApiOutcome[Array[AccessKey]]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request("GET", "/api/keys", "", "", decode_keys_list, on_done)
}

///|
pub fn api_create_key(
  csrf_token : String,
  payload_json : String,
  on_done : (ApiOutcome[CreateKeyResult]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/keys",
    payload_json,
    csrf_token,
    decode_create_key_result,
    on_done,
  )
}

///|
pub fn api_patch_key(
  csrf_token : String,
  key_id : Int64,
  payload_json : String,
  on_done : (ApiOutcome[AccessKey]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "PATCH",
    "/api/keys/\{encode_path_id(key_id)}",
    payload_json,
    csrf_token,
    decode_key_wrapper,
    on_done,
  )
}

///|
pub fn api_delete_key(
  csrf_token : String,
  key_id : Int64,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "DELETE",
    "/api/keys/\{encode_path_id(key_id)}",
    "",
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}

// ============================================================================
// 4. Upstream Private Credentials (GHCR PATs) Endpoints
// ============================================================================

///|
pub fn api_get_upstream_creds(
  on_done : (ApiOutcome[Array[UpstreamCred]]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "GET",
    "/api/upstream-creds",
    "",
    "",
    decode_upstream_creds_list,
    on_done,
  )
}

///|
pub fn api_create_upstream_cred(
  csrf_token : String,
  payload_json : String,
  on_done : (ApiOutcome[UpstreamCred]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/upstream-creds",
    payload_json,
    csrf_token,
    decode_upstream_cred_wrapper,
    on_done,
  )
}

///|
pub fn api_delete_upstream_cred(
  csrf_token : String,
  cred_id : Int64,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "DELETE",
    "/api/upstream-creds/\{encode_path_id(cred_id)}",
    "",
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}

///|
pub fn api_test_upstream_cred(
  csrf_token : String,
  cred_id : Int64,
  on_done : (ApiOutcome[TestCredResult]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/upstream-creds/\{encode_path_id(cred_id)}/test",
    "{}",
    csrf_token,
    decode_test_cred_result,
    on_done,
  )
}

///|
pub fn api_get_cred_grants(
  on_done : (ApiOutcome[Array[CredGrant]]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "GET",
    "/api/cred-grants",
    "",
    "",
    decode_cred_grants_list,
    on_done,
  )
}

///|
pub fn api_create_cred_grant(
  csrf_token : String,
  payload_json : String,
  on_done : (ApiOutcome[CredGrant]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/cred-grants",
    payload_json,
    csrf_token,
    decode_cred_grant_wrapper,
    on_done,
  )
}

///|
pub fn api_patch_cred_grant(
  csrf_token : String,
  grant_id : Int64,
  enabled : Bool,
  on_done : (ApiOutcome[CredGrant]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  let payload = Json::object(Map([("enabled", Json::boolean(enabled))])).stringify()
  api_request(
    "PATCH",
    "/api/cred-grants/\{encode_path_id(grant_id)}",
    payload,
    csrf_token,
    decode_cred_grant_wrapper,
    on_done,
  )
}

///|
pub fn api_delete_cred_grant(
  csrf_token : String,
  grant_id : Int64,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "DELETE",
    "/api/cred-grants/\{encode_path_id(grant_id)}",
    "",
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}

// ============================================================================
// 5. Admin-only Endpoints
// ============================================================================

///|
pub fn api_get_users(
  on_done : (ApiOutcome[Array[UserInfo]]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request("GET", "/api/users", "", "", decode_users_list, on_done)
}

///|
pub fn api_create_user(
  csrf_token : String,
  payload_json : String,
  on_done : (ApiOutcome[UserInfo]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "POST",
    "/api/users",
    payload_json,
    csrf_token,
    decode_user_wrapper,
    on_done,
  )
}

///|
pub fn api_patch_user(
  csrf_token : String,
  user_id : Int64,
  payload_json : String,
  on_done : (ApiOutcome[UserInfo]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "PATCH",
    "/api/users/\{encode_path_id(user_id)}",
    payload_json,
    csrf_token,
    decode_user_wrapper,
    on_done,
  )
}

///|
pub fn api_delete_user(
  csrf_token : String,
  user_id : Int64,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "DELETE",
    "/api/users/\{encode_path_id(user_id)}",
    "",
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}

///|
pub fn api_get_settings(
  on_done : (ApiOutcome[SettingsInfo]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request("GET", "/api/settings", "", "", decode_settings, on_done)
}

///|
pub fn api_put_settings(
  csrf_token : String,
  payload_json : String,
  on_done : (ApiOutcome[Bool]) -> @cmd.Cmd,
) -> @cmd.Cmd {
  api_request(
    "PUT",
    "/api/settings",
    payload_json,
    csrf_token,
    decode_ok_flag,
    on_done,
  )
}
