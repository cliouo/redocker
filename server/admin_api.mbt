///|
/// Admin host (`admin.<base_domain>`) request handler stub for T4.
/// T7 will implement the complete Admin REST API and embedded UI serving here,
/// reusing `AppState`, `Db`, `CryptoKeys`, `TokenStore`, and `assets.mbt`.
pub async fn handle_admin_request(
  _state : AppState,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  _pathname : String,
  _raw_query : String,
  _client_ip : String,
  _scheme : String,
) -> Unit {
  let body_str = Json::object(
    Map([
      ("error", Json::string("not_implemented")),
      ("message", Json::string("admin API is not yet implemented")),
    ]),
  ).stringify()
  let body = @utf8.encode(body_str[:])
  let headers : @http.Headers = Map([
    (@http.CaseInsensitiveString("Content-Type"), "application/json"),
    (
      @http.CaseInsensitiveString("Content-Length"),
      body.length().to_string(),
    ),
    (@http.CaseInsensitiveString("Cache-Control"), "no-store"),
  ])
  conn.send_response(501, "Not Implemented", extra_headers=headers)
  if !(req.meth is Head) {
    conn.write(body[:])
  }
  conn.end_response()
}
