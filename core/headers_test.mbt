///|
test "header filtering rules for request, response, and cross-origin redirect" {
  // Request headers dropped
  for
    h in [
      "Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade", "TE", "Trailer",
      "Host", "Cookie", "X-Forwarded-For", "X-Forwarded-Host", "X-Vercel-Id", "X-Vercel-Deployment-Url",
      "Proxy-Authorization", "Proxy-Connection",
    ] {
    @test.assert_eq(@core.should_drop_request_header(h), true)
  }
  // Request headers preserved
  for h in ["Authorization", "Accept", "Range", "If-None-Match", "User-Agent"] {
    @test.assert_eq(@core.should_drop_request_header(h), false)
  }
  // Response headers
  @test.assert_eq(@core.should_drop_response_header("Set-Cookie", false), true)
  @test.assert_eq(
    @core.should_drop_response_header("Transfer-Encoding", false),
    true,
  )
  @test.assert_eq(
    @core.should_drop_response_header("Content-Encoding", false),
    false,
  )
  @test.assert_eq(
    @core.should_drop_response_header("Content-Length", false),
    false,
  )
  @test.assert_eq(
    @core.should_drop_response_header("Content-Encoding", true),
    true,
  )
  @test.assert_eq(
    @core.should_drop_response_header("Content-Length", true),
    true,
  )
  @test.assert_eq(
    @core.should_drop_response_header("Docker-Content-Digest", true),
    false,
  )
  // Cross-origin redirect stripping
  for h in ["Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"] {
    @test.assert_eq(@core.should_strip_on_cross_origin_redirect(h), true)
  }
  for h in ["Accept", "Range", "User-Agent"] {
    @test.assert_eq(@core.should_strip_on_cross_origin_redirect(h), false)
  }
}

///|
test "build_www_authenticate and oci_error_json" {
  @test.assert_eq(
    @core.build_www_authenticate("https://mirror.example.com"),
    "Bearer realm=\"https://mirror.example.com/v2/auth\",service=\"redocker\"",
  )
  @test.assert_eq(
    @core.build_www_authenticate("https://mirror.example.com/"),
    "Bearer realm=\"https://mirror.example.com/v2/auth\",service=\"redocker\"",
  )
  @test.assert_eq(
    @core.build_www_authenticate(
      "https://mirror.example.com",
      scope=Some("repository:library/nginx:pull"),
    ),
    "Bearer realm=\"https://mirror.example.com/v2/auth\",service=\"redocker\",scope=\"repository:library/nginx:pull\"",
  )
  // Header injection resistance (CR/LF stripped, quotes escaped)
  @test.assert_eq(
    @core.build_www_authenticate(
      "https://mirror.example.com",
      scope=Some("bad\r\nX-Injected: 1"),
    ),
    "Bearer realm=\"https://mirror.example.com/v2/auth\",service=\"redocker\",scope=\"badX-Injected: 1\"",
  )
  @test.assert_eq(
    @core.oci_error_json("UNAUTHORIZED", "authentication required"),
    "{\"errors\":[{\"code\":\"UNAUTHORIZED\",\"message\":\"authentication required\"}]}",
  )
  @test.assert_eq(
    @core.oci_error_json("DENIED", "repo \"foo/bar\" denied"),
    "{\"errors\":[{\"code\":\"DENIED\",\"message\":\"repo \\\"foo/bar\\\" denied\"}]}",
  )
}
