///|
test "ssrf: blocks private, loopback, link-local, CGNAT, ULA, multicast IPv4 & IPv6" {
  let blocked_urls = [
    "https://127.0.0.1/v2/",
    "https://127.255.0.1/blobs/a",
    "https://10.0.0.1/secret",
    "https://172.16.0.1/internal",
    "https://172.31.255.254/internal",
    "https://192.168.1.1/router",
    "https://169.254.169.254/latest/meta-data/",
    "https://100.64.0.1/cgnat",
    "https://0.0.0.0/zero",
    "https://224.0.0.1/mcast",
    "https://255.255.255.255/bcast",
    "https://[::1]/loopback",
    "https://[::]/unspec",
    "https://[fc00::1]/ula",
    "https://[fd12:3456::1]/ula",
    "https://[fe80::1]/link-local",
    "https://[ff02::1]/multicast",
    "https://[::ffff:127.0.0.1]/mapped-loopback",
    "https://[::ffff:169.254.169.254]/mapped-imds",
    "https://[64:ff9b::10.0.0.1]/nat64-private",
    "https://localhost/v2/",
    "https://foo.localhost/v2/",
    "https://metadata.internal/compute",
    "https://printer.local/status",
    "https://2130706433/decimal-loopback",
    "https://0x7f000001/hex-loopback",
    "https://0177.0.0.1/octal-loopback",
    "http://registry-1.docker.io/v2/",
    "file:///etc/passwd",
    "https://user:pass@registry-1.docker.io/v2/",
  ]
  for u in blocked_urls {
    assert_true(
      validate_outbound_url(u, allow_private_upstream=false) is Err(_),
      msg="expected SSRF block for: " + u,
    )
  }
}

///|
test "ssrf: allows public HTTPS URLs and handles IPv6 public literals" {
  let allowed_urls = [
    "https://registry-1.docker.io/v2/library/nginx/manifests/latest",
    "https://ghcr.io/v2/owner/repo/blobs/sha256:abc",
    "https://pkg-containers.githubusercontent.com/blobs/123?sig=xyz",
    "https://1.1.1.1/blob",
    "https://8.8.8.8:8443/blob",
    "https://[2606:4700:4700::1111]/blob",
  ]
  for u in allowed_urls {
    assert_true(
      validate_outbound_url(u, allow_private_upstream=false) is Ok(_),
      msg="expected SSRF allow for: " + u,
    )
  }
}

///|
test "ssrf: redirect resolution handles relative paths and blocks HTTPS->HTTP downgrade" {
  let cur = match
    validate_outbound_url(
      "https://ghcr.io/v2/org/app/blobs/sha256:123",
      allow_private_upstream=false,
    ) {
    Ok(u) => u
    Err(_) => fail("unexpected error")
  }
  // Root-relative redirect preserves origin
  let r1 = resolve_redirect_url(cur, "/cdn/blob?sig=secret")
  assert_true(r1 is Ok(_))
  match r1 {
    Ok(u) => {
      assert_eq(u.origin, "https://ghcr.io")
      assert_eq(u.path_and_query, "/cdn/blob?sig=secret")
    }
    Err(_) => fail("unreachable")
  }
  // Scheme-relative redirect inherits https
  let r2 = resolve_redirect_url(cur, "//cdn.example.com/objects/xyz")
  assert_true(r2 is Ok(_))
  match r2 {
    Ok(u) => {
      assert_eq(u.scheme, "https")
      assert_eq(u.origin, "https://cdn.example.com")
    }
    Err(_) => fail("unreachable")
  }
  // HTTPS -> HTTP downgrade ALWAYS blocked, even in private-upstream test mode!
  let downgrade_prod = resolve_redirect_url(
    cur,
    "http://cdn.example.com/blob",
    allow_private_upstream=false,
  )
  assert_eq(downgrade_prod, Err(SsrfError::HttpsDowngrade))
  let downgrade_test = resolve_redirect_url(
    cur,
    "http://127.0.0.1:18083/blob",
    allow_private_upstream=true,
  )
  assert_eq(downgrade_test, Err(SsrfError::HttpsDowngrade))
  // Redirect to IMDS blocked in production mode
  let imds = resolve_redirect_url(
    cur,
    "https://169.254.169.254/latest/meta-data/",
    allow_private_upstream=false,
  )
  assert_true(imds is Err(SsrfError::BlockedIp(_)))
}

///|
test "ssrf: redact_url_for_log strips signed query strings and fragments" {
  assert_eq(
    redact_url_for_log(
      "https://cdn.example.com/blobs/sha256:abc?X-Amz-Signature=topsecret&token=123#frag",
    ),
    "https://cdn.example.com/blobs/sha256:abc",
  )
  assert_eq(
    redact_url_for_log("https://ghcr.io/v2/org/app/manifests/latest"),
    "https://ghcr.io/v2/org/app/manifests/latest",
  )
}
