///|
test "lookup_registry covers built-in table, aliases, *.pkg.dev, and extra_registries" {
  let hub = @core.lookup_registry("docker.io")
  @test.assert_eq(
    hub,
    Some({
      canonical_host: "docker.io",
      api_base: "https://registry-1.docker.io",
      token_url: "https://auth.docker.io/token",
      service_name: "registry.docker.io",
      allow_managed_private: false,
      allow_passthrough: false,
    }),
  )
  @test.assert_eq(@core.lookup_registry("registry-1.docker.io"), hub)
  @test.assert_eq(@core.lookup_registry("index.docker.io"), hub)
  let ghcr = @core.lookup_registry("ghcr.io")
  @test.assert_eq(
    ghcr,
    Some({
      canonical_host: "ghcr.io",
      api_base: "https://ghcr.io",
      token_url: "https://ghcr.io/token",
      service_name: "ghcr.io",
      allow_managed_private: true,
      allow_passthrough: true,
    }),
  )
  for
    host in [
      "quay.io", "registry.k8s.io", "k8s.gcr.io", "mcr.microsoft.com", "gcr.io",
      "public.ecr.aws", "registry.gitlab.com", "nvcr.io", "us-docker.pkg.dev", "europe-west1-docker.pkg.dev",
    ] {
    @test.assert_eq(@core.lookup_registry(host) is Some(_), true)
  }
  @test.assert_eq(@core.lookup_registry("evil.com"), None)
  @test.assert_eq(@core.lookup_registry(".pkg.dev"), None)
  @test.assert_eq(@core.lookup_registry("localhost:5000"), None)
  @test.assert_eq(
    @core.lookup_registry("evil.com", extra_registries=["evil.com"]) is Some(_),
    true,
  )
  @test.assert_eq(
    @core.parse_extra_registries(" Custom.IO , , localhost:5000, reg.local "),
    ["custom.io", "reg.local"],
  )
}

///|
test "normalize_repo handles library/ normalization and registry allowlist" {
  @test.assert_eq(
    @core.normalize_repo("nginx"),
    Ok({ registry: "docker.io", repo: "library/nginx", }),
  )
  @test.assert_eq(
    @core.normalize_repo("library/nginx"),
    Ok({ registry: "docker.io", repo: "library/nginx", }),
  )
  @test.assert_eq(
    @core.normalize_repo("docker.io/nginx"),
    Ok({ registry: "docker.io", repo: "library/nginx", }),
  )
  @test.assert_eq(
    @core.normalize_repo("docker.io/library/nginx"),
    Ok({ registry: "docker.io", repo: "library/nginx", }),
  )
  @test.assert_eq(
    @core.normalize_repo("registry-1.docker.io/nginx"),
    Ok({ registry: "docker.io", repo: "library/nginx", }),
  )
  @test.assert_eq(
    @core.normalize_repo("myuser/myimg"),
    Ok({ registry: "docker.io", repo: "myuser/myimg", }),
  )
  @test.assert_eq(
    @core.normalize_repo("ghcr.io/owner/app"),
    Ok({ registry: "ghcr.io", repo: "owner/app", }),
  )
  @test.assert_eq(
    @core.normalize_repo("gcr.io/google.com/cloudsdktool/cloud-sdk"),
    Ok({ registry: "gcr.io", repo: "google.com/cloudsdktool/cloud-sdk", }),
  )
  @test.assert_eq(
    @core.normalize_repo("us-docker.pkg.dev/proj/repo/img"),
    Ok({ registry: "us-docker.pkg.dev", repo: "proj/repo/img", }),
  )
  // Pinned registry behavior (passthrough subdomain)
  @test.assert_eq(
    @core.normalize_repo("owner/app", pinned_registry=Some("ghcr.io")),
    Ok({ registry: "ghcr.io", repo: "owner/app", }),
  )
  @test.assert_eq(
    @core.normalize_repo("ghcr.io/owner/app", pinned_registry=Some("ghcr.io")),
    Ok({ registry: "ghcr.io", repo: "owner/app", }),
  )
  @test.assert_eq(
    @core.normalize_repo("quay.io/owner/app", pinned_registry=Some("ghcr.io")),
    Err(@core.RepoError::RegistryMismatch(expected="ghcr.io", got="quay.io")),
  )
  @test.assert_eq(
    @core.normalize_repo("evil.com/owner/app", pinned_registry=Some("ghcr.io")),
    Err(@core.RepoError::DisallowedRegistry("evil.com")),
  )
  // Traversal, empty segments, control chars, disallowed hosts
  @test.assert_eq(
    @core.normalize_repo("evil.com/x"),
    Err(@core.RepoError::DisallowedRegistry("evil.com")),
  )
  @test.assert_eq(
    @core.normalize_repo("127.0.0.1/x"),
    Err(@core.RepoError::DisallowedRegistry("127.0.0.1")),
  )
  @test.assert_eq(
    @core.normalize_repo(".."),
    Err(@core.RepoError::InvalidSegment("..")),
  )
  @test.assert_eq(
    @core.normalize_repo("library/../nginx"),
    Err(@core.RepoError::InvalidSegment("..")),
  )
  @test.assert_eq(
    @core.normalize_repo("ghcr.io/owner/../secret"),
    Err(@core.RepoError::InvalidSegment("..")),
  )
  @test.assert_eq(
    @core.normalize_repo("a//b"),
    Err(@core.RepoError::InvalidSegment("")),
  )
  @test.assert_eq(
    @core.normalize_repo("/nginx"),
    Err(@core.RepoError::InvalidSegment("")),
  )
  @test.assert_eq(
    @core.normalize_repo("nginx/"),
    Err(@core.RepoError::InvalidSegment("")),
  )
  @test.assert_eq(
    @core.normalize_repo("nginx\n"),
    Err(@core.RepoError::InvalidSegment("nginx\n")),
  )
  @test.assert_eq(@core.normalize_repo(""), Err(@core.RepoError::EmptyRepo))
  @test.assert_eq(
    @core.normalize_repo("ghcr.io"),
    Err(@core.RepoError::EmptyRepo),
  )
}

///|
test "parse_v2_path routes inline without 301 and blocks uploads/writes" {
  let apex = @core.HostMode::Apex
  let pass = @core.HostMode::PassthroughSubdomain(
    registry="ghcr.io",
    slug="alice",
  )
  @test.assert_eq(@core.parse_v2_path("/v2", apex), @core.V2Route::Ping)
  @test.assert_eq(@core.parse_v2_path("/v2/", apex), @core.V2Route::Ping)
  @test.assert_eq(@core.parse_v2_path("/v2/auth", apex), @core.V2Route::Auth)
  // Inline library/ normalization — NO 301!
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx/manifests/latest", apex),
    @core.V2Route::Manifest(
      registry="docker.io",
      repo="library/nginx",
      reference="latest",
    ),
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/docker.io/nginx/manifests/1.25-alpine", apex),
    @core.V2Route::Manifest(
      registry="docker.io",
      repo="library/nginx",
      reference="1.25-alpine",
    ),
  )
  let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  @test.assert_eq(
    @core.parse_v2_path("/v2/ghcr.io/owner/app/blobs/" + digest, apex),
    @core.V2Route::Blob(registry="ghcr.io", repo="owner/app", digest~),
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx/tags/list", apex),
    @core.V2Route::TagsList(registry="docker.io", repo="library/nginx"),
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/ghcr.io/owner/app/referrers/" + digest, apex),
    @core.V2Route::Referrers(registry="ghcr.io", repo="owner/app", digest~),
  )
  // Passthrough subdomain pins registry
  @test.assert_eq(
    @core.parse_v2_path("/v2/owner/private/manifests/v1", pass),
    @core.V2Route::Manifest(
      registry="ghcr.io",
      repo="owner/private",
      reference="v1",
    ),
  )
  // Disallowed registry
  @test.assert_eq(
    @core.parse_v2_path("/v2/evil.com/x/manifests/latest", apex),
    @core.V2Route::DisallowedRegistry(host="evil.com"),
  )
  // Uploads and catalog are NotFound
  @test.assert_eq(
    @core.parse_v2_path("/v2/library/nginx/blobs/uploads", apex),
    @core.V2Route::NotFound,
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/library/nginx/blobs/uploads/", apex),
    @core.V2Route::NotFound,
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/_catalog", apex),
    @core.V2Route::NotFound,
  )
  // Admin / Reserved / NotFound host modes cannot serve /v2
  @test.assert_eq(
    @core.parse_v2_path("/v2/", @core.HostMode::Admin),
    @core.V2Route::NotFound,
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/", @core.HostMode::Reserved),
    @core.V2Route::NotFound,
  )
  // MirrorSubdomain routes public multi-registry and inline library/
  let mirror = @core.HostMode::MirrorSubdomain(slug="alice")
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx/manifests/" + digest, mirror),
    @core.V2Route::Manifest(
      registry="docker.io",
      repo="library/nginx",
      reference=digest,
    ),
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/ghcr.io/cli/cli/manifests/latest", mirror),
    @core.V2Route::Manifest(
      registry="ghcr.io",
      repo="cli/cli",
      reference="latest",
    ),
  )
  // Extra registries allowlisted via extra_registries
  @test.assert_eq(
    @core.parse_v2_path("/v2/internal.corp/team/app/manifests/v2", apex, extra_registries=[
      "internal.corp",
    ]),
    @core.V2Route::Manifest(
      registry="internal.corp",
      repo="team/app",
      reference="v2",
    ),
  )
  // Invalid manifest references rejected
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx/manifests/..", apex),
    @core.V2Route::NotFound,
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx/manifests/-bad", apex),
    @core.V2Route::NotFound,
  )
  @test.assert_eq(
    @core.parse_v2_path("/v2/nginx%2fbad/manifests/latest", apex),
    @core.V2Route::NotFound,
  )
}

///|
test "is_allowed_v2_method and route_v2_request enforce read-only registry" {
  let manifest = @core.V2Route::Manifest(
    registry="docker.io",
    repo="library/nginx",
    reference="latest",
  )
  @test.assert_eq(@core.is_allowed_v2_method("GET", manifest), true)
  @test.assert_eq(@core.is_allowed_v2_method("HEAD", manifest), true)
  @test.assert_eq(@core.is_allowed_v2_method("get", manifest), true)
  for m in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
    @test.assert_eq(@core.is_allowed_v2_method(m, manifest), false)
  }
  @test.assert_eq(@core.is_allowed_v2_method("GET", @core.V2Route::Auth), true)
  @test.assert_eq(@core.is_allowed_v2_method("POST", @core.V2Route::Auth), true)
  @test.assert_eq(
    @core.is_allowed_v2_method("DELETE", @core.V2Route::Auth),
    false,
  )
  @test.assert_eq(
    @core.route_v2_request(
      "PUT",
      "/v2/library/nginx/manifests/latest",
      @core.HostMode::Apex,
    ),
    @core.V2Route::RejectedMethod,
  )
  @test.assert_eq(
    @core.route_v2_request(
      "DELETE",
      "/v2/library/nginx/manifests/latest",
      @core.HostMode::Apex,
    ),
    @core.V2Route::RejectedMethod,
  )
}
