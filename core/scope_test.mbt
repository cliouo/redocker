///|
test "parse_scopes handles empty login ping, multi-scope, normalization, and deduplication" {
  @test.assert_eq(@core.parse_scopes([]), @core.ParsedScopes::LoginPing)
  @test.assert_eq(
    @core.parse_scopes(["", "   "]),
    @core.ParsedScopes::LoginPing,
  )
  // Space-separated + repeated params + push/delete/* stripping + deduplication
  @test.assert_eq(
    @core.parse_scopes([
      "repository:nginx:pull,push repository:docker.io/library/nginx:pull,delete,*",
      "repository:alpine:pull",
    ]),
    @core.ParsedScopes::PullRepos(registry="docker.io", repos=[
      "library/nginx", "library/alpine",
    ]),
  )
  @test.assert_eq(
    @core.format_pull_scopes(["library/nginx", "library/alpine"]),
    ["repository:library/nginx:pull", "repository:library/alpine:pull"],
  )
}

///|
test "parse_scopes strips push/delete/* and rejects non-pull or dangerous scopes" {
  // push-only -> empty after intersecting with ["pull"]
  @test.assert_eq(
    @core.parse_scopes(["repository:library/nginx:push"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::EmptyActions("repository:library/nginx:push"),
    ),
  )
  // delete-only -> rejected
  @test.assert_eq(
    @core.parse_scopes(["repository:library/nginx:delete"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::EmptyActions("repository:library/nginx:delete"),
    ),
  )
  // wildcard '*' stripped -> empty -> rejected
  @test.assert_eq(
    @core.parse_scopes(["repository:library/nginx:*"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::EmptyActions("repository:library/nginx:*"),
    ),
  )
  // registry:catalog:* rejected
  @test.assert_eq(
    @core.parse_scopes(["registry:catalog:*"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::UnsupportedResourceType("registry"),
    ),
  )
  // Mixed registries rejected
  @test.assert_eq(
    @core.parse_scopes([
      "repository:nginx:pull", "repository:ghcr.io/owner/app:pull",
    ]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::MixedRegistries(first="docker.io", other="ghcr.io"),
    ),
  )
  // Disallowed registry rejected
  @test.assert_eq(
    @core.parse_scopes(["repository:evil.com/foo/bar:pull"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::DisallowedRegistry("evil.com"),
    ),
  )
  // Pinned passthrough host rejects other registry
  @test.assert_eq(
    @core.parse_scopes_for_host(
      ["repository:owner/app:pull"],
      @core.HostMode::PassthroughSubdomain(registry="ghcr.io", slug="alice"),
    ),
    @core.ParsedScopes::PullRepos(registry="ghcr.io", repos=["owner/app"]),
  )
  @test.assert_eq(
    @core.parse_scopes_for_host(
      ["repository:docker.io/nginx:pull"],
      @core.HostMode::PassthroughSubdomain(registry="ghcr.io", slug="alice"),
    ),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::DisallowedRegistry("docker.io"),
    ),
  )
}

///|
test "parse_scopes enforces max count (16) and max total length (2048)" {
  let many : Array[String] = []
  for i in 0..<17 {
    many.push("repository:org/repo" + i.to_string() + ":pull")
  }
  @test.assert_eq(
    @core.parse_scopes(many),
    @core.ParsedScopes::ScopeError(@core.ScopeErrorKind::TooManyScopes),
  )
  let huge = "repository:nginx:pull " + "a".repeat(2040)
  @test.assert_eq(
    @core.parse_scopes([huge]),
    @core.ParsedScopes::ScopeError(@core.ScopeErrorKind::ScopeTooLong),
  )
  // Malformed syntax, trailing comma, traversal, control chars, disallowed host mode
  @test.assert_eq(
    @core.parse_scopes(["repository:nginx"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::InvalidSyntax("repository:nginx"),
    ),
  )
  @test.assert_eq(
    @core.parse_scopes(["repository:nginx:pull,"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::InvalidSyntax("repository:nginx:pull,"),
    ),
  )
  @test.assert_eq(
    @core.parse_scopes(["repository:library/../nginx:pull"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::InvalidRepo("library/../nginx"),
    ),
  )
  @test.assert_eq(
    @core.parse_scopes(["repository:nginx:pull\n"]),
    @core.ParsedScopes::ScopeError(
      @core.ScopeErrorKind::InvalidSyntax("repository:nginx:pull\n"),
    ),
  )
  @test.assert_eq(
    @core.parse_scopes_for_host(
      ["repository:nginx:pull"],
      @core.HostMode::Admin,
    )
    is @core.ParsedScopes::ScopeError(_),
    true,
  )
}
