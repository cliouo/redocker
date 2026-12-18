///|
fn mk_key(
  user_id~ : Int64,
  kind~ : @core.KeyKind,
  enabled~ : Bool = true,
  owner_enabled~ : Bool = true,
  slug~ : String? = None,
  share_registry~ : String? = None,
  share_repository~ : String? = None,
  bound_upstream_cred_id~ : Int64? = None,
) -> @core.KeyContext {
  {
    key_id: 1L,
    user_id,
    kind,
    enabled,
    owner_enabled,
    slug,
    share_registry,
    share_repository,
    bound_upstream_cred_id,
  }
}

///|
test "policy: Mirror key NEVER accesses managed private PAT" {
  let creds : Array[@core.UserCredRecord] = [
    {
      cred_id: 10L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "",
      enabled: true,
    },
    {
      cred_id: 11L,
      user_id: 1L,
      registry: "docker.io",
      repo_prefix: "",
      enabled: true,
    },
  ]
  let mirror_key = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Mirror,
    slug=Some("alice"),
  )
  let host = @core.HostMode::MirrorSubdomain(slug="alice")
  // Docker Hub gets GlobalDockerHubFallback when enabled, else Anonymous — NEVER ManagedCred(11)
  @test.assert_eq(
    @core.decide_upstream_policy(
      host, mirror_key, "docker.io", "library/nginx", creds, true,
    ),
    @core.UpstreamCredPolicy::GlobalDockerHubFallback,
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      host, mirror_key, "docker.io", "library/nginx", creds, false,
    ),
    @core.UpstreamCredPolicy::Anonymous,
  )
  // GHCR on Mirror subdomain is strictly Anonymous — NEVER ManagedCred(10)!
  @test.assert_eq(
    @core.decide_upstream_policy(
      host, mirror_key, "ghcr.io", "owner/private", creds, true,
    ),
    @core.UpstreamCredPolicy::Anonymous,
  )
  // Wrong slug is denied
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::MirrorSubdomain(slug="bob"),
      mirror_key,
      "docker.io",
      "library/nginx",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
}

///|
test "policy: PassthroughSubdomain only allows ClientPassthrough for matching slug & registry" {
  let key = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Passthrough,
    slug=Some("alice"),
  )
  let host = @core.HostMode::PassthroughSubdomain(
    registry="ghcr.io",
    slug="alice",
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      host,
      key,
      "ghcr.io",
      "owner/private",
      [],
      true,
    ),
    @core.UpstreamCredPolicy::ClientPassthrough,
  )
  // Mismatched registry -> Deny
  @test.assert_eq(
    @core.decide_upstream_policy(
      host,
      key,
      "docker.io",
      "library/nginx",
      [],
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Mismatched slug -> Deny
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::PassthroughSubdomain(registry="ghcr.io", slug="bob"),
      key,
      "ghcr.io",
      "owner/private",
      [],
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
}

///|
test "policy: Share key requires exact repo match and active bound cred with NO fallback" {
  let creds : Array[@core.UserCredRecord] = [
    {
      cred_id: 20L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "",
      enabled: true,
    },
    {
      cred_id: 21L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "myorg",
      enabled: false,
    },
    {
      cred_id: 22L,
      user_id: 2L,
      registry: "ghcr.io",
      repo_prefix: "",
      enabled: true,
    },
  ]
  let share = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Share,
    share_registry=Some("ghcr.io"),
    share_repository=Some("myorg/secret-app"),
    bound_upstream_cred_id=Some(20L),
  )
  // Exact match succeeds
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share,
      "ghcr.io",
      "myorg/secret-app",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=20L),
  )
  // Different repo or prefix-extended repo -> Deny (NO fallback to personal cred 20!)
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share,
      "ghcr.io",
      "myorg/other-app",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share,
      "ghcr.io",
      "myorg/secret-app-2",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Different registry -> Deny (NO fallback to global Docker Hub!)
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share,
      "docker.io",
      "library/nginx",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Bound cred disabled -> Deny (NO fallback to user's active cred 20!)
  let share_disabled_cred = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Share,
    share_registry=Some("ghcr.io"),
    share_repository=Some("myorg/secret-app"),
    bound_upstream_cred_id=Some(21L),
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share_disabled_cred,
      "ghcr.io",
      "myorg/secret-app",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Bound cred belongs to another user -> Deny!
  let share_wrong_owner_cred = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Share,
    share_registry=Some("ghcr.io"),
    share_repository=Some("myorg/secret-app"),
    bound_upstream_cred_id=Some(22L),
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share_wrong_owner_cred,
      "ghcr.io",
      "myorg/secret-app",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Owner disabled -> Deny!
  let share_disabled_owner = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Share,
    owner_enabled=false,
    share_registry=Some("ghcr.io"),
    share_repository=Some("myorg/secret-app"),
    bound_upstream_cred_id=Some(20L),
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      share_disabled_owner,
      "ghcr.io",
      "myorg/secret-app",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
}

///|
test "policy: Personal key longest prefix match, segment boundary, and cross-user isolation" {
  let creds : Array[@core.UserCredRecord] = [
    // User 1 default GHCR cred
    {
      cred_id: 100L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "",
      enabled: true,
    },
    // User 1 org-scoped cred
    {
      cred_id: 101L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "acme",
      enabled: true,
    },
    // User 1 repo-scoped cred (longest)
    {
      cred_id: 102L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "acme/payments",
      enabled: true,
    },
    // User 2 more-specific cred — MUST NEVER be selected for User 1!
    {
      cred_id: 200L,
      user_id: 2L,
      registry: "ghcr.io",
      repo_prefix: "acme/payments/api",
      enabled: true,
    },
    // User 2 default cred — User 3 has no creds and must not touch User 2's
    {
      cred_id: 201L,
      user_id: 2L,
      registry: "ghcr.io",
      repo_prefix: "",
      enabled: true,
    },
  ]
  let u1 = mk_key(user_id=1L, kind=@core.KeyKind::Personal)
  let u3 = mk_key(user_id=3L, kind=@core.KeyKind::Personal)
  // Longest match wins for user 1
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      "acme/payments/api",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=102L),
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      "acme/web",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=101L),
  )
  // Segment boundary: "acme-evil/web" must NOT match "acme" prefix; falls back to user 1's empty default
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      "acme-evil/web",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=100L),
  )
  // Cross-user isolation: User 3 has no GHCR creds -> Anonymous (never touches user 1 or 2)
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u3,
      "ghcr.io",
      "acme/payments/api",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::Anonymous,
  )
  // Docker Hub fallback for Personal key without docker.io cred
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u3,
      "docker.io",
      "library/nginx",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::GlobalDockerHubFallback,
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u3,
      "docker.io",
      "library/nginx",
      creds,
      false,
    ),
    @core.UpstreamCredPolicy::Anonymous,
  )
  // Personal key rejected on MirrorSubdomain and PassthroughSubdomain
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::MirrorSubdomain(slug="alice"),
      u1,
      "ghcr.io",
      "acme/web",
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  // Multi-scope conflicting creds rejected
  @test.assert_eq(
    @core.decide_upstream_policy_multi(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      ["acme/payments/api", "acme/web"],
      creds,
      true,
    )
    is @core.UpstreamCredPolicy::Deny(..),
    true,
  )
  @test.assert_eq(
    @core.decide_upstream_policy_multi(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      ["acme/web", "acme/worker"],
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=101L),
  )
  // Disabled key rejected immediately
  let disabled_u1 = mk_key(
    user_id=1L,
    kind=@core.KeyKind::Personal,
    enabled=false,
  )
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      disabled_u1,
      "ghcr.io",
      "acme/web",
      creds,
      true,
    ),
    @core.UpstreamCredPolicy::Deny(
      code="UNAUTHORIZED",
      reason="key is disabled",
    ),
  )
  // Disabled more-specific cred is skipped in favor of enabled less-specific cred
  let creds_with_disabled : Array[@core.UserCredRecord] = [
    {
      cred_id: 300L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "acme",
      enabled: true,
    },
    {
      cred_id: 301L,
      user_id: 1L,
      registry: "ghcr.io",
      repo_prefix: "acme/payments",
      enabled: false,
    },
  ]
  @test.assert_eq(
    @core.decide_upstream_policy(
      @core.HostMode::Apex,
      u1,
      "ghcr.io",
      "acme/payments",
      creds_with_disabled,
      true,
    ),
    @core.UpstreamCredPolicy::ManagedCred(cred_id=300L),
  )
}
