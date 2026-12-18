///|
test "parse_host_mode: exact apex match beats prefix collision" {
  // Regression test for old docker.mirror.example.com prefix collision bug!
  @test.assert_eq(
    @core.parse_host_mode(
      "docker.mirror.example.com", "docker.mirror.example.com",
    ),
    @core.HostMode::Apex,
  )
  @test.assert_eq(
    @core.parse_host_mode(
      "DOCKER.MIRROR.EXAMPLE.COM:443", "docker.mirror.example.com",
    ),
    @core.HostMode::Apex,
  )
  @test.assert_eq(
    @core.parse_host_mode(
      "docker.mirror.example.com.", "docker.mirror.example.com",
    ),
    @core.HostMode::Apex,
  )
  @test.assert_eq(
    @core.parse_host_mode("ghcr.example.com", "ghcr.example.com"),
    @core.HostMode::Apex,
  )
  @test.assert_eq(
    @core.parse_host_mode("localhost:8080", "localhost"),
    @core.HostMode::Apex,
  )
  @test.assert_eq(
    @core.parse_host_mode(
      "docker.mirror.example.com", "DOCKER.MIRROR.EXAMPLE.COM.",
    ),
    @core.HostMode::Apex,
  )
}

///|
test "parse_host_mode: admin, mirror, and ghcr passthrough subdomains" {
  let base = "docker.mirror.example.com"
  @test.assert_eq(
    @core.parse_host_mode("admin.docker.mirror.example.com", base),
    @core.HostMode::Admin,
  )
  @test.assert_eq(
    @core.parse_host_mode("ADMIN.docker.mirror.example.com:8443", base),
    @core.HostMode::Admin,
  )
  @test.assert_eq(
    @core.parse_host_mode("alice.docker.mirror.example.com", base),
    @core.HostMode::MirrorSubdomain(slug="alice"),
  )
  @test.assert_eq(
    @core.parse_host_mode("my-team-01.docker.mirror.example.com", base),
    @core.HostMode::MirrorSubdomain(slug="my-team-01"),
  )
  @test.assert_eq(
    @core.parse_host_mode("ghcr-alice.docker.mirror.example.com", base),
    @core.HostMode::PassthroughSubdomain(registry="ghcr.io", slug="alice"),
  )
  @test.assert_eq(
    @core.parse_host_mode("GHCR-Team-42.docker.mirror.example.com:443", base),
    @core.HostMode::PassthroughSubdomain(registry="ghcr.io", slug="team-42"),
  )
}

///|
test "parse_host_mode: reserved labels, reserved prefixes, and invalid hosts" {
  let base = "mirror.example.com"
  for
    label in [
      "www", "api", "ghcr", "docker", "dockerhub", "quay", "gcr", "k8s", "mcr", "ecr",
      "gitlab", "nvcr",
    ] {
    @test.assert_eq(
      @core.parse_host_mode(label + "." + base, base),
      @core.HostMode::Reserved,
    )
  }
  for
    prefix in [
      "docker-foo", "quay-foo", "gcr-foo", "k8s-foo", "mcr-foo", "ecr-foo", "gitlab-foo",
      "nvcr-foo", "ghcr-admin", "ghcr-docker-foo",
    ] {
    @test.assert_eq(
      @core.parse_host_mode(prefix + "." + base, base),
      @core.HostMode::Reserved,
    )
  }
  // Multi-level subdomains rejected
  @test.assert_eq(
    @core.parse_host_mode("a.b.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("sub.ghcr-alice.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  // Punycode rejected
  @test.assert_eq(
    @core.parse_host_mode("xn--bcher-kva.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("ghcr-xn--abc.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  // Suffix without dot boundary rejected
  @test.assert_eq(
    @core.parse_host_mode("fakemirror.example.com", base),
    @core.HostMode::NotFound,
  )
  // Malformed ghcr- slugs and ports rejected
  @test.assert_eq(
    @core.parse_host_mode("ghcr-.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("ghcr--bad.mirror.example.com", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("mirror.example.com:0", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("mirror.example.com:70000", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("mirror.example.com:abc", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("mirror.example.com..", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(
    @core.parse_host_mode("[::1]:8080", base),
    @core.HostMode::NotFound,
  )
  @test.assert_eq(@core.parse_host_mode("", base), @core.HostMode::NotFound)
}

///|
test "is_valid_new_slug enforces DNS label rules and reservations" {
  @test.assert_eq(@core.is_valid_new_slug("alice"), true)
  @test.assert_eq(@core.is_valid_new_slug("a"), true)
  @test.assert_eq(@core.is_valid_new_slug("team-123"), true)
  @test.assert_eq(@core.is_valid_new_slug("a".repeat(63)), true)
  @test.assert_eq(@core.is_valid_new_slug("a".repeat(64)), false)
  @test.assert_eq(@core.is_valid_new_slug(""), false)
  @test.assert_eq(@core.is_valid_new_slug("-bad"), false)
  @test.assert_eq(@core.is_valid_new_slug("bad-"), false)
  @test.assert_eq(@core.is_valid_new_slug("Bad"), false)
  @test.assert_eq(@core.is_valid_new_slug("bad.slug"), false)
  @test.assert_eq(@core.is_valid_new_slug("xn--puny"), false)
  // All reserved labels and prefixes must be rejected
  for
    s in [
      "admin", "www", "api", "ghcr", "docker", "dockerhub", "quay", "gcr", "k8s",
      "mcr", "ecr", "gitlab", "nvcr", "ghcr-x", "docker-x", "quay-x", "gcr-x", "k8s-x",
      "mcr-x", "ecr-x", "gitlab-x", "nvcr-x",
    ] {
    @test.assert_eq(@core.is_valid_new_slug(s), false)
  }
}
