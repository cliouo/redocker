# syntax=docker/dockerfile:1
#
# Custom Caddy image for self-hosted redocker v2.
#
# IMPORTANT: the official `caddy:2` image does NOT ship any DNS provider
# modules (Cloudflare, Aliyun, ...). ACME DNS-01 validation -- required for
# wildcard certificates such as *.docker.mirror.example.com -- therefore needs
# a DNS provider compiled into the Caddy binary. `xcaddy` builds that custom
# binary on top of the official base image.
#
# Default build: Cloudflare DNS provider (matches deploy/Caddyfile.example).
#
# Aliyun DNS instead: replace or add the plugin below with
#   --with github.com/caddy-dns/alidns
# and update the `tls` block in deploy/Caddyfile to use `dns alidns { ... }`
# (see the comments in deploy/Caddyfile.example).

FROM caddy:2-builder AS builder

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    xcaddy build \
        --with github.com/caddy-dns/cloudflare

FROM caddy:2

COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Fail the image build early if the DNS provider plugin is missing.
RUN caddy list-modules | grep -q 'dns\.providers\.cloudflare'
