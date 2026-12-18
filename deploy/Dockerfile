# syntax=docker/dockerfile:1
#
# Self-hosted redocker v2 server image (Linux).
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t redocker-server .
#
# Stage 1 compiles the web UI (JS target), embeds it into the server, and
# builds the native server binary. Stage 2 ships only the binary plus the
# minimal runtime libraries it needs.

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS builder

# MoonBit toolchain version. Defaults to the latest release; pin an exact
# version for reproducible builds, e.g.
#   docker build --build-arg MOONBIT_VERSION=<version> -f deploy/Dockerfile .
ARG MOONBIT_VERSION=latest

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/root/.moon/bin:${PATH}"

# Build dependencies:
#   curl, ca-certificates       -> fetching the MoonBit toolchain / dependencies
#   gcc, libc6-dev              -> native (C) backend linker/toolchain
#   libsqlite3-dev              -> SQLite C headers for server FFI
#   libssl-dev, pkg-config      -> OpenSSL C headers / library detection
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        gcc \
        libc6-dev \
        libsqlite3-dev \
        libssl-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Install the MoonBit toolchain into /root/.moon (moon, moonc, runtime libs).
# The installer requires bash (the image's default /bin/sh is dash).
RUN curl -fsSL https://cli.moonbitlang.com/install/unix.sh -o /tmp/moonbit-install.sh \
    && MOONBIT_INSTALL_VERSION="${MOONBIT_VERSION}" bash /tmp/moonbit-install.sh \
    && rm -f /tmp/moonbit-install.sh \
    && moon version

WORKDIR /src

# Copy the repository (moon.mod, core/, web/, server/, vercel_bridge/,
# scripts/, ...). MoonBit dependencies are resolved by `moon build`.
COPY . .

# 1. Build the web frontend to JS, then embed web/index.html, web/styles.css
#    and the compiled JS into server/assets.mbt.
# 2. Build the native server binary (links SQLite + OpenSSL).
RUN moon build --target js --release web \
    && bash scripts/build-assets.sh --server-only \
    && moon build --target native --release server

# Collect the compiled native binary into a fixed path for stage 2.
# MoonBit names native executables `server.exe` (also on Linux); accept the
# extension-less name as a fallback.
RUN set -eu; \
    bin="$(find _build/native/release/build/server -maxdepth 1 -type f \( -name 'server' -o -name 'server.exe' \) | head -n 1)"; \
    if [ -z "$bin" ]; then \
        echo "error: native server binary not found under _build/native/release/build/server" >&2; \
        exit 1; \
    fi; \
    install -D -m 0755 "$bin" /out/redocker-server

# ---------------------------------------------------------------------------
# Stage 2: minimal runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive

# Runtime dependencies ONLY:
#   libsqlite3-0, libssl3  -> shared libraries for the native binary
#   ca-certificates        -> outbound HTTPS to upstream registries
#   sqlite3                -> CLI for `.backup` / maintenance
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libsqlite3-0 \
        libssl3 \
        ca-certificates \
        sqlite3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 redocker \
    && useradd --uid 10001 --gid redocker --no-create-home \
        --home-dir /data --shell /usr/sbin/nologin redocker \
    && mkdir -p /data \
    && chown redocker:redocker /data \
    && chmod 0750 /data

COPY --from=builder /out/redocker-server /usr/local/bin/redocker-server
RUN chmod 0755 /usr/local/bin/redocker-server

USER redocker
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/redocker-server"]
