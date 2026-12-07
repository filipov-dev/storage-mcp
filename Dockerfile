# storage-mcp in HTTP mode (`serve --http-config`).
#
#   docker build -t storage-mcp .
#   docker run --rm -p 127.0.0.1:8770:8770 \
#     -v "$PWD/http.toml:/etc/storage-mcp/http.toml:ro" \
#     -v "$PWD/policy.json:/etc/storage-mcp/policy.json:ro" \
#     -v "$PWD/credentials.toml:/run/secrets/storage-credentials:ro" \
#     storage-mcp
#
# HTTP settings live in http.toml (copy http.example.toml); it must be readable
# by container uid 10001. Only SHA-256 hashes of client MCP tokens are stored
# in http.toml; clients send tokens via `Authorization: Bearer <token>`.
#
# Container credentials are mounted as a secret (/run/secrets/storage-credentials)
# with mode 0600 or 0400 owned by uid 10001. Tree access rules are loaded from
# `policy_file` (or fail-closed empty policy if omitted).

ARG RUST_VERSION=1.88
ARG ALPINE_VERSION=3.22

FROM docker.io/library/rust:${RUST_VERSION}-alpine${ALPINE_VERSION} AS build

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ENV CARGO_PROFILE_RELEASE_STRIP=symbols \
    CARGO_TERM_COLOR=never
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p storage-mcp \
    && cp target/release/storage-mcp /usr/local/bin/storage-mcp
RUN if ldd /usr/local/bin/storage-mcp >/dev/null 2>&1; then \
        echo "storage-mcp is dynamically linked" >&2; exit 1; \
    fi

FROM docker.io/library/alpine:${ALPINE_VERSION}

RUN apk add --no-cache ca-certificates \
    && adduser -D -H -u 10001 -s /sbin/nologin storage \
    && mkdir -p /etc/storage-mcp /var/lib/storage-mcp/journal \
    && chown -R 10001:10001 /var/lib/storage-mcp

COPY --from=build /usr/local/bin/storage-mcp /usr/local/bin/storage-mcp
RUN /usr/local/bin/storage-mcp --version

USER 10001:10001
EXPOSE 8770

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8770/health || exit 1

ENTRYPOINT ["/usr/local/bin/storage-mcp"]
CMD ["serve", "--http-config", "/etc/storage-mcp/http.toml"]
