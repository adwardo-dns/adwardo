FROM rust:1.101.0-alpine3.23@sha256:bb23459397cc77c1f1ba3b01b2ec60ac88b97ca4b8070f722828f49027aad1bd AS build

RUN apk add --no-cache musl-dev nodejs npm && npm install --global pnpm@10.32.1

WORKDIR /src

COPY crates/adwardo/ui/package.json crates/adwardo/ui/pnpm-lock.yaml crates/adwardo/ui/

RUN pnpm --dir crates/adwardo/ui install --frozen-lockfile

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

# Cache downloads only. Reusing compiled workspace files across builds can
# select an older binary when the source timestamps predate the cached output.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release -p adwardo \
    && mkdir -p /runtime/usr/local/bin \
    && cp target/release/adwardo /runtime/usr/local/bin/ \
    && mkdir -m 0700 /runtime/data && chown 65532:65532 /runtime/data

FROM scratch

COPY --from=build /runtime/ /
COPY LICENSE /usr/share/doc/adwardo/LICENSE
COPY docker/defaults.yaml /etc/adwardo/defaults.yaml

LABEL org.opencontainers.image.title="Adwardo" \
    org.opencontainers.image.description="Lightweight DNS filtering server with a built-in dashboard for routers and home networks." \
    org.opencontainers.image.url="https://github.com/adwardo-dns/adwardo" \
    org.opencontainers.image.documentation="https://github.com/adwardo-dns/adwardo#docker-compose" \
    org.opencontainers.image.source="https://github.com/adwardo-dns/adwardo" \
    org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.version="0.0.0"

USER 65532:65532

WORKDIR /data
VOLUME ["/data"]

EXPOSE 1053/udp 1053/tcp 3000/tcp

HEALTHCHECK --interval=30s --start-period=15s --start-interval=1s --timeout=3s \
    CMD ["/usr/local/bin/adwardo", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/adwardo"]
