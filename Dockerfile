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
    && cp target/release/adwardo /adwardo

FROM busybox:1.37-musl@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d
RUN mkdir -m 0700 /data && chown 65532:65532 /data
COPY --from=build /adwardo /usr/local/bin/adwardo
COPY LICENSE /usr/share/doc/adwardo/LICENSE
USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
EXPOSE 1053/udp 1053/tcp 3000/tcp
ENTRYPOINT ["adwardo", "--container"]
