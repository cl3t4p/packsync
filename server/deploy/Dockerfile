# Multi-stage Linux container for packsync-srv (shell-less, rootless distroless runtime)
# Both stages are pinned to matching Debian 12 (Bookworm) digests for ABI/glibc parity and reproducibility.
# For internet-facing HTTPS, place behind HA Nginx (see nginx.conf) or Caddy (see Caddyfile).
FROM rust:1.98-slim-bookworm@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# Shell-less, rootless runtime (UID/GID 65532:65532, includes libgcc_s + glibc + ca-certificates; zero shells/curl)
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=builder /src/target/release/packsync-srv /usr/local/bin/packsync-srv
VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/packsync-srv", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/packsync-srv"]
CMD ["serve", "--data", "/data", "--listen", "0.0.0.0:8080"]
