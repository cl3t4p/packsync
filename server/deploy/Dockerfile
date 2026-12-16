# Multi-stage Linux container for packsync-srv (built-in static server / CLI)
# For internet-facing HTTPS, place behind Caddy (see Caddyfile) or nginx (see nginx.conf).
FROM rust:1.98-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin packsync
COPY --from=builder /src/target/release/packsync-srv /usr/local/bin/packsync-srv
VOLUME ["/data"]
EXPOSE 8080
USER packsync
ENTRYPOINT ["/usr/local/bin/packsync-srv"]
CMD ["serve", "--data", "/data", "--listen", "0.0.0.0:8080"]
