# syntax=docker/dockerfile:1.7
# Multi-stage Linux Docker image for AmericasM dedicated multiplayer stack:
# - americasm-server  (UDP game server + SQLite WAL + Lua 5.4 + Admin REST API)
# - americasm-webpanel (Admin Control Web Panel)

FROM rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release --locked \
    -p americasm-server \
    -p americasm-webpanel

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 americasm \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/americasm --create-home --shell /usr/sbin/nologin americasm \
    && mkdir -p /var/lib/americasm/data /var/lib/americasm/resources \
    && chown -R 10001:10001 /var/lib/americasm

COPY --from=builder /src/target/release/americasm-server /usr/local/bin/americasm-server
COPY --from=builder /src/target/release/americasm-webpanel /usr/local/bin/americasm-webpanel
COPY --chown=10001:10001 resources/ /var/lib/americasm/resources/

WORKDIR /var/lib/americasm/data
USER 10001:10001

EXPOSE 30120/udp 30120/tcp 30122/tcp 30123/tcp 30140/tcp

ENTRYPOINT ["/usr/local/bin/americasm-server"]
CMD ["--bind", "0.0.0.0:30120", "--resources-dir", "/var/lib/americasm/resources"]
