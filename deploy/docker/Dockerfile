# syntax=docker/dockerfile:1.7
# AmericasM V3 Production Multi-Stage Dockerfile
# Supports linux/amd64 and linux/arm64 via Buildx (`docker buildx build --platform linux/amd64,linux/arm64`).

FROM rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release --locked -p americasm-server

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 americasm \
    && useradd --uid 10001 --gid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin americasm \
    && mkdir -p /data /opt/americasm/resources /opt/americasm/custom-resources \
    && chown -R 10001:10001 /data /opt/americasm

COPY --from=builder /src/target/release/americasm-server /usr/local/bin/americasm-server
COPY --chown=10001:10001 resources/ /opt/americasm/resources/
COPY --chown=10001:10001 server.example.toml /opt/americasm/server.example.toml
COPY --chown=10001:10001 server.example.cfg /opt/americasm/server.example.cfg

# Startup preflight validates /data ownership/writability and detects accidentally empty resource mounts.
RUN cat <<'EOF' >/usr/local/bin/americasm-entrypoint.sh
#!/bin/sh
set -eu
if [ ! -d /data ] || [ ! -w /data ]; then
    echo "ERROR: /data is not writable by uid $(id -u). Use a named Docker volume (americasm_data:/data) or chown host directory to 10001:10001." >&2
    exit 1
fi
res_dir="/opt/americasm/resources"
prev=""
for arg in "$@"; do
    if [ "$prev" = "--resources-dir" ]; then
        res_dir="$arg"
        break
    fi
    prev="$arg"
done
if [ ! -d "$res_dir" ] || [ ! -r "$res_dir" ]; then
    echo "ERROR: resources directory '$res_dir' does not exist or is unreadable." >&2
    exit 1
fi
if [ "$res_dir" = "/opt/americasm/resources" ] && [ -z "$(ls -A "$res_dir" 2>/dev/null)" ]; then
    echo "ERROR: bundled /opt/americasm/resources appears empty (check for an empty host bind mount masking the image pack)." >&2
    exit 1
fi
exec /usr/local/bin/americasm-server "$@"
EOF
RUN chmod 0755 /usr/local/bin/americasm-entrypoint.sh

WORKDIR /data
VOLUME ["/data"]

USER 10001:10001

# 30120/udp: Game protocol & voice
# 30120/tcp: connect page for browsers
# 30122/tcp: BLAKE3 HTTP resource asset delivery
# 40120/tcp: Built-in Web Admin Panel
EXPOSE 30120/udp 30120/tcp 30122/tcp 40120/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD sh -c 'curl -fsS --max-time 3 "http://127.0.0.1:${WEBPANEL_PORT:-40120}/health" >/dev/null 2>&1' || exit 1

ENTRYPOINT ["/usr/local/bin/americasm-entrypoint.sh"]
# No --config: /data/server.toml is used when there is one, else /data/server.cfg (created on
# the first start).
CMD [ \
    "--bind", "0.0.0.0:30120", \
    "--asset-http-bind", "0.0.0.0:30122", \
    "--web-panel-bind", "0.0.0.0:40120", \
    "--resources-dir", "/opt/americasm/resources", \
    "--non-interactive" \
]
