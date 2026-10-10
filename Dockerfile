# syntax=docker/dockerfile:1

# Frontend: produce the Vite bundle that rust-embed compiles into the binary.
FROM node:22-bookworm-slim AS web
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Backend: build the single binary. rules/, templates/, examples/, data/attack/ and
# web/dist are all embedded at compile time via include_str!/rust-embed.
FROM rust:1-bookworm AS build
WORKDIR /app
COPY . .
# Must run after `COPY . .` so the built bundle wins over any local web/dist.
COPY --from=web /app/web/dist ./web/dist
RUN cargo build --release --locked

# Runtime: the binary embeds the UI and built-in resources, so no toolchain is needed.
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --user-group threatforge \
    && install -d -o threatforge -g threatforge /data
COPY --from=build /app/target/release/threat-forge /usr/local/bin/threat-forge
ENV THREAT_FORGE_HOME=/data \
    THREAT_FORGE_BIND=0.0.0.0:8080 \
    RUST_LOG=threat_forge=info,tower_http=info
USER threatforge
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
    CMD ["threat-forge", "health", "--bind", "127.0.0.1:8080"]
ENTRYPOINT ["threat-forge"]
CMD ["server"]
