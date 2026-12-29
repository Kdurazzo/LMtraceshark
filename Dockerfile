# Copyright 2026 Ken@Durazzo.us
# SPDX-License-Identifier: Apache-2.0
#
# Multi-stage hardened container build:
#   Stage 1: Build React/TypeScript Web UI bundle
#   Stage 2: Compile static-friendly Rust binary embedding frontend/dist
#   Stage 3: Minimal non-root Debian slim runtime with read-only rootfs support

FROM node:22-alpine AS ui-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM rust:1.86-slim-bookworm AS rust-builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY --from=ui-builder /build/frontend/dist ./frontend/dist
RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 traceshark \
    && useradd --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin traceshark \
    && mkdir -p /data/ledger /data/keys \
    && chown -R 10001:10001 /data

COPY --from=rust-builder /build/target/release/traceshark /usr/local/bin/traceshark

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 9740 4317

ENV TRACESHARK_HOST=0.0.0.0 \
    TRACESHARK_PORT=9740 \
    TRACESHARK_OTLP_GRPC_PORT=4317 \
    TRACESHARK_DATA_DIR=/data \
    RUST_LOG=traceshark=info

ENTRYPOINT ["/usr/local/bin/traceshark"]
CMD ["serve"]
