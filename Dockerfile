# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /app

# Copy workspace manifests, lockfile, and source
COPY Cargo.toml Cargo.lock ./
COPY crates/oubliette-core/Cargo.toml crates/oubliette-core/Cargo.toml
COPY crates/oubliette-server/Cargo.toml crates/oubliette-server/Cargo.toml
COPY crates/oubliette-core/src crates/oubliette-core/src
COPY crates/oubliette-server/src crates/oubliette-server/src
COPY crates/oubliette-server/migrations crates/oubliette-server/migrations

RUN cargo build --release --locked --bin oubliette-server

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --create-home oubliette \
    && mkdir -p /data \
    && chown -R oubliette:oubliette /data

COPY --from=builder /app/target/release/oubliette-server /usr/local/bin/oubliette-server

USER oubliette
WORKDIR /data

ENV OUBLIETTE_HOST=0.0.0.0
ENV OUBLIETTE_PORT=8443
ENV DATABASE_URL=sqlite:///data/oubliette.db?mode=rwc

EXPOSE 8443
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8443/health || exit 1

ENTRYPOINT ["/usr/local/bin/oubliette-server"]
