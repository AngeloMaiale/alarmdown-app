# syntax=docker/dockerfile:1.7

ARG BIN_NAME=api

FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ARG BIN_NAME
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bin "${BIN_NAME}" \
    && cp "/app/target/release/${BIN_NAME}" /app/alarmdown-service

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
WORKDIR /app
COPY --from=builder /app/alarmdown-service /usr/local/bin/alarmdown-service
COPY migrations ./migrations
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/alarmdown-service"]
