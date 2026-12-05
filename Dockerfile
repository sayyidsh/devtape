FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE NOTICE README.md ./
COPY crates ./crates
COPY spec ./spec
ENV CARGO_INCREMENTAL=0
RUN cargo build --locked --release -p devtape-cli

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data
COPY --from=builder /src/target/release/devtape /usr/local/bin/devtape
RUN devtape sessions --db /data/sessions.db >/dev/null
ENTRYPOINT ["devtape", "mcp", "--live", "--db", "/data/sessions.db"]
