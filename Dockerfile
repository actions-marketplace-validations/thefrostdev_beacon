# Build Beacon Firewall from source. The engine has zero external crates,
# so the build runs fully offline.
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY engine ./engine
RUN cargo build --release --offline --bin beacon-core

# Minimal runtime. beacon-core is pure Rust and needs no extra packages.
FROM debian:bookworm-slim
COPY --from=builder /src/target/release/beacon-core /usr/local/bin/beacon-core
ENTRYPOINT ["beacon-core"]
CMD ["--help"]
