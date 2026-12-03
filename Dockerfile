# syntax=docker/dockerfile:1
# Toolchain matches rust-toolchain.toml so rustup does not fetch another one.
FROM rust:1.92.0-bookworm AS build
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bins \
 && install -Dm755 target/release/hub-server /out/hub-server \
 && install -Dm755 target/release/hub-admin /out/hub-admin

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini ffmpeg \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home hub \
 && install -d -m 0700 -o hub -g hub /var/lib/hub/speech-media
COPY --from=build /out/hub-server /out/hub-admin /usr/local/bin/
USER hub
ENV HUB_CONFIG=/etc/hub/hub.toml
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["hub-server"]
