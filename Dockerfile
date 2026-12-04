FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:stable-slim
COPY --from=build /src/target/release/pqfault /usr/local/bin/pqfault
COPY scenarios /scenarios
# Unprivileged: the default port 4433 is above 1024, so no root is needed. Binding a port below 1024 needs
# `--user root` or `--cap-add NET_BIND_SERVICE` plus `--sysctl net.ipv4.ip_unprivileged_port_start=0`.
RUN useradd --system --no-create-home --uid 10001 pqfault
USER pqfault
# Listens on all interfaces so the container is reachable; override with --listen.
ENTRYPOINT ["pqfault"]
CMD ["serve", "--listen", "0.0.0.0:4433", "--persona", "first-segment-only"]
