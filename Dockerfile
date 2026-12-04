FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:stable-slim
COPY --from=build /src/target/release/pqfault /usr/local/bin/pqfault
COPY scenarios /scenarios
# Listens on all interfaces so the container is reachable; override with --listen.
ENTRYPOINT ["pqfault"]
CMD ["serve", "--listen", "0.0.0.0:4433", "--persona", "first-segment-only"]
