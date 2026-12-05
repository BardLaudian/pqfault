# Reproducing the proxy interop test

`./interop/run.sh traefik|haproxy|nginx|apache|caddy|envoy` starts the real server from its official Docker image with the config in this
directory, puts `pqfault proxy` in front of it with each fault, and probes it with curl built on OpenSSL 3.5
(it offers X25519MLKEM768 by default). Needs Docker and a `pqfault` binary (`PQFAULT=path`, else the one in `PATH`,
else `target/release/pqfault`). `IMAGE=traefik:v2.10.7 ./interop/run.sh traefik` pins another version (Envoy has no `latest` tag; the default is `v1.40.2`).
The `*-old.txt` results were run with Traefik v2.10.7, HAProxy 2.8, nginx 1.18, httpd 2.4.46, Caddy 2.6 and Envoy v1.27.0.

`results/` holds the output of the last run. The certificate is generated on each run and thrown away.
`./interop/personas.sh` runs curl and `openssl s_client` against the four personas and `./interop/firefox.sh` runs headless Firefox with ML-KEM on and off against `first-segment-only`.
`./interop/inspect.sh haproxy|nginx` runs HAProxy and nginx in TCP mode reading the ClientHello to route by SNI (no TLS termination).
`./interop/squid.sh` does the same for Squid (curl -> Squid -> `pqfault proxy` -> Caddy) in its three `ssl_bump` modes; the faults hit Squid's leg to the origin.
`./interop/cloudflared.sh` points a real cloudflared at pqfault as its "edge" (TLS client only, no real tunnel) and `./interop/tailscale.sh`
runs two Tailscale nodes against a local Headscale; both need Docker, and the second needs `/dev/net/tun` and `NET_ADMIN`.
`./interop/opnsense.sh` boots a stock OPNsense 26.7 under QEMU (no KVM needed, but slow: about 4 minutes, ~3 GB cache, privileged container) with a curl client
on its LAN and `pqfault serve` behind its NAT. `./interop/pfsense.sh` does the same with pfSense CE 2.7.2, installing it first (about 10 more minutes, ~4 GB cache). Results for all of them are in `results/`.
