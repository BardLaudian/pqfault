# Reproducing the proxy interop test

`./interop/run.sh traefik|haproxy|nginx|apache|caddy|envoy` starts the real server from its official Docker image with the config in this
directory, puts `pqfault proxy` in front of it with each fault, and probes it with curl built on OpenSSL 3.5
(it offers X25519MLKEM768 by default). Needs Docker and a `pqfault` binary (`PQFAULT=path`, else the one in `PATH`,
else `target/release/pqfault`). `IMAGE=traefik:v2.10.7 ./interop/run.sh traefik` pins another version (Envoy has no `latest` tag; the default is `v1.40.2`).
The `*-old.txt` results were run with Traefik v2.10.7, HAProxy 2.8, nginx 1.18, httpd 2.4.46, Caddy 2.6 and Envoy v1.27.0.

`results/` holds the output of the last run. The certificate is generated on each run and thrown away.
`./interop/squid.sh` does the same for Squid (curl -> Squid -> `pqfault proxy` -> Caddy) in its three `ssl_bump` modes; the faults hit Squid's leg to the origin.
Not covered here: Tailscale and cloudflared (see [docs/interop.md](../docs/interop.md)).
