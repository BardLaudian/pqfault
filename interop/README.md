# Reproducing the proxy interop test

`./interop/run.sh traefik|haproxy|nginx` starts the real server from its official Docker image with the config in this
directory, puts `pqfault proxy` in front of it with each fault, and probes it with curl built on OpenSSL 3.5
(it offers X25519MLKEM768 by default). Needs Docker and a `pqfault` binary (`PQFAULT=path`, else the one in `PATH`,
else `target/release/pqfault`). `IMAGE=traefik:v2.10.7 ./interop/run.sh traefik` pins another version.

`results/` holds the output of the last run. The certificate is generated on each run and thrown away.
Not covered here: Apache, Caddy, Envoy, Squid (see [docs/interop.md](../docs/interop.md)).
