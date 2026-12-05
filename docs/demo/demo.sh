#!/usr/bin/env bash
# The session recorded in quickstart.cast (asciinema rec -c "bash docs/demo/demo.sh"): the README quick start, run for real.
# `curl` is a function that runs curl 8.23 / OpenSSL 3.5 (Alpine, ML-KEM by default) in a container on the host network.
set -u
PQFAULT=${PQFAULT:-pqfault}
docker run -d --rm --name pqf-demo --network host alpine:3.25.0 sh -c 'apk add -q curl && sleep 600' >/dev/null
for _ in $(seq 100); do docker exec pqf-demo which curl >/dev/null 2>&1 && break; sleep 0.3; done
curl() { docker exec pqf-demo curl "$@"; }
type_() { printf '\033[1;32m$\033[0m '; for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}"; sleep 0.03; done; sleep 0.4; printf '\n'; }
clear
type_ "pqfault serve --persona first-segment-only &"
$PQFAULT serve --persona first-segment-only > /tmp/pqf-demo.log 2>&1 &
sleep 1; sleep 0.8
type_ "curl -k https://127.0.0.1:4433/        # ML-KEM on (curl's default)"
curl -sSk -m 10 https://127.0.0.1:4433/ 2>&1 | head -1; sleep 1.2
type_ "curl -k --curves X25519 https://127.0.0.1:4433/        # ML-KEM off"
curl -sSk -m 10 --curves X25519 https://127.0.0.1:4433/ 2>&1 | head -1; sleep 1.2
type_ "cat server.log        # what pqfault saw"
sleep 0.3; grep -vE "^pqfault listening" /tmp/pqf-demo.log | grep -E "^==|action:|ClientHello:|key_share: X" | head -8; sleep 2.5
kill %1 2>/dev/null; docker rm -f pqf-demo >/dev/null 2>&1; rm -f /tmp/pqf-demo.log
