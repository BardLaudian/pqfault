#!/bin/sh
# Runs inside the client container: probe.sh PORT [curl args]. Prints "ok <group>", "http <code> (<group>)" if TLS came up but the
# final HTTP status is not 200 (e.g. a 503 from Squid), or the curl error.
# SNI_HOST=name makes curl connect to 127.0.0.1 but ask for that host, so the ClientHello carries an SNI.
p=$1; shift
if [ -n "${SNI_HOST:-}" ]; then set -- "$@" --resolve "$SNI_HOST:$p:127.0.0.1"; url="https://$SNI_HOST:$p/"; else url="https://127.0.0.1:$p/"; fi
o=$(curl -sSk -m 8 -v "$@" "$url" 2>&1)
g=$(echo "$o" | sed -n 's/.*SSL connection using.* \/ \([^ ]*\) \/ .*/\1/p' | head -1)
c=$(echo "$o" | grep '^< HTTP' | tail -1 | awk '{print $3}')
if [ -n "$g" ] && [ "${c:-200}" = 200 ]; then echo "ok $g"
elif [ -n "$g" ]; then echo "http $c ($g)"  # TLS up, but the response is an error page
else echo "$o" | grep -m1 '^curl:' | cut -c1-70; fi  # no TLS: the curl error (a CONNECT 200 does not count)
