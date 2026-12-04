#!/bin/sh
# Runs inside the client container: probe.sh PORT [curl args]. Prints "ok <group>", "http <code> (<group>)" if TLS came up but the
# final HTTP status is not 200 (e.g. a 503 from Squid), or the curl error.
p=$1; shift
o=$(curl -sSk -m 8 -v "$@" "https://127.0.0.1:$p/" 2>&1)
g=$(echo "$o" | sed -n 's/.*SSL connection using.* \/ \([^ ]*\) \/ .*/\1/p' | head -1)
c=$(echo "$o" | grep '^< HTTP' | tail -1 | awk '{print $3}')
if [ -n "$g" ] && [ "${c:-200}" = 200 ]; then echo "ok $g"
elif [ -n "$g" ]; then echo "http $c ($g)"  # TLS up, but the response is an error page
else echo "$o" | grep -m1 '^curl:' | cut -c1-70; fi  # no TLS: the curl error (a CONNECT 200 does not count)
