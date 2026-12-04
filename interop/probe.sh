#!/bin/sh
# Runs inside the client container: probe.sh PORT [curl args]. Prints "ok <group>" or the curl error.
p=$1; shift
o=$(curl -sSk -m 8 -v "$@" "https://127.0.0.1:$p/" 2>&1)
g=$(echo "$o" | sed -n 's/.*SSL connection using.* \/ \([^ ]*\) \/ .*/\1/p' | head -1)
if [ -n "$g" ]; then echo "ok $g"; else echo "$o" | grep -m1 '^curl:' | cut -c1-70; fi
