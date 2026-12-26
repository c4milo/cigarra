#!/usr/bin/env bash
# Runs a program against Pebble, Let's Encrypt's test server (https://github.com/letsencrypt/pebble).
#
#   test/pebble/pebble_check.sh <program>
#
# It builds Pebble with Go, at the version below, and starts it on ports of 127.0.0.1. Pebble refuses 5% of the
# nonces, so the program sends some requests again. More would refuse one request four times, and then it gives up.
set -euo pipefail

readonly version=v2.10.3
readonly module=github.com/letsencrypt/pebble/v2
readonly program=$1

work=$(mktemp -d)
servers=()
stop() {
  local status=$?
  ((${#servers[@]} == 0)) || kill "${servers[@]}" 2>/dev/null || true
  wait
  ((status == 0)) || tail -n 40 "$work"/*.log >&2 || true
  rm -rf "$work"
}
trap stop EXIT

GOBIN="$work/bin" GOFLAGS=-mod=mod go install "$module/cmd/pebble@$version" "$module/cmd/pebble-challtestsrv@$version" 2>"$work/go.log"
source_folder="$(go env GOMODCACHE)/$module@$version"

cat >"$work/config.json" <<JSON
{"pebble": {
  "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$source_folder/test/certs/localhost/cert.pem", "privateKey": "$source_folder/test/certs/localhost/key.pem",
  "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "retryAfter": {"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa",
  "profiles": {"default": {"description": "90 days", "validityPeriod": 7776000}}
}}
JSON

"$work/bin/pebble-challtestsrv" -defaultIPv6 "" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 127.0.0.1:5002 -https01 "" -tlsalpn01 "" -doh "" >"$work/challenges.log" 2>&1 &
servers+=($!)
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=5 "$work/bin/pebble" -config "$work/config.json" -dnsserver 127.0.0.1:8053 \
  >"$work/pebble.log" 2>&1 &
servers+=($!)

for port in 14000 8055; do
  for _ in {1..100}; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then continue 2; fi
    sleep 0.1
  done
  echo "nothing listens on port $port" >&2
  exit 1
done
"$program" "$source_folder/test/certs/pebble.minica.pem"
