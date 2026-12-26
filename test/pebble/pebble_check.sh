#!/usr/bin/env bash
# Runs a program against Pebble, Let's Encrypt's test server (https://github.com/letsencrypt/pebble).
#
#   test/pebble/pebble_check.sh <program>
#
# It builds Pebble with Go, at the version of servers.sh, and starts it on ports of 127.0.0.1. Pebble refuses 5% of the
# nonces, so the program sends some requests again. More would refuse one request four times, and then it gives up.
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

go_install "$pebble_module/cmd/pebble@$pebble_version" "$pebble_module/cmd/pebble-challtestsrv@$pebble_version"
source_folder="$(go env GOMODCACHE)/$pebble_module@$pebble_version"

cat >"$work/config.json" <<JSON
{"pebble": {
  "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$source_folder/test/certs/localhost/cert.pem", "privateKey": "$source_folder/test/certs/localhost/key.pem",
  "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "retryAfter": {"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa",
  "profiles": {"default": {"description": "90 days", "validityPeriod": 7776000}}
}}
JSON

start_challenge_server
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=5 "$work/bin/pebble" -config "$work/config.json" -dnsserver 127.0.0.1:8053 \
  >"$work/pebble.log" 2>&1 &
servers+=($!)

wait_for_ports 14000 8055
"$program" "$source_folder/test/certs/pebble.minica.pem"
