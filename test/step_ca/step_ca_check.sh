#!/usr/bin/env bash
# Runs a program against step-ca, a private certificate authority (https://github.com/smallstep/certificates).
#
#   test/step_ca/step_ca_check.sh <program>
#
# It builds step-ca with Go, at the version below, and starts it on 127.0.0.1 with a new root and intermediate,
# which OpenSSL 3 makes.
set -euo pipefail

readonly version=v0.31.0
readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

# Without cgo, step-ca needs no library for smart cards.
export CGO_ENABLED=0
go_install "github.com/smallstep/certificates/cmd/step-ca@$version"
go_install "$pebble_module/cmd/pebble-challtestsrv@$pebble_version"

# make_certificate <name> <subject> [<issuer>]: a certificate authority with a P-256 key.
make_certificate() {
  # An older bash takes an empty array for one that is not set.
  local issuer=()
  (($# == 2)) || issuer=(-CA "$work/$3.pem" -CAkey "$work/$3.key")
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 2 -subj "/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    ${issuer[@]+"${issuer[@]}"} -keyout "$work/$1.key" -out "$work/$1.pem" 2>>"$work/openssl.log"
}
make_certificate root "Test Root"
make_certificate intermediate "Test Intermediate" root

cat >"$work/ca.json" <<JSON
{
  "root": "$work/root.pem", "crt": "$work/intermediate.pem", "key": "$work/intermediate.key",
  "address": "127.0.0.1:14001", "dnsNames": ["localhost"], "logger": {"format": "text"},
  "db": {"type": "badgerv2", "dataSource": "$work/db"},
  "authority": {"provisioners": [{"type": "ACME", "name": "acme"}]}
}
JSON

start_challenge_server
STEPPATH="$work" "$work/bin/step-ca" --resolver 127.0.0.1:8053 --acme-http-port 5002 --insecure "$work/ca.json" \
  >"$work/step-ca.log" 2>&1 &
servers+=($!)

wait_for_ports 14001 8055
"$program" "$work/root.pem"
