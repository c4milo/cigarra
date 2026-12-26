#!/usr/bin/env bash
# Runs a program against Pebble, Let's Encrypt's test server (https://github.com/letsencrypt/pebble).
#
#   test/pebble/pebble_check.sh <program>
#
# It builds Pebble with Go, at the version of servers.sh, and starts it on ports of 127.0.0.1.
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

install_pebble
start_challenge_server
start_pebble

wait_for_ports 14000 8055
"$program" "$pebble_folder/test/certs/pebble.minica.pem"
