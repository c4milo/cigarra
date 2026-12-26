#!/usr/bin/env bash
# Runs a program against Boulder, the server that Let's Encrypt runs (https://github.com/letsencrypt/boulder).
#
#   BOULDER=<checkout of Boulder> test/boulder/boulder_check.sh <program>
#
# Boulder needs a dozen services, so this script does not start it. In the checkout, run
# `docker compose run --rm bsetup` and then `docker compose up`. Each run asks for names of its own, because Boulder
# keeps to its limits.
set -euo pipefail

readonly program=$1
readonly address=10.77.77.77 port=4431

if ! (exec 3<>"/dev/tcp/$address/$port") 2>/dev/null; then
  echo "Boulder does not listen on $address:$port; the header of this script says how to start it" >&2
  exit 1
fi
"$program" "${BOULDER:?names the checkout of Boulder}/test/certs/ipki/minica.pem"
