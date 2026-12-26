#!/usr/bin/env bash
# Runs a program that proves its names to Pebble with records in a zone of Cloudflare, which a stand-in serves.
#
#   test/cloudflare/cloudflare_check.sh <program>
#
# It starts cloudflare_stand_in.py with Python 3, and gives its DNS to Pebble. OpenSSL 3 makes its certificate.
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

install_pebble
make_authority root "Test Root"
make_certificate server cloudflare.test root -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:api.cloudflare.test"

python3 test/cloudflare/cloudflare_stand_in.py "$work/server.pem" "$work/server.key" >"$work/cloudflare.log" 2>&1 &
servers+=($!)
# Each certificate needs a new proof.
PEBBLE_AUTHZREUSE=0 start_pebble

wait_for_ports 14000 9443
cat "$pebble_folder/test/certs/pebble.minica.pem" "$work/root.pem" >"$work/trusted.pem"
"$program" "$work/trusted.pem"

# Each proof is taken away in the end, and so is the one of a program that crashed.
for zone in 0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210; do
  records=$(curl --silent --show-error --fail --noproxy '*' --cacert "$work/root.pem" --resolve api.cloudflare.test:9443:127.0.0.1 \
    --header "authorization: Bearer test-token" "https://api.cloudflare.test:9443/client/v4/zones/$zone/dns_records")
  if [[ $records != *'"result": []'* ]]; then
    echo "cloudflare: a proof stays: $records" >&2
    exit 1
  fi
done
echo "cloudflare: no proof stays in a zone"
