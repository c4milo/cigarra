#!/usr/bin/env bash
# Gets a certificate from Let's Encrypt's staging environment, with a proof in a real zone of Cloudflare.
#
#   CIGARRA_NAME=test.example.com CIGARRA_ZONE=example.com CIGARRA_TOKEN_FILE=<file> \
#     test/lets_encrypt/lets_encrypt_check.sh <program>
#
# The file holds an API token with the rights "Zone Read" and "DNS Edit" for the zone. The check adds one TXT record,
# _acme-challenge.$CIGARRA_NAME, and removes it. Nothing trusts a certificate of the staging environment. It needs curl,
# dig and Python 3, and no other computer needs to reach this one.
set -euo pipefail

readonly program=$1
readonly name=${CIGARRA_NAME:?the name of the certificate} zone=${CIGARRA_ZONE:?the zone at Cloudflare}
readonly token_file=${CIGARRA_TOKEN_FILE:?a file with the API token}
readonly api=https://api.cloudflare.com/client/v4/zones

# ask_cloudflare <path and query>: the token goes through a pipe, so no list of processes shows it.
ask_cloudflare() {
  printf 'header = "authorization: Bearer %s"\n' "$(<"$token_file")" |
    curl --silent --show-error --fail-with-body --config - "$api$1"
}

# address_of <host>: its first IPv4 address.
address_of() {
  local address
  address=$(dig +short A "$1" | grep -E '^[0-9.]+$' | head -n 1) || true
  [[ -n $address ]] || { echo "lets-encrypt: $1 has no address" >&2 && return 1; }
  echo "$address"
}

# records: the records that are at the name of the proof.
records() {
  ask_cloudflare "/$zone_id/dns_records?name.exact=_acme-challenge.$name" |
    python3 -c 'import json, sys; [print(r["type"], r["name"]) for r in json.load(sys.stdin)["result"]]'
}

# write_trusted: the root certificates of this computer. On macOS, /etc/ssl/cert.pem has no ISRG Root X2. Without it,
# Let's Encrypt's own chain has four certificates to check, and the TLS library checks three at most.
write_trusted() {
  local keychain=/System/Library/Keychains/SystemRootCertificates.keychain
  if [[ -e $keychain ]]; then security find-certificate -a -p "$keychain"; else cat /etc/ssl/certs/ca-certificates.crt; fi
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
write_trusted >"$work/trusted.pem"
zone_id=$(ask_cloudflare "?name=$zone" | python3 -c 'import json, sys; print(json.load(sys.stdin)["result"][0]["id"])')
before=$(records)
[[ -z $before ]] || { echo "lets-encrypt: the zone has a proof already: $before" >&2 && exit 1; }

authority_address=$(address_of acme-staging-v02.api.letsencrypt.org)
cloudflare_address=$(address_of api.cloudflare.com)
status=0
"$program" "$work/trusted.pem" "$name" "$zone" "$zone_id" "$token_file" "$authority_address" "$cloudflare_address" || status=$?

after=$(records)
[[ -z $after ]] || { echo "lets-encrypt: a proof stays: $after" >&2 && exit 1; }
((status == 0)) || exit "$status"
echo "lets-encrypt: no proof stays in the zone"
