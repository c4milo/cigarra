#!/usr/bin/env bash
# Runs a program that proves its names to Pebble with files in a public bucket of MinIO.
#
#   test/http_challenge/http_challenge_check.sh <program>
#
# It starts web_server.py with Python 3, which redirects each request for a proof to the bucket.
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

install_pebble
install_minio
start_minio
# Its DNS gives 127.0.0.1 for each name. The web server of the names is ours.
start_challenge_server ""
python3 test/http_challenge/web_server.py >"$work/web.log" 2>&1 &
servers+=($!)
# Each certificate needs a new proof.
PEBBLE_AUTHZREUSE=0 start_pebble

wait_for_ports 14000 8055 9000 5002
make_bucket proofs
# Each person can read a file whose name they know. Nobody can list them.
ask_minio proofs "/?policy" --request PUT --data-binary @- <<'JSON'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::proofs/.well-known/acme-challenge/*"}
]}
JSON
cat "$pebble_folder/test/certs/pebble.minica.pem" "$work/root.pem" >"$work/trusted.pem"
"$program" "$work/trusted.pem"

# Each proof is taken away in the end, and so is the one of a program that crashed.
files=$(ask_minio proofs "/?list-type=2")
if [[ $files != *"<KeyCount>0</KeyCount>"* ]]; then
  echo "http-challenge: a proof stays: $files" >&2
  exit 1
fi
echo "http-challenge: no proof stays in the bucket"
