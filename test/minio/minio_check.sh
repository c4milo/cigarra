#!/usr/bin/env bash
# Runs a program against MinIO, an object storage with Amazon S3's API (https://github.com/minio/minio), with the
# certificates of Pebble.
#
#   test/minio/minio_check.sh <program>
#
# It builds MinIO with Go, and starts it with a new certificate, which OpenSSL 3 makes. curl makes the bucket.
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

install_pebble
install_minio
start_challenge_server
start_pebble
start_minio

wait_for_ports 14000 8055 9000
# The name of test/minio/minio.zig.
make_bucket certificates
cat "$pebble_folder/test/certs/pebble.minica.pem" "$work/root.pem" >"$work/trusted.pem"
"$program" "$work/trusted.pem"
