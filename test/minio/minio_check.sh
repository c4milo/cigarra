#!/usr/bin/env bash
# Runs a program against MinIO, an object storage with Amazon S3's API (https://github.com/minio/minio), with the
# certificates of Pebble.
#
#   test/minio/minio_check.sh <program>
#
# It builds MinIO with Go, at the version below, and starts it on 127.0.0.1 with a new certificate, which OpenSSL 3
# makes. curl makes the bucket.
set -euo pipefail

readonly version=RELEASE.2025-10-15T17-29-55Z
readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

# The names of test/minio/minio.zig.
readonly key=cigarra-test
readonly secret=cigarra-test-secret
readonly host=certificates.storage.test

install_pebble
CGO_ENABLED=0 go_install "github.com/minio/minio@$version"

make_authority root "Test Root"
make_certificate server storage.test root -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:storage.test,DNS:*.storage.test"
mkdir -p "$work/certs" "$work/data"
cp "$work/server.pem" "$work/certs/public.crt"
cp "$work/server.key" "$work/certs/private.key"

start_challenge_server
start_pebble
# With a domain, MinIO takes the bucket from the host, as Amazon S3 does.
MINIO_ROOT_USER=$key MINIO_ROOT_PASSWORD=$secret MINIO_DOMAIN=storage.test MINIO_BROWSER=off MINIO_UPDATE=off \
  "$work/bin/minio" server --quiet --address 127.0.0.1:9000 --certs-dir "$work/certs" "$work/data" >"$work/minio.log" 2>&1 &
servers+=($!)

wait_for_ports 14000 8055 9000
curl --silent --show-error --fail --noproxy '*' --retry 20 --retry-delay 1 --retry-all-errors --cacert "$work/root.pem" \
  --resolve "$host:9000:127.0.0.1" --aws-sigv4 aws:amz:us-east-1:s3 --user "$key:$secret" \
  --request PUT "https://$host:9000/" 2>>"$work/curl.log"
cat "$pebble_folder/test/certs/pebble.minica.pem" "$work/root.pem" >"$work/trusted.pem"
"$program" "$work/trusted.pem"
