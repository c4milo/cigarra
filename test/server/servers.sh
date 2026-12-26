# shellcheck shell=bash
# What a check against an ACME server shares. A check sources this file, and then has:
#
#   $work     a folder that is removed at the end, with the programs in $work/bin. The logs are shown after a failure.
#   $servers  the servers that are stopped at the end.
#
# The proofs come from Pebble's `pebble-challtestsrv`, which answers for each name.

readonly pebble_module=github.com/letsencrypt/pebble/v2
readonly pebble_version=v2.10.3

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

# go_install <package>...: builds programs with Go.
go_install() {
  GOBIN="$work/bin" GOFLAGS=-mod=mod go install "$@" 2>>"$work/go.log"
}

# start_challenge_server [<address for http-01>]: with an empty one, it gives no files.
start_challenge_server() {
  "$work/bin/pebble-challtestsrv" -defaultIPv6 "" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
    -http01 "${1-127.0.0.1:5002}" -https01 "" -tlsalpn01 "" -doh "" >"$work/challenges.log" 2>&1 &
  servers+=($!)
}

wait_for_ports() {
  local port
  for port in "$@"; do
    for _ in {1..100}; do
      if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then continue 2; fi
      sleep 0.1
    done
    echo "nothing listens on port $port" >&2
    return 1
  done
}

# make_certificate <name> <subject> <issuer> [<option of openssl req>...]: a certificate and its P-256 key, as
# $work/<name>.pem and $work/<name>.key. With an empty issuer it signs itself.
make_certificate() {
  local name=$1 subject=$2 issuer=()
  [[ -z $3 ]] || issuer=(-CA "$work/$3.pem" -CAkey "$work/$3.key")
  shift 3
  # An older bash takes an empty array for one that is not set.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 2 -subj "/CN=$subject" \
    ${issuer[@]+"${issuer[@]}"} "$@" -keyout "$work/$name.key" -out "$work/$name.pem" 2>>"$work/openssl.log"
}

# make_authority <name> <subject> [<issuer>]: a certificate authority.
make_authority() {
  make_certificate "$1" "$2" "${3:-}" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
}

# Builds Pebble. $pebble_folder is then its source.
install_pebble() {
  go_install "$pebble_module/cmd/pebble@$pebble_version" "$pebble_module/cmd/pebble-challtestsrv@$pebble_version"
  pebble_folder="$(go env GOMODCACHE)/$pebble_module@$pebble_version"
}

# Starts Pebble on port 14000. It refuses 5% of the nonces, so the program sends some requests again. More would
# refuse one request four times, and then it gives up.
start_pebble() {
  cat >"$work/config.json" <<JSON
{"pebble": {
  "listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$pebble_folder/test/certs/localhost/cert.pem", "privateKey": "$pebble_folder/test/certs/localhost/key.pem",
  "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "retryAfter": {"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa",
  "profiles": {"default": {"description": "90 days", "validityPeriod": 7776000}}
}}
JSON
  PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=5 "$work/bin/pebble" -config "$work/config.json" -dnsserver 127.0.0.1:8053 \
    >"$work/pebble.log" 2>&1 &
  servers+=($!)
}

# The access key of MinIO, which the programs of the checks have too.
readonly minio_version=RELEASE.2025-10-15T17-29-55Z minio_key=cigarra-test minio_secret=cigarra-test-secret

install_minio() {
  CGO_ENABLED=0 go_install "github.com/minio/minio@$minio_version"
}

# Starts MinIO on port 9000 for https://<bucket>.storage.test. $work/root.pem is then the authority of its certificate.
start_minio() {
  make_authority root "Test Root"
  make_certificate server storage.test root -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:storage.test,DNS:*.storage.test"
  mkdir -p "$work/certs" "$work/data"
  cp "$work/server.pem" "$work/certs/public.crt"
  cp "$work/server.key" "$work/certs/private.key"
  # With a domain, MinIO takes the bucket from the host, as Amazon S3 does.
  MINIO_ROOT_USER=$minio_key MINIO_ROOT_PASSWORD=$minio_secret MINIO_DOMAIN=storage.test MINIO_BROWSER=off MINIO_UPDATE=off \
    "$work/bin/minio" server --quiet --address 127.0.0.1:9000 --certs-dir "$work/certs" "$work/data" >"$work/minio.log" 2>&1 &
  servers+=($!)
}

# ask_minio <bucket> <path and query> [<option of curl>...]: sends a signed request.
ask_minio() {
  local host="$1.storage.test" path=$2
  shift 2
  curl --silent --show-error --fail --noproxy '*' --retry 20 --retry-delay 1 --retry-all-errors --cacert "$work/root.pem" \
    --resolve "$host:9000:127.0.0.1" --aws-sigv4 aws:amz:us-east-1:s3 --user "$minio_key:$minio_secret" \
    "$@" "https://$host:9000$path" 2>>"$work/curl.log"
}

make_bucket() {
  ask_minio "$1" / --request PUT
}
