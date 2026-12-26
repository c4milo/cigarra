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

start_challenge_server() {
  "$work/bin/pebble-challtestsrv" -defaultIPv6 "" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
    -http01 127.0.0.1:5002 -https01 "" -tlsalpn01 "" -doh "" >"$work/challenges.log" 2>&1 &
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
