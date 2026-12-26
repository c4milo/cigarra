#!/usr/bin/env bash
# Asks the DNS responder with BIND's `dig`, which reads each answer with code of its own.
#
#   test/dns_responder/dns_responder_check.sh <program>
set -euo pipefail

readonly program=$1

# shellcheck source=test/server/servers.sh
. test/server/servers.sh

readonly name=_acme-challenge.example.test
readonly proof=gfj9Xq8Rg85nM1fWnC3AyHqRk5mPKkIh7lCBtKoVcSM

# ask <argument of dig>...: the whole answer.
ask() {
  dig @127.0.0.1 -p 8056 +norecurse +tries=1 +time=2 "$@" | tee -a "$work/dig.log"
}

# expect <text> <argument of dig>...: the answer has the text, and dig has no warning about it.
expect() {
  local text=$1 answer
  shift
  answer=$(ask "$@")
  if [[ $answer != *"$text"* || $answer == *WARNING* || $answer == *"malformed"* ]]; then
    echo "dns-responder: no '$text' in the answer to: dig $*" >&2
    exit 1
  fi
}

serve() {
  "$program" "$@" >>"$work/responder.log" 2>&1 &
  servers+=($!)
  wait_for_ports 8056
}

serve "$proof" other
expect "\"$proof\"" "$name" TXT
expect '"other"' "$name" TXT +tcp
expect '"other"' _ACME-challenge.Example.TEST TXT +noedns
expect "flags: qr aa;" "$name" TXT
expect "ns2.example.test." "$name" NS
expect "ns1.example.test. . 1 " "$name" SOA
expect "status: NOERROR" "$name" CNAME
expect "status: NXDOMAIN" "a.$name" TXT
expect $'\n'"$name. 0"$'\t'"IN"$'\t'"SOA" "a.$name" TXT
expect "status: REFUSED" example.test TXT
expect "status: BADVERS" "$name" TXT +edns=1 +noednsneg
expect "status: NOTIMP" "$name" TXT +opcode=NOTIFY +noedns
echo "dns-responder: dig reads each answer"

kill "${servers[@]}"
wait
servers=()
# dig asks again over TCP when an answer is cut.
mapfile -t proofs < <(for number in {1..40}; do echo "$proof$number"; done)
serve "${proofs[@]}"
expect "Truncated, retrying in TCP mode" "$name" TXT
expect "ANSWER: 40," "$name" TXT
expect "\"${proof}40\"" "$name" TXT
echo "dns-responder: 40 proofs come over TCP"
