#!/usr/bin/env bash
# Checks the model of a takeover with TLC, in three parts:
#
# 1. Each model finishes with no error.
# 2. The search gets to each situation that matters. A check that says "this never happens" must fail.
# 3. Each mistake breaks the rule that stands against it.
#
# Usage: TLA2TOOLS_JAR=<tla2tools.jar> spec/tla/takeover/check.sh
set -euo pipefail

# TLA+ v1.7.4: https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
readonly jar_sha256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88

jar="$(realpath "${TLA2TOOLS_JAR:?name the tla2tools.jar of TLA+ v1.7.4}")"
cd "$(dirname "${BASH_SOURCE[0]}")"
if ! echo "$jar_sha256  $jar" | shasum -a 256 --check --quiet; then
    echo "check.sh: $jar is not the one of TLA+ v1.7.4" >&2
    exit 2
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
failures=0

readonly rules="TypeOK OrdersAreCounted CertificatesAreCounted KeyIsSaved OneKeyForEachNumber CertificateIsReadable
    InUseIsCurrent ProofsAreKnown"

# Runs TLC, and prints the time and the number of states: search <label> <orders> <keys> <goal> <crashes> <lost> <refusals>
# <mutant> <what to check>. The log is in $scratch/<label>.log.
search() {
    local label="$1" orders="$2" keys="$3" goal="$4" crashes="$5" lost="$6" refusals="$7" mutant="$8" checks="$9"
    local config="$scratch/$label.cfg" log="$scratch/$label.log" began=$SECONDS claims_hold=FALSE
    if [[ "$checks" == *CopiesEnd* && "$mutant" != no_claims ]]; then claims_hold=TRUE; fi
    {
        cat MCTakeover.cfg
        printf '    %s\n' "MaxOrders = $orders" "MaxKeys = $keys" "Goal = $goal" "MaxCrashes = $crashes" "MaxLost = $lost" \
            "MaxRefusals = $refusals" "ClaimsHold = $claims_hold" "Mutant = \"$mutant\""
        printf '%s\n' "$checks"
    } > "$config"
    java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -deadlock -metadir "$scratch/states" \
        -config "$config" MCTakeover > "$log" 2>&1 || true
    printf '%-46s %4d s  %s\n' "$label" "$((SECONDS - began))" "$(grep -E '^[0-9]+ states generated' "$log" || true)"
}

# A search that must find nothing.
must_hold() {
    search "$@"
    if ! grep -q '^Model checking completed. No error has been found.$' "$scratch/$1.log"; then
        tail -60 "$scratch/$1.log" >&2
        exit 1
    fi
}

# A search that must break its rule: must_break <rule> <mutant> <goal> <crashes> <lost> <refusals>.
must_break() {
    local rule="$1" mutant="$2" label="$1 $2" checks message
    case "$rule" in
        CopiesEnd) checks="SPECIFICATION FairSpec PROPERTY CopiesEnd" message="Temporal properties were violated" ;;
        CurrentNeverGoesBack) checks="SPECIFICATION Spec PROPERTY $rule" message="Action property $rule is violated" ;;
        *) checks="SPECIFICATION Spec INVARIANT $rule" message="Invariant $rule is violated" ;;
    esac
    search "$label" 2 2 "$3" "$4" "$5" "$6" "$mutant" "$checks"
    if ! grep -q "^Error: $message\.$" "$scratch/$label.log"; then
        echo "check.sh: '$label' does not break its rule" >&2
        tail -20 "$scratch/$label.log" >&2
        failures=$((failures + 1))
    fi
}

echo "== 1. The rules hold"
while read -r label orders keys goal crashes lost refusals; do
    must_hold "$label" "$orders" "$keys" "$goal" "$crashes" "$lost" "$refusals" "" \
        "SPECIFICATION Spec SYMMETRY Symmetry INVARIANTS $rules PROPERTY CurrentNeverGoesBack"
done <<'TABLE'
renewals       4 3 3 0 0 0
lost           3 2 2 0 1 0
crash_and_lost 3 2 1 1 1 0
all            2 1 1 1 1 1
two_lost       2 2 1 0 2 0
TABLE
must_hold end 2 2 1 1 1 1 "" "SPECIFICATION FairSpec INVARIANT TypeOK PROPERTY CopiesEnd"

echo "== 2. What the search must get to"
while read -r rule crashes lost refusals; do
    must_break "$rule" "" 1 "$crashes" "$lost" "$refusals"
done <<'TABLE'
NoCertificateEver        0 0 0
NoTakeoverEver           0 0 0
NoRefusedCertificateEver 0 0 0
NoLateWriteEver          0 1 0
NoLimitEver              0 0 1
NoFailedValidationEver   0 0 1
NoSlowProofEver          0 0 1
NoProofLeftBehindEver    1 0 1
TABLE

echo "== 3. The mistakes"
while read -r rule mutant goal crashes lost refusals; do
    must_break "$rule" "$mutant" "$goal" "$crashes" "$lost" "$refusals"
done <<'TABLE'
OrdersAreCounted       count_after_order   1 0 0 0
OrdersAreCounted       write_always        1 0 0 0
OrdersAreCounted       no_holder           1 0 1 0
OrdersAreCounted       trust_lost_write    1 0 1 0
OrdersAreCounted       repeat_lost_order   1 0 1 0
CertificatesAreCounted key_after_finalize  1 0 0 0
KeyIsSaved             key_after_finalize  1 0 0 0
OneKeyForEachNumber    trust_lost_write    1 0 1 0
CertificateIsReadable  current_first       1 0 0 0
InUseIsCurrent         trust_lost_write    1 0 1 0
CurrentNeverGoesBack   current_goes_back   2 0 0 0
ProofsAreKnown         publish_before_save 1 1 0 0
ProofsAreKnown         keep_late_proof     1 0 0 1
CopiesEnd              no_claims           1 0 0 0
TABLE

if ((failures > 0)); then
    echo "check.sh: $failures of the searches did not find what they must" >&2
    exit 1
fi
echo "check.sh: every rule holds, and every mistake is found"
