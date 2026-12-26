----------------------------- MODULE MCTakeover -----------------------------
(* The bounds of the check, and the checks that the model gets everywhere. *)
EXTENDS Takeover, TLC

CONSTANTS a, b

AllCopies == {a, b}
Symmetry == Permutations(AllCopies)

(* Each of these must fail, which shows that the search gets there. *)
NoCertificateEver == current = 0
NoTakeoverEver ==
    \* A copy went on with the order of another one, up to a certificate.
    ~(ledger.finished > 0 /\ \E c, d \in Copies : c # d /\ ledger.holder[1] = c /\ copy[d].ledger.order # 0
        /\ copy[d].ledger.order = ledger.in_use)
NoLateWriteEver == late = {} \/ \A w \in late : ~Holds(w)
NoSlowProofEver == \A c \in Copies : copy[c].proof = 0 \/ copy[c].proof \in ledger.proofs \/ copy[c].proof \notin zone
NoProofLeftBehindEver == left_behind = {}
NoFailedValidationEver == \A o \in OrderIds : orders[o].status # "invalid"
NoRefusedCertificateEver == \A c \in Copies : copy[c].state # "certificate_check"
NoLimitEver == MayOrder(ledger)
=============================================================================
