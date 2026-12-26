------------------------------ MODULE Takeover ------------------------------
(***************************************************************************)
(* Copies of a program that keep one certificate, as `src/renewer/` does.  *)
(* They share the objects of the storage, the authority and the zone where *)
(* the proofs are. Each copy can crash between any two steps, and each     *)
(* answer of the storage and of the authority can be lost.                 *)
(*                                                                         *)
(* The model has no clock. Unless `ClaimsHold`, a copy may start its work  *)
(* at any moment, also while another one works. So no rule of the limits,  *)
(* the keys and the proofs depends on `Ledger.claimed_until`. All of it    *)
(* happens in one period of the limits.                                    *)
(* README.md lists what the model leaves out.                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Copies,          \* The copies of the program.
    MaxOrders,       \* `limits.orders_max`: the attempts of one period.
    MaxKeys,         \* `limits.certificates_max`: the certificates of one period.
    Goal,            \* The certificates that the copies want, one after the other.
    MaxCrashes,      \* How often a copy may crash, in all.
    MaxLost,         \* How many answers may be lost, and how often the storage may fail, in all.
    MaxRefusals,     \* How often an attempt or a removal may fail for another reason.
    ClaimsHold,      \* Whether a copy waits while another one works on the certificate.
    Mutant           \* The mistake that the copies make, or "".

VARIABLES
    ledger,          \* The object `ledger`. `number` 0 means that there is none.
    current,         \* The object `current`: a number, or 0 when there is none.
    certificates,    \* The objects `certificates/<number>`: the key of each, or 0.
    late,            \* The writes whose answer was given up, and that may still happen.
    orders,          \* What the authority knows of each order that it made.
    zone,            \* The proofs that are published. An order has one proof.
    copy,            \* What each copy knows.
    crashes, lost, refusals, \* How often each has happened.
    removed,         \* The proofs that a copy took away at least once.
    left_behind      \* The proofs of `LeftBehind`.

vars == <<ledger, current, certificates, late, orders, zone, copy,
          crashes, lost, refusals, removed, left_behind>>

Numbers == 1..MaxOrders
OrderIds == DOMAIN orders

\* `Ledger.sequence` is not here. So two ledgers that differ in it alone are one state, and an old write can find
\* its condition true again. The copies must keep each rule also then.
NoLedger == [holder |-> <<>>, number |-> 0, keys |-> 0,
             order |-> 0, key |-> 0, proofs |-> {}, is_put_off |-> FALSE, is_claimed |-> FALSE,
             finished |-> 0, in_use |-> 0]

\* A copy that rests knows nothing but the proof that it published.
Resting(run, proof) ==
    [state |-> "resting", run |-> run, proof |-> proof, ledger |-> NoLedger,
     changed |-> NoLedger, purpose |-> "", seen |-> 0]

Init ==
    /\ ledger = NoLedger
    /\ current = 0
    /\ certificates = [n \in Numbers |-> 0]
    /\ late = {}
    /\ orders = <<>>
    /\ zone = {}
    /\ copy = [c \in Copies |-> Resting(0, 0)]
    /\ crashes = 0
    /\ lost = 0
    /\ refusals = 0
    /\ removed = {}
    /\ left_behind = {}

-----------------------------------------------------------------------------
(* The changes of a ledger: `src/ledger/ledger.zig`.                       *)

Holder(c) == IF Mutant = "no_holder" THEN <<>> ELSE <<c, copy[c].run>>

\* Ledger.next
Changed(c, old) == [old EXCEPT !.holder = Holder(c)]

\* Ledger.begin_attempt
BeginAttempt(l) == [l EXCEPT !.number = @ + 1, !.key = 0]

\* Ledger.save_key
SaveKey(l, key) == [l EXCEPT !.key = key, !.keys = @ + 1]

\* Ledger.end_order
EndOrder(l) == [l EXCEPT !.order = 0, !.key = 0]

\* Ledger.finish
Finish(l) == [EndOrder(l) EXCEPT !.finished = @ + 1, !.in_use = l.number]

\* order_when_allowed
MayOrder(l) == l.number < MaxOrders /\ l.keys < MaxKeys

-----------------------------------------------------------------------------
(* A copy's own steps.                                                     *)

Set(c, new) == copy' = [copy EXCEPT ![c] = new]
Go(c, state) == Set(c, [copy[c] EXCEPT !.state = state])
Rest(c) == Set(c, Resting(copy[c].run, copy[c].proof))

\* The next step is a write of the ledger: `renewer_storage.write_ledger`.
WithWrite(k, changed, purpose) ==
    [k EXCEPT !.state = "ledger_write", !.purpose = purpose,
              !.changed = [changed EXCEPT !.is_claimed = CASE purpose = "end" -> FALSE
                                                           [] purpose = "removed" -> @
                                                           [] OTHER -> ClaimsHold]]

\* `renewer_work.choose`, on the ledger that the copy knows now: what the copy may be next.
Choices(c, k) ==
    LET l == k.ledger
        remove == {[k EXCEPT !.state = "removing", !.proof = p] : p \in l.proofs}
        order ==
            IF l.order # 0 THEN {WithWrite(k, Changed(c, l), "attempt")}
            ELSE IF l.finished >= Goal \/ ~MayOrder(l) THEN {}
            ELSE IF Mutant = "count_after_order" THEN {[k EXCEPT !.state = "order"]}
            ELSE {WithWrite(k, BeginAttempt(Changed(c, l)), "attempt")}
    IN IF k.proof # 0 /\ k.proof \notin l.proofs /\ Mutant # "keep_late_proof"
       THEN {[k EXCEPT !.state = "removing"]}
       ELSE IF l.proofs # {} /\ l.order = 0
       THEN IF l.is_put_off THEN remove \cup order ELSE remove
       ELSE order

\* A claim ends when its copy crashed, or rests because the storage failed: `ledger.claim_of_another`.
IsClaimed(c) ==
    /\ ledger.is_claimed
    /\ \E d \in Copies \ {c} : ledger.holder = <<d, copy[d].run>> /\ copy[d].state # "resting"

\* The state `ledger_read`. A copy with nothing to do rests.
ReadLedger(c) ==
    /\ copy[c].state = "resting"
    /\ \E k \in Choices(c, [copy[c] EXCEPT !.ledger = ledger]) :
        \* The copy takes its own late proof away first, and then looks at the claim.
        /\ ~IsClaimed(c) \/ (k.state = "removing" /\ k.proof \notin ledger.proofs)
        /\ Set(c, k)
    /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                   crashes, lost, refusals, removed, left_behind>>

-----------------------------------------------------------------------------
(* The storage. A write happens only while the object is as the writer     *)
(* last read it, and its answer can be lost in three ways: the write       *)
(* happened, it did not, or it happens later.                              *)

Holds(w) ==
    CASE w.object = "ledger" -> ledger = w.condition \/ Mutant = "write_always"
      [] w.object = "certificate" -> certificates[w.number] = 0
      [] w.object = "current" -> current = w.condition \/ Mutant = "current_goes_back"

Apply(w) ==
    /\ ledger' = IF w.object = "ledger" THEN w.body ELSE ledger
    /\ certificates' = IF w.object = "certificate"
                       THEN [certificates EXCEPT ![w.number] = w.body]
                       ELSE certificates
    /\ current' = IF w.object = "current" THEN w.body ELSE current

Untouched == UNCHANGED <<ledger, certificates, current>>

\* `Written` is what the copy becomes when it knows that the write happened. `Again` is the state in which it
\* reads the object.
Write(c, w, Written, Again) ==
    LET look == Go(c, Again)
        after_lost == IF Mutant = "trust_lost_write" THEN Set(c, Written) ELSE look
    IN \/ /\ Holds(w) /\ Apply(w) /\ Set(c, Written)
          /\ UNCHANGED <<late, lost>>
       \/ /\ ~Holds(w) /\ Untouched /\ look
          /\ UNCHANGED <<late, lost>>
       \/ /\ lost < MaxLost /\ lost' = lost + 1 /\ after_lost
          /\ \/ Holds(w) /\ Apply(w) /\ UNCHANGED late
             \/ Untouched /\ UNCHANGED late
             \/ Untouched /\ late' = late \cup {w}

\* The storage did not work at any try, so the copy rests: `count_storage_try`.
StorageFailed(c) ==
    /\ lost < MaxLost /\ lost' = lost + 1
    /\ copy[c].state \in {"ledger_write", "ledger_check", "certificate_write", "certificate_check",
                          "current_read", "current_write"}
    /\ Rest(c)
    /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                   crashes, refusals, removed, left_behind>>

\* A write that nobody waits for any more.
LateWrite ==
    /\ \E w \in late :
        /\ late' = late \ {w}
        /\ IF Holds(w) THEN Apply(w) ELSE Untouched
    /\ UNCHANGED <<orders, zone, copy, crashes, lost, refusals, removed, left_behind>>

\* `renewer_work.go_on`: the storage took the change of the ledger.
AfterLedger(c) ==
    LET k == [copy[c] EXCEPT !.ledger = copy[c].changed, !.changed = NoLedger, !.purpose = ""]
    IN CASE copy[c].purpose = "attempt" ->
                [k EXCEPT !.state = IF k.ledger.order = 0 THEN "order" ELSE "order_read"]
         [] copy[c].purpose = "issue" -> [k EXCEPT !.state = "order_read"]
         [] copy[c].purpose = "proof" -> [k EXCEPT !.state = "publishing"]
         [] copy[c].purpose = "removed" -> Resting(k.run, 0)
         [] copy[c].purpose = "end" -> Resting(k.run, k.proof)

WriteLedger(c) ==
    /\ copy[c].state = "ledger_write"
    /\ Write(c, [object |-> "ledger", number |-> 0, condition |-> copy[c].ledger, body |-> copy[c].changed],
             AfterLedger(c), "ledger_check")
    /\ UNCHANGED <<orders, zone, crashes, refusals, removed, left_behind>>

\* `renewer_storage.check_ledger`
CheckLedger(c) ==
    /\ copy[c].state = "ledger_check"
    /\ IF ledger = copy[c].changed THEN Set(c, AfterLedger(c))
       ELSE IF ledger = copy[c].ledger THEN Go(c, "ledger_write")
       ELSE Rest(c)
    /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                   crashes, lost, refusals, removed, left_behind>>

-----------------------------------------------------------------------------
(* The order at the authority: `src/issuance/`.                            *)

WithNewOrder == Append(orders, [status |-> "pending", key |-> 0])

\* The order was counted before. When its answer is lost, the copy stops: a second order would count too.
Order(c) ==
    LET k == copy[c]
        counted == IF Mutant = "count_after_order"
                   THEN BeginAttempt(Changed(c, k.ledger)) ELSE Changed(c, k.ledger)
        failed == Set(c, WithWrite(k, Changed(c, k.ledger), "end"))
    IN /\ k.state = "order"
       /\ \/ /\ orders' = WithNewOrder
             /\ Set(c, WithWrite(k, [counted EXCEPT !.order = Len(orders')], "issue"))
             /\ UNCHANGED lost
          \/ /\ lost < MaxLost /\ lost' = lost + 1
             /\ orders' \in {orders, WithNewOrder}
             /\ IF Mutant = "repeat_lost_order" THEN UNCHANGED copy ELSE failed
       /\ UNCHANGED <<ledger, current, certificates, late, zone,
                      crashes, refusals, removed, left_behind>>

\* A key that is nowhere yet. A key that nobody holds any more gives its number back, so the states have an end.
KeysHeld ==
    {ledger.key} \cup {orders[o].key : o \in OrderIds} \cup {certificates[n] : n \in Numbers}
    \cup UNION {{copy[c].ledger.key, copy[c].changed.key} : c \in Copies}
    \cup {w.body.key : w \in {w \in late : w.object = "ledger"}}
    \cup {w.condition.key : w \in {w \in late : w.object = "ledger"}}
    \cup {w.body : w \in {w \in late : w.object = "certificate"}}
NewKey == CHOOSE key \in 1..(Cardinality(KeysHeld) + 1) :
    key \notin KeysHeld /\ \A lower \in 1..(key - 1) : lower \in KeysHeld

\* `issuance_answer.follow_order`
FollowOrder(c) ==
    LET k == copy[c]
        order == orders[k.ledger.order]
        ended == WithWrite(k, EndOrder(Changed(c, k.ledger)), "end")
        has_key == k.ledger.key # 0
    IN /\ k.state = "order_read"
       /\ CASE order.status = "pending" -> Go(c, "publishing")
            [] order.status = "invalid" -> Set(c, ended)
            [] order.status = "ready" /\ (has_key \/ Mutant = "key_after_finalize") ->
                  Go(c, "finalize")
            [] order.status = "ready" /\ ~has_key /\ Mutant # "key_after_finalize" ->
                  Set(c, WithWrite(k, SaveKey(Changed(c, k.ledger), NewKey), "issue"))
            [] order.status = "valid" /\ has_key ->
                  Go(c, IF Mutant = "current_first" THEN "current_read" ELSE "certificate_write")
                 
            [] order.status = "valid" /\ ~has_key ->
                  \* The reason `key_missing`.
                  Set(c, ended)
       /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                      crashes, lost, refusals, removed, left_behind>>

\* `renewer_work.publish`: the ledger holds the proof first. A copy goes on once it has found the proof itself.
Publish(c) ==
    LET k == copy[c]
        proof == k.ledger.order
        is_known == proof \in k.ledger.proofs \/ Mutant = "publish_before_save"
        saved == [Changed(c, k.ledger) EXCEPT !.proofs = @ \cup {proof}]
    IN /\ k.state = "publishing"
       /\ IF is_known
          THEN /\ zone' = zone \cup {proof}
               /\ Set(c, [k EXCEPT !.state = "challenge_answer",
                                   !.proof = IF Mutant = "publish_before_save" THEN 0 ELSE proof])
          ELSE Set(c, WithWrite(k, saved, "proof")) /\ UNCHANGED zone
       /\ UNCHANGED <<ledger, current, certificates, late, orders,
                      crashes, lost, refusals, removed, left_behind>>

\* The copy tells the authority to look, and the authority looks. A lost answer changes nothing: the copy reads
\* the order in both cases. Another copy may have taken the proof away since.
AnswerChallenge(c) ==
    LET o == copy[c].ledger.order
        found == IF o \in zone THEN "ready" ELSE "invalid"
    IN /\ copy[c].state = "challenge_answer"
       /\ Go(c, "order_read")
       /\ orders' = IF orders[o].status = "pending" THEN [orders EXCEPT ![o].status = found] ELSE orders
       /\ UNCHANGED <<ledger, current, certificates, late, zone,
                      crashes, lost, refusals, removed, left_behind>>

\* From here on the authority gives a certificate of the key. A lost answer changes nothing here either.
Finalize(c) ==
    LET k == copy[c]
        o == k.ledger.order
        is_new == Mutant = "key_after_finalize" /\ k.ledger.key = 0
        key == IF is_new THEN NewKey ELSE k.ledger.key
        saved == WithWrite(k, SaveKey(Changed(c, k.ledger), key), "issue")
    IN /\ k.state = "finalize"
       /\ orders' = IF orders[o].status = "ready"
                    THEN [orders EXCEPT ![o] = [status |-> "valid", key |-> key]] ELSE orders
       /\ IF is_new THEN Set(c, saved) ELSE Go(c, "order_read")
       /\ UNCHANGED <<ledger, current, certificates, late, zone,
                      crashes, lost, refusals, removed, left_behind>>

-----------------------------------------------------------------------------
(* The certificate, then `current`, then the ledger.                       *)

\* The body is the key alone. `CertificateIsReadable` says that it is the key of the certificate.
WriteCertificate(c) ==
    LET k == copy[c]
    IN /\ k.state = "certificate_write"
       /\ Write(c, [object |-> "certificate", number |-> k.ledger.number, condition |-> 0, body |-> k.ledger.key],
                [k EXCEPT !.state = "current_read"], "certificate_check")
       /\ UNCHANGED <<orders, zone, crashes, refusals, removed, left_behind>>

\* `renewer_storage.check_certificate`
CheckCertificate(c) ==
    LET k == copy[c]
        key == certificates[k.ledger.number]
    IN /\ k.state = "certificate_check"
       /\ Go(c, IF key = 0 THEN "certificate_write"
                ELSE IF key = k.ledger.key THEN "current_read" ELSE "number_taken")
       /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                      crashes, lost, refusals, removed, left_behind>>

Finished(c, k) == WithWrite(k, Finish(Changed(c, k.ledger)), "end")

\* `renewer_storage.found_current`
ReadCurrent(c) ==
    LET k == copy[c]
    IN /\ copy[c].state = "current_read"
       /\ IF current >= k.ledger.number /\ Mutant # "current_goes_back"
          THEN Set(c, Finished(c, k))
          ELSE Set(c, [k EXCEPT !.state = "current_write", !.seen = current])
       /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                      crashes, lost, refusals, removed, left_behind>>

WriteCurrent(c) ==
    LET k == copy[c]
    IN /\ k.state = "current_write"
       /\ Write(c, [object |-> "current", number |-> 0, condition |-> k.seen, body |-> k.ledger.number],
                Finished(c, [k EXCEPT !.seen = 0]), "current_read")
       /\ UNCHANGED <<orders, zone, crashes, refusals, removed, left_behind>>

-----------------------------------------------------------------------------
(* The proofs.                                                             *)

\* The provider took the proof away, or could not: `renewer_work.removed` and `not_removed`.
RemoveProof(c) ==
    LET k == copy[c]
        forgotten == [Changed(c, k.ledger) EXCEPT !.proofs = @ \ {k.proof}, !.is_put_off = FALSE]
        kept == [Changed(c, k.ledger) EXCEPT !.proofs = @ \cup {k.proof}, !.is_put_off = TRUE]
    IN /\ k.state = "removing"
       /\ \/ /\ zone' = zone \ {k.proof} /\ removed' = removed \cup {k.proof}
             /\ IF k.proof \in k.ledger.proofs
                THEN Set(c, WithWrite(k, forgotten, "removed"))
                ELSE Set(c, Resting(k.run, 0))
             /\ UNCHANGED refusals
          \/ /\ refusals < MaxRefusals /\ refusals' = refusals + 1
             /\ Set(c, WithWrite(k, kept, "removed"))
             /\ UNCHANGED <<zone, removed>>
       /\ UNCHANGED <<ledger, current, certificates, late, orders,
                      crashes, lost, left_behind>>

-----------------------------------------------------------------------------
(* What goes wrong.                                                        *)

\* The states in which an issuance can stop.
Issuing == {"order", "order_read", "publishing", "challenge_answer", "finalize"}

\* The authority fails, needs too long or refuses. `Ledger.fail` keeps the order for later, or ends it.
Refuse(c) ==
    LET k == copy[c]
        changed == Changed(c, k.ledger)
    IN /\ k.state \in Issuing
       /\ refusals < MaxRefusals /\ refusals' = refusals + 1
       /\ \E next \in {changed, EndOrder(changed)} : Set(c, WithWrite(k, next, "end"))
       /\ UNCHANGED <<ledger, current, certificates, late, orders, zone,
                      crashes, lost, removed, left_behind>>

\* A copy that was slow publishes a proof that another copy took away already. It takes the proof away when it
\* reads the ledger. When it crashes before that, nobody knows of the proof: README.md, "What it found".
LeftBehind(c) == {copy[c].proof} \cap removed \cap zone

Crash(c) ==
    /\ crashes < MaxCrashes /\ crashes' = crashes + 1
    /\ copy[c].state # "resting" \/ copy[c].proof # 0
    /\ left_behind' = left_behind \cup LeftBehind(c)
    /\ Set(c, Resting(copy[c].run + 1, 0))
    /\ UNCHANGED <<ledger, current, certificates, late, orders, zone, lost, refusals, removed>>

-----------------------------------------------------------------------------
Work(c) ==
    \/ ReadLedger(c) \/ WriteLedger(c) \/ CheckLedger(c)
    \/ Order(c) \/ FollowOrder(c) \/ Publish(c) \/ AnswerChallenge(c) \/ Finalize(c)
    \/ WriteCertificate(c) \/ CheckCertificate(c) \/ ReadCurrent(c) \/ WriteCurrent(c)
    \/ RemoveProof(c)

Next == LateWrite \/ \E c \in Copies : Work(c) \/ StorageFailed(c) \/ Refuse(c) \/ Crash(c)

Spec == Init /\ [][Next]_vars

\* Each copy goes on with its work. Nothing else has to happen.
FairSpec == Spec /\ \A c \in Copies : WF_vars(Work(c))

-----------------------------------------------------------------------------
(* What must hold.                                                         *)

LedgerType ==
    [holder : {<<>>} \cup (Copies \X (0..MaxCrashes)), number : 0..MaxOrders, keys : 0..MaxKeys,
     order : 0..MaxOrders, key : Nat, proofs : SUBSET (1..MaxOrders), is_put_off : BOOLEAN,
     is_claimed : BOOLEAN,
     finished : 0..Goal, in_use : 0..MaxOrders]

States == Issuing \cup {"resting", "ledger_write", "ledger_check", "certificate_write", "certificate_check",
                        "current_read", "current_write", "removing"}

\* It also says that no copy counts more attempts and keys than the limits.
TypeOK ==
    /\ ledger \in LedgerType
    /\ current \in 0..MaxOrders
    /\ \A c \in Copies : copy[c].ledger \in LedgerType /\ copy[c].changed \in LedgerType
    /\ zone \subseteq OrderIds

\* Rule 1 and 2 of CLAUDE.md: each order was counted before the authority made it.
OrdersAreCounted == Len(orders) <= ledger.number

\* The authority gave no certificate that the ledger does not count.
CertificatesAreCounted == Cardinality({o \in OrderIds : orders[o].status = "valid"}) <= ledger.keys

\* When the authority gave the certificate of the open order, its key is in the ledger.
KeyIsSaved ==
    LET o == ledger.order
    IN o # 0 /\ orders[o].status = "valid" => ledger.key = orders[o].key

\* No number has two keys, so no copy finds the certificate of another key under its number.
OneKeyForEachNumber == \A c \in Copies : copy[c].state \in States

\* A program that follows `current` finds a certificate there, with the key that the authority signed.
CertificateIsReadable ==
    /\ current # 0 => certificates[current] # 0
    /\ \A n \in Numbers : certificates[n] # 0 =>
        \E o \in OrderIds : orders[o] = [status |-> "valid", key |-> certificates[n]]

\* The certificate that the ledger calls the one in use is there for each program.
InUseIsCurrent ==
    /\ ledger.in_use <= current
    /\ ledger.in_use # 0 => certificates[ledger.in_use] # 0

\* Each proof that is published is in the ledger, or a copy that runs takes it away.
ProofsAreKnown ==
    \A p \in zone \ left_behind : p \in ledger.proofs \/ \E c \in Copies : copy[c].proof = p

\* The number of `current` never goes back.
CurrentNeverGoesBack == [][current' >= current]_vars

\* The copies get each certificate that they want, or use up what a period allows. Then every proof is gone.
CopiesEnd ==
    <>[](/\ ledger.finished = Goal \/ (~MayOrder(ledger) /\ ledger.order = 0)
         /\ zone \subseteq left_behind)
=============================================================================
