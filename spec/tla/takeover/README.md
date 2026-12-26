# The model of a takeover

Several copies of a program can keep one certificate. A copy can crash or stop for a while at any step, and another one
then goes on with its work. `Takeover.tla` describes that in [TLA+](https://lamport.azurewebsites.net/tla/tla.html), a
language for the steps of a system. TLC, its checker, tries every order of these steps up to a bound.

The tests of `test/` run the code itself, but only in the orders that they try. The model tries every order, but it is a
description of the code. When you change the steps of `src/renewer/`, `src/ledger/` or `src/issuance/`,
change the model too.

## Run it

It needs Java and the `tla2tools.jar` of
[TLA+ v1.7.4](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4):

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar spec/tla/takeover/check.sh
```

It takes about four minutes on four cores.

## What it shows

Each rule but the last holds when a copy may start work at any moment, also while another one works. So these rules do
not depend on a clock. The table below has the bounds of the searches.

| Rule | Meaning |
| --- | --- |
| `OrdersAreCounted` | The authority made no order that the ledger does not count. |
| `CertificatesAreCounted` | The authority gave no certificate that the ledger does not count. |
| `KeyIsSaved` | When the authority gave the certificate of the open order, its key is in the ledger. |
| `OneKeyForEachNumber` | No copy finds the certificate of another key under its number. |
| `CertificateIsReadable` | `current` names a certificate that is there, with the key that the authority signed. |
| `CurrentNeverGoesBack` | `current` never names an older certificate again. |
| `InUseIsCurrent` | The certificate that the ledger calls the one in use is there for each program. |
| `ProofsAreKnown` | A published proof is in the ledger, or a copy that runs takes it away. One case is left: see below. |
| `CopiesEnd` | The copies get the certificate, or use up what a period allows, and take each proof away. |

`CopiesEnd` needs `Ledger.claimed_until`. Without it, two copies can take the work from each other without end. The
search for it takes a claim to end exactly when its copy crashes or rests, so there no copy is slower than its claim.

| Search | Orders | Keys | Certificates wanted | Crashes | Lost answers | Refusals | States |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `renewals` | 4 | 3 | 3 | 0 | 0 | 0 | 0.2 million |
| `lost` | 3 | 2 | 2 | 0 | 1 | 0 | 1.7 million |
| `crash_and_lost` | 3 | 2 | 1 | 1 | 1 | 0 | 1.8 million |
| `all` | 2 | 1 | 1 | 1 | 1 | 1 | 6.8 million |
| `two_lost` | 2 | 2 | 1 | 0 | 2 | 0 | 1.9 million |
| `end`, for `CopiesEnd` | 2 | 2 | 1 | 1 | 1 | 1 | 1.2 million |

A lost answer is also a storage that does not work at any try. A refusal is an attempt or a removal that fails for
another reason.

`check.sh` also makes eleven mistakes in the model on purpose, one at a time, such as an order before its count. Each one
breaks its rule. And it checks that the search gets to the situations that matter, such as a write that happens after
its writer gave up.

## What it found

One proof can stay in the DNS or in the bucket with nobody who knows of it. All of this must happen:

1. A copy saves a proof, and then stops for longer than its claim of 10 minutes.
2. Another copy ends the order, and takes the proof away.
3. The first copy runs again, and publishes the proof.
4. It crashes before it has read the ledger again and taken the proof away.

The proof does no harm: its order ended, and it holds no secret.

## What it leaves out

- Time. All of it happens in one period of the limits. `src/ledger/ledger_test.zig` and `test/clock_test.zig` test the
  waits, and clocks that are wrong.
- The key of the account, the directory of the authority, and the question about when to renew, with
  the repair of `current` before it.
- What the authority or the provider of the DNS or of the bucket does after its answer was given up.
- An order that ends after its proof was found, or that waits while the authority makes the certificate.
- A fifth proof that waits to be taken away. The ledger then forgets the oldest one: `limits.proofs_max`.
- A person who changes or deletes an object of the storage.
- `Ledger.sequence`. The rules hold without it: a ledger with the same content is the same ledger.
