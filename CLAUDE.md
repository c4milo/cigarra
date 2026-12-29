# cigarra rules

cigarra is an ACME client library in Zig 0.16. It is a general product: it names no program that uses it.

## Read before you change behaviour

- `REVIEW.md`, before you review a pull request or ask for a review: who reviews what, and what stops
  a merge.
- `README.md`: what the library does, and what is not there yet.
- `src/renewer/renewer.zig`: the steps of a renewer, and what a program owes for each. `src/ledger/ledger.zig` has its
  rules, and `src/issuance/issuance.zig` the steps of one certificate.
- `docs/rfcs/`: the specifications. Read the text itself, and cite its section in the code.
- [Let's Encrypt's limits](https://letsencrypt.org/docs/rate-limits/). `test/allowance.zig` holds them for the tests.

## Non-negotiables

1. **Stay under each limit by design.** The library never learns of a limit by running into it.
2. **Save before you go on.** An attempt is counted before its order, the order is saved before its proof, and the key
   before the authority can sign it.
3. **When an answer is lost, look before you repeat.** An order or an object may be there. A write of the
   storage has a condition, and is repeated only after a read.
4. **No proof is offered before the program has looked it up itself.** A failed validation counts, and a lookup does not.
5. **No I/O, no clock and no random source of its own** in the protocol. The lint rules `io` and `determinism` check it.
6. **No allocation.** Each loop and each buffer has a limit in `src/limits.zig`.
7. **No test can name Let's Encrypt's production authority.** The build refuses it.
8. **What an authority sends is not trusted.** A URL is HTTPS, a token is base64url, and a text for a person is
   printable. An answer with no ACME problem says nothing about an order: a proxy may have written it.
   What the storage holds is not trusted either: the ledger is checked when it is read.
9. **No secret in a message.** An error and a refusal hold no key.

## Conventions

- Use stdx before Zig's `std`. The simulated authority of `test/` uses `std` for its cryptography and JSON on purpose, so
  that no test checks the library with itself.
- Package the code by domain: `account`, `authority`, `certificate`, `challenge`, `cloudflare`, `dns_challenge`,
  `http_challenge`, `issuance`, `ledger`, `order`, `reader`, `renewal`, `renewer`, `storage`.
- A function and a `test` block have a cognitive complexity of 15 or less. Split it, and never raise the limit.
- A hand-written file has 500 lines or fewer.
- Use the standard term. Before you name a thing, look up its term in the RFC, PostgreSQL, nginx or the operating
  system: `idle_timeout_ns`, and not `silence_ns`. Make up a word only when no term exists. The lint rule
  `standard-terms` refuses the words that it knows, and a review asks about each new name.
- An error reads as those of common products do: "Unexpected argument: x".
- A name says what the thing is, and does not repeat the module that it is read through.
- Each rule of a specification has its section in a comment.
- The prose of documents and comments is Simplified Technical English: short sentences, the active voice, no metaphor.
- A commit message is a Conventional Commit, with a subject of 72 columns or fewer and a body of 100 words or fewer that
  says why. It names no AI tool.
- Run `zig build test` before each commit. Run `zig build pebble-check step-ca-check` too when you change what a request
  holds, how an answer is read, or `src/authority/`. Run `zig build minio-check` when you change `src/storage/` or
  `src/reader/`, `zig build cloudflare-check` when you change `src/dns_challenge/` or `src/cloudflare/`, and
  `zig build http-challenge-check` when you change `src/http_challenge/` or `src/storage/`. Run
  `zig build dns-responder-check` when you change the DNS responder in `src/dns_challenge/`.
- `spec/tla/takeover/` is a model of the steps of `src/renewer/`, `src/ledger/` and `src/issuance/`. Change it with them,
  and run its `check.sh`.

## Ask before

- You change a limit, what is saved, or a public name.
- You add a dependency.
- You weaken an assertion or a test.
