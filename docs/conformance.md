# Conformance

No official test suite for ACME clients exists. The IETF has none, and Let's Encrypt tests its server alone. So cigarra
checks itself in two ways:

- **Its own tests name the rule that they check**, with its section. The list below comes from the RFCs in
  [`rfcs/`](rfcs/), and from the client tests of
  [PKIConformanceTests](https://github.com/Vanaheimr/PKIConformanceTests), which test another client.
- **It gets certificates from servers that other people wrote.** Each check gets a first certificate and a renewal, with
  `dns-01` and with `http-01`:
  - `zig build pebble-check`: Pebble, Let's Encrypt's test server. It refuses some nonces on purpose.
  - `zig build step-ca-check`: step-ca, a private certificate authority with no profiles and no renewal windows.
  - `zig build boulder-check`: Boulder, the server that Let's Encrypt runs. It enforces its limits
    and gives renewal windows. You start it first, as [`boulder_check.sh`](../test/boulder/boulder_check.sh) says.

`zig build cloudflare-check` gives the proofs to Pebble through a stand-in for Cloudflare, which is ours. So it checks
the aliases and the lookups against Pebble, and not Cloudflare's own behaviour. `zig build http-challenge-check` keeps
the files of the proofs in MinIO, and a web server of ours redirects Pebble to them.

## Rules and tests

Each test is in `test/`, or beside the code that it names in `src/`. `authority.zig` is the simulated authority: it
fails the test of each request that breaks a rule of its rows.

| Rule | Section | Test |
| --- | --- | --- |
| Each POST is a flattened JWS with `alg`, `nonce`, `url`, and one of `jwk` and `kid` | RFC 8555 §6.2 | `authority.zig`, `signed_request.zig` |
| `jwk` goes to `newAccount` alone | RFC 8555 §6.2 | `authority.zig` |
| `kid` and `url` are the exact strings that the authority gave | RFC 8555 §6.2, §6.4 | `conformance_test.zig` |
| Each read is a POST with an empty payload | RFC 8555 §6.3 | `authority.zig` |
| No nonce is sent twice, and each one is from the authority | RFC 8555 §6.5 | `authority.zig` |
| After `badNonce`, the nonce of the refusal is used, a few times at most | RFC 8555 §6.5 | `conformance_test.zig`, `answer_test.zig` |
| A nonce that is not base64url is ignored | RFC 8555 §6.5.1 | `conformance_test.zig` |
| `User-Agent` and `Accept-Language` are sent | RFC 8555 §6.1 | `src/authority/authority_client.zig`, with no test |
| An unknown error, or an answer that is no problem document, ends no order | RFC 8555 §6.7 | `answer_test.zig` |
| `Retry-After` is read as seconds and as a date | RFC 9110 §10.2.3 | `conformance_test.zig`, `wait_test.zig` |
| A relative `Location` is one of the authority | RFC 9110 §10.2.2 | `conformance_test.zig` |
| Unknown members of an answer are ignored | RFC 8555 §7.1 | `src/json_walk.zig`, `src/authority/authority_directory.zig` |
| The same key finds the same account | RFC 8555 §7.3.1 | `authority.zig`, `renewals.zig` |
| The terms are agreed to only when the program says so | RFC 8555 §7.3 | `issuance_test.zig` |
| `externalAccountRequired` stops the issuance before its first request | RFC 8555 §7.3.4 | `conformance_test.zig`, `directory_changed_test.zig` |
| An order that is `ready` from the start needs no proof | RFC 8555 §7.4 | `conformance_test.zig` |
| The certificate request holds the name of the order alone, and a key that no account and no other order has | RFC 8555 §7.4, §11.1 | `fake_certificate.zig`, `authority.zig` |
| Unknown kinds of challenge are passed over | RFC 8555 §7.1.4 | `conformance_test.zig` |
| Of two challenges of one kind, one is answered with its own token | RFC 8555 §7.5 | `conformance_test.zig` |
| The answer to a challenge is `{}` | RFC 8555 §7.5.1 | `authority.zig` |
| An authorization that has ended stops the order | RFC 8555 §7.1.6 | `conformance_test.zig` |
| The proof of `http-01` and of `dns-01` is the one of the RFC | RFC 8555 §8.3, §8.4 | `authority.zig`, Pebble |
| A token that is not base64url is refused | RFC 8555 §8.3 | `src/challenge/challenge_proof.zig` |
| An alias of the proof's name is followed, and one of several TXT records can be the proof | RFC 8555 §8.4, RFC 1034 §3.6.2 | `dns_publisher_test.zig`, `cloudflare.zig` |
| The file of a proof is looked for over HTTP on port 80, through redirects, and white space at its end does not count | RFC 8555 §8.3 | `http_publisher_test.zig`, `http_challenge.zig` |
| No redirect is followed that Let's Encrypt refuses: 9 at most, with the status 301, 302, 307 or 308, to `http:` or `https:`, to the port 80 or 443, and to a public address | [Boulder's `va/http.go`](https://github.com/letsencrypt/boulder/blob/main/va/http.go) | `file_address.zig`, `public_address.zig`, `http_publisher_test.zig` |
| A proof is taken away when the order ends | RFC 8555 §8.3, §8.4 | `renewals.zig`, `proof_removal_test.zig`, `copies.zig` |
| The chain is read with other line ends and empty lines | RFC 7468 §2 | `conformance_test.zig` |
| A chain with anything but certificates is refused | RFC 8555 §11.4 | `conformance_test.zig` |
| A profile that the directory does not list is not asked for | draft-ietf-acme-profiles-03 §4 | `conformance_test.zig`, `directory_changed_test.zig` |
| The question about a renewal names the certificate | RFC 9773 §4.1 | `src/certificate/certificate_chain.zig`, `authority.zig` |
| A window whose end is not after its start is no window | RFC 9773 §4.2 | `src/renewal/renewal_plan.zig` |
| The renewal is at a random time in the window, and at once for a window that is past | RFC 9773 §4.2 | `src/renewal/renewal_plan.zig`, `renewals.zig` |
| `explanationURL` is given to a person | RFC 9773 §4.2 | `renewal_conformance_test.zig` |
| `Retry-After` says when to ask again, from a minute to a day | RFC 9773 §4.3.2 | `src/renewal/renewal_plan.zig`, `renewal_conformance_test.zig` |
| With no answer, the next question comes after six hours | RFC 9773 §4.3.3 | `src/renewal/renewal_plan.zig` |
| Nobody asks about a certificate that ended | RFC 9773 §4.3 | `renewal_conformance_test.zig` |
| A renewal names the certificate that it replaces, if the authority gives windows | RFC 9773 §5 | `renewals.zig`, `renewal_conformance_test.zig` |

## Where cigarra differs

- **It takes no URL of another host.** RFC 8555 lets an authority put an account or an order on another host. The
  storage could then make the program send a request anywhere, so cigarra refuses that. Let's Encrypt uses one host.
- **It does not try a lost question about a renewal again at once.** RFC 9773 §4.3.3 advises a few tries with longer and
  longer waits. cigarra keeps the time that it has, and asks again after six hours.
- **It refuses a chain with blanks after the last line of a certificate.** RFC 7468 §2 advises to ignore them.

## What is not there

cigarra orders one name for each certificate. It has no revocation, no change of an account's key, no external
account and no `tls-alpn-01` challenge.
