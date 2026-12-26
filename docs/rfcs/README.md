# Specifications

These are the texts that Cigarra follows, so that each reader works from the same words. The code cites them by their
section. Read them, and not a summary or the source of another client.

The RFCs are unmodified copies from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`, and the draft is one from
`https://www.ietf.org/archive/id/`. `SHA256SUMS` holds the checksum of each file. To check that nobody changed one:

```sh
cd docs/rfcs && shasum -a 256 -c SHA256SUMS
```

## ACME

| Text | Title | What Cigarra uses it for |
| --- | --- | --- |
| [RFC 8555](rfc8555.txt) | Automatic Certificate Management Environment (ACME) | Each request to the certificate authority, and each answer |
| [RFC 9773](rfc9773.txt) | ACME Renewal Information (ARI) Extension | When to renew, and which certificate a new one replaces |
| [draft-ietf-acme-profiles-03](draft-ietf-acme-profiles-03.txt) | ACME Profiles Extension | The kind of certificate to ask for, such as `tlsserver`. It is a draft of 2026-10-29. An RFC will replace it here |

## The requests and the answers

| Text | Title | What Cigarra uses it for |
| --- | --- | --- |
| [RFC 7515](rfc7515.txt) | JSON Web Signature (JWS) | The signature of each request |
| [RFC 7517](rfc7517.txt) | JSON Web Key (JWK) | The public key of the account in a request |
| [RFC 7518](rfc7518.txt) | JSON Web Algorithms (JWA) | ES256, the algorithm of the signature, and the members of its key |
| [RFC 7638](rfc7638.txt) | JSON Web Key (JWK) Thumbprint | The short name of the account's key, which each proof holds |
| [RFC 4648](rfc4648.txt) | The Base16, Base32, and Base64 Data Encodings | base64url, the form of the binary values in a request |
| [RFC 9457](rfc9457.txt) | Problem Details for HTTP APIs | The reason of a refusal. It replaced RFC 7807, which RFC 8555 names |
| [RFC 9110](rfc9110.txt) | HTTP Semantics | `Retry-After` and the status codes |
| [RFC 9112](rfc9112.txt) | HTTP/1.1 | The path of a request |
| [RFC 3339](rfc3339.txt) | Date and Time on the Internet: Timestamps | The dates in an answer |

## The certificate

| Text | Title | What Cigarra uses it for |
| --- | --- | --- |
| [RFC 2986](rfc2986.txt) | PKCS #10: Certification Request Syntax Specification | The request for a certificate, which stdx writes |
| [RFC 5280](rfc5280.txt) | Internet X.509 Public Key Infrastructure Certificate and CRL Profile | The names, the dates and the extensions of a certificate |
| [RFC 5480](rfc5480.txt) | Elliptic Curve Cryptography Subject Public Key Information | The P-256 public key of a certificate |
| [RFC 7468](rfc7468.txt) | Textual Encodings of PKIX, PKCS, and CMS Structures | PEM, the text form of a certificate |
| [RFC 1035](rfc1035.txt) | Domain Names - Implementation and Specification | The lengths of a name and of its labels, and the messages of the DNS |

## The DNS responder

RFC 1035, above, has the form of each message.

| Text | Title | What Cigarra uses it for |
| --- | --- | --- |
| [RFC 2181](rfc2181.txt) | Clarifications to the DNS Specification | An answer that is too long for one datagram |
| [RFC 2308](rfc2308.txt) | Negative Caching of DNS Queries (DNS NCACHE) | The answer that a name has no such record |
| [RFC 6891](rfc6891.txt) | Extension Mechanisms for DNS (EDNS(0)) | How long an answer over UDP can be |
| [RFC 7766](rfc7766.txt) | DNS Transport over TCP - Implementation Requirements | The length before each message |
| [RFC 8482](rfc8482.txt) | Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY | A short answer to a question for every record |
| [RFC 9619](rfc9619.txt) | In the DNS, QDCOUNT Is (Usually) One | A query has one question |
