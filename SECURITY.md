# Security policy

## How to report a vulnerability

Open the repository's [Security tab](https://github.com/c4milo/cigarra/security) and click "Report a vulnerability".
The report stays private. Do not open a public issue.

You get an answer within 7 days, and an assessment within 30.

## What counts

- A private key that leaves the library in clear, or that a person without the storage key can read.
- An answer of an authority, or an object in the storage, that makes the library crash or accept a wrong certificate.
- A way to make the library use up a limit of Let's Encrypt.

A person who can write to the storage can stop renewals, because they can delete the ledger. They can also put an older
certificate back while it is still valid. Both are known: give write access to the renewer only.
