# cigarra

cigarra gets TLS certificates from [Let's Encrypt](https://letsencrypt.org), and renews them, for programs written in
Zig. It speaks ACME ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)), the protocol that Let's Encrypt and other
certificate authorities use.

Let's Encrypt limits how many certificates, orders and failed checks each account may have. cigarra is made so that a
program stays under each limit, also when it crashes, when an answer is lost, and when several copies of it run.

> [!NOTE]
> It is not ready for use. It is tested against a simulated Let's Encrypt and a simulated object storage, and it has
> not yet asked a real authority for a certificate. The part that connects to the network comes next.

## How it works

A `Renewer` keeps one certificate valid. It orders the first one, renews each one when Let's Encrypt says so, and
stores each one, with its private key encrypted, in an object storage such as S3 or Cloudflare R2. Each server that
needs the certificate reads it from there.

Several copies of a program may run the same renewer. They share one object in the storage, the ledger, and one copy
works at a time:

- An attempt is written to the ledger before Let's Encrypt hears of it, so a crash cannot use a limit twice.
- When a copy stops, another one goes on with the same order and the same key 10 minutes later.
- When an answer of the storage is lost, the copy reads the ledger again before it writes again.

The library opens no socket and reads no clock. The program asks it what to do, does it, and says what came of it:

```zig
var renewer: cigarra.Renewer = undefined;
try renewer.init(&.{
    .crypto = &crypto,
    .directory_url = cigarra.authority.staging_url,
    .name = "*.example.com",
    .owner = "web servers",
    .challenge = .dns_01,
    .agrees_to_terms = true,
    .storage_key = &storage_key,
    .account_storage_key = &account_storage_key,
});
defer renewer.deinit();

switch (renewer.next(now)) {
    .read => |path| {}, // Read the object, and call `found`, `absent` or `unread`.
    .write => |write| {}, // Write it if its condition holds, and call `written`, `refused` or `unwritten`.
    .send => |request| {}, // Send it to the authority, and call `received` or `lost`.
    .publish => |proof| {}, // Publish the DNS record or the file, look it up, and call `published` or `unpublished`.
    .remove => |proof| {}, // Take it away, and call `removed`.
    .wait => |until| {}, // Call `next` again at that time.
    .rest => |rest| {}, // The same. `rest.trouble` says what is wrong, if something is.
}
```

A server reads the certificate with `cigarra.stored_certificate`, which checks its key, its name and its dates. The
key opens only with the chain that the renewer stored it with, so nobody who can write to the storage can put another
chain beside it.

## When a person must look

`renewer.report(now)` says when the certificate ends, why the last attempt failed, and whether a person must look. It
asks for a person when less than 4/15 of the lifetime is left (12 days of 45), when no first certificate came after 3
attempts, and for each trouble that stays:

| Trouble | What to do |
| --- | --- |
| `owned_by_another` | Another service has this certificate. Give each service its own name. |
| `storage_unreadable` | Somebody changed an object, or a newer version of cigarra wrote it. |
| `key_unreadable` | The storage key is not the one that the ledger was made with. |
| `number_taken` | Somebody put a certificate where the new one belongs. Move it away. |
| `clock_wrong` | A copy with a wrong clock wrote to the ledger. Correct the clock, and then delete the ledger. |

After somebody deletes the ledger, the renewer orders one certificate and goes on with the next number. The
certificate in use stays where it is.

## The limits

| | Let's Encrypt allows | cigarra uses at most |
| --- | --- | --- |
| Certificates for the same names | 5 in 7 days | 3 in 7 days |
| Orders | 300 in 3 hours for each account | 4 in 3 hours for each certificate |
| Failed checks of a name | 5 in an hour | 3 in an hour, and then one a day |
| New accounts | 10 in 3 hours for each IP address | 1, which is kept |
| Requests | 20 a second or more | 10 a second |

A renewal at the time that Let's Encrypt gives counts against none of the first three. When Let's Encrypt asks for a
wait, cigarra waits for that long, up to 7 days. The limits are from
[Let's Encrypt's page](https://letsencrypt.org/docs/rate-limits/) on 2026-12-25.

## One certificate, with no storage

`Issuance` is the part that gets one certificate, for a program that has its own way to keep it. It has the same form:
`next` says what to do. A copy of the program that starts after a crash gives the saved account, order and key to
`init`, and the issuance goes on where the last one stopped.

## What it needs

- Zig 0.16.
- [stdx](https://github.com/c4milo/stdx), for its cryptography, JSON and X.509.

## License

[Apache 2.0](LICENSE).
