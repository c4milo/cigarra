# Cigarra

[![CI](https://github.com/c4milo/cigarra/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/c4milo/cigarra/actions/workflows/ci.yml?query=branch%3Amain)
[![Zig 0.16.0](https://img.shields.io/badge/zig-0.16.0-f7a41d.svg)](https://ziglang.org/download/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Cigarra is a Zig library that gets HTTPS certificates from [Let's Encrypt](https://letsencrypt.org) and renews them
before they end. One program does that work, and all your servers read the certificate from a shared object storage,
such as Amazon S3.

> [!WARNING]
> Cigarra is not ready for production. It gets and renews certificates from Let's Encrypt's
> [test server](https://github.com/letsencrypt/pebble), and has not yet asked Let's Encrypt itself.
> [Status](#status) lists what is missing.

The name is Spanish for cicada.

## The problem

A server needs a certificate to answer over HTTPS. Let's Encrypt gives certificates for free, but each one is
valid for 90 days or less, so a program must renew it. That is easy for one server. It gets harder with several:

- **Every server needs the same certificate.** If each one asks for its own, you soon meet a limit: Let's Encrypt gives
  5 certificates for the same names in 7 days.
- **Things fail in the middle.** A program can stop after it asked for a certificate and before it saved it. If it asks
  again each time that it starts, it uses up the limit, and then nobody can renew for days.
- **The private key must be shared too.** Whoever has it can pretend to be your site.

Many clients learn about a limit when Let's Encrypt refuses them. Cigarra counts what it asks for, and stops before.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.png">
  <img alt="Your program asks Let's Encrypt for a certificate and publishes a proof in your DNS or on your web server. Let's Encrypt looks the proof up and sends the certificate. Your program encrypts the private key and stores the certificate in an object storage, and each web server reads it from there." src="docs/images/how-it-works-light.png">
</picture>

1. **Ask.** Your program asks Let's Encrypt for a certificate for a name, such as `example.com`.
2. **Prove.** Let's Encrypt answers with a random value. Your program publishes it in the DNS of that name, or at a
   fixed address on its web server. That proves that you control the name.
3. **Store.** Cigarra encrypts the private key and puts it in the object storage with the certificate.
4. **Renew.** Let's Encrypt says when to renew each certificate, and Cigarra does so at that time.

You can run several copies of the program, so that one can stop without harm. The copies share a small file in the
storage, the *ledger*, which holds what was asked for and when. It gives you these guarantees:

- **A crash does not use a limit twice.** Cigarra writes each attempt to the ledger before Let's Encrypt hears of it.
- **One copy works at a time.** When it stops, another copy goes on with the same request 10 minutes later.
- **A lost answer does no harm.** Cigarra looks at what happened before it repeats anything.

The protocol between a program and Let's Encrypt is ACME, [RFC 8555](docs/rfcs/rfc8555.txt). Other certificate
authorities speak it too.

## Status

| Part | State |
| --- | --- |
| Get and renew a certificate, and stay under the limits | Works with Pebble, step-ca and Boulder |
| HTTPS requests to Let's Encrypt | Works with Pebble, step-ca and Boulder |
| Read and write Amazon S3 and other storages with its API | Next. Until then, your program does it |
| Publish the proof in Cloudflare's DNS | Planned. Until then, your program does it |
| Serve the proof from a web server | Planned. Until then, your program does it |
| Certificates from Let's Encrypt itself | Not tried yet |

There is no release yet, and any name can change.

## Try it

You need git, Zig 0.16.0 and Go 1.21 or later. This gets certificates from a Let's Encrypt test server on your own
computer, and renews them:

```sh
git clone https://github.com/c4milo/cigarra
cd cigarra
zig build pebble-check --summary all
```

It builds [Pebble](https://github.com/letsencrypt/pebble) with Go and starts it. It asks Let's Encrypt for nothing.
[`test/server/server.zig`](test/server/server.zig) has the loop of a whole program that uses Cigarra.

## Install

Add Cigarra to your `build.zig.zon`:

```sh
zig fetch --save git+https://github.com/c4milo/cigarra
```

Then import it in `build.zig`. `b`, `target`, `optimize` and `exe` are the names that `zig init` gives:

```zig
const cigarra = b.dependency("cigarra", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("cigarra", cigarra.module("cigarra"));
```

Cigarra brings two libraries: [stdx](https://github.com/c4milo/stdx) for its cryptography, and
[colibri](https://github.com/c4milo/colibri) for HTTPS. If your program uses them too, name the same versions.

## Keep a certificate valid

A `Renewer` keeps one certificate valid. It opens no connection and reads no clock. You ask it what to do next, do that,
and tell it what happened. So it fits in any event loop, and a test can run a year of renewals in a moment.

```zig
var renewer: cigarra.Renewer = undefined;
try renewer.init(&.{
    .crypto = &crypto, // A `stdx.crypto.Context`.
    .directory_url = cigarra.authority.staging_url, // Let's Encrypt's own test environment.
    .name = "*.example.com",
    .owner = "web servers", // A second service with another owner cannot replace this certificate.
    .challenge = .dns_01, // Prove the name in its DNS. `.http_01` does so on its web server.
    .agrees_to_terms = true, // You agree to Let's Encrypt's terms.
    .storage_key = &storage_key, // Encrypts the private key. Your servers need it too.
    .account_storage_key = &account_storage_key, // Encrypts the key of your account. Only renewers need it.
});
defer renewer.deinit();
```

`next` gives one step at a time. `now` is the time in milliseconds since 1970:

```zig
switch (renewer.next(now)) {
    .read => |path| {},
    .write => |write| {},
    .send => |request| {},
    .publish => |proof| {},
    .remove => |proof| {},
    .wait => |until| {},
    .rest => |rest| {},
}
```

| Step | What your program does | What it calls then |
| --- | --- | --- |
| `read` | Reads this object from the storage | `found`, `absent`, or `unread` when it failed |
| `write` | Writes this object, if its condition holds | `written`, `refused` when the condition does not hold, or `unwritten` when you cannot know |
| `send` | Sends this request to Let's Encrypt | `received`, or `lost` when no answer came |
| `publish` | Publishes the proof, and looks it up as Let's Encrypt will | `published`, or `unpublished` when it does not appear |
| `remove` | Takes the proof away | `removed` |
| `wait` | Waits until this time | `next` |
| `rest` | The same. There is nothing to do, or `rest.trouble` says what is wrong | `next` |

Look a proof up before you answer `published`. A proof that Let's Encrypt cannot find counts against a limit, and your
own lookup does not.

### Send the requests

`cigarra.authority.Client` does the `send` step. It is an HTTPS client that runs on your event loop:

```zig
// Once.
try client.init(&.{
    .crypto = crypto,
    .directory_url = cigarra.authority.staging_url,
    .addresses = &addresses, // The IP addresses of the host in the URL, each with port 0.
    .trusted = trusted, // The root certificates that you trust.
    .user_agent = "example/1.0",
    .unix_seconds = unix_seconds,
    .now_ns = now_ns,
});

// For each `send`.
client.send(&request, now_ns);

// After each turn of the loop, and at `client.wake_time()`.
if (client.take_answer(now_ns)) |answer| switch (answer) {
    .received => |response| renewer.received(response, now),
    .lost => renewer.lost(now),
};
```

The client takes about 400 KiB, so give it a place of its own and not one on the stack. One client can serve many
renewers that take turns. [`test/server/client_host.zig`](test/server/client_host.zig) shows
how to run it on [rotor](https://github.com/c4milo/rotor), an event loop.

## Use the certificate on a server

A server reads two objects. The first one, `current`, holds the number of the newest certificate, and the second one is
that certificate:

```zig
const stored = cigarra.stored_certificate;
const number = try stored.read_number(current_body, crypto.features);

var opened: stored.Opened = .{};
try opened.open(&.{
    .crypto = &crypto,
    .storage_key = &storage_key,
    .directory_url = cigarra.authority.staging_url,
    .name = "*.example.com",
    .number = number,
}, certificate_body, now);
defer opened.wipe();
// `opened.chain` is the certificate in PEM, and `opened.key` its private key.
```

`open` checks that the private key fits the certificate, that the name is yours and that the dates are right. If it
fails, go on with the certificate that you have. `cigarra.storage.path_of` gives the path of each object.

The storage never sees the private key in clear. A person who can write to the storage, but has no storage key, cannot
make your servers use a certificate of their own.

## When a person must look

Most failures end by themselves: Cigarra tries again later. Call `renewer.report(now)` and send an alert when
`needs_person` is true. That happens in these cases:

- Less than 4/15 of the certificate's lifetime is left, which is 12 days of 45.
- The first certificate did not come after 3 attempts.
- One of these troubles is there:

| Trouble | What to do |
| --- | --- |
| `owned_by_another` | Another service has this certificate. Give each service its own name. |
| `storage_unreadable` | Somebody changed an object, or a newer version of Cigarra wrote it. |
| `key_unreadable` | The storage key is not the one that the private key was encrypted with. Correct it. |
| `number_taken` | Somebody put a certificate where the new one belongs. Move it away. |
| `clock_wrong` | A copy with a wrong clock wrote to the ledger. Correct the clock, and then delete the ledger. |

You can delete the ledger without harm to the certificate in use. The renewer then orders one new certificate.

## The limits

Let's Encrypt [limits](https://letsencrypt.org/docs/rate-limits/) what each account may ask for. This is what it allowed
on 2026-12-25, and the most that Cigarra asks for:

| | Let's Encrypt allows | Cigarra asks for at most |
| --- | --- | --- |
| Certificates for the same names | 5 in 7 days | 3 in 7 days |
| Orders, which are requests for a certificate | 300 in 3 hours for each account | 4 in 3 hours for each certificate |
| Failed proofs of a name | 5 in an hour | 3 in an hour, and then one a day |
| New accounts | 10 in 3 hours for each IP address | 1, which it keeps |
| Requests | 20 a second or more | 10 a second |

A renewal at the time that Let's Encrypt chose counts against none of the first three. When Let's Encrypt asks a program
to wait, Cigarra waits for that long, up to 7 days.

## Get one certificate without a storage

`cigarra.Issuance` gets one certificate, for a program that keeps it in its own way. It works like a `Renewer`: `next`
says what to do. After a crash, give the saved account, order and key to `init`, and it goes on where it stopped.

## How it is tested

- `zig build test` runs years of renewals against a simulated Let's Encrypt that enforces the limits above. It stops
  the program at each step, loses answers, and runs three copies at once.
- `zig build pebble-check` gets and renews certificates from Pebble over real connections.
- `zig build step-ca-check` does the same with [step-ca](https://github.com/smallstep/certificates), a private
  certificate authority that works differently: its certificates last a day, and it does not say when to renew.
- `zig build boulder-check` does the same with [Boulder](https://github.com/letsencrypt/boulder), the software that
  Let's Encrypt runs. You start Boulder first.
- [docs/conformance.md](docs/conformance.md) lists the rules of the ACME standards that Cigarra follows, and what checks each one.

No test asks Let's Encrypt for anything.

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test a change. [docs/rfcs/](docs/rfcs) holds the
specifications that the code follows. To report a security bug, read [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE).
