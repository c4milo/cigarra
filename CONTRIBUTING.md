# Contributing

[CLAUDE.md](CLAUDE.md) holds the rules of the code, for people and for tools.

You need Zig 0.16. After a clone:

```sh
zig build hooks # Checks the commit messages and the lint before each push.
zig build test  # The lint and every test, in about two minutes.
```

To run some tests only, add `-Dtest-filter="part of a test's name"`.

A change of behaviour comes with a test that fails without it. No test talks to Let's Encrypt: `test/authority.zig` and
`test/storage.zig` simulate the authority and the storage, and `test/allowance.zig` fails a test that passes a limit.
