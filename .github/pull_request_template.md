## Why

<!-- What a person who uses Cigarra gets from this change, in familiar words. Link the issue, if there is one. -->

## Checks

- [ ] `zig build test` passes.
- [ ] `zig build pebble-check step-ca-check` passes, if the change touches what a request holds, how an answer is read, or
      `src/authority/`.
- [ ] A change of behaviour has a test that fails without it.
- [ ] A rule of a specification has its section in a comment.
- [ ] No limit, dependency, public name or stored format changed, or an issue approved it first.
- [ ] Each commit is a Conventional Commit, and `zig build lint-commits` passes.
- [ ] No commit message and no part of this description names an AI tool.
