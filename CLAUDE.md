# bearssl-pq — working rules

Fork of BearSSL adding TLS 1.3 and post-quantum key exchange for
microcontrollers. Goals and phases: `PQ-ROADMAP.md`.

## Commits: small and readable

The history must stay clean and reviewable.

- **One logical change per commit.** If the message needs "and" to describe
  two unrelated things, split it.
- **Every commit builds and passes the tests** (`make`, `testcrypto all`,
  `testx509`, `tools/t0comp/regen.sh --check`), so the history is
  bisectable.
- **Reviewable in a few minutes**: as a guideline, at most ~300 lines of
  hand-written diff. Generated files (T0 `.c` output, `mk/Rules.mk`, test
  vector headers) do not count, but go in the same commit as the source
  that produces them.
- **Keep apart**:
  - tooling / build changes vs library code;
  - refactoring or code moves (no behaviour change) vs behaviour changes;
  - fixes that also apply to upstream BearSSL vs fork features, so the
    fixes can be sent to upstream as they are.
- **Tests go with the code they test** (same commit), or in the commit
  right before it.
- **Message**: subject in the imperative, at most ~72 characters, with an
  area prefix — `tls13:`, `rec:`, `kdf:`, `x509:`, `ec:`, `mlkem:`, `t0:`,
  `build:`, `test:`, `tools:`, `docs:`. Body: what changes and why, and how
  it was verified.
- `main` mirrors upstream unchanged; work happens on topic branches.

## Codebase notes

- `.t0` files (handshake, X.509, PEM) are compiled to C by T0Comp: never
  edit the generated `.c` by hand. Rebuild with `tools/t0comp/regen.sh`
  (needs the .NET SDK), check with `--check`. The compiler prints the
  maximum stack depth (`ds`/`rs`), which must stay within 32.
- New source files: add them to `mk/mkrules.sh`, then run `sh mkrules.sh`
  from `mk/` to regenerate `mk/Rules.mk`.
- `build/obj/test_crypto.o` does not depend on `test/tls13_rfc8448.h` in
  the Makefile: remove the object after regenerating the vectors.
- No dynamic allocation, constant-time handling of secrets, C99, no new
  dependencies, MIT-compatible code only.
- `make` on macOS compares modification times to the second: after a
  quick edit / restore cycle (e.g. a mutation check), `touch` the source
  or the stale object is kept.
- T0 names are global: a local may not reuse a kernel word (`cr` is one).
  `tools/t0comp/regen.sh` stops on compilation errors.
- Interop tests: `test/tls13/interop.sh` (OpenSSL 3.5+ locally).
- BearSSL takes the X25519 multiplier in big-endian order (RFC 7748 uses
  little-endian).
- Sanitizer builds need `-fno-sanitize=function`: BearSSL calls methods
  through casted vtable function pointers everywhere.
