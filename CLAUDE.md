# bearssl-pq — working rules

Fork of BearSSL adding TLS 1.3 and post-quantum key exchange for
microcontrollers. Decisions and open work: `docs/notes.md`;
measurements: `docs/measurements.md`.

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
- Work happens on topic branches, merged into `pq`, the default branch.
  `main` contains the fork too: it is not a copy of upstream. The fork
  starts from upstream commit `7bea48e`.

## Codebase notes

- `.t0` files (handshake, X.509, PEM) are compiled to C by T0Comp: never
  edit the generated `.c` by hand. Rebuild with `tools/t0comp/regen.sh`
  (needs the .NET SDK), check with `--check`. The compiler prints the
  maximum stack depth (`ds`/`rs`), which must stay within 32 (31 for
  `x509_minimal`): `regen.sh` fails otherwise. The TLS client is at
  `rs=29`, the server at `rs=30`.
- The TLS client and server handshakes are generated in three variants
  each (e.g. `ssl_hs_client.c`, `_tls12.c`, `_tls13.c` from
  `ssl_hs_client.t0`), with `[ifdef] tls12` / `tls13`; the C preambles use
  `#if BR_ENABLE_TLS12` / `TLS13`. `regen.sh` writes all of them.
- Compile-time selection (`BR_ENABLE_*`, `src/config.h`): code that
  references an algorithm unconditionally keeps it linked. After such a
  change run `test/config/config.sh [NAME...]`.
- New source files: add them to `mk/mkrules.sh`, then run `sh mkrules.sh`
  from `mk/` to regenerate `mk/Rules.mk`.
- `src/kem/mlkem-native/` is mlkem-native imported unmodified
  (`tools/mlkem/import.sh`, version in `VERSION`): never edit it, adapt
  through `src/kem/mlkem_config.h` and `src/kem/mlkem_fips202.h`. Only
  `src/kem/mlkem768.c` compiles it (one unit, all upstream symbols static).
- ML-KEM test vectors must follow FIPS 203 final: C2SP/CCTV intermediate,
  unlucky and accumulated values are from the draft for key generation
  (G(d) instead of G(d || k)). Cross-check with Go's `crypto/mlkem` or
  OpenSSL 3.5+.
- On-target tests: `test/mcu/unoq/run.sh` (UNO Q over USB, adb). It
  flashes the MCU of the board; the bridge baud rate must match the
  board's `arduino-router` (the script reads it).
  `test/mcu/rp2040/run.sh` runs the same sketches on a Nano RP2040
  Connect (from WSL, board on Windows); `CONFIG=m15` selects the
  implementations that suit a Cortex-M0+, not BearSSL's default.
  What depends on the platform is in `test/mcu/port/`.
- `bearssl_pq_handshake` replays handshakes recorded from OpenSSL with
  a deterministic client. After any change to what the client sends,
  re-record them with `test/mcu/handshake/record.sh` (OpenSSL 3.5+),
  or the sketch reports a stale recording.
- No dynamic allocation, constant-time handling of secrets, C99, no new
  dependencies, MIT-compatible code only.
- `make` on macOS compares modification times to the second: after a
  quick edit / restore cycle (e.g. a mutation check), `touch` the source
  or the stale object is kept.
- T0 names are global: a local may not reuse a kernel word (`cr` is one).
  `tools/t0comp/regen.sh` stops on compilation errors.
- Interop tests: `test/tls13/interop.sh` (client) and
  `test/tls13/interop_server.sh` (server), with OpenSSL 3.5+ locally.
  Runs in parallel need separate `PORTS` ranges.
  `openssl s_server -Verify` only logs a client chain that does not
  verify: mTLS cases need `-verify_return_error` too. The
  `tls13-cookie-*` cases need the OpenSSL headers (`libssl-dev`), else
  they are skipped (`NO_SKIP=1`: failed).
- BoGo: `test/bogo/bogo.sh [PATTERN...]`, client and server, or one of
  them with `BOGO_SIDE` (needs Go; clones BoringSSL at a pinned commit in
  `build/bogo/`). Tests that cannot pass are in
  `test/bogo/config.json` with the reason; a known defect starts with
  `BUG`, and its fix removes the entry. `runner.patch` changes the runner
  only where the RFC allows what BearSSL does.
- Output keys must change while no output buffer is ready
  (`flush-record`, then the switch, with no wait in between): its limits
  are computed with the record protection active at that time, and
  encrypted records need more room.
- MQTT tests: `test/mqtt/mosquitto.sh` (Docker: local Mosquitto
  containers, the regression check; `MOSQUITTO_IMAGE` picks the
  version) and `test/mqtt/mqtt.sh` (public brokers, which can be down
  or slow).
- BearSSL takes the X25519 multiplier in big-endian order (RFC 7748 uses
  little-endian).
- Sanitizer builds need `-fno-sanitize=function`: BearSSL calls methods
  through casted vtable function pointers everywhere. `make CONF=UnixSan`
  builds in `bsan/`; run test scripts through `test/sanrun.sh`, which
  fails on any sanitizer report. UBSan on x86 reports BearSSL's
  deliberate unaligned accesses: sanitizer builds set
  `-DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0`. glibc declares `memcpy`
  arguments nonnull (macOS does not): `memcpy(d, NULL, 0)` is reported
  only on Linux.
- Fuzzing: `fuzz/build.sh` (clang with libFuzzer; OpenSSL 3.5+ to record
  the TLS 1.3 seeds), then `fuzz/run.sh SECONDS [harness...]`.
  `fuzz_client13` and `fuzz_server13` use a null TLS 1.3 record protection
  (`fuzz/null13.c`) so that mutations reach the encrypted handshake messages. `make` does
  not track `CFLAGS`: after changing them, remove `build/fuzz/obj/`.
- Cross-builds and footprint: `TARGET=esp32c3 test/footprint/footprint.sh`
  (targets and tool prefixes in its header; Espressif toolchain version
  in `ci.yml`). `test/footprint/report.sh REV` gives the table of all
  targets with the change from REV.
- GitHub runs scheduled workflows only from the default branch, `pq`.
- CI: `.github/workflows/ci.yml` (unit tests, T0 check, interop, BoGo,
  compile-time configurations, cross-builds without warnings, footprint
  report),
  `mqtt.yml` (Mosquitto containers, public brokers) and `fuzz.yml` (all
  harnesses, 30 s on push, 5 min nightly).
