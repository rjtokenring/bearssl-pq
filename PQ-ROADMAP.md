# bearssl-pq — roadmap

Fork of [BearSSL](https://www.bearssl.org/) (Thomas Pornin) whose goal is
**post-quantum TLS for microcontrollers** while keeping BearSSL's defining
properties:

- **no dynamic allocation** — every buffer is caller-provided, sizes are
  known at compile time;
- **minimal footprint** — only what is linked is paid for; PQ code must be
  optional and removable by the linker;
- **MIT license** — every imported component must be MIT-compatible
  (mlkem-native and mldsa-native are Apache-2.0 OR MIT OR ISC);
- constant-time code, no secret-dependent branches or memory accesses.

`main` tracks upstream (`upstream` remote = `https://www.bearssl.org/git/BearSSL`)
unchanged; development happens on topic branches.

## Hardware targets

The PQ handshake needs more RAM than classic TLS 1.2 (see the memory budget
below), so the first targets are MCUs with **at least ~256 KB of SRAM**.

| Family | Core | SRAM | Boards |
|---|---|---|---|
| ESP32, ESP32-S3 | Xtensa LX6 / LX7, 240 MHz | 520 / 512 KB | many; Arduino Nano ESP32 |
| ESP32-C3, -C6 | RISC-V, 160 MHz | 400 / 512 KB | many |
| RP2040 | Cortex-M0+, 133 MHz | 264 KB | Raspberry Pi Pico (W), Arduino Nano RP2040 Connect |
| RP2350 | Cortex-M33 or Hazard3 RISC-V, 150 MHz | 520 KB | Raspberry Pi Pico 2 (W) |
| STM32U585 | Cortex-M33, 160 MHz | 786 KB | MCU side of Arduino UNO Q |
| STM32H5F5 | Cortex-M33, 250 MHz | 1.5 MB | MCU side of Arduino VENTUNO Q |
| Renesas RA6M5 | Cortex-M33, 200 MHz | 512 KB | Arduino Portenta C33 |

RP2040 (Cortex-M0+, no DSP instructions) is the performance floor: every
benchmark must include it.

Notes:
- On UNO Q and VENTUNO Q the network usually lives on the Linux side; TLS on
  the MCU is relevant when the MCU must hold its own end-to-end session.
- On ESP32 the Arduino core ships mbedTLS for `WiFiClientSecure`; this
  library is offered as a smaller, allocation-free alternative through a
  `Client` wrapper.

Out of scope for now:
- **SAMD21** (32 KB SRAM) and **Renesas RA4M1** of the Arduino UNO R4
  (also 32 KB SRAM). The UNO R4 WiFi does TLS on its ESP32-S3 coprocessor
  anyway.
- **ESP8266** (~80 KB DRAM, ~40 KB free with Wi-Fi up): classic TLS 1.2 keeps
  working as today; PQ is a stretch goal only.
- AVR.

## Protocol target

The deployed post-quantum mechanism is the hybrid key exchange
**X25519MLKEM768** (RFC 10024, IANA codepoint `0x11EC`, "Recommended: Y").
It exists **only for TLS 1.3**, so TLS 1.3 is the prerequisite.

First milestone (decided 2026-12-04):

- TLS 1.3 **client** only;
- cipher suites: `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`,
  `TLS_AES_256_GCM_SHA384`. No CCM suites (servers rarely offer them);
- groups: key shares for **X25519MLKEM768** and **X25519** in the
  ClientHello; **secp256r1** only through HelloRetryRequest. Until ML-KEM
  lands (phase 3), X25519 and secp256r1 only;
- signatures: ECDSA (P-256, P-384, P-521) and RSA-PSS for
  CertificateVerify; RSA PKCS#1 v1.5 accepted only inside certificates.
  No Ed25519 (BearSSL has none; such certificates are rare);
- extensions: SNI, ALPN, middlebox compatibility mode (fake session ID
  and a dummy `change_cipher_spec`);
- **client certificate authentication (mTLS)**: CertificateRequest,
  client Certificate and CertificateVerify, with the existing client
  certificate classes. This is the common scenario for boards (AWS IoT
  Core, Azure IoT Hub);
- server authentication with classic certificates, via the existing
  X.509 engine;
- **no PSK**: no resumption, no 0-RTT, no external PSK. NewSessionTicket
  messages are read and ignored;
- **TLS 1.2 kept as fallback**, reduced to ECDHE with AEAD suites (GCM,
  ChaCha20-Poly1305), consistent with phase 2.

Later: server side, ML-DSA certificates. PSK resumption only if
battery-powered devices that reconnect often show a real need (a TLS 1.3
resumption still redoes the key exchange; it saves the certificate
validation).

## Phases

### 0. Baseline (done)
- Upstream `7bea48e` (2026-04-06) builds cleanly on macOS/clang.
- `testcrypto all` and `testx509` pass.

### 1. Tooling
- [x] T0 compiler built with the .NET SDK (`tools/t0comp/T0Comp.csproj`,
  net8.0 rolling forward). `tools/t0comp/regen.sh` regenerates the C files
  from the `.t0` sources; `--check` verifies the committed ones are up to
  date. Regeneration is byte-identical to upstream.
- [ ] CI: build + tests + `regen.sh --check` on Linux and macOS.
- [ ] Cross-builds for the targets above: `arm-none-eabi-gcc` (Cortex-M0+,
  M33), `xtensa-esp32-elf` / `riscv32-esp-elf`.
- [ ] Footprint report: flash and RAM of a minimal TLS client sample, per
  target, tracked per commit. **Measure the baseline before phase 2**, so
  that every removal is backed by numbers.

### 2. Remove obsolete and insecure code
Goal: less attack surface, less code to carry into TLS 1.3, smaller
default profiles. BearSSL only links what is referenced, so the real flash
gain comes from the `*_full` init profiles (which reference every suite),
from the handshake code paths and from the record layer — the footprint
report decides what is worth it.

**SSL 3.0 / SSL 2.0: nothing to remove.** BearSSL never implemented them:
only the `BR_SSL30` constant exists, and the server uses `0x0300` as the
floor below which it cannot even send an alert. Drop the constant, keep
the check.

Remove:
- **TLS 1.0 and TLS 1.1** (deprecated by RFC 8996): MD5+SHA-1 PRF
  (`prf_md5sha1.c`), MD5+SHA-1 signatures, the 1/n-1 record split for CBC
  with implicit IV (`ssl_engine.c`), version-specific handshake paths.
  Minimum version becomes TLS 1.2.
- **3DES** (Sweet32): `src/symcipher/des_*.c` and the
  `*_3DES_EDE_CBC_*` suites.
- **MD5** once TLS 1.0/1.1 are gone (`md5.c`, `md5sha1.c`).
- **Static RSA key exchange** (`TLS_RSA_WITH_*`): no forward secrecy,
  Bleichenbacher-class attack surface, absent from TLS 1.3. Also removes
  RSA PKCS#1 v1.5 encryption from the TLS path.
- **Static ECDH key exchange** (`TLS_ECDH_*`): no forward secrecy,
  practically unused.
- **SHA-1 and SHA-224 in TLS and X.509**: no longer accepted in
  `signature_algorithms` or certificate signatures. The hash functions stay
  available as primitives (HMAC-SHA1 is still used by applications, e.g.
  HOTP/TOTP).

Make optional, off by default (decide with footprint and interop data):
- **CBC cipher suites** with HMAC (and the constant-time Lucky13 code that
  comes with them). TLS 1.2 with ECDHE + AEAD (GCM, ChaCha20-Poly1305,
  CCM) covers modern servers.

Keep: ECDHE with AEAD suites, AES-CCM / CCM_8 (common in IoT and present in
TLS 1.3), RSA signatures (PKCS#1 v1.5 and PSS) for certificate validation.

Maintenance-only cleanup (no security issue, no flash gain since unused
code is not linked): consider dropping the `i32` big-integer variant and
unused AES/GHASH back-ends for platforms that are not targets.

Every removal: tests updated, footprint delta recorded, interop re-checked.
Conflicts with future upstream fixes in removed code are resolved by
keeping the removal.

### 3. Primitives
- **SHA3-256 / SHA3-512**: reuse the Keccak core in `src/kdf/shake.c`
  (only the domain-separation byte differs: `0x06` vs SHAKE's `0x1F`).
- **ML-KEM-768** (FIPS 203): import from
  [mlkem-native](https://github.com/pq-code-package/mlkem-native),
  wired to BearSSL's Keccak instead of its own FIPS 202 backend.
  Expose a `br_mlkem768_*` API in BearSSL style (no malloc, context struct).
- RAM strategy for the client: keep only the 64-byte seed (`d || z`) between
  ClientHello and ServerHello and re-derive the decapsulation key at
  decaps time (trades CPU for ~2.4 KB of RAM). Make it a compile-time option.
- Known-answer tests from the NIST / mlkem-native vectors in `testcrypto`.
- Measure stack usage and cycles on RP2040 and on a Cortex-M33 (reference
  implementation is ~14 KB of stack for ML-KEM-768 decaps; target well
  below that).

### 4. TLS 1.3 client
- [x] Key schedule (`src/ssl/tls13_kdf.c`): HKDF-Extract,
  HKDF-Expand-Label, Derive-Secret, Finished, on top of HMAC, no
  allocation.
- [x] Record protection (`src/ssl/ssl_rec_gcm13.c`, `ssl_rec_chapol13.c`):
  per-record nonce, 5-byte header as additional data, inner content type,
  padding removal, 2^14 + 256 length limit. Separate files, so TLS 1.2-only
  builds do not link them.
- [x] Tests (`testcrypto`): `TLS13_keysched` recomputes every secret,
  traffic key, IV and Finished value of the RFC 8448 1-RTT trace from its
  X25519 keys and messages; `TLS13_RFC8448_records` encrypts and decrypts
  its seven protected records; `TLS13_records_gcm` and
  `TLS13_records_chapol` cover tampering, wrong outer type, all-zero inner
  plaintext, length limits and (ChaCha20) a round trip up to 2^14 bytes. Vectors generated by `tools/tls13/rfc8448.py` from the RFC text.
  RFC 8448 has no ChaCha20 trace: interop tests must cover it.
- [x] Engine: TLS 1.3 record mode (pop the inner content type, ignore
  `change_cipher_spec` during the handshake, `legacy_record_version`
  0x0303, key switches driven by the handshake).
- [x] Client handshake in T0 (done 2026-12-04, details and status in
  `docs/tls13-client-design.md`; interop: `test/tls13/interop.sh`):
  `supported_versions`, `key_share`,
  `signature_algorithms`, HelloRetryRequest, EncryptedExtensions,
  CertificateVerify (RSA-PSS / ECDSA), Finished, KeyUpdate.
  The T0 compiler reports the maximum stack depth (`ds`/`rs`): it must stay
  within the 32-entry engine stacks.
- Downgrade protection sentinel in ServerHello.random.
- TLS 1.2 keeps working alongside; version negotiated at runtime.

### 5. Hybrid key exchange
- `key_share` entry X25519MLKEM768: client share = ML-KEM ek (1184) ‖ X25519
  (32) = 1216 bytes; server share = ciphertext (1088) ‖ X25519 (32) = 1120
  bytes; shared secret = ML-KEM ss ‖ X25519 ss (order per RFC 10024).
- Replace the fixed `ecdhe_point[133]` with a share buffer sized by the
  enabled groups.
- Interop tests against OpenSSL 3.5+, BoringSSL, Cloudflare and Google
  endpoints.

### 6. Compile-time algorithm selection (ROM size)
Goal: a board firmware contains only the algorithms it uses. A
configuration (one header, or `-D` flags) fixes protocol versions (TLS 1.3
only, or with the TLS 1.2 fallback), cipher suites, key exchange groups,
signature algorithms and client authentication; whatever is disabled is
absent from the binary, C code **and** T0 bytecode.

- C code: the linker already drops unreferenced functions. What keeps
  them alive are the `*_init_full` profiles and the engine setters that
  reference every algorithm: they become conditional on the
  configuration, and smaller init profiles are added (e.g. TLS 1.3 only,
  ECDSA only).
- T0 bytecode: each `.t0` compiles to one bytecode blob, which the linker
  cannot trim. Options, to be decided with footprint numbers:
  - (a) conditional compilation in T0 (compile-time flags tested by
    immediate words), used to pre-generate a small set of profiles that
    are committed in the repo and selected with a macro: users need no
    .NET toolchain;
  - (b) regeneration of a custom profile at build time (needs .NET;
    for advanced users), on top of (a);
  - (c) only guarding the native `cc:` words with `#if`, leaving dead
    bytecode: least work, partial gain.
- Candidate profiles: `full` (TLS 1.3 + TLS 1.2 fallback), `tls13`
  (TLS 1.3 only), `tls13-ec` (TLS 1.3 only, ECDSA certificates,
  X25519 / P-256, one AEAD).
- Every profile is built and interop-tested in CI, and its flash / RAM
  size is reported per target.
- To make this possible, the TLS 1.3 and TLS 1.2 handshake paths are
  kept in separate T0 words from the start.

### 7. Arduino packaging
- Arduino library layout, `Client`-wrapping class (like SSLClient /
  ArduinoBearSSL), examples for ESP32, RP2040/RP2350, UNO Q, Portenta C33.
- Profile selection (phase 6) from the sketch or the board configuration.
- Carry over useful patches from
  [earlephilhower/bearssl-esp8266](https://github.com/earlephilhower/bearssl-esp8266)
  (PROGMEM tables, stack placement) where they apply.

### Later
- TLS 1.3 server; PSK resumption.
- ML-DSA (FIPS 204) signature verification in the X.509 engine
  (`BR_X509_BUFSIZE_KEY`/`_SIG` are 520/512 today; ML-DSA-65 needs
  1952/3309).

## Memory budget (indicative, to be measured)

| Item | Size |
|---|---|
| TLS record buffer, mono (unchanged) | 16 709 B |
| TLS record buffers, bidirectional | 33 178 B |
| ML-KEM-768 seed kept between flights | 64 B |
| Client key share sent | 1216 B (written straight into the output buffer) |
| ML-KEM-768 decaps stack (reference impl.) | ~14 KB — to be reduced and measured |

## Upstream relationship

Bug fixes that apply to upstream are sent to Thomas Pornin. Before investing
in phase 4, ask upstream whether TLS 1.3 is welcome there.
