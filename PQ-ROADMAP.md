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

The PQ handshake needs more RAM than classic TLS 1.2 (see the measured cost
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
- **TLS 1.2 kept as fallback**, reduced to ECDHE suites: AEAD (GCM,
  ChaCha20-Poly1305, CCM) first, CBC with HMAC last (kept, see phase 2).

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
- [x] CI (GitHub Actions, every push):
  - `.github/workflows/ci.yml`: `testx509` and `testcrypto all` on
    Linux (gcc 64 and 32 bit, `CONF=Unix32`; clang with ASan and
    UBSan, `CONF=UnixSan`) and macOS, no compiler warning on Linux;
    `regen.sh --check`, which also fails when a T0 stack depth does not
    fit its context (2026-12-20: client `rs=29` of 32, upstream 27);
    `interop.sh` against OpenSSL 3.5 in a Debian trixie container, also
    with brssl built with sanitizers.
  - `.github/workflows/mqtt.yml`: MQTT over TLS against local Mosquitto
    containers (`test/mqtt/mosquitto.sh`, Mosquitto 2.0 and 2.1, also
    with sanitizers: the regression check) and against public brokers
    (`test/mqtt/mqtt.sh`; also daily; informative, it does not fail the
    workflow).
  - `.github/workflows/fuzz.yml`: every libFuzzer harness (`fuzz/`,
    ASan and UBSan, Debian trixie) replays its seeds and fuzzes, 30
    seconds on every push, 5 minutes each nightly, from a corpus kept
    in the Actions cache.
  - Sanitizer runs go through `test/sanrun.sh`: any report fails, also
    one printed after the output a test script checks. On x86 they turn
    off BearSSL's unaligned accesses (`BR_LE_UNALIGNED=0`,
    `BR_BE_UNALIGNED=0`), which UBSan reports.
- [x] Cross-builds for the targets above (2026-12-26, job `footprint` of
  `ci.yml`): the whole library with `-W -Wall -Werror`, and the minimal
  client linked, for Cortex-M0+ and M33 (`arm-none-eabi-gcc`, Debian),
  ESP32-C3 (`riscv32-esp-elf`), ESP32 and ESP32-S3 (`xtensa-esp-elf`;
  Espressif toolchains, checksums pinned). Not built: ESP32-C6
  (rv32imac), the RISC-V cores of the RP2350. Running on hardware:
  Arduino UNO Q MCU through Zephyr (`test/mcu/unoq/run.sh`) and Arduino
  Nano RP2040 Connect through Mbed OS (`test/mcu/rp2040/run.sh`).
- [x] Footprint report: flash and static RAM of a minimal TLS client, per
  target, on every push. `test/footprint/footprint.sh` measures any tree,
  upstream included (`TARGET` picks the family; it fails if an allocated
  section is left out of the count); `report.sh` makes the table of all
  targets, with the change from the previous state of the branch, in the
  summary of the CI job. Numbers in the cost section below.

### 2. Remove obsolete and insecure code (done 2026-12-22)
Goal: less attack surface, less code to carry into TLS 1.3, smaller
default profiles. BearSSL only links what is referenced, so the real flash
gain comes from the `*_full` init profiles (which reference every suite),
from the handshake code paths and from the record layer — the footprint
report decides what is worth it.

**SSL 3.0 / SSL 2.0: nothing to remove.** BearSSL never implemented them:
only the `BR_SSL30` constant exists, and the server uses `0x0300` as the
floor below which it cannot even send an alert. The check stays.

Constraint (2026-12-22): the key exchange and the encryption that
[ArduinoBearSSL](https://github.com/arduino-libraries/ArduinoBearSSL) uses
must keep working. It is a client on top of `br_ssl_client_init_full()`,
and it also exposes MD5, SHA-1, SHA-256, DES and AES-CBC to sketches: those
primitives stay in the library.

Removed:
- [x] **TLS 1.0 and TLS 1.1** (deprecated by RFC 8996): MD5+SHA-1 PRF,
  MD5+SHA-1 signatures, the 1/n-1 record split for CBC with implicit IV,
  version-specific handshake paths. The minimum version is TLS 1.2:
  `br_ssl_engine_set_versions()` raises lower values.
- [x] **MD5** in TLS and X.509. The hash function stays as a primitive.
- [x] **3DES** (Sweet32): the `*_3DES_EDE_CBC_*` suites. DES/3DES stays as
  a primitive.
- [x] **Static RSA key exchange** (`TLS_RSA_WITH_*`): no forward secrecy,
  Bleichenbacher-class attack surface, absent from TLS 1.3. RSA PKCS#1
  v1.5 decryption is gone from the library.
- [x] **Static ECDH key exchange** (`TLS_ECDH_*`): no forward secrecy,
  practically unused.
- [x] **SHA-1 and SHA-224 in signatures**, TLS and X.509: neither offered,
  nor accepted, nor produced. Trust anchors and directly trusted
  certificates are not affected (their signature is not checked). The
  hash functions stay as primitives, and HMAC-SHA1 in the CBC suites.

What a peer or an application can notice:
- a server or client limited to one of the above no longer connects; a TLS
  1.2 client that sends no `signature_algorithms` gets a
  `handshake_failure` alert (the default of the standard is SHA-1);
- a certificate chain with a MD5, SHA-1 or SHA-224 signature fails with
  `BR_ERR_X509_UNSUPPORTED`;
- a client certificate handler or a server policy handler that selects
  such a hash function fails with `BR_ERR_INVALID_ALGORITHM`; `do_keyx()`
  is never called and may be `NULL`;
- the constants (versions, suite identifiers) are still defined.

**CBC cipher suites: kept** (decided 2026-12-22). The 8 ECDHE suites with
AES-CBC and HMAC (SHA-1, SHA-256, SHA-384) stay in the full profiles, last
in preference order: ArduinoBearSSL uses the full profile, and its users
would lose them. The alternatives, measured on the full client (Cortex-M33,
`-Os`):

| Alternative | flash | client context |
|---|---|---|
| not in the full profiles, opt-in | −4580 B (−7.6 %) | 0 |
| code removed from the library (prototype) | −4848 B | −240 B |
| only the four HMAC-SHA1 suites removed | −1208 B | 0 |

A client that configures its own suites without CBC does not link this
code (only 272 B of flash and the 240 B of context remain). None of the
public MQTT brokers of `test/mqtt/mqtt.sh` needs CBC (2026-12-22: all its
cases pass with AEAD suites only). The MAC and padding checks are constant
time (Lucky13), and an attacker cannot force CBC when both sides support an
AEAD suite. If ArduinoBearSSL can change, the first alternative is the
one to take.

Keep: ECDHE with AEAD suites, AES-CCM / CCM_8 (common in IoT and present in
TLS 1.3), RSA signatures (PKCS#1 v1.5 and PSS) for certificate validation.

Maintenance-only cleanup (no security issue, no flash gain since unused
code is not linked): consider dropping the `i32` big-integer variant and
unused AES/GHASH back-ends for platforms that are not targets.

Every removal: tests updated, footprint delta recorded, interop re-checked.
Conflicts with future upstream fixes in removed code are resolved by
keeping the removal.

The full client profile (`br_ssl_client_init_full()`) offers TLS 1.2 and
1.3, 21 suites instead of 48 before phase 2 (test `TLS13_client_full`).
Each removal has a testcrypto or testx509 case that checks the refusal.

Flash and RAM, before (`13e3099`) and after phase 2 (`49b7c7d`), same
session and toolchain (`test/footprint/footprint.sh`, Cortex-M33, bytes of
code + constants):

| Client | before | after | Δ |
|---|---|---|---|
| TLS 1.2 | 51862 | 50662 | −1200 |
| TLS 1.3 + 1.2 | 53818 | 52618 | −1200 |
| + X25519MLKEM768 | 64258 | 63074 | −1184 |
| full profile (no hybrid) | 64660 | 60652 | −4008 |

The client context goes from 3600 to 3280 B, the X.509 context from 3048
to 3032 B.

Whole handshakes on the UNO Q MCU (`bearssl_pq_handshake`, p50; two
sessions, 2026-12-21 and 2026-12-22, not interleaved):

| Handshake | before | after |
|---|---|---|
| ECDSA P-256, TLS 1.2 | 374.6 ms | 361.0 ms |
| ECDSA P-256, X25519 | 371.9 ms | 362.0 ms |
| ECDSA P-256, X25519MLKEM768 | 399.8 ms | 388.6 ms |
| RSA-2048, X25519MLKEM768 | 186.1 ms | 174.0 ms |
| P-384 CA chain, X25519MLKEM768 | 1319.8 ms | 1308.4 ms |
| ClientHello alone, TLS 1.2 | 12.9 ms | 3.8 ms |

Most of the gain is in the ClientHello, whose cost follows the number of
suites. The stack peak does not change (3984 to 5472 B before, 3968 to
5456 B after).

### 3. Primitives
- [x] **SHA3-224/256/384/512** (`src/hash/sha3.c`, API in `bearssl_kdf.h`
  next to SHAKE): the Keccak sponge of `src/kdf/shake.c` with the SHA-3
  domain byte (`br_shake_pad()`). Not a `br_hash_class` (the rate is not a
  power of two). Tests: `testcrypto SHA3`, FIPS 202 "abc" examples and
  lengths around one and two blocks, checked against Python's hashlib.
- [x] **ML-KEM-768** (FIPS 203 final): mlkem-native v2.1.0 imported
  unmodified in `src/kem/mlkem-native/` (`tools/mlkem/import.sh`),
  portable C backend, compiled as one unit by `src/kem/mlkem768.c` with
  every upstream symbol static; configuration in `src/kem/mlkem_config.h`,
  FIPS 202 from BearSSL (`src/kem/mlkem_fips202.h`, serial Keccak, no 4-way
  state). API `br_mlkem768_keygen/encaps/decaps()` in `bearssl_kem.h`,
  deterministic (the caller provides `d || z` and `m`), no allocation:
  the large temporaries go in a caller-provided work buffer
  (`tmp_work_buffer` and `tmp_work_len`, at least
  `BR_MLKEM768_TMP_WORK_BUFFER_SIZE` = 14 368 B).
- [x] Tests (`testcrypto MLKEM768`): 10 000 accumulated vectors
  (procedure and hash of Go's `crypto/mlkem` TestAccumulated); key
  generation against OpenSSL 3.5+; C2SP/CCTV "unlucky" (Encaps/Decaps)
  and "strcmp" vectors; modulus check of `ek`, hash check of `dk`,
  implicit rejection value. Vectors: `tools/mlkem/vectors.py` →
  `test/mlkem_vectors.h`. The CCTV accumulated hashes and intermediate
  values predate FIPS 203 final (K-PKE.KeyGen uses G(d), not G(d || k)):
  they do not apply to key generation.
- [x] On target, Arduino UNO Q MCU (STM32U585, Cortex-M33 160 MHz, Zephyr,
  arduino:zephyr 1.1.1, sketch linked as LLEXT, GCC 14.3
  `-Os`): `test/mcu/unoq/run.sh` compiles and flashes a test
  sketch from the board and reads its report. All checks pass (SHA-3,
  fixed vectors, 100 accumulated vectors). Measured 2026-12-18, n=100;
  stack with the work buffer outside of it, and before (all on the
  stack):

  | ML-KEM-768 | cycles p50 | p95 | time p50 | stack | before |
  |---|---|---|---|---|---|
  | keygen | 1.43 M | 1.45 M | 8.9 ms | 1980 B | 12 008 B |
  | encaps | 1.64 M | 1.66 M | 10.2 ms | 2052 B | 15 180 B |
  | decaps | 1.99 M | 2.01 M | 12.4 ms | 2052 B | 19 988 B |

  Code size: see the cost section below (GCC, linked). Before the work
  buffer, clang 23 `-Os` objects: ML-KEM 5.3 KB (Cortex-M0+) / 5.2 KB
  (M33), BearSSL Keccak 4.9 KB; static stack estimate on Cortex-M0+:
  decaps 20.1 KB, encaps 17.9 KB, keygen 12.1 KB (not redone since).
- [x] RP2040 (Cortex-M0+) on hardware (`test/mcu/rp2040/run.sh`,
  2026-12-22): SHA-3, fixed and 100 accumulated ML-KEM vectors pass;
  time and stack of the primitives and of whole handshakes are in the
  RP2040 cost section below.
- [x] Stack reduction: mlkem-native's `MLK_CONFIG_CUSTOM_ALLOC_FREE` and
  `MLK_CONFIG_CONTEXT_PARAMETER` take the large temporaries from the
  caller's work buffer, through a stack-like allocator in
  `src/kem/mlkem768.c`: mlkem-native frees in reverse order and clears
  each block, so the buffer cannot fragment. The allocator checks the
  order: a block freed out of order is not released and the call fails
  (outputs cleared). Decaps: 2.0 KB of stack + 14.0 KB of work buffer,
  instead of 20.0 KB of stack: the K-PKE.Decrypt buffers are released
  before the re-encryption, and the work buffer can be memory the
  caller has idle (the TLS client uses its output buffer, phase 5).
  Cycles: decaps +0.4 %, keygen and encaps within +0.2 % (separate
  builds, not interleaved). Code: +0.8 KB.
  - Measured on the host over 12 000 calls, error paths included:
    134 000 allocations, at most 13 live blocks, no release out of
    order, every call ends with an empty buffer; peak 10 112 / 13 216 /
    14 336 B for keygen / encaps / decaps (the last one is
    mlkem-native's `MLK_TOTAL_ALLOC_768_DECAPS`).
  - Test `MLKEM768` (work buffer): any alignment, any initial content,
    no write outside of it, cleared on return; one byte short is
    rejected with nothing written. Mutants caught: a release out of
    order in mlkem-native, the length check removed. On target, the
    test sketch fails if one operation uses more than 4 KB of stack.
- [x] RAM strategy for the client (phase 5): the client keeps `dk`
  (2400 B) between ClientHello and ServerHello, in a buffer of the
  caller (only clients that enable the hybrid pay for it). Keeping
  only the 64-byte seed does not fit: decapsulation after re-deriving
  `dk` needs `dk` + ciphertext + work buffer = 17 856 B, more than the
  default output buffer (16 469 B), the only memory idle at that point.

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
- [x] Fuzzing (`fuzz/fuzz_client13`, 2026-12-20): server bytes to the
  TLS 1.3 client (X25519MLKEM768, EC client certificate) with a null
  record protection (`fuzz/null13.c`: plaintext and an ignored 16-byte
  tag), so that mutations reach EncryptedExtensions, Certificate,
  CertificateVerify, Finished and the post-handshake messages; the key
  schedule, Finished MACs and signatures are still checked. 13 seeds
  recorded from OpenSSL 3.5 servers (`fuzz/tls13_seeds.sh`:
  X25519MLKEM768, X25519, HelloRetryRequest to P-256/P-384/P-521, EC and
  RSA chains, ChaCha20, mTLS, ALPN, small fragments with tickets,
  KeyUpdate), each replayed into the application data. 10 minutes on 4
  cores, 1.2 M runs: no crash.
- Downgrade protection sentinel in ServerHello.random.
- TLS 1.2 keeps working alongside; version negotiated at runtime. A
  renegotiation of a TLS 1.2 connection does not offer TLS 1.3 (test
  `TLS13_renegotiation`).

### 5. Hybrid key exchange
- [x] Client (done 2026-12-18, details in `docs/tls13-client-design.md`):
  `key_share` entries X25519MLKEM768 (ek ‖ X25519 = 1216 bytes) and
  X25519 (32 bytes, same X25519 key, RFC 9954 section 3.2); server share
  = ciphertext (1088) ‖ X25519 (32); handshake secret input = ML-KEM ss
  ‖ X25519 ss (RFC 10024). Enabled by `br_ssl_client_set_mlkem768()`,
  with the implementation and a buffer for the decapsulation key.
- [x] Memory: no new buffer. ML-KEM works in the output buffer while it
  is idle (ClientHello, ServerHello); the ciphertext is gathered there
  from the ServerHello records. `ecdhe_point[133]` is unchanged (it
  only holds the X25519 part). The decapsulation key (2400 B) stays in
  the caller's buffer, cleared after the ServerHello whatever the server
  selects. Without a separate output buffer of at least
  15 552 B (mono buffer, small output buffer), X25519 is offered alone.
- [x] Interop: OpenSSL 4.1.1 (`test/tls13/interop.sh`: server limited to
  X25519MLKEM768 or to X25519, SHA-384 suite, RSA chain, mTLS, records
  cut to 7 or 1 bytes, buffers too small), Cloudflare (`kex=
  X25519MLKEM768` in `/cdn-cgi/trace`), Google (handshake only: the
  selected group is not visible). Mutants caught: shared secrets in the
  wrong order, ciphertext pieces written at the same offset (only the
  fragmented cases).
- [x] Real MQTT brokers (`test/mqtt/mqtt.sh`, MQTT 3.1.1 over TLS:
  connect, subscribe, publish, the message comes back; the client
  reports the group, `br_ssl_engine_get_tls13_group()`). 2026-12-18:
  test.mosquitto.org (OpenSSL) and shiftr.io select X25519MLKEM768;
  EMQX (Erlang/OTP) TLS 1.3 with X25519 (it supports the hybrid, but
  prefers X25519 when both key shares are sent); HiveMQ TLS 1.2 only.
  VerneMQ (Erlang/OTP as well): TLS 1.2 only by default
  (`listener.ssl.tls_version`), no `supported_groups` setting; the
  hybrid needs OTP 28.3 or later (2.2.x binaries are built with OTP 27),
  and only OTP 29 prefers it over X25519.
- [x] Local MQTT regression (`test/mqtt/mosquitto.sh`, in CI on every
  push): Mosquitto 2.0.23 and 2.1.4 (OpenSSL 3.5.9) in containers, one
  per OpenSSL setting: default groups (X25519MLKEM768 selected), X25519
  only, P-256 only (HelloRetryRequest), X25519MLKEM768 only, TLS 1.2 at
  most. 27 cases, 2026-12-20: the three TLS 1.3 suites, EC and RSA
  chains, mTLS with EC and RSA client keys, 64 KiB messages (full
  records both ways), the TLS 1.2 fallback; failures: untrusted chain,
  wrong name, no client certificate, no common group, no common
  version. Mutants caught: client without ML-KEM, client without trust
  anchors.
- [x] HelloRetryRequest with a cookie (2026-12-26). With no `key_share` in
  it, the client used to generate a new X25519 key and drop the hybrid,
  against RFC 8446 section 4.1.2: a server that chose X25519MLKEM768 and
  asked for a cookie refused the connection (OpenSSL: alert 47). The key
  shares are now sent again unchanged. Tests: `TLS13_hrr_cookie`
  (testcrypto: second ClientHello identical but for the cookie) and the
  `tls13-cookie-*` cases of `interop.sh`, with a small server on top of
  OpenSSL's `SSL_stateless()` (`test/tls13/cookie_server.c`).
- [ ] BoringSSL directly.
- [x] The decapsulation key moved from the client context (+2400 B
  for every client) to a caller buffer. Test `TLS13_mlkem_hello`
  (testcrypto, no network): the ClientHello carries the `ek` contained
  in the buffer and the same X25519 value in both shares; a buffer one
  byte short, or a shared I/O buffer, gives X25519 only, with the
  buffer untouched; a TLS 1.2 ServerHello clears the buffer.
- [x] On target: time and stack of a whole hybrid handshake (UNO Q
  MCU, handshakes recorded from OpenSSL and replayed: see the cost
  section).

### 6. Compile-time algorithm selection (ROM size) (done 2026-12-26)
Goal: a board firmware contains only the algorithms it uses; whatever is
disabled is absent from the binary, C code **and** T0 bytecode.

ArduinoIoTCloud does it today with its own client profile (ECDSA,
AES-128-GCM, SHA-256). A profile chosen at run time is not enough: built
on this fork, that one still took 42.4 KiB (Cortex-M33), with P-384, P-521
and X25519, linked through the default EC implementation, and the
handshake code of TLS 1.3, which it does not offer.

- [x] One flag per protocol version and algorithm (`BR_ENABLE_*`,
  `src/config.h`), all enabled by default: no fixed profiles, who builds
  the firmware decides. Set with `-D`, or in a `bearssl_config.h` found in
  the include path. `br_ssl_client_init_full()` configures what is
  enabled, `br_ec_all_*` and ECDSA support the enabled curves only.
  Structures and public headers do not depend on the flags. Combinations
  that cannot connect do not compile.
- [x] T0 bytecode: `[ifdef]` in T0Comp, and three variants of the client
  handshake generated from the same source and committed (TLS 1.2 + 1.3,
  1.2 only, 1.3 only): users need no .NET. Bytecode of 5.1, 3.1 and 3.2
  KB; the native code that only one version uses goes too.
- [x] Test: `test/config/config.sh`, in CI: 8 configurations, servers
  that each must accept and refuse, symbols that must not be linked; the
  TLS 1.2 and 1.3 variants run all the interop cases of their version.

Flash of `br_ssl_client_init_full()` (KiB, code + constants, GCC 14.2
`-Os`, BearSSL's default implementations, without the hybrid):

| Configuration | Cortex-M0+ | Cortex-M33 |
|---|---|---|
| everything | 65.5 | 59.3 |
| `TLS12=0` | 51.3 | 45.8 |
| `TLS13=0` | 57.4 | 51.5 |
| `TLS12=0`, `RSA=0` | 49.6 | 44.2 |
| P-256, AES-GCM, SHA-256 only | 42.1 | 38.2 |
| the same, `TLS12=0` | 36.4 | 33.0 |
| the same, `TLS13=0` | 35.2 | 31.6 |

Savings of each flag: `README.md`. Left out, about 0.7 KiB for the hybrid:
its handshake code, and that of client certificates, is in every variant
with TLS 1.3; each would double the number of variants.

### 7. Arduino (dropped 2026-12-26)
No new Arduino library: the existing ones (ArduinoBearSSL) will be updated
to this version. What is known for that update:

- `bearssl_config.h` (checked 2026-12-27: ArduinoBearSSL 1.8.0 with the
  sources of this fork, without ML-KEM, compiled for the Nano RP2040
  Connect but not run). It works from a library of its own that the sketch
  includes, before or after `ArduinoBearSSL.h`; `-D` flags work too. The
  sketch goes from 180768 to 157692 bytes with P-256, AES-GCM and SHA-256
  only. In the folder of the sketch it is silently ignored. The builder
  recompiles the library when the file is added or changed.
- To solve: Arduino compiles every `.c` file under `src/`, but those of
  mlkem-native must only be compiled through `src/kem/mlkem768.c`. The
  hybrid needs another layout of these files there.
- To check: the patches of
  [earlephilhower/bearssl-esp8266](https://github.com/earlephilhower/bearssl-esp8266)
  (PROGMEM tables, stack placement), where they apply.

### Later
- TLS 1.3 server; PSK resumption.
- ML-KEM work buffer 3 KB smaller (14.0 to ~11 KB): K-PKE.Encrypt holds
  the whole matrix A (4.6 KB), which could be generated row by row. It
  needs a change in mlkem-native, so only if upstream makes it. No gain
  for the TLS client with the default buffers: ML-KEM works in the idle
  output buffer, which is 16 KB anyway. It would only lower the smallest
  output buffer that allows the hybrid, from 15.2 to ~12.2 KB.
- ML-DSA (FIPS 204) signature verification in the X.509 engine
  (`BR_X509_BUFSIZE_KEY`/`_SIG` are 520/512 today; ML-DSA-65 needs
  1952/3309).

## Cost of the PQ key exchange on the UNO Q MCU (measured 2026-12-18)

STM32U585, Cortex-M33 160 MHz, GCC 14.3 `-Os`. Sizes in KiB (1024 B).
"Classic" is the TLS 1.2 ECDHE client this fork must not get worse than;
its key exchange crypto is the same as TLS 1.3 with X25519.

**Time and stack of the primitives** (`test/mcu/unoq/run.sh
bearssl_pq_bench`; n = 100 interleaved rounds after one warm-up, p95 at
most 1.6 % above p50). Defaults on this target: `ec_all_m31`,
`ecdsa_i31`, `rsa_i31`. Stack: high-water mark minus the 408 B of the
benchmark's own frames (ML-KEM: measured directly by the test sketch).

| Operation | p50 | stack |
|---|---|---|
| X25519 keygen / shared secret | 16.6 / 16.6 ms | 1092 / 1096 B |
| P-256 keygen / shared secret | 39.4 / 56.9 ms | 1400 / 1452 B |
| ECDSA P-256 verify | 104 ms | 2664 B |
| ECDSA P-384 verify | 561 ms | 4152 B |
| RSA-2048 PKCS#1 verify | 29.5 ms | 3104 B |
| ML-KEM-768 keygen / encaps / decaps | 8.9 / 10.2 / 12.4 ms | 1980 / 2052 / 2052 B, + 14 368 B work buffer |
| Keccak-f[1600], one permutation | 0.13 ms (21.5 k cycles) | |

Keccak takes 57-65 % of ML-KEM time: 43 / 44 / 53 permutations per
keygen / encaps / decaps (counted on the host) times the permutation
cost measured on the target. Derived, not measured directly.

**Client handshake crypto**: sums of the measured p50, not a measured
handshake (transcript hashing, HKDF and record encryption are left out).
The X25519MLKEM768 client adds ML-KEM keygen + decaps = 21.3 ms: the
hybrid and the plain X25519 share use the same X25519 key. Certificate
checks do not change:

| Server chain | Classic (X25519) | X25519MLKEM768 |
|---|---|---|
| RSA-2048 (3 RSA verifies) | 122 ms | 143 ms (+18 %) |
| ECDSA P-256 (3 P-256 verifies) | 345 ms | 366 ms (+6 %) |
| P-256 key, P-384 CA chain (1 P-256 + 2 P-384 verifies) | 1.26 s | 1.28 s (+2 %) |

**Whole client handshakes, measured** (`test/mcu/unoq/run.sh
bearssl_pq_handshake`, 2026-12-21). Handshakes with
OpenSSL 4.1.1 `s_server` are recorded on the host
(`test/mcu/handshake/record.sh`) and replayed on the MCU: a
deterministic `br_ssl_client_init_full()` client (fixed RNG seed and
X.509 time) gets the server's bytes and must send the recorded bytes
back, its Finished included. Everything but the network runs:
ClientHello, key shares, key schedule, record decryption, chain and
CertificateVerify checks, Finished. n = 30 interleaved rounds after one
warm-up; p5 and p95 are within 0.1 ms of p50. The suite is the client's
first choice, ChaCha20-Poly1305. These are the times before phase 2,
which also gives the later ones. Stack: high-water mark of the
handshake thread, including the replay harness's frames; contexts,
I/O buffer and decapsulation key are static.

| Server chain | TLS 1.2 ECDHE (X25519) | TLS 1.3 X25519 | TLS 1.3 X25519MLKEM768 | stack |
|---|---|---|---|---|
| ECDSA P-256 | 374.6 ms | 371.9 ms | 399.8 ms (+7.5 % on X25519) | 3984 B |
| RSA-2048 | 160.4 ms | 158.3 ms | 186.1 ms (+17.6 %) | 4416–4440 B |
| P-256 key, P-384 CA chain | | 1291.9 ms | 1319.8 ms (+2.2 %) | 5472 B |

- The hybrid costs 27.9 ms per handshake with every chain: 12.4 ms in
  the ClientHello, 15.5 ms in the rest. The primitives (keygen +
  decaps, measured on 2026-12-18, another build) account for 21.3 ms;
  the other 6.6 ms were not broken down.
- Hybrid offered but X25519 chosen by the server (EC chain): 384.5 ms,
  i.e. +12.6 ms for the unused ML-KEM key generation.
- Client certificate (EC chain, hybrid, P-256 signature): 454.8 ms
  (+55 ms).
- The ClientHello costs 12.9 ms even with no key share (TLS 1.2). On
  the host, the same reset takes 102 µs with the 48 suites of
  `init_full` and 13 µs with one suite, so the cost is probably the T0
  handling of the suite list: with the 21 suites left after phase 2 it
  is 3.8 ms on the MCU. Not measured against upstream BearSSL: the TLS
  1.2 column is this fork.
- Measured handshakes exceed the sums of primitives above (2026-12-18,
  another build) by 27–43 ms: T0, X.509 decoding, transcript hashing,
  HKDF, records.
- Sketch: 182 KiB of the 256 KiB LLEXT heap (code of the full profile,
  32 KiB job stack, client contexts and buffers); 230 KiB of flash,
  30 KiB of it the recordings.
- Not measured: AES-GCM suites (OpenSSL takes the client's first
  choice, ChaCha20-Poly1305), HelloRetryRequest, session resumption.

**Code size** (`test/footprint/footprint.sh`: the client of
`client_min.c`, ECDHE-ECDSA/RSA, AES-GCM, ChaCha20, SHA-256/384, minimal
X.509, bare static link with `--gc-sections`; an Arduino sketch is built
with `-mlong-calls` and comes out somewhat larger):

| Build | code | constants | total | Δ |
|---|---|---|---|---|
| upstream BearSSL, TLS 1.2 | 33.5 | 10.9 | 44.4 | |
| bearssl-pq, TLS 1.2 only | 37.2 | 13.4 | 50.6 | +6.2: the TLS 1.3 handshake code, hybrid included, is always linked (since phase 6, not with `BR_ENABLE_TLS13=0`) |
| bearssl-pq, TLS 1.3 + 1.2 | 39.1 | 13.4 | 52.5 | +1.9: TLS 1.3 records, RSA-PSS |
| + X25519MLKEM768 | 48.8 | 13.9 | 62.7 | +10.2: ML-KEM 4.8, Keccak 4.6, encapsulation 0.4 (linked through `br_mlkem768_portable`, unused by the client) |

The bearssl-pq rows were measured after phase 5, with the decapsulation
key in a caller buffer (2026-12-18, same toolchain); the hybrid
handshake code in T0 and C adds 0.7 KiB to every
bearssl-pq profile. Phase 2 then removed 1.2 KiB from each of them (see
there); the table above is not updated for it, the next one is.

**Code size per target** (`test/footprint/report.sh`, 2026-12-26, after
phase 2; GCC 14.2 for Arm, Espressif GCC 14.4 for the others, `-Os`,
BearSSL's default implementations; code + constants in KiB). "Full" is
`br_ssl_client_init_full()`, without the hybrid. Static RAM is the same
on every target: 38.7 KiB, 41.0 KiB with the hybrid (contexts, I/O buffer
and, for the hybrid, the decapsulation key).

| Target | TLS 1.2 | TLS 1.3 + 1.2 | + X25519MLKEM768 | full |
|---|---|---|---|---|
| Cortex-M0+ (RP2040) | 55.4 | 57.3 | 67.9 | 65.4 |
| Cortex-M33 (UNO Q, RP2350, Portenta C33) | 49.5 | 51.4 | 61.6 | 59.2 |
| ESP32-C3 (RISC-V rv32imc) | 60.8 | 63.3 | 74.9 | 73.5 |
| ESP32 (Xtensa LX6) | 56.4 | 58.5 | 69.3 | 67.3 |
| ESP32-S3 (Xtensa LX7) | 56.4 | 58.4 | 69.3 | 67.2 |

**Against the chip and what a sketch gets.** The Zephyr loader of
arduino:zephyr 1.1.1 takes ~262 KiB of flash and ~335 KiB of SRAM; the
SRAM part includes the 256 KiB LLEXT heap, where a sketch (dynamic link
mode, the default) gets its **code**, data and bss (only constants
without relocations stay in flash; arduino-cli's "Global variables"
counts the code too), and the 32 KiB stack of `setup()`/`loop()`.

| | Classic TLS 1.2 | TLS 1.3 + X25519MLKEM768 |
|---|---|---|
| Code + constants | 44.4 KiB | 62.7 KiB |
| — of chip flash (2048 KiB) | 2.2 % | 3.1 % |
| Contexts + bidirectional I/O buffer (mono buffer: −16 KiB, but no hybrid) | 38.8 KiB | 41.2 KiB (2.3 KiB: the caller buffer for the decapsulation key) |
| Crypto stack peak | 4.1 KiB | 4.1 KiB (ML-KEM: 2.0 KiB) |
| Whole handshake stack peak, measured (P-256 / RSA-2048 / P-384 CA chain) | 3.9 / 4.3 / 5.3 KiB | the same |
| ML-KEM work buffer | | 0: the output buffer, idle during the key exchange |
| — of chip SRAM (784 KiB), with the lines above | 5.5 % | 5.8 % |
| Sketch heap (256 KiB): code + contexts + buffers | 72.2 KiB, 28 % | 90.0 KiB, 35 % |
| Sketch stack (32 KiB): crypto peak | 13 % | 13 % (was 61 % before the work buffer) |
| Sketch stack (32 KiB): whole handshake, P-384 CA chain | 17 % | 17 % |
| Key shares on the wire (client / server) | 32 / 32 B | 1216 / 1120 B (+ 32 / 0 with a plain X25519 share too) |

The hybrid costs 2.3 KiB of RAM (the decapsulation key, in a buffer of
the caller, unused outside of handshakes) and 10 KiB of code; its 14 KiB
of temporary memory come from the output buffer, idle during the key
exchange. The ciphertext cannot be read in place from
the input buffer: unencrypted records reach the handshake code in
pieces, as the transport delivers them.

On the UNO Q MCU, a whole hybrid handshake takes 28 ms more than with
X25519: +7.5 % with an ECDSA P-256 chain, +17.6 % with RSA-2048, +2.2 %
with a P-384 CA chain. The stack peak does not change (3.9–5.3 KiB, set
by the certificate checks).

Not measured yet: a static-link sketch (code in flash).

## Cost on the RP2040 (measured 2026-12-22)

Arduino Nano RP2040 Connect, Cortex-M0+ at 125 MHz (measured with the
chip's frequency counter), arduino:mbed_nano 4.6.0, GCC 7 `-Os`, code
run from external flash through the XIP cache. Same sketches as on the
UNO Q (`test/mcu/rp2040/run.sh`), clock of 1 us. The compiler, the clock
and the memory differ: the ratio to the UNO Q is not the ratio of the
two cores.

BearSSL does not detect this core. With nothing defined it uses 32-bit
multiplications (`ec_all_m31`, `ecdsa_i31`, `rsa_i31`: "m31"). "m15" is
`BR_LOMUL=1` and `BR_ARMEL_CORTEXM_GCC=1` (`ec_all_m15`, `ecdsa_i15`,
`rsa_i15`, assembly for Cortex-M).

**Primitives** (p50, n = 20 interleaved rounds after one warm-up; p95 at
most 2.5 % above p50 for ML-KEM, 1 % for the others; stack: high-water
mark, benchmark frames included):

| Operation | m31 | m15 | stack m31 | stack m15 |
|---|---|---|---|---|
| X25519 keygen / shared secret | 127.4 / 127.1 ms | 69.7 / 69.0 ms | 1592 / 1560 B | 2376 / 2344 B |
| P-256 keygen / shared secret | 188.9 / 271.5 ms | 125.0 / 180.0 ms | 1864 / 1976 B | 2992 / 3168 B |
| ECDSA P-256 verify | 512 ms | 337 ms | 3152 B | 4504 B |
| ECDSA P-384 verify | 3.68 s | 2.14 s | 4632 B | 4504 B |
| RSA-2048 PKCS#1 verify | 257 ms | 129 ms | 3584 B | 3560 B |
| ML-KEM-768 keygen / encaps / decaps | 16.1 / 17.7 / 21.9 ms | 15.9 / 17.6 / 21.7 ms | 2368 / 2448 / 2496 B | the same |

**Whole client handshakes** (p50, n = 10 interleaved rounds after one
warm-up, p5 and p95 within 0.8 ms of p50):

| Server chain | | TLS 1.2 ECDHE (X25519) | TLS 1.3 X25519 | TLS 1.3 X25519MLKEM768 | stack |
|---|---|---|---|---|---|
| ECDSA P-256 | m31 | 1825 ms | 1830 ms | 1882 ms (+2.8 % on X25519) | 4076 B |
| | m15 | 1181 ms | 1186 ms | 1238 ms (+4.4 %) | 5428 B |
| RSA-2048 | m31 | 1089 ms | 1096 ms | 1149 ms (+4.8 %) | 4508 B |
| | m15 | 585 ms | 591 ms | 644 ms (+8.9 %) | 4484 B |
| P-256 key, P-384 CA chain | m31 | | 8.18 s | 8.23 s (+0.6 %) | 5556 B |
| | m15 | | 4.81 s | 4.86 s (+1.1 %) | 5428 B |

- The hybrid costs 52-53 ms per handshake in both configurations. ML-KEM
  keygen + decaps take less than one X25519 operation.
- m15 takes 35 % off the handshake with a P-256 chain, 41 % with the
  P-384 one and 44-46 % with RSA. It costs 4.7 KB more code (handshake
  sketch) and, with a P-256 chain, 1.4 KB more stack.
- A P-384 CA chain takes 5-8 s on this core: brokers and servers for it
  should use a P-256 or RSA-2048 chain.
- Client certificate (P-256 chain, hybrid): +266 ms (m31), +176 ms (m15).

## Upstream relationship

Bug fixes that apply to upstream are sent to Thomas Pornin. Before investing
in phase 4, ask upstream whether TLS 1.3 is welcome there.
