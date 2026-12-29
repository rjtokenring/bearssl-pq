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

## Upstream relationship

Bug fixes that apply to upstream are sent to Thomas Pornin. Before investing
in phase 4, ask upstream whether TLS 1.3 is welcome there.
