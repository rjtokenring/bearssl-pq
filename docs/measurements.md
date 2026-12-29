# Measurements

Time, stack, flash and RAM of the client, and how they were measured. The
README has the summary. `test/footprint/report.sh` gives the current flash
and RAM of every target; the times come from the sketches in `test/mcu/`.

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
first choice, ChaCha20-Poly1305. These are the times before the obsolete
algorithms were removed: see the next section for the later ones. Stack: high-water mark of the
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
  handling of the suite list: with the 21 suites that are left now it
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
| bearssl-pq, TLS 1.2 only | 37.2 | 13.4 | 50.6 | +6.2: the TLS 1.3 handshake code, hybrid included, is always linked (not any more with `BR_ENABLE_TLS13=0`) |
| bearssl-pq, TLS 1.3 + 1.2 | 39.1 | 13.4 | 52.5 | +1.9: TLS 1.3 records, RSA-PSS |
| + X25519MLKEM768 | 48.8 | 13.9 | 62.7 | +10.2: ML-KEM 4.8, Keccak 4.6, encapsulation 0.4 (linked through `br_mlkem768_portable`, unused by the client) |

The bearssl-pq rows were measured on 2026-12-18 (same toolchain), with the
decapsulation key in a caller buffer; the hybrid
handshake code in T0 and C adds 0.7 KiB to every
bearssl-pq profile. Removing the obsolete algorithms then took 1.2 KiB
off each of them (see the next section); the table above is not updated
for it, the next one is.

**Code size per target** (`test/footprint/report.sh`, 2026-12-26;
GCC 14.2 for Arm, Espressif GCC 14.4 for the others, `-Os`,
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

## Effect of removing the obsolete algorithms (2026-12-22)

TLS 1.0 and 1.1, 3DES, static RSA and ECDH key exchange, MD5, SHA-1 and
SHA-224 signatures.

Flash and RAM, before (`13e3099`) and after (`49b7c7d`), same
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

## Compile-time selection (2026-12-26)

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
