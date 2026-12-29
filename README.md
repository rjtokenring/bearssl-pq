# bearssl-pq

**A fork of [BearSSL](https://www.bearssl.org/) that adds TLS 1.3 and
post-quantum cryptography**, for microcontrollers.

BearSSL, by Thomas Pornin, is a small TLS library that stops at TLS 1.2.
This fork adds, for clients and servers:

- **TLS 1.3** (RFC 8446), with TLS 1.2 still available for older peers;
- **post-quantum key exchange**: X25519MLKEM768, a hybrid of the classic
  X25519 and of ML-KEM-768 (FIPS 203), already deployed on the Internet.

It is a **drop-in replacement** for BearSSL: same headers, same API.
Recompile, and a client that uses `br_ssl_client_init_full()`, or a server
that uses `br_ssl_server_init_full_rsa()` or `_full_ec()`, gets TLS 1.3
without any change to its code; one more call adds the post-quantum key
exchange. The exceptions are the
[obsolete parts that were removed](#replacing-bearssl).

It is for boards that talk to a server or an MQTT broker over the network,
and whose data must stay private for years: traffic recorded today with a
classic key exchange could be decrypted later with a quantum computer. The
hybrid key exchange protects against that. Certificates and signatures are
still the classic ones (ECDSA, RSA): breaking them later does not reveal
past traffic.

What it keeps from BearSSL:

- **no dynamic allocation**: every buffer comes from the application, and
  its size is known at compile time;
- **small code**: what is not used is not linked, and the algorithms can
  be [chosen at compile time](#choosing-the-algorithms);
- **constant-time** cryptography, C99, MIT license, nothing needed but a
  few functions of the C library (`memcpy()`, `strlen()`...).

> **Status: beta.** The TLS 1.3 code is new and has not had an
> independent security audit. It is tested against OpenSSL 3.5, Mosquitto
> and public MQTT brokers, with fuzzing and sanitizers, and on two boards
> (see [Boards](#boards)).

## What it supports

| | |
|---|---|
| Protocol | TLS 1.3 and TLS 1.2, client and server |
| Key exchange | X25519MLKEM768 (TLS 1.3), X25519, P-256, P-384, P-521 |
| Certificates | ECDSA (P-256, P-384, P-521) and RSA, also for client authentication (mTLS) |
| Ciphers | AES-GCM, ChaCha20-Poly1305; with TLS 1.2, also AES-CCM and AES-CBC |

Not supported: session resumption with TLS 1.3 (PSK, 0-RTT), post-quantum certificates (ML-DSA). The fork removed the obsolete
parts of BearSSL: TLS 1.0 and 1.1, 3DES cipher suites, RSA and static ECDH
key exchange, MD5 and SHA-1 signatures.

## What it costs

Flash (code and constants) of a complete client, built with GCC `-Os`:

| Client | Cortex-M0+ | Cortex-M33 |
|---|---|---|
| All algorithms, TLS 1.3 and 1.2 | 65.5 KiB | 59.3 KiB |
| P-256, AES-GCM and SHA-256 only, TLS 1.3 and 1.2 | 42.1 KiB | 38.2 KiB |
| The same, TLS 1.3 only | 36.4 KiB | 33.0 KiB |
| The same, TLS 1.2 only | 35.2 KiB | 31.6 KiB |

The post-quantum key exchange adds about 10 KiB of flash.

RAM: 39 KiB, of which 33 KiB are the input and output buffers, plus 2.3
KiB for the post-quantum key exchange. The stack needs 4 to 5.5 KiB.

Time of a whole handshake, server with a P-256 certificate:

| Board | TLS 1.3, X25519 | TLS 1.3, X25519MLKEM768 |
|---|---|---|
| Arduino UNO Q (Cortex-M33, 160 MHz) | 372 ms | 400 ms |
| Arduino Nano RP2040 Connect (Cortex-M0+, 125 MHz) | 1186 ms | 1238 ms |

On the Cortex-M0+ these times need `-DBR_LOMUL=1 -DBR_ARMEL_CORTEXM_GCC=1`
(4.7 KB more code), which the library does not select by itself; without
them, it takes 1830 and 1882 ms.

More measurements, and how they were made:
[docs/measurements.md](docs/measurements.md).

## Using it

Type `make`: the library is `build/libbearssl.a`, the headers are in
`inc/`. The sources can also be added to a project as they are; the files
in `src/kem/mlkem-native/` must not be compiled one by one, since
`src/kem/mlkem768.c` includes them.

The API is the one of BearSSL, and
[its documentation](https://www.bearssl.org/api1.html) applies. A client
that offers TLS 1.3 with the post-quantum key exchange, and TLS 1.2 to
older servers:

```c
#include "bearssl.h"

static br_ssl_client_context sc;
static br_x509_minimal_context xc;
static unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
static unsigned char mlkem_dk[BR_MLKEM768_DK_SIZE];

/* TAs: the certificate authorities to trust, written by "brssl ta". */
br_ssl_client_init_full(&sc, &xc, TAs, TAs_NUM);

/* Optional: post-quantum key exchange. */
br_ssl_client_set_mlkem768(&sc, &br_mlkem768_portable,
	mlkem_dk, sizeof mlkem_dk);

br_ssl_engine_set_buffer(&sc.eng, iobuf, sizeof iobuf, 1);

/* Boards: give at least 32 bytes from a hardware random generator. */
br_ssl_engine_inject_entropy(&sc.eng, seed, sizeof seed);

br_ssl_client_reset(&sc, "example.com", 0);
```

The rest (reading and writing with `br_sslio_*`) is in
[samples/client_basic.c](samples/client_basic.c). Certificates have
validity dates: a board without a clock must set the current time with
`br_x509_minimal_set_time()`.

A server ([samples/server_basic.c](samples/server_basic.c)) needs one call
too, and no buffer for the key:

```c
br_ssl_server_init_full_ec(&sc, CHAIN, CHAIN_LEN, BR_KEYTYPE_EC, &SKEY);

/* Optional: post-quantum key exchange. */
br_ssl_server_set_mlkem768(&sc, &br_mlkem768_portable);
```

On both sides, the post-quantum key exchange needs separate input and
output buffers (`BR_SSL_BUFSIZE_BIDI`), or it is not used.

### Replacing BearSSL

Replace both the library and the headers, and recompile the application:
the size of the contexts is different. Then:

- **Client with `br_ssl_client_init_full()`**: nothing to change. It
  offers TLS 1.3 and 1.2. It no longer connects to servers that only have
  what the fork removed (see [What it supports](#what-it-supports)).
- **Client with its own profile**: it stays on the versions and cipher
  suites that it selects, with TLS 1.2 as the minimum. Remove the calls to
  the functions that no longer exist: `br_ssl_client_set_rsapub()`,
  `br_ssl_client_set_default_rsapub()`, `br_ssl_client_get_server_curve()`,
  `br_ssl_engine_set_prf10()`, `br_ssl_engine_set_des_cbc()` and
  `br_ssl_engine_set_default_des_cbc()`.
- **Server with `br_ssl_server_init_full_rsa()` or `_full_ec()`**: nothing
  to change. It accepts TLS 1.3 and 1.2. A server with its own policy
  handler stays on TLS 1.2, unless the handler knows TLS 1.3.
- **Server with a minimal profile**: TLS 1.2 only. The profiles
  `br_ssl_server_init_minr2g()`, `_minu2g()` and `_minv2g()` no longer
  exist: use one with ECDHE, such as `br_ssl_server_init_mine2g()`.

Outside of TLS, `br_rsa_ssl_decrypt()`, `br_tls10_prf()` and the
`br_md5sha1_*` functions are gone too. MD5, SHA-1 and DES are still there.

## Choosing the algorithms

By default `br_ssl_client_init_full()` enables everything. Each protocol
version and algorithm has a flag that removes it from the firmware, set to
0 either on the command line of the compiler (`-DBR_ENABLE_RSA=0`) or in a
file named `bearssl_config.h` in the include path. No other change is
needed in the application.

For example, for a server with ECDSA P-256 certificates only:

```c
/* bearssl_config.h */
#define BR_ENABLE_RSA                 0
#define BR_ENABLE_SECP384R1           0
#define BR_ENABLE_SECP521R1           0
#define BR_ENABLE_X25519              0
#define BR_ENABLE_CHACHA20_POLY1305   0
#define BR_ENABLE_AES_CCM             0
#define BR_ENABLE_AES_CBC             0
#define BR_ENABLE_SHA384              0
#define BR_ENABLE_SHA512              0
```

What each flag saves by itself (the savings do not add up exactly, since
some code is shared):

| Flag set to 0 | Cortex-M0+ | Cortex-M33 | Without it |
|---|---|---|---|
| `BR_ENABLE_TLS12` | 14.2 KiB | 13.5 KiB | no connection to servers without TLS 1.3 |
| `BR_ENABLE_TLS13` | 8.0 KiB | 7.8 KiB | no post-quantum key exchange |
| `BR_ENABLE_AES_CBC` | 4.6 KiB | 4.5 KiB | only old TLS 1.2 servers need it |
| `BR_ENABLE_SHA384` and `_SHA512` | 4.2 KiB | 4.0 KiB | no certificates signed with them, no AES-256 with AES-GCM |
| `BR_ENABLE_AES_CCM` | 3.4 KiB | 3.2 KiB | rarely used by servers |
| `BR_ENABLE_CHACHA20_POLY1305` | 3.2 KiB | 2.9 KiB | |
| `BR_ENABLE_X25519` | 4.0 KiB | 2.6 KiB | no post-quantum key exchange |
| `BR_ENABLE_AES_GCM` | 2.8 KiB | 2.6 KiB | |
| `BR_ENABLE_SECP384R1` and `_SECP521R1` | 2.4 KiB | 2.4 KiB | no certificates with such keys |
| `BR_ENABLE_RSA` | 1.7 KiB | 1.7 KiB | no RSA certificates |
| `BR_ENABLE_ECDSA` | 0.9 KiB | 0.9 KiB | no ECDSA certificates |

`BR_ENABLE_SECP256R1` exists too. Combinations that cannot work do not
compile. The complete description is in [src/config.h](src/config.h).

**Arduino:** a `bearssl_config.h` in the folder of the sketch is ignored,
without any warning, because libraries are not compiled with that folder in
their include path. Put it in a small library of its own
(`libraries/bearssl_config/`, with a `library.properties` and
`src/bearssl_config.h`), and write `#include <bearssl_config.h>` in the
sketch: this is what makes the Arduino builder add it to the include path of
all the libraries. The `-D` flags work too, for example with `arduino-cli
compile --build-property`.

Look at the whole certificate chain before removing an algorithm: a server
with a P-256 key may have a chain that its CA signed with P-384 or RSA.

## Boards

Tested on hardware: Arduino UNO Q (the STM32U585 microcontroller) and
Arduino Nano RP2040 Connect. Compiled at every change, but not run, also
for ESP32, ESP32-S3 and ESP32-C3. A board needs about 256 KB of RAM or
more to have room for the application too.

## Tests

| Command | What it checks |
|---|---|
| `build/testcrypto all`, `build/testx509` | cryptography, TLS internals, certificates |
| `test/tls13/interop.sh` | connections to OpenSSL 3.5 |
| `test/tls13/interop_server.sh` | connections from OpenSSL 3.5 |
| `test/bogo/bogo.sh` | the client and the server against BoGo, the TLS test suite of BoringSSL |
| `test/config/config.sh` | the library with some algorithms removed |
| `test/mqtt/mosquitto.sh` | connections to Mosquitto (Docker) |
| `fuzz/run.sh` | malformed input |

GitHub Actions runs them at every push.

## Documents

- [docs/notes.md](docs/notes.md): design decisions, what is left to do.
- [docs/measurements.md](docs/measurements.md): time, stack, flash and RAM.
- [docs/tls13-client-design.md](docs/tls13-client-design.md): how the TLS
  1.3 client works.
- [docs/tls13-server-design.md](docs/tls13-server-design.md): how the TLS
  1.3 server works.
- [README.txt](README.txt): the original README of BearSSL.

## License

MIT, as BearSSL: see [LICENSE.txt](LICENSE.txt). The ML-KEM code is from
[mlkem-native](https://github.com/pq-code-package/mlkem-native), used
under the MIT license: see
[its license file](src/kem/mlkem-native/LICENSE). A product that contains
this library, in source or binary form, must include both notices (the
second one only if it has the post-quantum key exchange).

This is an independent fork: it is not affiliated with, nor endorsed by,
the author of BearSSL. Product names belong to their owners.
