# Fuzz harnesses

libFuzzer harnesses for the code that parses untrusted input. Each one is
built with AddressSanitizer and UndefinedBehaviorSanitizer.

| Harness | What it feeds | Checks |
|---|---|---|
| `fuzz_x509` | certificate chains to `br_x509_minimal` (sample trust anchors, fixed date, server name, name elements) and each certificate to `br_x509_decoder` | sanitizers; key returned on success; name elements NUL-terminated |
| `fuzz_pem` | text to the PEM decoder, in chunks of 1 to 64 bytes or all at once | sanitizers; consumed length; name length; no stall |
| `fuzz_skey` | DER private keys (raw RSA, raw EC, PKCS#8) to `br_skey_decoder`, then RSA helper computations, small-key RSA private operation, EC public key, ECDSA signing, DER re-encoding | sanitizers; output lengths; sign/verify round trip |
| `fuzz_record` | records to the CBC+HMAC, GCM, ChaCha20-Poly1305 and CCM decryptors (several AES/MAC implementations), from heap buffers of exactly the record length | sanitizers; returned pointer/length inside the record; encrypt/decrypt round trip; a flipped bit must fail |
| `fuzz_pubkey` | EC points and scalars, ECDSA and RSA (PKCS#1 v1.5, PSS) signatures with arbitrary keys | sanitizers; all EC implementations (and i15/i31/i62 for RSA) must agree |
| `fuzz_client` | "server" bytes to a TLS client (full profile) after its ClientHello | sanitizers |
| `fuzz_server` | "client" bytes to a TLS server (full RSA profile, session cache, ALPN; no CCM suite, which needs an EC key) | sanitizers |
| `fuzz_client13` | "server" bytes to the TLS 1.3 client (X25519MLKEM768 and EC groups, EC client certificate) after its ClientHello, with null record protection | sanitizers |
| `fuzz_server13` | "client" bytes to the TLS 1.3 server, with null record protection; the first byte selects the configuration (RSA or EC certificate, X25519MLKEM768 or HelloRetryRequest to P-256, client certificate request) | sanitizers |

The TLS harnesses use a fixed RNG seed and a fixed date, so their behaviour
depends only on the input. `gen_seeds` records in-memory handshakes between
a BearSSL client and server configured exactly as in the harnesses (several
cipher suites and versions, client authentication request, small fragment
length): replaying a seed takes the engine through the whole handshake,
Finished included, into application data. The other seeds are built by
`mkseeds.py` from `test/x509/` and `samples/` (the `openssl` command is used
for a few signature seeds and skipped if missing).

### TLS 1.3

Real TLS 1.3 records are encrypted from the first message after
ServerHello: a mutated record fails its tag check, and the fuzzer would
never reach the parsers of EncryptedExtensions, Certificate,
CertificateVerify, Finished or the post-handshake messages.
`fuzz_client13` and `fuzz_server13` therefore install a null record
protection (`null13.c`): the payload of an application_data record is the plaintext
TLSInnerPlaintext (content, type byte, optional zero padding) followed
by 16 bytes that stand for the tag and are ignored. The key schedule,
the Finished MACs and the signatures are still computed and checked.

The seeds of `fuzz_server13` are handshakes with BearSSL clients, written
by `gen_seeds` in the null format, for every configuration of the server.
Those of `fuzz_client13` are recorded from OpenSSL servers (`tls13_seeds.sh`, OpenSSL
3.5 or later): `rec_tls13` runs the harness client against
`openssl s_server` over a socket, logs the plaintext of every decrypted
record, and rewrites the server's encrypted records in the null format.
Each seed is replayed through the harness and must reach the
application data, or the build fails. The seeds cover X25519MLKEM768,
X25519 and HelloRetryRequest to P-256/P-384/P-521, EC and RSA (PKCS#1
v1.5 and PSS) server chains, AES-GCM and ChaCha20-Poly1305, client
certificates, ALPN, small fragments with several session tickets, and
KeyUpdate. Without a suitable `openssl` (set `OPENSSL`), the build
prints a note and `fuzz_client13` has no seeds.

## Build

Requires clang with libFuzzer (on macOS, LLVM from Homebrew: Apple clang
has no libFuzzer), Python 3 for the seeds, and OpenSSL 3.5 or later for
the TLS 1.3 seeds.

    CC=/opt/homebrew/opt/llvm/bin/clang fuzz/build.sh

This builds an instrumented copy of the library in `build/fuzz/` (the
normal build is not touched), the harnesses `build/fuzz/fuzz_*`, and the
seed corpora in `build/fuzz/seeds/<name>/`. As in `conf/UnixSan.mk`, the
unaligned accesses that BearSSL makes on x86 are turned off
(`BR_LE_UNALIGNED=0`, `BR_BE_UNALIGNED=0`): UBSan reports them. `make`
does not track `CFLAGS`: after changing them, remove `build/fuzz/obj/`.

## Run

    fuzz/run.sh 600                  # every harness, 10 minutes each
    fuzz/run.sh 60 fuzz_client13     # one harness

`run.sh` first replays the seeds of each harness (none may crash), then
fuzzes from `build/fuzz/corpus/<name>/`, which is kept between runs, and
the seeds. Up to `JOBS` harnesses (default: the number of CPUs) run at
once. Crashes go to `build/fuzz/crashes/<name>/`, logs to
`build/fuzz/logs/`; the exit status is 1 if a harness crashed, with the
report printed. The workflow `.github/workflows/fuzz.yml` runs it for 30
seconds on every push and pull request, and for 5 minutes per harness
every night, with the corpus kept in the Actions cache.

By hand:

    cd build/fuzz
    mkdir -p corpus/x509
    ./fuzz_x509 -max_total_time=600 corpus/x509 seeds/x509

The first directory receives the new inputs; the others are read only.
Useful options: `-jobs=N -workers=N` for parallel runs, `-timeout=20`,
`-rss_limit_mb=2048`, `-artifact_prefix=crashes/`. To replay a crash:
`./fuzz_x509 crash-<hash>`.
