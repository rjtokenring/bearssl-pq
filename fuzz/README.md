# Fuzz harnesses

libFuzzer harnesses for the code that parses untrusted input. Each one is
built with AddressSanitizer and UndefinedBehaviorSanitizer.

| Harness | What it feeds | Checks |
|---|---|---|
| `fuzz_x509` | certificate chains to `br_x509_minimal` (sample trust anchors, fixed date, server name, name elements) and each certificate to `br_x509_decoder` | sanitizers; key returned on success; name elements NUL-terminated |
| `fuzz_pem` | text to the PEM decoder, in chunks of 1 to 64 bytes or all at once | sanitizers; consumed length; name length; no stall |
| `fuzz_skey` | DER private keys (raw RSA, raw EC, PKCS#8) to `br_skey_decoder`, then RSA helper computations, small-key RSA private operation, EC public key, ECDSA signing, DER re-encoding | sanitizers; output lengths; sign/verify round trip |
| `fuzz_record` | records to the CBC+HMAC, GCM, ChaCha20-Poly1305 and CCM decryptors (several AES/3DES/MAC implementations), from heap buffers of exactly the record length | sanitizers; returned pointer/length inside the record; encrypt/decrypt round trip; a flipped bit must fail |
| `fuzz_pubkey` | EC points and scalars, ECDSA and RSA (PKCS#1 v1.5, PSS) signatures with arbitrary keys | sanitizers; all EC implementations (and i15/i31/i62 for RSA) must agree |
| `fuzz_client` | "server" bytes to a TLS client (full profile) after its ClientHello | sanitizers |
| `fuzz_server` | "client" bytes to a TLS server (full RSA profile, session cache, ALPN) | sanitizers |

The TLS harnesses use a fixed RNG seed and a fixed date, so their behaviour
depends only on the input. `gen_seeds` records in-memory handshakes between
a BearSSL client and server configured exactly as in the harnesses (several
cipher suites and versions, client authentication request, small fragment
length): replaying a seed takes the engine through the whole handshake,
Finished included, into application data. The other seeds are built by
`mkseeds.py` from `test/x509/` and `samples/` (the `openssl` command is used
for a few signature seeds and skipped if missing).

## Build

Requires clang with libFuzzer (on macOS, LLVM from Homebrew: Apple clang
has no libFuzzer) and Python 3 for the seeds.

    CC=/opt/homebrew/opt/llvm/bin/clang fuzz/build.sh

This builds an instrumented copy of the library in `build/fuzz/` (the
normal build is not touched), the harnesses `build/fuzz/fuzz_*`, and the
seed corpora in `build/fuzz/seeds/<name>/`.

## Run

    cd build/fuzz
    mkdir -p corpus/x509
    ./fuzz_x509 -max_total_time=600 corpus/x509 seeds/x509

The first directory receives the new inputs; the others are read only.
Useful options: `-jobs=N -workers=N` for parallel runs, `-timeout=20`,
`-rss_limit_mb=2048`, `-artifact_prefix=crashes/`. To replay a crash:
`./fuzz_x509 crash-<hash>`.
