# TLS 1.3 client — design and work plan

Working document for phase 4 of `PQ-ROADMAP.md`. It records how TLS 1.3
fits into the BearSSL engine, so that work can resume from here.

## How the existing engine works (what matters for TLS 1.3)

- `src/ssl/ssl_engine.c` handles records. `recvrec_ack()` parses the
  5-byte header (checks `version_in`, length via `check_length()` when
  `incrypt`), then decrypts the full record in place and exposes the
  plaintext to the handshake code (`hbuf_in`/`hlen_in`) or to the
  application. Outgoing records: the handshake code writes into
  `hbuf_out`/`hlen_out`, the record type is `record_type_out`,
  `br_ssl_engine_flush_record()` closes the record and calls the `out`
  engine.
- The handshake is T0 code (`ssl_hs_common.t0`, `ssl_hs_client.t0`) run as
  a coroutine: `wait-co` yields and returns flags (0x01 handshake data,
  0x02 CCS, 0x04 other, 0x08 can output, 0x10 renegotiation request).
  Reads use a length limit on the stack (`read8`, `read16`, `read-blob`,
  `open-elt`/`close-elt`). `read8-native`/`read-chunk-native` and the write
  primitives feed every handshake byte to `ENG->mhash` (multi-hasher with
  all hash functions), so the transcript hash is always available with
  `br_multihash_out()`.
- Key switches: `switch-encryption` (T0) calls `br_ssl_engine_switch_*`,
  which init the record engine from the 1.2 key block. `incrypt = 1`
  enables decryption.
- `ENG->pad[512]` is the scratch buffer of the handshake code.
- Client flow (1.2): `do-handshake` = `write-ClientHello`,
  `read-ServerHello` (returns resume flag), Certificate,
  ServerKeyExchange, CertificateRequest, ServerHelloDone, client
  Certificate / ClientKeyExchange / CertificateVerify, CCS + Finished.

## TLS 1.3 design

### Engine (C)

- New fields in `br_ssl_engine_context`:
  - `tls13` flag: set by the handshake when the server selects TLS 1.3
    (ServerHello or HelloRetryRequest), cleared at handshake reset;
  - `tls13_c_secret[48]`, `tls13_s_secret[48]`: current client / server
    traffic secrets (handshake, then application; kept for KeyUpdate).
    The master secret lives in `session.master_secret` during the
    handshake; at the server Finished it is replaced by the client
    application secret until the client Finished is sent;
  - `tls13_kx_priv[32]`: private key of the key share sent in the
    ClientHello (X25519, or P-256 after HelloRetryRequest);
  - `imlkem`: ML-KEM-768 implementation, set (with a buffer for the
    decapsulation key, kept in the client context as a pointer) by
    `br_ssl_client_set_mlkem768()`; without it the client offers no
    hybrid and ML-KEM is not linked;
  - record engine vtables `igcm13_in/out`, `ichapol13_in/out`, set by
    `br_ssl_engine_set_gcm13()` / `set_chapol13()` (so TLS 1.2-only
    builds do not link the 1.3 engines).
- Record mode when `tls13` is set:
  - after decryption, pop the inner content type (last byte) into
    `record_type_in`; a zero-length handshake or alert record is an
    error;
  - a `change_cipher_spec` record (outer type 20, length 1, value 1) is
    dropped silently, encrypted state or not (middlebox compatibility);
  - `version_in` / `version_out` are 0x0303.
- `src/ssl/ssl_engine_tls13.c`: `br_ssl_engine_tls13_switch_in/out()`
  derive `key`/`iv` from a traffic secret (HKDF-Expand-Label) and init
  the GCM or ChaCha20 1.3 engine; key update helper
  (`"traffic upd"`).

### Handshake (T0, client)

ClientHello (when `version_max >= 0x0304`):
- `legacy_version` 0x0303, 32-byte random `legacy_session_id`
  (compatibility mode), TLS 1.3 suites first, then the 1.2 suites;
- extensions: `supported_versions` (0x0304 and 0x0303 if allowed),
  `supported_groups` (X25519MLKEM768 if offered, x25519, secp256r1,
  ...), `key_share` (X25519MLKEM768 if offered, then x25519),
  `signature_algorithms` (ECDSA, RSA-PSS rsae, RSA PKCS#1 for
  certificates), SNI, ALPN.

ServerHello:
- `supported_versions` = 0x0304 selects TLS 1.3; otherwise the 1.2 path,
  with the downgrade sentinel check on `server_random`;
- HelloRetryRequest = ServerHello with the fixed random
  (SHA-256 of "HelloRetryRequest"): transcript replaced by
  `message_hash`, new ClientHello with the requested group (and cookie);
- 1.3 extensions allowed: `supported_versions`, `key_share`, (`cookie`
  in HRR); the session ID must echo ours; suite must be a 1.3 suite we
  offered.

Key schedule after ServerHello: ECDHE with `tls13_kx_priv`, then early
secret, handshake secret, client / server handshake traffic secrets
(transcript CH..SH), master secret. Input switches to the server
handshake keys.

Server flight: EncryptedExtensions (ALPN, SNI ack), optional
CertificateRequest (context, `signature_algorithms`), Certificate (1.3
format: request context, entries with extensions) fed to the X.509
engine, CertificateVerify (ECDSA or RSA-PSS over 64 spaces ||
"TLS 1.3, server CertificateVerify" || 0 || transcript hash), Finished
(HMAC with the server handshake secret). Then application secrets
(transcript CH..server Finished).

Client flight: dummy CCS (compatibility mode), switch output to the
client handshake keys, client Certificate + CertificateVerify if
requested (mTLS; RSA keys sign with RSA-PSS), Finished. Then switch both
directions to application keys.

After the handshake: NewSessionTicket is read and ignored (no PSK);
KeyUpdate updates the receiving keys and, if requested, the sending
keys with a KeyUpdate reply. No renegotiation in TLS 1.3.

### Hybrid key exchange X25519MLKEM768 (RFC 10024)

- Offered in the first ClientHello when the engine has an ML-KEM
  implementation, the key share is for X25519 and the output buffer is
  idle and at least `BR_SSL_TLS13_MLKEM768_OBUF_SIZE` bytes (15 552):
  no shared (mono) buffer, no small output buffer. Otherwise X25519 is
  offered alone. The decision is taken once per handshake, so the
  second ClientHello after a HelloRetryRequest keeps the same
  `supported_groups`.
- Two key shares: X25519MLKEM768 (ek || X25519, 1216 bytes) first,
  then X25519 (32 bytes), with the same X25519 key (allowed by RFC 9954,
  section 3.2). After a HelloRetryRequest, only the requested group
  (which cannot be X25519MLKEM768: we sent that share).
- Memory, no new buffer: ML-KEM works in the output buffer, idle at
  both points.
  - ClientHello: key generation with the output buffer as work buffer
    (and `ek` at its end); the decapsulation key (2400 bytes) goes to
    the caller's buffer (`tls13_mlkem_dk`). It contains `ek` (FIPS 203:
    dk = dk_PKE || ek || H(ek) || z), written from there into the
    key share.
  - ServerHello (1120 bytes: ciphertext, then X25519): the ciphertext
    is read into the start of the output buffer, in as many pieces as
    the records bring (unencrypted records are handed over in chunks,
    so it cannot be read in place from the input buffer); the server
    X25519 value goes to `ecdhe_point`.
  - Key schedule: decapsulation with the rest of the output buffer as
    work buffer; the decapsulation key is cleared, also when X25519 or
    TLS 1.2 is selected, or after a HelloRetryRequest. The handshake
    secret takes the ML-KEM shared secret followed by the X25519 one
    (64 bytes).
  - The seed alone (64 bytes) would not fit: decapsulation after
    re-deriving the key needs dk + ciphertext + work buffer = 17 856
    bytes, more than the default output buffer (16 469).
- A HelloRetryRequest with a cookie and no `key_share` leaves the key
  shares unchanged (RFC 8446, section 4.1.2): the keys are kept, and the
  second ClientHello is the first one plus the cookie. One that asks for
  another group replaces them with a share for that group, and the
  hybrid is dropped.

### Constraint: compile-time profiles

Phase 6 of the roadmap removes unused algorithms from the binary,
including T0 bytecode. Keep the TLS 1.3 handshake in its own T0 words,
separate from the TLS 1.2 ones, with the version decision in one place
(`do-handshake`), so that either path can later be compiled out.

### Tests

- Unit tests (`testcrypto`): key schedule and records on RFC 8448
  (done).
- Interoperability (`test/tls13/`): `openssl s_server -tls1_3` with the
  certificates of `samples/` (EC and RSA chains), driven by `brssl
  client`; every suite, both key types, HelloRetryRequest (server limited
  to secp256r1), mTLS, KeyUpdate, TLS 1.2 fallback; X25519MLKEM768
  (server limited to it, or to X25519), the server's handshake records
  cut to 7 or 1 bytes by a relay, and buffers too small for the hybrid.

## Commit plan

1. engine: TLS 1.3 fields, record mode (inner type, CCS skip), switch
   functions.
2. client: ClientHello with the TLS 1.3 extensions (still negotiating 1.2
   with 1.2 servers).
3. client: ServerHello 1.3 parsing, key schedule, handshake keys.
4. client: EncryptedExtensions, Certificate, CertificateVerify, Finished,
   client Finished, application keys — first working handshake, interop
   test harness.
5. client: post-handshake messages (NewSessionTicket, KeyUpdate).
6. client: HelloRetryRequest.
7. client: mTLS (CertificateRequest, client Certificate and
   CertificateVerify, RSA-PSS signing).
8. client: downgrade protection sentinel.

## Status

- [x] 1 engine (fields, record mode, key switches)
- [x] 2 ClientHello (supported_versions, key_share, compatibility session ID); brssl offers TLS 1.3 with -vmax tls13
- [x] 3 ServerHello 1.3, key schedule, handshake keys, EncryptedExtensions (the handshake stops there on purpose)
- [x] 4 server Certificate / CertificateVerify / Finished, RSA-PSS (also for the TLS 1.2 fallback), client Finished, application keys: first complete TLS 1.3 handshake
- [x] 5 post-handshake messages: NewSessionTicket ignored, KeyUpdate (with reply when requested), renegotiation refused
- [x] 6 HelloRetryRequest (group change, cookie echo). Cookie interop: `test/tls13/cookie_server.c` (`SSL_stateless()` of OpenSSL; `s_server -stateless` closes the connection)
- [x] 7 mTLS: CertificateRequest, client Certificate and CertificateVerify (ECDSA with the curve hash, RSA-PSS)
- [x] 8 downgrade protection: BR_ERR_DOWNGRADE when TLS 1.3 was offered and the server signals it in a TLS 1.2 or older ServerHello

Hybrid key exchange (roadmap phase 5): X25519MLKEM768 in the client,
done 2026-12-18; interop with OpenSSL 4.1.1, Cloudflare
(`/cdn-cgi/trace`: `kex=X25519MLKEM768`) and Google.

The TLS 1.3 client milestone is complete. Known gaps: cookies of more than 256 bytes are refused (`BR_ERR_LIMIT_EXCEEDED`); no PSK / resumption / 0-RTT (by design).
