# TLS 1.3 server — design

Read [tls13-client-design.md](tls13-client-design.md) first: the record
engine, the key switches and the key schedule are the same.

## Scope

- TLS 1.3 next to TLS 1.2: the server selects TLS 1.3 when the client
  offers it and the maximum version allows it.
- Groups: X25519MLKEM768, X25519, P-256, P-384, P-521.
  HelloRetryRequest when the client has a common group but no key share
  for it.
- Server signatures: ECDSA (hash of the curve) and RSA-PSS (rsae).
- Client certificates, KeyUpdate in both directions.
- As in the client: no PSK, no session tickets, no 0-RTT. Sessions are
  resumed in TLS 1.2 only. The early data of a client that has a ticket of
  another server are dropped, up to 16 kB.

## Version

`supported_versions` decides, `legacy_version` is ignored when it is
present (RFC 8446, section 4.2.1). TLS 1.3 is possible only in the first
handshake of a connection: TLS 1.2 renegotiations stay TLS 1.2. A server
that supports TLS 1.3 and selects TLS 1.2 writes the downgrade sentinel in
its random value.

## ClientHello

It is read once, as a stream, and its extensions come in any order, so
the key shares are stored before the choice is known:

- (EC)DHE: in `ecdhe_point`, only the best share so far (X25519, then
  P-256, P-384, P-521);
- X25519MLKEM768: the encapsulation key (1184 bytes) at the start of the
  output buffer, idle at that point, and the X25519 value in
  `ecdhe_point`. It always wins: the shares that follow are skipped.

As in the client, the hybrid needs separate input and output buffers, and
an output buffer of `BR_SSL_TLS13_MLKEM768_OBUF_SIZE` bytes. Otherwise it
is not selected.

HelloRetryRequest: the transcript restarts with `message_hash`, and the
second ClientHello must have one key share, for the group requested, and
lead to the same cipher suite. There is no cookie: the server keeps its
state.

## Policy handler

No change in the structures, so that existing handlers still compile. In
TLS 1.3:

- the client suites have the key exchange `BR_SSLKEYX_TLS13`;
- `choose()` sets `algo_id` to a TLS 1.3 SignatureScheme (e.g. 0x0403,
  0x0804): this is the existing "full 16-bit identifier" case;
- `do_sign()` then receives, as in that case, the content to sign and
  not its hash: 64 spaces, label, zero byte, transcript hash.

A handler that only knows TLS 1.2 finds no suite and returns 0. If the
client supports TLS 1.2 too, the server then calls it again with the TLS
1.2 suites: existing handlers, and RSA keys in a secure element that
cannot make RSA-PSS signatures, keep working. In this case the ServerHello
has no downgrade sentinel (the client would close the connection): the
server does not really support TLS 1.3 with that certificate.

## Server flight

ServerHello, dummy change_cipher_spec, then encrypted:
EncryptedExtensions (ALPN, maximum fragment length), CertificateRequest
if there are trust anchors, Certificate, CertificateVerify, Finished.

ServerHello with the hybrid: encapsulation works in the output buffer,
between the encapsulation key (start) and the ciphertext (end), which is
then copied into the message in chunks:

    | ek (1184) | work buffer (13280) | ciphertext (1088) |

This is 15 552 bytes, the same minimum as in the client: encapsulation
needs 1088 bytes of work buffer less than decapsulation.

Output keys change right after `flush-record`, before the output buffer
is ready again: its limits depend on the record protection.

## Secrets

- (EC)DHE private key: on the stack only, the share is generated and used
  in the same call.
- Shared secret: `ecdhe_key`, until the ServerHello is in the transcript.
- `tls13_c_secret`: client handshake secret, until the client Finished is
  verified; then the client application secret.
- `tls13_s_secret`: server handshake secret, then application secret
  after the server Finished.
- `session.master_secret`: master secret, then the client application
  secret between the two Finished messages (as in the client).

## Compile-time profiles

Three variants of the server handshake, as for the client: both versions,
TLS 1.2 only, TLS 1.3 only.

## Steps

- [x] 1 ML-KEM: work buffer size of the encapsulation
- [x] 2 code shared with the client out of `ssl_hs_client.t0`
- [x] 3 handshake with X25519 and the NIST curves
- [x] 4 HelloRetryRequest
- [x] 5 X25519MLKEM768
- [x] 6 client certificates
- [x] 7 KeyUpdate
- [x] 8 variants, profiles, `brssl server`
- [x] 9 tests: `openssl s_client`, BoGo, fuzzing
- [ ] 10 flash, RAM and time on microcontrollers
