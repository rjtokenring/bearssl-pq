# Decisions and open work

## Decisions

- **No PSK in TLS 1.3**: no resumption, no 0-RTT, no external PSK;
  the client ignores NewSessionTicket messages, the server sends none. A
  resumption still redoes the key exchange: it only saves the certificate
  validation. To reconsider if battery-powered devices that reconnect
  often need it.
- **CBC cipher suites are kept** (TLS 1.2, ECDHE only), last in preference
  order, because ArduinoBearSSL uses the full profile. The MAC and padding
  checks are constant-time, and an attacker cannot force CBC when both
  sides support an AEAD suite. `BR_ENABLE_AES_CBC=0` removes them (4.5 KiB
  of flash).
- **MD5, SHA-1, SHA-224 and DES stay as primitives**: applications use
  them directly (ArduinoBearSSL exposes some of them). TLS and X.509 do
  not accept them in signatures; SHA-1 is still used by HMAC in CBC suites.
- **No CCM suites in TLS 1.3**: servers rarely offer them.
- **secp256r1, secp384r1 and secp521r1 only after a HelloRetryRequest**:
  the first ClientHello has key shares for X25519MLKEM768 and X25519.
- **No Ed25519**: BearSSL does not have it, and such certificates are rare.
- **ML-KEM works in the output buffer**, idle during the key exchange: no
  work buffer of its own in the client. The caller only provides the
  buffer for the decapsulation key. Keeping its 64-byte seed instead would
  need 17 856 bytes at decapsulation, more than the output buffer.

## Not done

- Hardware tests of the TLS 1.3 server: it was tested on computers only,
  and its flash and time on a microcontroller are not measured.
- Limits of the TLS 1.3 server, of no consequence for a correct client:
  repeated extensions or key shares are not detected, and the number of
  change_cipher_spec records is not limited.
- ML-DSA (FIPS 204) signatures in certificates: the X.509 buffers
  (`BR_X509_BUFSIZE_KEY` and `_SIG`, 520 and 512 bytes) are too small for
  ML-DSA-65 (1952 and 3309 bytes).
- Builds for the ESP32-C6 and for the RISC-V cores of the RP2350.
- On hardware, the time of handshakes with AES-GCM, HelloRetryRequest or
  session resumption (TLS 1.2).
- Fixes that also apply to BearSSL: send them to its author.
