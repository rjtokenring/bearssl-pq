/*
 * TLS 1.3 client (X25519MLKEM768 offered, client certificate available)
 * fed arbitrary "server" bytes after its ClientHello, with the null TLS
 * 1.3 record protection: the encrypted handshake messages (encrypted
 * extensions, certificate request, certificate, certificate verify,
 * finished, then new session ticket and key update) reach the parser as
 * the fuzzer changed them. Deterministic RNG and time; see tls_common.c.
 * Seeds: rec_tls13 (handshakes recorded from OpenSSL servers).
 */
#include "fuzz_common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	static fz_client c;

	if (!fz_client13_setup(&c, 0, 1)) {
		__builtin_trap();
	}
	fz_run_engine(&c.sc.eng, data, len);
	return 0;
}
