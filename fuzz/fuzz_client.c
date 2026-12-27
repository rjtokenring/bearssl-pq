/*
 * TLS client engine fed arbitrary "server" bytes after its ClientHello.
 * Deterministic RNG and time; see tls_common.c. Seeds produced by
 * gen_seeds replay full handshakes (several cipher suites/versions).
 */
#include "fuzz_common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	static fz_client c;

	if (!fz_client_setup(&c, 0)) {
		__builtin_trap();
	}
	fz_run_engine(&c.sc.eng, data, len);
	return 0;
}
