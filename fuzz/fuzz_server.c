/*
 * TLS server engine (full RSA profile, session cache, ALPN) fed
 * arbitrary "client" bytes. Deterministic RNG; see tls_common.c.
 */
#include "fuzz_common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	static fz_server s;

	if (!fz_server_setup(&s, 0)) {
		__builtin_trap();
	}
	fz_run_engine(&s.sc.eng, data, len);
	return 0;
}
