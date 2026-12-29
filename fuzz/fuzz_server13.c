/*
 * TLS 1.3 server fed arbitrary "client" bytes, with the null TLS 1.3
 * record protection (see fuzz_client13.c): the certificate, certificate
 * verify, finished and key update messages of the client reach the
 * parser as the fuzzer changed them. The first byte of the input selects
 * the server configuration (fz_server13_setup()). Deterministic RNG; see
 * tls_common.c. Seeds: gen_seeds.
 */
#include "fuzz_common.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	static fz_server s;

	if (len == 0) {
		return 0;
	}
	if (!fz_server13_setup(&s, data[0] % FZ_SERVER13_FLAVORS)) {
		__builtin_trap();
	}
	fz_run_engine(&s.sc.eng, data + 1, len - 1);
	return 0;
}
