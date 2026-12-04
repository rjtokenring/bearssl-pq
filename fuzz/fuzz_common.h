/*
 * Shared definitions for the libFuzzer harnesses in this directory.
 */

#ifndef FUZZ_COMMON_H__
#define FUZZ_COMMON_H__

#include <stddef.h>
#include <stdint.h>

#include "bearssl.h"

/* Sample chains and keys (from the samples directory), see samples_rsa.c / samples_ec.c. */
extern const br_x509_certificate *const fz_rsa_chain;
extern const size_t fz_rsa_chain_len;
extern const br_rsa_private_key *const fz_rsa_key;
extern const br_x509_certificate *const fz_ec_chain;
extern const size_t fz_ec_chain_len;
extern const br_ec_private_key *const fz_ec_key;

/* Trust anchors for the sample chains (RSA root and EC root). */
extern const br_x509_trust_anchor fz_tas[2];
#define FZ_TAS_NUM   2

/* Fixed validation date: 2026-01-01 (days since 0000-01-01). */
#define FZ_DAYS      739982
#define FZ_SECONDS   0

/* Size of the I/O buffer given to every engine. */
#define FZ_IOBUF_LEN   BR_SSL_BUFSIZE_BIDI

/*
 * Client used by fuzz_client and by gen_seeds: full profile, x509_minimal
 * with the sample trust anchors, fixed time and fixed RNG seed, SNI
 * "localhost", ALPN. 'flavor' selects variations used only by gen_seeds
 * to diversify the server-side seeds (0 = the configuration used by the
 * fuzz_client harness).
 */
typedef struct {
	br_ssl_client_context sc;
	br_x509_minimal_context xc;
	unsigned char iobuf[FZ_IOBUF_LEN];
} fz_client;

int fz_client_setup(fz_client *c, int flavor);
#define FZ_CLIENT_FLAVORS   8

/*
 * Server used by fuzz_server and by gen_seeds: full RSA or EC profile,
 * fixed RNG seed, ALPN, LRU session cache. 'flavor' 0 is the
 * configuration used by the fuzz_server harness; others are used only
 * by gen_seeds to diversify the client-side seeds.
 */
typedef struct {
	br_ssl_server_context sc;
	br_ssl_session_cache_lru lru;
	unsigned char lru_buf[4096];
	unsigned char iobuf[FZ_IOBUF_LEN];
} fz_server;

int fz_server_setup(fz_server *s, int flavor);
#define FZ_SERVER_FLAVORS   10

/*
 * Run an engine against a scripted peer: every byte the engine wants to
 * send is discarded, incoming bytes are taken from data[], application
 * data is read and discarded, and a short request is sent once the
 * handshake completes. Returns when the input is exhausted or the
 * engine is closed.
 */
void fz_run_engine(br_ssl_engine_context *eng,
	const uint8_t *data, size_t len);

#endif
