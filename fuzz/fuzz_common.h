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
	unsigned char mlkem_dk[BR_MLKEM768_DK_SIZE];
} fz_client;

int fz_client_setup(fz_client *c, int flavor);
#define FZ_CLIENT_FLAVORS   8

/*
 * TLS 1.3 client. Flavor 0 is used by fuzz_client13, rec_tls13 and
 * gen_seeds: flavor 0 of fz_client_setup() plus X25519MLKEM768 (key
 * shares for it and for X25519) and the EC sample chain as client
 * certificate, sent when the server asks for one. The others are used
 * only by gen_seeds, without X25519MLKEM768: 1 is ChaCha20-Poly1305 with
 * an RSA client certificate, 2 is AES-256-GCM with a small buffer and no
 * certificate. With 'null_records' set, TLS 1.3 record protection is the
 * null protection of fz_set_null13().
 */
int fz_client13_setup(fz_client *c, int flavor, int null_records);
#define FZ_CLIENT13_FLAVORS   3

/*
 * Null TLS 1.3 record protection, for GCM and ChaCha20 suites alike. A
 * protected record has the format of RFC 8446 (outer type 23, payload =
 * TLSInnerPlaintext followed by a 16-byte tag) and the same limits, but
 * the payload is not encrypted and the tag is ignored (zeros when
 * sending). The fuzzer can then change the handshake messages that TLS
 * 1.3 encrypts, and they reach the parsing code. Key schedule, Finished
 * and CertificateVerify are unchanged.
 */
void fz_set_null13(br_ssl_engine_context *eng);

/*
 * Server used by fuzz_server and by gen_seeds: full RSA or EC profile,
 * fixed RNG seed, ALPN, LRU session cache. 'flavor' 0 is the
 * configuration used by the fuzz_server harness; others are used only
 * by gen_seeds to diversify the client-side seeds.
 */
typedef struct {
	br_ssl_server_context sc;
	br_x509_minimal_context xc;
	br_ec_impl ec;
	br_ssl_session_cache_lru lru;
	unsigned char lru_buf[4096];
	unsigned char iobuf[FZ_IOBUF_LEN];
} fz_server;

int fz_server_setup(fz_server *s, int flavor);
#define FZ_SERVER_FLAVORS   10

/*
 * TLS 1.3 server with null records (fz_set_null13()), used by
 * fuzz_server13 and by gen_seeds. 'flavor' is a set of bits:
 *   1   EC certificate (else RSA);
 *   2   only the P-256 group, which the clients do not send a key share
 *       for: HelloRetryRequest (else all groups and X25519MLKEM768);
 *   4   request a client certificate, and tolerate its absence.
 */
int fz_server13_setup(fz_server *s, int flavor);
#define FZ_SERVER13_FLAVORS   8

/*
 * Run an engine against a scripted peer: every byte the engine wants to
 * send is discarded, incoming bytes are taken from data[], application
 * data is read and discarded, and a short request is sent once the
 * handshake completes. Returns when the input is exhausted or the
 * engine is closed: 1 if application data was received, 0 otherwise.
 */
int fz_run_engine(br_ssl_engine_context *eng,
	const uint8_t *data, size_t len);

#endif
