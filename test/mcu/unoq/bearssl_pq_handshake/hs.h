/*
 * Replay of recorded TLS handshakes: a deterministic client (fixed RNG
 * seed, fixed time) receives the bytes that a real server sent to the
 * same client, and must send the same bytes back, its Finished
 * included. The full client handshake runs (key generation, key
 * exchange, certificate chain and signature checks, key schedule,
 * record protection) with no network. Plain C: compiled on the host by
 * the recorder (test/mcu/handshake/record.c) and in the MCU sketch.
 */
#ifndef HS_H__
#define HS_H__

#include <stddef.h>
#include <stdint.h>
#include "bearssl.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Client options of a case. */
#define HS_MLKEM   0x01   /* X25519MLKEM768 offered (dk buffer set) */
#define HS_TLS12   0x02   /* client limited to TLS 1.2 */
#define HS_CERT    0x04   /* EC client certificate, sent if asked */

typedef struct {
	const char *name;
	unsigned flags;
	/* Negotiated, as seen when recording. 'group' is the TLS 1.3
	   key exchange group, or the ECDHE curve with TLS 1.2. */
	unsigned version;
	unsigned group;
	unsigned suite;
	/* Server to client bytes, until the client completes the
	   handshake, and what the client sent meanwhile. */
	const unsigned char *s2c;
	size_t s2c_len;
	const unsigned char *c2s;
	size_t c2s_len;
} hs_case;

typedef struct {
	br_ssl_client_context sc;
	br_x509_minimal_context xc;
	unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
	unsigned char dk[BR_MLKEM768_DK_SIZE];
} hs_client;

/* Server name of every case. */
#define HS_SERVER_NAME   "localhost"

/*
 * Configure the client for 'flags': br_ssl_client_init_full() with the
 * test trust anchors, fixed time and RNG seed, bidirectional buffer.
 * br_ssl_client_reset() is left to the caller.
 */
void hs_client_config(hs_client *c, unsigned flags);

/*
 * Replay case 'k' in client 'c'. If 'clock' is not NULL, t[0] is read
 * before br_ssl_client_reset() (which builds the ClientHello, key
 * shares included), t[1] after it, t[2] when the client completes the
 * handshake. Returns 1 on success; on failure, writes the reason in
 * 'msg' and returns 0.
 */
int hs_replay(hs_client *c, const hs_case *k,
	uint32_t (*clock)(void), uint32_t t[3], char *msg, size_t msg_len);

/* Recorded cases (hs_cases.c). */
extern const hs_case hs_cases[];
extern const size_t hs_ncases;

#ifdef __cplusplus
}
#endif

#endif
