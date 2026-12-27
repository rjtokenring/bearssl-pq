/*
 * Copyright (c) 2026 bearssl-pq contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include "inner.h"

/*
 * TLS 1.3 key switches for the SSL engine (RFC 8446, section 7.3).
 * Kept apart from ssl_engine.c so that TLS 1.2-only builds do not link
 * the TLS 1.3 record engines.
 */

/* see inner.h */
const br_hash_class *
br_ssl_engine_tls13_hash(br_ssl_engine_context *cc, unsigned suite)
{
	switch (suite) {
	case BR_TLS_AES_128_GCM_SHA256:
	case BR_TLS_CHACHA20_POLY1305_SHA256:
		return br_multihash_getimpl(&cc->mhash, br_sha256_ID);
	case BR_TLS_AES_256_GCM_SHA384:
		return br_multihash_getimpl(&cc->mhash, br_sha384_ID);
	default:
		return NULL;
	}
}

/*
 * Derive the record key and IV from a traffic secret, and initialise
 * the input or output record engine.
 */
static int
tls13_switch(br_ssl_engine_context *cc, unsigned suite,
	const unsigned char *secret, int for_input)
{
	const br_hash_class *dig;
	unsigned char key[32], iv[12];
	size_t key_len;

	dig = br_ssl_engine_tls13_hash(cc, suite);
	if (dig == NULL) {
		return 0;
	}
	key_len = (suite == BR_TLS_AES_128_GCM_SHA256) ? 16 : 32;
	br_tls13_expand_label(dig, secret, "key", NULL, 0, key, key_len);
	br_tls13_expand_label(dig, secret, "iv", NULL, 0, iv, sizeof iv);

	if (suite == BR_TLS_CHACHA20_POLY1305_SHA256) {
		if (cc->ichacha == 0 || cc->ipoly == 0) {
			return 0;
		}
		if (for_input) {
			if (cc->ichapol13_in == NULL) {
				return 0;
			}
			cc->ichapol13_in->init(&cc->in.chapol.vtable.in,
				cc->ichacha, cc->ipoly, key, iv);
		} else {
			if (cc->ichapol13_out == NULL) {
				return 0;
			}
			cc->ichapol13_out->init(&cc->out.chapol.vtable.out,
				cc->ichacha, cc->ipoly, key, iv);
		}
	} else {
		if (cc->iaes_ctr == NULL || cc->ighash == 0) {
			return 0;
		}
		if (for_input) {
			if (cc->igcm13_in == NULL) {
				return 0;
			}
			cc->igcm13_in->init(&cc->in.gcm13.vtable.in,
				cc->iaes_ctr, key, key_len, cc->ighash, iv);
		} else {
			if (cc->igcm13_out == NULL) {
				return 0;
			}
			cc->igcm13_out->init(&cc->out.gcm13.vtable.out,
				cc->iaes_ctr, key, key_len, cc->ighash, iv);
		}
	}
	if (for_input) {
		cc->incrypt = 1;
	}
	return 1;
}

/* see inner.h */
int
br_ssl_engine_tls13_switch_in(br_ssl_engine_context *cc,
	unsigned suite, const unsigned char *secret)
{
	return tls13_switch(cc, suite, secret, 1);
}

/* see inner.h */
int
br_ssl_engine_tls13_switch_out(br_ssl_engine_context *cc,
	unsigned suite, const unsigned char *secret)
{
	return tls13_switch(cc, suite, secret, 0);
}

/* see inner.h */
int
br_ssl_engine_tls13_update_secret(br_ssl_engine_context *cc,
	unsigned suite, unsigned char *secret)
{
	const br_hash_class *dig;
	unsigned char tmp[48];
	size_t hlen;

	dig = br_ssl_engine_tls13_hash(cc, suite);
	if (dig == NULL) {
		return 0;
	}
	hlen = br_digest_size(dig);
	br_tls13_expand_label(dig, secret, "traffic upd", NULL, 0, tmp, hlen);
	memcpy(secret, tmp, hlen);
	return 1;
}
