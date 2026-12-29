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
 * TLS 1.3 record protection with ChaCha20+Poly1305 (RFC 8446,
 * section 5.2). The context is br_sslrec_chapol_context; see
 * bearssl_ssl.h for the differences with the TLS 1.2 engine.
 */

static void
gen_chapol13_init(br_sslrec_chapol_context *cc,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	cc->seq = 0;
	cc->ichacha = ichacha;
	cc->ipoly = ipoly;
	memcpy(cc->key, key, sizeof cc->key);
	memcpy(cc->iv, iv, sizeof cc->iv);
}

static void
in_chapol13_init(br_sslrec_chapol_context *cc,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	cc->vtable.in = &br_sslrec_in_chapol13_vtable;
	gen_chapol13_init(cc, ichacha, ipoly, key, iv);
}

static int
chapol13_check_length(const br_sslrec_chapol_context *cc, size_t rlen)
{
	/*
	 * At least the inner content type and the 16-byte tag. At most
	 * 2^14 bytes of content and padding, the type and the tag (RFC
	 * 8446, section 5.4). The limit of section 5.2, 2^14 + 256, is
	 * for all the possible AEAD algorithms: with a 16-byte tag, the
	 * inner plaintext limit is reached first.
	 */
	(void)cc;
	return rlen >= 17 && rlen <= (16384 + 17);
}

static unsigned char *
chapol13_decrypt(br_sslrec_chapol_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	unsigned char hdr[5], nonce[12], tag[16];
	size_t u, len;
	unsigned bad;

	if (record_type != 23) {
		return NULL;
	}
	buf = data;
	len = *data_len - 16;
	br_tls13_rec_header(hdr, version, *data_len);
	br_tls13_rec_nonce(nonce, cc->iv, cc->seq ++);
	cc->ipoly(cc->key, nonce, buf, len, hdr, sizeof hdr,
		tag, cc->ichacha, 0);
	bad = 0;
	for (u = 0; u < 16; u ++) {
		bad |= tag[u] ^ buf[len + u];
	}
	if (bad) {
		return NULL;
	}
	len = br_tls13_rec_unpad(buf, len);
	if (len == 0) {
		return NULL;
	}
	*data_len = len;
	return buf;
}

/* see bearssl_ssl.h */
const br_sslrec_in_chapol_class br_sslrec_in_chapol13_vtable = {
	{
		sizeof(br_sslrec_chapol_context),
		(int (*)(const br_sslrec_in_class *const *, size_t))
			&chapol13_check_length,
		(unsigned char *(*)(const br_sslrec_in_class **,
			int, unsigned, void *, size_t *))
			&chapol13_decrypt
	},
	(void (*)(const br_sslrec_in_chapol_class **,
		br_chacha20_run, br_poly1305_run,
		const void *, const void *))
		&in_chapol13_init
};

static void
out_chapol13_init(br_sslrec_chapol_context *cc,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	cc->vtable.out = &br_sslrec_out_chapol13_vtable;
	gen_chapol13_init(cc, ichacha, ipoly, key, iv);
}

static void
chapol13_max_plaintext(const br_sslrec_chapol_context *cc,
	size_t *start, size_t *end)
{
	size_t len;

	/*
	 * Room after the plaintext: the inner content type (1 byte) and
	 * the tag (16 bytes).
	 */
	(void)cc;
	len = *end - *start - 17;
	if (len > 16384) {
		len = 16384;
	}
	*end = *start + len;
}

static unsigned char *
chapol13_encrypt(br_sslrec_chapol_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	unsigned char nonce[12];
	size_t len;

	buf = data;
	len = *data_len;
	buf[len ++] = (unsigned char)record_type;
	br_tls13_rec_header(buf - 5, version, len + 16);
	br_tls13_rec_nonce(nonce, cc->iv, cc->seq ++);
	cc->ipoly(cc->key, nonce, buf, len, buf - 5, 5,
		buf + len, cc->ichacha, 1);
	*data_len = len + 21;
	return buf - 5;
}

/* see bearssl_ssl.h */
const br_sslrec_out_chapol_class br_sslrec_out_chapol13_vtable = {
	{
		sizeof(br_sslrec_chapol_context),
		(void (*)(const br_sslrec_out_class *const *,
			size_t *, size_t *))
			&chapol13_max_plaintext,
		(unsigned char *(*)(const br_sslrec_out_class **,
			int, unsigned, void *, size_t *))
			&chapol13_encrypt
	},
	(void (*)(const br_sslrec_out_chapol_class **,
		br_chacha20_run, br_poly1305_run,
		const void *, const void *))
		&out_chapol13_init
};
