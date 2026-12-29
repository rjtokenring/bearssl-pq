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
 * TLS 1.3 record protection with AES-GCM (RFC 8446, section 5.2).
 * See bearssl_ssl.h for the differences with the TLS 1.2 engine.
 */

static void
gen_gcm13_init(br_sslrec_gcm13_context *cc,
	const br_block_ctr_class *bc_impl,
	const void *key, size_t key_len,
	br_ghash gh_impl,
	const void *iv)
{
	unsigned char tmp[12];

	cc->seq = 0;
	bc_impl->init(&cc->bc.vtable, key, key_len);
	cc->gh = gh_impl;
	memcpy(cc->iv, iv, sizeof cc->iv);
	memset(cc->h, 0, sizeof cc->h);
	memset(tmp, 0, sizeof tmp);
	bc_impl->run(&cc->bc.vtable, tmp, 0, cc->h, sizeof cc->h);
}

/*
 * Encrypt or decrypt 'data' in place (CTR mode), and compute the tag over
 * the ciphertext. For encryption the CTR pass runs first; for decryption
 * the tag is computed first. The final tag is written in 'tag'.
 */
static void
gcm13_process(br_sslrec_gcm13_context *cc, const unsigned char *hdr,
	unsigned char *data, size_t len, unsigned char *tag, int encrypt)
{
	unsigned char nonce[12], footer[16], xortag[16];
	size_t u;

	br_tls13_rec_nonce(nonce, cc->iv, cc->seq ++);
	memset(xortag, 0, sizeof xortag);
	if (encrypt) {
		cc->bc.vtable->run(&cc->bc.vtable, nonce, 2, data, len);
	}
	br_enc64be(footer, (uint64_t)5 << 3);
	br_enc64be(footer + 8, (uint64_t)len << 3);
	memset(tag, 0, 16);
	cc->gh(tag, cc->h, hdr, 5);
	cc->gh(tag, cc->h, data, len);
	cc->gh(tag, cc->h, footer, sizeof footer);
	if (!encrypt) {
		cc->bc.vtable->run(&cc->bc.vtable, nonce, 2, data, len);
	}
	cc->bc.vtable->run(&cc->bc.vtable, nonce, 1, xortag, sizeof xortag);
	for (u = 0; u < 16; u ++) {
		tag[u] ^= xortag[u];
	}
}

static void
in_gcm13_init(br_sslrec_gcm13_context *cc,
	const br_block_ctr_class *bc_impl,
	const void *key, size_t key_len,
	br_ghash gh_impl,
	const void *iv)
{
	cc->vtable.in = &br_sslrec_in_gcm13_vtable;
	gen_gcm13_init(cc, bc_impl, key, key_len, gh_impl, iv);
}

static int
gcm13_check_length(const br_sslrec_gcm13_context *cc, size_t rlen)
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
gcm13_decrypt(br_sslrec_gcm13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	unsigned char hdr[5], tag[16];
	size_t len, u;
	uint32_t bad;

	if (record_type != 23) {
		return NULL;
	}
	buf = data;
	len = *data_len - 16;
	br_tls13_rec_header(hdr, version, *data_len);
	gcm13_process(cc, hdr, buf, len, tag, 0);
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
const br_sslrec_in_gcm_class br_sslrec_in_gcm13_vtable = {
	{
		sizeof(br_sslrec_gcm13_context),
		(int (*)(const br_sslrec_in_class *const *, size_t))
			&gcm13_check_length,
		(unsigned char *(*)(const br_sslrec_in_class **,
			int, unsigned, void *, size_t *))
			&gcm13_decrypt
	},
	(void (*)(const br_sslrec_in_gcm_class **,
		const br_block_ctr_class *, const void *, size_t,
		br_ghash, const void *))
		&in_gcm13_init
};

static void
out_gcm13_init(br_sslrec_gcm13_context *cc,
	const br_block_ctr_class *bc_impl,
	const void *key, size_t key_len,
	br_ghash gh_impl,
	const void *iv)
{
	cc->vtable.out = &br_sslrec_out_gcm13_vtable;
	gen_gcm13_init(cc, bc_impl, key, key_len, gh_impl, iv);
}

static void
gcm13_max_plaintext(const br_sslrec_gcm13_context *cc,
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
gcm13_encrypt(br_sslrec_gcm13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	size_t len;

	buf = data;
	len = *data_len;
	buf[len ++] = (unsigned char)record_type;
	br_tls13_rec_header(buf - 5, version, len + 16);
	gcm13_process(cc, buf - 5, buf, len, buf + len, 1);
	*data_len = len + 21;
	return buf - 5;
}

/* see bearssl_ssl.h */
const br_sslrec_out_gcm_class br_sslrec_out_gcm13_vtable = {
	{
		sizeof(br_sslrec_gcm13_context),
		(void (*)(const br_sslrec_out_class *const *,
			size_t *, size_t *))
			&gcm13_max_plaintext,
		(unsigned char *(*)(const br_sslrec_out_class **,
			int, unsigned, void *, size_t *))
			&gcm13_encrypt
	},
	(void (*)(const br_sslrec_out_gcm_class **,
		const br_block_ctr_class *, const void *, size_t,
		br_ghash, const void *))
		&out_gcm13_init
};
