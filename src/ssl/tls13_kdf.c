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
 * TLS 1.3 key schedule primitives (RFC 8446, section 7.1), on top of
 * HMAC. See inner.h for the contracts.
 */

static const char tls13_prefix[] = "tls13 ";

/* see inner.h */
void
br_tls13_hkdf_extract(const br_hash_class *dig,
	const void *salt, size_t salt_len,
	const void *ikm, size_t ikm_len, void *prk)
{
	static const unsigned char empty[1] = { 0 };
	br_hmac_key_context kc;
	br_hmac_context hc;

	/*
	 * An absent salt is a string of hash-length zeros; HMAC pads
	 * its key with zeros anyway, so an empty key is equivalent. The
	 * key pointer must not be null, even for an empty key: it goes
	 * to memcpy().
	 */
	br_hmac_key_init(&kc, dig, salt != NULL ? salt : empty, salt_len);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, ikm, ikm_len);
	br_hmac_out(&hc, prk);
}

/* see inner.h */
void
br_tls13_expand_label(const br_hash_class *dig, const void *secret,
	const char *label, const void *context, size_t context_len,
	void *out, size_t out_len)
{
	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char hdr[3], tmp[64], ctr;
	unsigned char *buf;
	size_t hlen, label_len, prefix_len, u;

	/*
	 * HkdfLabel:
	 *   uint16 length = out_len;
	 *   opaque label<7..255> = "tls13 " + label;
	 *   opaque context<0..255> = context;
	 * T(i) = HMAC(secret, T(i-1) || HkdfLabel || i), i from 1.
	 */
	hlen = br_digest_size(dig);
	prefix_len = (sizeof tls13_prefix) - 1;
	label_len = strlen(label);
	br_enc16be(hdr, (unsigned)out_len);
	hdr[2] = (unsigned char)(prefix_len + label_len);

	br_hmac_key_init(&kc, dig, secret, hlen);
	buf = out;
	ctr = 0;
	for (u = 0; u < out_len; u += hlen) {
		unsigned char clen;
		size_t n;

		br_hmac_init(&hc, &kc, 0);
		if (ctr != 0) {
			br_hmac_update(&hc, tmp, hlen);
		}
		br_hmac_update(&hc, hdr, sizeof hdr);
		br_hmac_update(&hc, tls13_prefix, prefix_len);
		br_hmac_update(&hc, label, label_len);
		clen = (unsigned char)context_len;
		br_hmac_update(&hc, &clen, 1);
		if (context_len > 0) {
			br_hmac_update(&hc, context, context_len);
		}
		ctr ++;
		br_hmac_update(&hc, &ctr, 1);
		br_hmac_out(&hc, tmp);
		n = out_len - u;
		if (n > hlen) {
			n = hlen;
		}
		memcpy(buf + u, tmp, n);
	}
}

/* see inner.h */
void
br_tls13_derive_secret(const br_hash_class *dig, const void *secret,
	const char *label, const void *transcript_hash, void *out)
{
	size_t hlen;

	hlen = br_digest_size(dig);
	br_tls13_expand_label(dig, secret, label,
		transcript_hash, hlen, out, hlen);
}

/* see inner.h */
void
br_tls13_derive_secret_empty(const br_hash_class *dig,
	const void *secret, const char *label, void *out)
{
	br_hash_compat_context hc;
	unsigned char h[64];

	dig->init(&hc.vtable);
	dig->out(&hc.vtable, h);
	br_tls13_derive_secret(dig, secret, label, h, out);
}

/* see inner.h */
void
br_tls13_finished(const br_hash_class *dig, const void *base_key,
	const void *transcript_hash, void *out)
{
	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char fk[64];
	size_t hlen;

	hlen = br_digest_size(dig);
	br_tls13_expand_label(dig, base_key, "finished", NULL, 0, fk, hlen);
	br_hmac_key_init(&kc, dig, fk, hlen);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, transcript_hash, hlen);
	br_hmac_out(&hc, out);
}
