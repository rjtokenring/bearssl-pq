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
 * TLS 1.3 handshake functions common to the client and the server. See
 * inner.h for the contracts.
 */

/* see inner.h */
const unsigned char br_tls13_hrr_random[] = {
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

/* see inner.h */
const br_hash_class *
br_tls13_suite_hash(br_ssl_engine_context *eng, int *hash_id)
{
	const br_hash_class *dig;

	dig = br_ssl_engine_tls13_hash(eng, eng->session.cipher_suite);
	if (dig != NULL && hash_id != NULL) {
		*hash_id = (int)((dig->desc >> BR_HASHDESC_ID_OFF)
			& BR_HASHDESC_ID_MASK);
	}
	return dig;
}

/* see inner.h */
void
br_tls13_message_hash(br_ssl_engine_context *eng,
	const void *ch1_hash, size_t hlen)
{
	unsigned char hdr[4];

	br_multihash_init(&eng->mhash);
	hdr[0] = 254;
	hdr[1] = 0;
	hdr[2] = 0;
	hdr[3] = (unsigned char)hlen;
	br_multihash_update(&eng->mhash, hdr, sizeof hdr);
	br_multihash_update(&eng->mhash, ch1_hash, hlen);
}

/* see inner.h */
int
br_tls13_handshake_secrets(br_ssl_engine_context *eng,
	const void *ikm, size_t ikm_len)
{
	const br_hash_class *dig;
	unsigned char zeros[48], early[48], tmp[48], hs[48], th[64];
	size_t hlen;
	int hash_id;

	dig = br_tls13_suite_hash(eng, &hash_id);
	if (dig == NULL) {
		return 0;
	}
	hlen = br_digest_size(dig);
	memset(zeros, 0, sizeof zeros);
	br_tls13_hkdf_extract(dig, NULL, 0, zeros, hlen, early);
	br_tls13_derive_secret_empty(dig, early, "derived", tmp);
	br_tls13_hkdf_extract(dig, tmp, hlen, ikm, ikm_len, hs);
	br_multihash_out(&eng->mhash, hash_id, th);
	br_tls13_derive_secret(dig, hs, "c hs traffic", th,
		eng->tls13_c_secret);
	br_tls13_derive_secret(dig, hs, "s hs traffic", th,
		eng->tls13_s_secret);
	br_tls13_derive_secret_empty(dig, hs, "derived", tmp);
	br_tls13_hkdf_extract(dig, tmp, hlen, zeros, hlen,
		eng->session.master_secret);
	return 1;
}

/* see inner.h */
int
br_tls13_application_secrets(br_ssl_engine_context *eng)
{
	const br_hash_class *dig;
	unsigned char th[64], c_ap[48];
	int hash_id;

	dig = br_tls13_suite_hash(eng, &hash_id);
	if (dig == NULL) {
		return 0;
	}
	br_multihash_out(&eng->mhash, hash_id, th);
	br_tls13_derive_secret(dig, eng->session.master_secret,
		"s ap traffic", th, eng->tls13_s_secret);
	br_tls13_derive_secret(dig, eng->session.master_secret,
		"c ap traffic", th, c_ap);
	memcpy(eng->session.master_secret, c_ap, br_digest_size(dig));
	return 1;
}

/* see inner.h */
size_t
br_tls13_cv_content(int from_client, const void *th, size_t hlen,
	unsigned char *dst)
{
	static const char label_s[] = "TLS 1.3, server CertificateVerify";
	static const char label_c[] = "TLS 1.3, client CertificateVerify";

	memset(dst, 0x20, 64);
	memcpy(dst + 64, from_client ? label_c : label_s, sizeof label_s);
	memcpy(dst + 64 + sizeof label_s, th, hlen);
	return 64 + sizeof label_s + hlen;
}

/* see inner.h */
int
br_tls13_verify_cv(br_ssl_engine_context *eng, int from_client,
	unsigned scheme, size_t sig_len)
{
	const br_x509_class **xc;
	const br_x509_pkey *pk;
	const br_hash_class *dig, *hf;
	br_hash_compat_context hc;
	unsigned char content[BR_TLS13_CV_CONTENT_SIZE], hv[64];
	size_t len;
	int hash_id, curve;

	dig = br_tls13_suite_hash(eng, NULL);
	xc = eng->x509ctx;
	pk = (*xc)->get_pkey(xc, NULL);
	if (dig == NULL || pk == NULL) {
		return BR_ERR_BAD_STATE;
	}
	switch (scheme) {
	case 0x0403: case 0x0503: case 0x0603:
		hash_id = (int)(scheme >> 8);
		curve = (hash_id == br_sha256_ID) ? BR_EC_secp256r1
			: (hash_id == br_sha384_ID) ? BR_EC_secp384r1
			: BR_EC_secp521r1;
		if (pk->key_type != BR_KEYTYPE_EC || pk->key.ec.curve != curve
			|| eng->iecdsa == 0)
		{
			return BR_ERR_INVALID_ALGORITHM;
		}
		break;
	case 0x0804: case 0x0805: case 0x0806:
		hash_id = (int)(scheme & 0xFF);
		if (pk->key_type != BR_KEYTYPE_RSA || eng->irsapssvrfy == 0) {
			return BR_ERR_INVALID_ALGORITHM;
		}
		break;
	default:
		return BR_ERR_INVALID_ALGORITHM;
	}
	hf = br_multihash_getimpl(&eng->mhash, hash_id);
	if (hf == NULL) {
		return BR_ERR_INVALID_ALGORITHM;
	}
	len = br_tls13_cv_content(from_client, eng->ecdhe_point,
		br_digest_size(dig), content);
	hf->init(&hc.vtable);
	hf->update(&hc.vtable, content, len);
	hf->out(&hc.vtable, hv);

	if (pk->key_type == BR_KEYTYPE_EC) {
		if (!eng->iecdsa(eng->iec, hv, br_digest_size(hf),
			&pk->key.ec, eng->pad, sig_len))
		{
			return BR_ERR_BAD_SIGNATURE;
		}
	} else {
		if (!eng->irsapssvrfy(eng->pad, sig_len, hf, hf,
			hv, br_digest_size(hf), &pk->key.rsa))
		{
			return BR_ERR_BAD_SIGNATURE;
		}
	}
	return 0;
}
