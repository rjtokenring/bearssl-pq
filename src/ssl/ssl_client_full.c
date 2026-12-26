/*
 * Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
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
 * TLS 1.2 cipher suites, which depend on the type of the server key.
 */
#if BR_ENABLE_ECDSA
#define ECDSA_SUITE(suite)   suite,
#else
#define ECDSA_SUITE(suite)
#endif
#if BR_ENABLE_RSA
#define RSA_SUITE(suite)     suite,
#else
#define RSA_SUITE(suite)
#endif

/* see bearssl_ssl.h */
void
br_ssl_client_init_full(br_ssl_client_context *cc,
	br_x509_minimal_context *xc,
	const br_x509_trust_anchor *trust_anchors, size_t trust_anchors_num)
{
	/*
	 * The "full" profile supports TLS 1.2 and TLS 1.3, with all
	 * implemented cipher suites. TLS 1.0 and 1.1 are not offered
	 * (deprecated by RFC 8996). What is disabled at compile time
	 * (BR_ENABLE_* flags, see config.h) is left out.
	 *
	 * Rationale for suite order, from most important to least
	 * important rule:
	 *
	 * -- Try to have Forward Secrecy (ECDHE suite) if possible.
	 * -- ChaCha20+Poly1305 is better than AES/GCM (faster, smaller code).
	 * -- GCM is better than CCM and CBC. CCM is better than CBC.
	 * -- CCM is preferable over CCM_8 (with CCM_8, forgeries may succeed
	 *    with probability 2^(-64)).
	 * -- AES-128 is preferred over AES-256 (AES-128 is already
	 *    strong enough, and AES-256 is 40% more expensive).
	 */
	static const uint16_t suites[] = {
#if BR_ENABLE_TLS13
#if BR_ENABLE_CHACHA20_POLY1305
		BR_TLS_CHACHA20_POLY1305_SHA256,
#endif
#if BR_ENABLE_AES_GCM
		BR_TLS_AES_128_GCM_SHA256,
#if BR_ENABLE_SHA384
		BR_TLS_AES_256_GCM_SHA384,
#endif
#endif
#endif
#if BR_ENABLE_TLS12
#if BR_ENABLE_CHACHA20_POLY1305
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
#endif
#if BR_ENABLE_AES_GCM
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
#if BR_ENABLE_SHA384
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
#endif
#endif
#if BR_ENABLE_AES_CCM
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_128_CCM)
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_256_CCM)
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8)
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8)
#endif
#if BR_ENABLE_AES_CBC
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
#if BR_ENABLE_SHA384
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384)
#endif
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
		ECDSA_SUITE(BR_TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
		RSA_SUITE(BR_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
#endif
#endif
	};

	/*
	 * Reset client context and set supported versions from TLS-1.2
	 * to TLS-1.3 (inclusive).
	 */
	br_ssl_client_zero(cc);
	br_ssl_engine_set_versions(&cc->eng,
		BR_ENABLE_TLS12 ? BR_TLS12 : BR_TLS13,
		BR_ENABLE_TLS13 ? BR_TLS13 : BR_TLS12);

	/*
	 * X.509 engine uses SHA-256 to hash certificate DN (for
	 * comparisons).
	 */
	br_x509_minimal_init(xc, &br_sha256_vtable,
		trust_anchors, trust_anchors_num);

	/*
	 * Set suites and asymmetric crypto implementations. We use the
	 * "i31" code for RSA (it is somewhat faster than the "i32"
	 * implementation).
	 * TODO: change that when better implementations are made available.
	 */
	br_ssl_engine_set_suites(&cc->eng, suites,
		(sizeof suites) / (sizeof suites[0]));
	br_ssl_engine_set_default_ec(&cc->eng);
#if BR_ENABLE_RSA
	br_ssl_engine_set_default_rsavrfy(&cc->eng);
#if BR_ENABLE_TLS13
	br_ssl_engine_set_rsapssvrfy(&cc->eng, br_rsa_pss_vrfy_get_default());
#endif
	br_x509_minimal_set_rsa(xc, br_ssl_engine_get_rsavrfy(&cc->eng));
#endif
#if BR_ENABLE_ECDSA
	br_ssl_engine_set_default_ecdsa(&cc->eng);
	br_x509_minimal_set_ecdsa(xc,
		br_ssl_engine_get_ec(&cc->eng),
		br_ssl_engine_get_ecdsa(&cc->eng));
#endif

	/*
	 * Set supported hash functions, for the SSL engine and for the
	 * X.509 engine. SHA-1 is only for HMAC/SHA-1 in CBC cipher
	 * suites: it is not used in signatures.
	 */
#if BR_ENABLE_TLS12 && BR_ENABLE_AES_CBC
	br_ssl_engine_set_hash(&cc->eng, br_sha1_ID, &br_sha1_vtable);
#endif
	br_ssl_engine_set_hash(&cc->eng, br_sha256_ID, &br_sha256_vtable);
	br_x509_minimal_set_hash(xc, br_sha256_ID, &br_sha256_vtable);
#if BR_ENABLE_SHA384
	br_ssl_engine_set_hash(&cc->eng, br_sha384_ID, &br_sha384_vtable);
	br_x509_minimal_set_hash(xc, br_sha384_ID, &br_sha384_vtable);
#endif
#if BR_ENABLE_SHA512
	br_ssl_engine_set_hash(&cc->eng, br_sha512_ID, &br_sha512_vtable);
	br_x509_minimal_set_hash(xc, br_sha512_ID, &br_sha512_vtable);
#endif

	/*
	 * Link the X.509 engine in the SSL engine.
	 */
	br_ssl_engine_set_x509(&cc->eng, &xc->vtable);

	/*
	 * Set the PRF implementations (TLS 1.2).
	 */
#if BR_ENABLE_TLS12
	br_ssl_engine_set_prf_sha256(&cc->eng, &br_tls12_sha256_prf);
#if BR_ENABLE_SHA384
	br_ssl_engine_set_prf_sha384(&cc->eng, &br_tls12_sha384_prf);
#endif
#endif

	/*
	 * Symmetric encryption. We use the "default" implementations
	 * (fastest among constant-time implementations). For TLS 1.3,
	 * the record protection is set apart, on top of the same
	 * implementations. The X25519MLKEM768 hybrid key exchange needs
	 * a buffer from the caller: it is enabled with
	 * br_ssl_client_set_mlkem768().
	 */
#if BR_ENABLE_TLS12 && BR_ENABLE_AES_CBC
	br_ssl_engine_set_default_aes_cbc(&cc->eng);
#endif
#if BR_ENABLE_TLS12 && BR_ENABLE_AES_CCM
	br_ssl_engine_set_default_aes_ccm(&cc->eng);
#endif
#if BR_ENABLE_AES_GCM
	br_ssl_engine_set_default_aes_gcm(&cc->eng);
#if BR_ENABLE_TLS13
	br_ssl_engine_set_gcm13(&cc->eng,
		&br_sslrec_in_gcm13_vtable, &br_sslrec_out_gcm13_vtable);
#endif
#endif
#if BR_ENABLE_CHACHA20_POLY1305
	br_ssl_engine_set_default_chapol(&cc->eng);
#if BR_ENABLE_TLS13
	br_ssl_engine_set_chapol13(&cc->eng,
		&br_sslrec_in_chapol13_vtable, &br_sslrec_out_chapol13_vtable);
#endif
#endif
}
