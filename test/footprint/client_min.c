/*
 * Minimal TLS client, for footprint measurements: ECDHE with ECDSA or
 * RSA certificates, AES-GCM and ChaCha20-Poly1305, SHA-256/384, the
 * default EC/RSA/ECDSA implementations, minimal X.509 validation and
 * the br_sslio API. It also builds against upstream BearSSL.
 *
 *   FP_TLS13   also offer TLS 1.3 (TLS 1.2 stays as fallback)
 *   FP_MLKEM   also link the ML-KEM-768 client operations (keygen and
 *              decaps), as the X25519MLKEM768 key share will need
 *
 * Network I/O, the trust anchors and the entry point are left to
 * client_stubs.c.
 */
#include "bearssl.h"

static const uint16_t suites[] = {
#ifdef FP_TLS13
	BR_TLS_AES_128_GCM_SHA256,
	BR_TLS_CHACHA20_POLY1305_SHA256,
	BR_TLS_AES_256_GCM_SHA384,
#endif
	BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
};

br_ssl_client_context fp_cc;
br_x509_minimal_context fp_xc;
unsigned char fp_iobuf[BR_SSL_BUFSIZE_BIDI];

int fp_sock_read(void *ctx, unsigned char *buf, size_t len);
int fp_sock_write(void *ctx, const unsigned char *buf, size_t len);
extern const br_x509_trust_anchor fp_tas[];
extern const size_t fp_tas_num;

int
fp_client(const char *host, unsigned char *data, size_t len)
{
	br_ssl_client_context *cc = &fp_cc;
	br_x509_minimal_context *xc = &fp_xc;
	br_sslio_context ioc;

	br_ssl_client_zero(cc);
#ifdef FP_TLS13
	br_ssl_engine_set_versions(&cc->eng, BR_TLS12, BR_TLS13);
#else
	br_ssl_engine_set_versions(&cc->eng, BR_TLS12, BR_TLS12);
#endif
	br_x509_minimal_init(xc, &br_sha256_vtable, fp_tas, fp_tas_num);
	br_ssl_engine_set_suites(&cc->eng, suites,
		sizeof suites / sizeof suites[0]);
	br_ssl_engine_set_x509(&cc->eng, &xc->vtable);

	br_ssl_engine_set_hash(&cc->eng, br_sha256_ID, &br_sha256_vtable);
	br_ssl_engine_set_hash(&cc->eng, br_sha384_ID, &br_sha384_vtable);
	br_x509_minimal_set_hash(xc, br_sha256_ID, &br_sha256_vtable);
	br_x509_minimal_set_hash(xc, br_sha384_ID, &br_sha384_vtable);
	br_ssl_engine_set_prf_sha256(&cc->eng, &br_tls12_sha256_prf);
	br_ssl_engine_set_prf_sha384(&cc->eng, &br_tls12_sha384_prf);

	br_ssl_engine_set_default_ec(&cc->eng);
	br_ssl_engine_set_default_rsavrfy(&cc->eng);
	br_ssl_engine_set_default_ecdsa(&cc->eng);
	br_x509_minimal_set_rsa(xc, br_rsa_pkcs1_vrfy_get_default());
	br_x509_minimal_set_ecdsa(xc, br_ec_get_default(),
		br_ecdsa_vrfy_asn1_get_default());
	br_ssl_engine_set_default_aes_gcm(&cc->eng);
	br_ssl_engine_set_default_chapol(&cc->eng);
#ifdef FP_TLS13
	br_ssl_engine_set_rsapssvrfy(&cc->eng, br_rsa_pss_vrfy_get_default());
	br_ssl_engine_set_gcm13(&cc->eng,
		&br_sslrec_in_gcm13_vtable, &br_sslrec_out_gcm13_vtable);
	br_ssl_engine_set_chapol13(&cc->eng,
		&br_sslrec_in_chapol13_vtable, &br_sslrec_out_chapol13_vtable);
#endif

	br_ssl_engine_set_buffer(&cc->eng, fp_iobuf, sizeof fp_iobuf, 1);
	if (!br_ssl_client_reset(cc, host, 0)) {
		return -1;
	}
	br_sslio_init(&ioc, &cc->eng, fp_sock_read, NULL, fp_sock_write, NULL);
	if (br_sslio_write_all(&ioc, data, len) < 0
		|| br_sslio_flush(&ioc) < 0
		|| br_sslio_read(&ioc, data, len) < 0)
	{
		return -1;
	}
	br_sslio_close(&ioc);

#ifdef FP_MLKEM
	/*
	 * Client side of ML-KEM-768. The key share, the decapsulation key
	 * and the work buffer go in the I/O buffer here: only the code size
	 * is measured.
	 */
	{
		unsigned char *ek = fp_iobuf;
		unsigned char *dk = ek + BR_MLKEM768_EK_SIZE;
		unsigned char *work = dk + BR_MLKEM768_DK_SIZE;

		if (!br_mlkem768_keygen(ek, dk, data,
				work, BR_MLKEM768_TMP_WORK_BUFFER_SIZE)
			|| !br_mlkem768_decaps(data, ek, dk,
					work, BR_MLKEM768_TMP_WORK_BUFFER_SIZE))
		{
			return -1;
		}
	}
#endif
	return 0;
}
