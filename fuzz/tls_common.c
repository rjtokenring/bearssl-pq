/*
 * Deterministic client/server configurations shared by the TLS fuzz
 * harnesses and by the seed generator (gen_seeds.c).
 *
 * Determinism matters: gen_seeds records what a real peer sends to a
 * client (or server) configured exactly as in the harness, with the
 * same RNG seed, so that replaying a seed makes the engine under test
 * go through the whole handshake (including Finished verification) and
 * reach the application data phase.
 */

#include <string.h>

#include "fuzz_common.h"

static const char *const client_alpn[] = { "http/1.1", "h2" };
static const char *const server_alpn[] = { "h2", "http/1.1" };

static const char client_seed[] = "bearssl-fuzz-client-seed";
static const char server_seed[] = "bearssl-fuzz-server-seed";

/*
 * Make the engine RNG deterministic: skip the OS seeder and inject a
 * fixed seed. Must be called after *_init_full() and before *_reset().
 */
static void
fixed_rng(br_ssl_engine_context *eng, const char *seed)
{
	eng->rng_os_rand_done = 1;
	br_ssl_engine_inject_entropy(eng, seed, strlen(seed));
}

/*
 * Client configuration for a flavor (see fz_client_setup()). Returns the
 * server name to give to br_ssl_client_reset().
 */
static const char *
client_config(fz_client *c, int flavor)
{
	static const uint16_t s_gcm128[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	};
	static const uint16_t s_ecdhe_cbc384[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
	};
	static const uint16_t s_ecdhe_cbc[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	};
	static const uint16_t s_chapol[] = {
		BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	};
	static const uint16_t s_gcm256[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	};
	static const uint16_t s_ecdhe_cbc256[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
	};
	br_ssl_engine_context *eng;
	size_t iobuf_len;
	const char *sni;

	br_ssl_client_init_full(&c->sc, &c->xc, fz_tas, FZ_TAS_NUM);
	br_x509_minimal_set_time(&c->xc, FZ_DAYS, FZ_SECONDS);
	eng = &c->sc.eng;
	fixed_rng(eng, client_seed);
	iobuf_len = sizeof c->iobuf;
	sni = "localhost";
	br_ssl_engine_set_protocol_names(eng,
		(const char **)client_alpn, 2);

	switch (flavor) {
	case 1:
		br_ssl_engine_set_suites(eng, s_gcm128, 1);
		break;
	case 2:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc384, 1);
		break;
	case 3:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc, 1);
		break;
	case 4:
		br_ssl_engine_set_suites(eng, s_chapol, 1);
		break;
	case 5:
		br_ssl_engine_set_suites(eng, s_gcm256, 1);
		break;
	case 6:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc256, 1);
		break;
	case 7:
		/* Small buffer: the client asks for max_fragment_length.
		   No SNI and no ALPN. */
		iobuf_len = 2 * (512 + 400);
		sni = NULL;
		br_ssl_engine_set_protocol_names(eng, NULL, 0);
		break;
	}

	br_ssl_engine_set_buffer(eng, c->iobuf, iobuf_len, 1);
	return sni;
}

int
fz_client_setup(fz_client *c, int flavor)
{
	const char *sni;

	sni = client_config(c, flavor);
	return br_ssl_client_reset(&c->sc, sni, 0);
}

int
fz_client13_setup(fz_client *c, int flavor, int null_records)
{
	static const uint16_t s_chapol[] = {
		BR_TLS_CHACHA20_POLY1305_SHA256
	};
	static const uint16_t s_gcm256[] = {
		BR_TLS_AES_256_GCM_SHA384
	};
	const char *sni;

	/* TLS 1.2 flavor 7: small buffer. */
	sni = client_config(c, flavor == 2 ? 7 : 0);
	switch (flavor) {
	case 1:
		br_ssl_engine_set_suites(&c->sc.eng, s_chapol, 1);
		br_ssl_client_set_single_rsa(&c->sc,
			fz_rsa_chain, fz_rsa_chain_len, fz_rsa_key,
			br_rsa_pkcs1_sign_get_default());
		br_ssl_client_set_single_rsa_pss(&c->sc,
			br_rsa_pss_sign_get_default());
		break;
	case 2:
		br_ssl_engine_set_suites(&c->sc.eng, s_gcm256, 1);
		break;
	default:
		br_ssl_client_set_mlkem768(&c->sc, &br_mlkem768_portable,
			c->mlkem_dk, sizeof c->mlkem_dk);
		br_ssl_client_set_single_ec(&c->sc,
			fz_ec_chain, fz_ec_chain_len, fz_ec_key,
			BR_KEYTYPE_SIGN, BR_KEYTYPE_EC, br_ec_get_default(),
			br_ecdsa_sign_asn1_get_default());
		break;
	}
	if (null_records) {
		fz_set_null13(&c->sc.eng);
	}
	return br_ssl_client_reset(&c->sc, sni, 0);
}

int
fz_server_setup(fz_server *s, int flavor)
{
	static const uint16_t s_chapol[] = {
		BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
	};
	static const uint16_t s_ecdhe_cbc256sha[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	};
	static const uint16_t s_ecdhe_cbc[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	};
	static const uint16_t s_ecdhe_cbc256[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
	};
	static const uint16_t s_ccm8[] = {
		BR_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
	};
	static const uint16_t s_ecdsa_cbc[] = {
		BR_TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
	};
	static const uint16_t s_gcm[] = {
		BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	};
	br_ssl_engine_context *eng;

	switch (flavor) {
	case 5: case 6: case 7:
		br_ssl_server_init_full_ec(&s->sc, fz_ec_chain,
			fz_ec_chain_len, BR_KEYTYPE_EC, fz_ec_key);
		break;
	default:
		br_ssl_server_init_full_rsa(&s->sc, fz_rsa_chain,
			fz_rsa_chain_len, fz_rsa_key);
		break;
	}
	eng = &s->sc.eng;
	br_ssl_engine_set_versions(eng, BR_TLS12, BR_TLS12);
	fixed_rng(eng, server_seed);
	br_ssl_engine_set_protocol_names(eng,
		(const char **)server_alpn, 2);
	br_ssl_session_cache_lru_init(&s->lru, s->lru_buf, sizeof s->lru_buf);
	br_ssl_server_set_cache(&s->sc, &s->lru.vtable);

	switch (flavor) {
	case 1:
		br_ssl_engine_set_suites(eng, s_chapol, 1);
		break;
	case 2:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc256sha, 1);
		break;
	case 3:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc, 1);
		break;
	case 4:
		br_ssl_engine_set_suites(eng, s_ecdhe_cbc256, 1);
		break;
	case 6:
		br_ssl_engine_set_suites(eng, s_ccm8, 1);
		break;
	case 7:
		br_ssl_engine_set_suites(eng, s_ecdsa_cbc, 1);
		break;
	case 8:
		/* Request a client certificate; tolerate its absence. */
		br_ssl_server_set_trust_anchor_names_alt(&s->sc,
			fz_tas, FZ_TAS_NUM);
		br_ssl_engine_add_flags(eng, BR_OPT_TOLERATE_NO_CLIENT_AUTH);
		break;
	case 9:
		br_ssl_engine_set_suites(eng, s_gcm, 1);
		break;
	}

	br_ssl_engine_set_buffer(eng, s->iobuf, sizeof s->iobuf, 1);
	return br_ssl_server_reset(&s->sc);
}

int
fz_server13_setup(fz_server *s, int flavor)
{
	br_ssl_engine_context *eng;
	int id;

	if (flavor & 1) {
		br_ssl_server_init_full_ec(&s->sc, fz_ec_chain,
			fz_ec_chain_len, BR_KEYTYPE_EC, fz_ec_key);
	} else {
		br_ssl_server_init_full_rsa(&s->sc, fz_rsa_chain,
			fz_rsa_chain_len, fz_rsa_key);
	}
	eng = &s->sc.eng;
	br_ssl_engine_set_versions(eng, BR_TLS13, BR_TLS13);
	fixed_rng(eng, server_seed);
	br_ssl_engine_set_protocol_names(eng,
		(const char **)server_alpn, 2);
	if (flavor & 4) {
		br_x509_minimal_init(&s->xc, &br_sha256_vtable,
			fz_tas, FZ_TAS_NUM);
		for (id = br_sha256_ID; id <= br_sha512_ID; id ++) {
			br_x509_minimal_set_hash(&s->xc, id,
				br_ssl_engine_get_hash(eng, id));
		}
		br_ssl_engine_set_default_rsavrfy(eng);
		br_ssl_engine_set_rsapssvrfy(eng,
			br_rsa_pss_vrfy_get_default());
		br_ssl_engine_set_default_ecdsa(eng);
		br_x509_minimal_set_rsa(&s->xc, br_ssl_engine_get_rsavrfy(eng));
		br_x509_minimal_set_ecdsa(&s->xc, br_ec_get_default(),
			br_ssl_engine_get_ecdsa(eng));
		br_x509_minimal_set_time(&s->xc, FZ_DAYS, FZ_SECONDS);
		br_ssl_engine_set_x509(eng, &s->xc.vtable);
		br_ssl_server_set_trust_anchor_names_alt(&s->sc,
			fz_tas, FZ_TAS_NUM);
		br_ssl_engine_add_flags(eng, BR_OPT_TOLERATE_NO_CLIENT_AUTH);
	}
	if (flavor & 2) {
		/* After br_ssl_engine_set_default_ecdsa(). */
		s->ec = *br_ec_get_default();
		s->ec.supported_curves = (uint32_t)1 << BR_EC_secp256r1;
		br_ssl_engine_set_ec(eng, &s->ec);
	} else {
		br_ssl_server_set_mlkem768(&s->sc, &br_mlkem768_portable);
	}
	fz_set_null13(eng);
	br_ssl_engine_set_buffer(eng, s->iobuf, sizeof s->iobuf, 1);
	return br_ssl_server_reset(&s->sc);
}

int
fz_run_engine(br_ssl_engine_context *eng, const uint8_t *data, size_t len)
{
	static const char req[] = "GET / HTTP/1.0\r\n\r\n";
	size_t off;
	int sent_app, got_app, iter;

	off = 0;
	sent_app = 0;
	got_app = 0;
	for (iter = 0; iter < 100000; iter ++) {
		unsigned st;
		unsigned char *buf;
		size_t blen;

		st = br_ssl_engine_current_state(eng);
		if (st == BR_SSL_CLOSED) {
			return got_app;
		}
		if (st & BR_SSL_SENDREC) {
			br_ssl_engine_sendrec_buf(eng, &blen);
			br_ssl_engine_sendrec_ack(eng, blen);
			continue;
		}
		if (st & BR_SSL_RECVAPP) {
			br_ssl_engine_recvapp_buf(eng, &blen);
			br_ssl_engine_recvapp_ack(eng, blen);
			got_app = 1;
			continue;
		}
		if ((st & BR_SSL_SENDAPP) && !sent_app) {
			buf = br_ssl_engine_sendapp_buf(eng, &blen);
			if (blen > sizeof req - 1) {
				blen = sizeof req - 1;
			}
			memcpy(buf, req, blen);
			br_ssl_engine_sendapp_ack(eng, blen);
			br_ssl_engine_flush(eng, 0);
			sent_app = 1;
			continue;
		}
		if (st & BR_SSL_RECVREC) {
			if (off == len) {
				/* Input exhausted: exercise the close path. */
				br_ssl_engine_close(eng);
				br_ssl_engine_sendrec_buf(eng, &blen);
				br_ssl_engine_sendrec_ack(eng, blen);
				return got_app;
			}
			buf = br_ssl_engine_recvrec_buf(eng, &blen);
			if (blen > len - off) {
				blen = len - off;
			}
			memcpy(buf, data + off, blen);
			off += blen;
			br_ssl_engine_recvrec_ack(eng, blen);
			continue;
		}
		return got_app;
	}
	return got_app;
}
