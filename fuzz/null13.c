/*
 * Null TLS 1.3 record protection for the fuzz harnesses: see
 * fz_set_null13() in fuzz_common.h. The checks on the received records
 * are those of ssl_rec_gcm13.c and ssl_rec_chapol13.c, without the
 * decryption and the tag verification.
 */

#include <string.h>

#include "fuzz_common.h"

/* The context of the engine: only the vtable pointer is used. */
typedef struct {
	const void *vtable;
} null13_context;

static int
null13_check_length(const null13_context *cc, size_t rlen)
{
	(void)cc;
	return rlen >= 17 && rlen <= (16384 + 256);
}

static unsigned char *
null13_decrypt(null13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	size_t len;

	(void)cc;
	(void)version;
	if (record_type != 23) {
		return NULL;
	}
	buf = data;
	len = *data_len - 16;
	while (len > 0 && buf[len - 1] == 0) {
		len --;
	}
	if (len == 0 || len > 16385) {
		return NULL;
	}
	*data_len = len;
	return buf;
}

static void
null13_max_plaintext(const null13_context *cc, size_t *start, size_t *end)
{
	size_t len;

	(void)cc;
	len = *end - *start - 17;
	if (len > 16384) {
		len = 16384;
	}
	*end = *start + len;
}

static unsigned char *
null13_encrypt(null13_context *cc,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *buf;
	size_t len;

	(void)cc;
	buf = data;
	len = *data_len;
	buf[len ++] = (unsigned char)record_type;
	memset(buf + len, 0, 16);
	buf[-5] = 23;
	buf[-4] = (unsigned char)(version >> 8);
	buf[-3] = (unsigned char)version;
	buf[-2] = (unsigned char)((len + 16) >> 8);
	buf[-1] = (unsigned char)(len + 16);
	*data_len = len + 21;
	return buf - 5;
}

#define NULL13_IN   { \
		sizeof(null13_context), \
		(int (*)(const br_sslrec_in_class *const *, size_t)) \
			&null13_check_length, \
		(unsigned char *(*)(const br_sslrec_in_class **, \
			int, unsigned, void *, size_t *)) \
			&null13_decrypt \
	}
#define NULL13_OUT   { \
		sizeof(null13_context), \
		(void (*)(const br_sslrec_out_class *const *, \
			size_t *, size_t *)) \
			&null13_max_plaintext, \
		(unsigned char *(*)(const br_sslrec_out_class **, \
			int, unsigned, void *, size_t *)) \
			&null13_encrypt \
	}

static const br_sslrec_in_gcm_class null13_in_gcm;
static const br_sslrec_out_gcm_class null13_out_gcm;
static const br_sslrec_in_chapol_class null13_in_chapol;
static const br_sslrec_out_chapol_class null13_out_chapol;

static void
in_gcm_init(const br_sslrec_in_gcm_class **ctx,
	const br_block_ctr_class *bc_impl, const void *key, size_t key_len,
	br_ghash gh_impl, const void *iv)
{
	(void)bc_impl; (void)key; (void)key_len; (void)gh_impl; (void)iv;
	*ctx = &null13_in_gcm;
}

static void
out_gcm_init(const br_sslrec_out_gcm_class **ctx,
	const br_block_ctr_class *bc_impl, const void *key, size_t key_len,
	br_ghash gh_impl, const void *iv)
{
	(void)bc_impl; (void)key; (void)key_len; (void)gh_impl; (void)iv;
	*ctx = &null13_out_gcm;
}

static void
in_chapol_init(const br_sslrec_in_chapol_class **ctx,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	(void)ichacha; (void)ipoly; (void)key; (void)iv;
	*ctx = &null13_in_chapol;
}

static void
out_chapol_init(const br_sslrec_out_chapol_class **ctx,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	(void)ichacha; (void)ipoly; (void)key; (void)iv;
	*ctx = &null13_out_chapol;
}

static const br_sslrec_in_gcm_class null13_in_gcm = {
	NULL13_IN, &in_gcm_init
};
static const br_sslrec_out_gcm_class null13_out_gcm = {
	NULL13_OUT, &out_gcm_init
};
static const br_sslrec_in_chapol_class null13_in_chapol = {
	NULL13_IN, &in_chapol_init
};
static const br_sslrec_out_chapol_class null13_out_chapol = {
	NULL13_OUT, &out_chapol_init
};

void
fz_set_null13(br_ssl_engine_context *eng)
{
	br_ssl_engine_set_gcm13(eng, &null13_in_gcm, &null13_out_gcm);
	br_ssl_engine_set_chapol13(eng, &null13_in_chapol,
		&null13_out_chapol);
}
