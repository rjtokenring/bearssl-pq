/*
 * Cost of the key exchange and authentication primitives of a TLS
 * client: classic ECDHE (X25519, P-256), certificate signature checks
 * (ECDSA P-256 / P-384, RSA-2048) and ML-KEM-768, plus one Keccak-f
 * figure. The implementations are the ones BearSSL selects by default
 * on the target: ec_all_m31, ecdsa_i31 and rsa_i31, or with BR_LOMUL
 * ec_all_m15, ecdsa_i15 and rsa_i15.
 */
#include <string.h>
#include "inner.h"
#include "bench.h"
#include "bench_rsa2048.h"

struct bench_results B;

const char *const bench_op_names[NOPS] = {
	"x25519 keygen", "x25519 shared",
	"p256 keygen", "p256 shared",
	"ecdsa p256 verify", "ecdsa p384 verify", "rsa2048 verify",
	"mlkem768 keygen", "mlkem768 encaps", "mlkem768 decaps",
	"keccak-f x10"
};

#define EC   (br_ec_get_default())

static const br_rsa_public_key rsa_pk = {
	(unsigned char *)RSA2048_N, sizeof RSA2048_N,
	(unsigned char *)RSA2048_E, sizeof RSA2048_E
};

static const br_rsa_private_key rsa_sk = {
	2048,
	(unsigned char *)RSA2048_P, sizeof RSA2048_P,
	(unsigned char *)RSA2048_Q, sizeof RSA2048_Q,
	(unsigned char *)RSA2048_DP, sizeof RSA2048_DP,
	(unsigned char *)RSA2048_DQ, sizeof RSA2048_DQ,
	(unsigned char *)RSA2048_IQ, sizeof RSA2048_IQ
};

/* Our ECDHE secret and the peer's share, per curve. */
static unsigned char x_priv[32], x_peer[32], x_pub[32];
static unsigned char p_priv[32], p_peer[65], p_pub[65];

/* ECDSA keys and signatures of hash256 / hash384. */
static unsigned char hash256[32], hash384[48];
static unsigned char e256_q[65], e384_q[97];
static unsigned char e256_sig[80], e384_sig[112];
static size_t e256_siglen, e384_siglen;
static unsigned char rsa_sig[256];

static unsigned char ek[BR_MLKEM768_EK_SIZE];
static unsigned char dk[BR_MLKEM768_DK_SIZE];
static unsigned char ct[BR_MLKEM768_CT_SIZE];
static unsigned char kseed[BR_MLKEM768_SEED_SIZE];
static unsigned char krnd[BR_MLKEM768_RAND_SIZE];
static unsigned char kss[BR_MLKEM768_SS_SIZE];
/* Outside of the job stacks: their high-water mark is the stack alone. */
static unsigned char mlkem_work[BR_MLKEM768_TMP_WORK_BUFFER_SIZE];

static unsigned char keccak_out[10 * 168];

static void
fill(unsigned char *buf, size_t len, unsigned tag)
{
	br_shake_context sc;
	unsigned char t = (unsigned char)tag;

	br_shake_init(&sc, 128);
	br_shake_inject(&sc, &t, 1);
	br_shake_flip(&sc);
	br_shake_produce(&sc, buf, len);
}

static void
fail(const char *what)
{
	if (B.fail[0] == 0) {
		strncpy(B.fail, what, sizeof B.fail - 1);
	}
}

const char *
bench_impl(void)
{
#if BR_LOMUL
	if (br_ec_get_default() == &br_ec_all_m15
		&& br_ecdsa_vrfy_asn1_get_default() == &br_ecdsa_i15_vrfy_asn1
		&& br_rsa_pkcs1_vrfy_get_default() == &br_rsa_i15_pkcs1_vrfy)
	{
		return "m15/i15";
	}
#else
	if (br_ec_get_default() == &br_ec_all_m31
		&& br_ecdsa_vrfy_asn1_get_default() == &br_ecdsa_i31_vrfy_asn1
		&& br_rsa_pkcs1_vrfy_get_default() == &br_rsa_i31_pkcs1_vrfy)
	{
		return "m31/i31";
	}
#endif
	return "other";
}

int
bench_setup(void)
{
	unsigned char e256_x[32], e384_x[48], tmp[32];
	br_ec_private_key sk;

	fill(x_priv, sizeof x_priv, 1);
	fill(tmp, sizeof tmp, 2);
	if (EC->mulgen(x_peer, tmp, sizeof tmp, BR_EC_curve25519) != 32) {
		fail("setup: x25519 peer");
	}
	fill(p_priv, sizeof p_priv, 3);
	fill(tmp, sizeof tmp, 4);
	if (EC->mulgen(p_peer, tmp, sizeof tmp, BR_EC_secp256r1) != 65) {
		fail("setup: p256 peer");
	}

	fill(hash256, sizeof hash256, 5);
	fill(hash384, sizeof hash384, 6);
	fill(e256_x, sizeof e256_x, 7);
	fill(e384_x, sizeof e384_x, 8);
	if (EC->mulgen(e256_q, e256_x, sizeof e256_x, BR_EC_secp256r1) != 65
		|| EC->mulgen(e384_q, e384_x, sizeof e384_x, BR_EC_secp384r1) != 97)
	{
		fail("setup: ecdsa keys");
	}
	sk.curve = BR_EC_secp256r1;
	sk.x = e256_x;
	sk.xlen = sizeof e256_x;
	e256_siglen = br_ecdsa_sign_asn1_get_default()(EC, &br_sha256_vtable,
		hash256, &sk, e256_sig);
	sk.curve = BR_EC_secp384r1;
	sk.x = e384_x;
	sk.xlen = sizeof e384_x;
	e384_siglen = br_ecdsa_sign_asn1_get_default()(EC, &br_sha384_vtable,
		hash384, &sk, e384_sig);
	if (e256_siglen == 0 || e384_siglen == 0) {
		fail("setup: ecdsa sign");
	}
	if (!br_rsa_pkcs1_sign_get_default()(BR_HASH_OID_SHA256, hash256, 32,
		&rsa_sk, rsa_sig))
	{
		fail("setup: rsa sign");
	}

	fill(kseed, sizeof kseed, 9);
	fill(krnd, sizeof krnd, 10);
	if (!br_mlkem768_keygen(ek, dk, kseed, mlkem_work, sizeof mlkem_work)
		|| !br_mlkem768_encaps(ct, kss, ek, krnd,
				mlkem_work, sizeof mlkem_work))
	{
		fail("setup: mlkem");
	}
	return B.fail[0] != 0;
}

int
bench_op(int op)
{
	unsigned char buf[97], hout[32];
	br_ec_public_key pk;
	br_shake_context sc;

	switch (op) {
	case 0:
		return EC->mulgen(x_pub, x_priv, sizeof x_priv,
			BR_EC_curve25519) == 32;
	case 1:
		memcpy(buf, x_peer, 32);
		return EC->mul(buf, 32, x_priv, sizeof x_priv,
			BR_EC_curve25519) == 1;
	case 2:
		return EC->mulgen(p_pub, p_priv, sizeof p_priv,
			BR_EC_secp256r1) == 65;
	case 3:
		memcpy(buf, p_peer, 65);
		return EC->mul(buf, 65, p_priv, sizeof p_priv,
			BR_EC_secp256r1) == 1;
	case 4:
		pk.curve = BR_EC_secp256r1;
		pk.q = e256_q;
		pk.qlen = sizeof e256_q;
		return br_ecdsa_vrfy_asn1_get_default()(EC, hash256, sizeof hash256,
			&pk, e256_sig, e256_siglen) == 1;
	case 5:
		pk.curve = BR_EC_secp384r1;
		pk.q = e384_q;
		pk.qlen = sizeof e384_q;
		return br_ecdsa_vrfy_asn1_get_default()(EC, hash384, sizeof hash384,
			&pk, e384_sig, e384_siglen) == 1;
	case 6:
		return br_rsa_pkcs1_vrfy_get_default()(rsa_sig, sizeof rsa_sig,
			BR_HASH_OID_SHA256, sizeof hout, &rsa_pk, hout) == 1
			&& memcmp(hout, hash256, sizeof hout) == 0;
	case 7:
		return br_mlkem768_keygen(ek, dk, kseed,
				mlkem_work, sizeof mlkem_work) == 1;
	case 8:
		return br_mlkem768_encaps(ct, kss, ek, krnd,
				mlkem_work, sizeof mlkem_work) == 1;
	case 9:
		return br_mlkem768_decaps(kss, ct, dk,
				mlkem_work, sizeof mlkem_work) == 1;
	case 10:
		/* 10 permutations: the output is exactly 10 blocks. */
		br_shake_init(&sc, 128);
		br_shake_flip(&sc);
		br_shake_produce(&sc, keccak_out, sizeof keccak_out);
		return 1;
	}
	return 0;
}

void
bench_addresses(uintptr_t *code, uintptr_t *rodata, uintptr_t *data)
{
	*code = (uintptr_t)&br_mlkem768_keygen;
	*rodata = (uintptr_t)RSA2048_N;
	*data = (uintptr_t)ek;
}
