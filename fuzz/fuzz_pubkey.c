/*
 * Public-key code on attacker-controlled input: EC point decoding and
 * scalar multiplication (differential across implementations), ECDSA
 * and RSA (PKCS#1 v1.5, PSS) signature verification with arbitrary
 * keys and signatures (differential across i15/i31/i62).
 *
 * Input: one control byte, then fields [len:2 BE][bytes] (missing
 * fields are empty).
 *   ctl % 4 == 0: EC mul/muladd. Fields: point, scalar1, scalar2.
 *   ctl % 4 == 1: ECDSA verify. Fields: point, hash, signature.
 *   ctl % 4 == 2: RSA PKCS#1 v1.5 verify. Fields: n, e, signature.
 *   ctl % 4 == 3: RSA PSS verify. Fields: n, e, signature, hash.
 * (ctl >> 2) % 4 selects the curve (P-256, P-384, P-521, Curve25519)
 * for the EC cases.
 */
#include <string.h>

#include "fuzz_common.h"

typedef struct {
	const uint8_t *p;
	size_t len;
} field;

static void
get_fields(const uint8_t *data, size_t len, field *f, int n)
{
	int i;

	for (i = 0; i < n; i ++) {
		size_t flen;

		if (len < 2) {
			f[i].p = data;
			f[i].len = 0;
			continue;
		}
		flen = ((size_t)data[0] << 8) | data[1];
		data += 2;
		len -= 2;
		if (flen > len) {
			flen = len;
		}
		f[i].p = data;
		f[i].len = flen;
		data += flen;
		len -= flen;
	}
}

static const int curves[4] = {
	BR_EC_secp256r1, BR_EC_secp384r1, BR_EC_secp521r1, BR_EC_curve25519
};

static int
is_zero(const field *x)
{
	size_t u;

	for (u = 0; u < x->len; u ++) {
		if (x->p[u] != 0) {
			return 0;
		}
	}
	return 1;
}

/*
 * Strip leading zeros; return 1 if the value is lower than the curve
 * order (zero included), 0 otherwise.
 */
static int
scalar_norm(int curve, field *x)
{
	const unsigned char *order;
	size_t olen;

	while (x->len > 0 && x->p[0] == 0) {
		x->p ++;
		x->len --;
	}
	order = br_ec_prime_i31.order(curve, &olen);
	if (x->len != olen) {
		return x->len < olen;
	}
	return memcmp(x->p, order, olen) < 0;
}

static void
ec_mul(int curve, field *f)
{
	const br_ec_impl *impls[12];
	unsigned char ref[160], tmp[160], tmp2[160];
	uint32_t rref, r;
	size_t n, i;
	int have_ref, x_ok, y_ok;

	n = 0;
	impls[n ++] = &br_ec_all_m15;
	impls[n ++] = &br_ec_all_m31;
	if (curve == BR_EC_curve25519) {
		impls[n ++] = &br_ec_c25519_i15;
		impls[n ++] = &br_ec_c25519_i31;
		impls[n ++] = &br_ec_c25519_m15;
		impls[n ++] = &br_ec_c25519_m31;
		if (br_ec_c25519_m62_get() != NULL) {
			impls[n ++] = br_ec_c25519_m62_get();
		}
		if (br_ec_c25519_m64_get() != NULL) {
			impls[n ++] = br_ec_c25519_m64_get();
		}
	} else {
		impls[n ++] = &br_ec_prime_i15;
		impls[n ++] = &br_ec_prime_i31;
		if (curve == BR_EC_secp256r1) {
			impls[n ++] = &br_ec_p256_m15;
			impls[n ++] = &br_ec_p256_m31;
			if (br_ec_p256_m62_get() != NULL) {
				impls[n ++] = br_ec_p256_m62_get();
			}
			if (br_ec_p256_m64_get() != NULL) {
				impls[n ++] = br_ec_p256_m64_get();
			}
		}
	}
	if (f[0].len > sizeof ref) {
		return;
	}

	/*
	 * The API leaves the result indeterminate (and lets
	 * implementations differ) when a multiplier is not lower than
	 * the subgroup order; p256_m62/m64 also reject encodings longer
	 * than 32 bytes. Compare only inputs in the documented domain:
	 * leading zeros are stripped, and values >= order are skipped.
	 * Zero is in the domain for muladd() (it must report an error).
	 */
	x_ok = y_ok = 1;
	if (curve != BR_EC_curve25519) {
		x_ok = scalar_norm(curve, &f[1]);
		y_ok = scalar_norm(curve, &f[2]);
	}

	/* mul(): all implementations must agree. */
	if (!x_ok || is_zero(&f[1])) {
		goto do_muladd;
	}
	have_ref = 0;
	rref = 0;
	for (i = 0; i < n; i ++) {
		memcpy(tmp, f[0].p, f[0].len);
		r = impls[i]->mul(tmp, f[0].len, f[1].p, f[1].len, curve);
		if (!have_ref) {
			rref = r;
			memcpy(ref, tmp, f[0].len);
			have_ref = 1;
		} else if (r != rref
			|| (r && memcmp(ref, tmp, f[0].len) != 0))
		{
			__builtin_trap();
		}
	}

do_muladd:
	/* muladd() (not for Curve25519): A*x + G*y. */
	if (curve != BR_EC_curve25519 && x_ok && y_ok) {
		have_ref = 0;
		for (i = 0; i < n; i ++) {
			memcpy(tmp, f[0].p, f[0].len);
			r = impls[i]->muladd(tmp, NULL, f[0].len,
				f[1].p, f[1].len, f[2].p, f[2].len, curve);
			if (!have_ref) {
				rref = r;
				memcpy(tmp2, tmp, f[0].len);
				have_ref = 1;
			} else if (r != rref
				|| (r && memcmp(tmp2, tmp, f[0].len) != 0))
			{
				__builtin_trap();
			}
		}
	}
}

static void
ecdsa(int curve, field *f)
{
	br_ec_public_key pk;
	uint32_t r1, r2, r3, r4;

	if (curve == BR_EC_curve25519) {
		return;
	}
	pk.curve = curve;
	pk.q = (unsigned char *)f[0].p;
	pk.qlen = f[0].len;
	r1 = br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31,
		f[1].p, f[1].len, &pk, f[2].p, f[2].len);
	r2 = br_ecdsa_i15_vrfy_raw(&br_ec_prime_i15,
		f[1].p, f[1].len, &pk, f[2].p, f[2].len);
	r3 = br_ecdsa_i31_vrfy_asn1(&br_ec_all_m31,
		f[1].p, f[1].len, &pk, f[2].p, f[2].len);
	r4 = br_ecdsa_i15_vrfy_asn1(&br_ec_all_m15,
		f[1].p, f[1].len, &pk, f[2].p, f[2].len);
	if (r1 != r2 || r3 != r4) {
		__builtin_trap();
	}
}

static void
rsa(int pss, field *f, const field *hash)
{
	static const unsigned char SHA256_OID[] = {
		0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
	};
	br_rsa_public_key pk;
	unsigned char h1[64], h2[64], h3[64];
	uint32_t r1, r2, r3;
	br_rsa_pkcs1_vrfy v62;
	br_rsa_pss_vrfy p62;

	pk.n = (unsigned char *)f[0].p;
	pk.nlen = f[0].len;
	pk.e = (unsigned char *)f[1].p;
	pk.elen = f[1].len;
	v62 = br_rsa_i62_pkcs1_vrfy_get();
	p62 = br_rsa_i62_pss_vrfy_get();
	if (!pss) {
		memset(h1, 0, sizeof h1);
		memset(h2, 0, sizeof h2);
		memset(h3, 0, sizeof h3);
		r1 = br_rsa_i31_pkcs1_vrfy(f[2].p, f[2].len,
			SHA256_OID, 32, &pk, h1);
		r2 = br_rsa_i15_pkcs1_vrfy(f[2].p, f[2].len,
			SHA256_OID, 32, &pk, h2);
		r3 = v62 ? v62(f[2].p, f[2].len, SHA256_OID, 32, &pk, h3) : r1;
		if (r1 != r2 || r1 != r3) {
			__builtin_trap();
		}
		if (r1 && (memcmp(h1, h2, 32) != 0
			|| (v62 && memcmp(h1, h3, 32) != 0)))
		{
			__builtin_trap();
		}
		/* Also with a NULL OID (raw hash, used by TLS 1.0/1.1). */
		r1 = br_rsa_i31_pkcs1_vrfy(f[2].p, f[2].len, NULL, 36, &pk, h1);
		r2 = br_rsa_i15_pkcs1_vrfy(f[2].p, f[2].len, NULL, 36, &pk, h2);
		if (r1 != r2) {
			__builtin_trap();
		}
	} else {
		size_t salt_len;
		unsigned char hv[32];

		memset(hv, 0, sizeof hv);
		memcpy(hv, hash->p, hash->len < 32 ? hash->len : 32);
		salt_len = hash->len > 32 ? hash->p[32] : 32;
		r1 = br_rsa_i31_pss_vrfy(f[2].p, f[2].len, &br_sha256_vtable,
			&br_sha1_vtable, hv, salt_len, &pk);
		r2 = br_rsa_i15_pss_vrfy(f[2].p, f[2].len, &br_sha256_vtable,
			&br_sha1_vtable, hv, salt_len, &pk);
		r3 = p62 ? p62(f[2].p, f[2].len, &br_sha256_vtable,
			&br_sha1_vtable, hv, salt_len, &pk) : r1;
		if (r1 != r2 || r1 != r3) {
			__builtin_trap();
		}
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	field f[4];
	unsigned ctl;
	int curve;

	if (len < 1) {
		return 0;
	}
	ctl = data[0];
	get_fields(data + 1, len - 1, f, 4);
	curve = curves[(ctl >> 2) & 3];
	switch (ctl & 3) {
	case 0:
		ec_mul(curve, f);
		break;
	case 1:
		ecdsa(curve, f);
		break;
	case 2:
		rsa(0, f, NULL);
		break;
	case 3:
		rsa(1, f, &f[3]);
		break;
	}
	return 0;
}
