/*
 * Private key decoder (raw RSA / raw EC / PKCS#8 DER), then the decoded
 * key is used in the code that consumes private keys: RSA helper
 * computations (modulus, exponents), RSA private operation (small keys
 * only, for speed), EC public key computation and ECDSA signing, and
 * DER re-encoding.
 *
 * Input: one control byte (chunk size), then the DER key.
 */
#include <string.h>

#include "fuzz_common.h"

static void
use_rsa(const br_rsa_private_key *sk)
{
	/* The decoder accepts moduli up to 3 * BR_X509_BUFSIZE_SIG bytes. */
	unsigned char n[3 * BR_X509_BUFSIZE_SIG];
	unsigned char d[3 * BR_X509_BUFSIZE_SIG];
	unsigned char x[512];
	unsigned char der[8 * 3 * BR_X509_BUFSIZE_SIG];
	br_rsa_public_key pk;
	size_t nlen, dlen, elen, dl2;
	uint32_t e;
	unsigned char ebuf[4];

	nlen = br_rsa_i31_compute_modulus(NULL, sk);
	if (nlen == 0) {
		return;
	}
	if (nlen > sizeof n || br_rsa_i31_compute_modulus(n, sk) != nlen) {
		__builtin_trap();
	}
	e = br_rsa_i31_compute_pubexp(sk);
	if (e == 0) {
		return;
	}
	dlen = br_rsa_i31_compute_privexp(NULL, sk, e);
	if (dlen > sizeof d) {
		__builtin_trap();
	}
	if (dlen != 0 && br_rsa_i31_compute_privexp(d, sk, e) != dlen) {
		__builtin_trap();
	}
	ebuf[0] = (unsigned char)(e >> 24);
	ebuf[1] = (unsigned char)(e >> 16);
	ebuf[2] = (unsigned char)(e >> 8);
	ebuf[3] = (unsigned char)e;
	for (elen = 4; elen > 1 && ebuf[4 - elen] == 0; elen --);
	pk.n = n;
	pk.nlen = nlen;
	pk.e = ebuf + 4 - elen;
	pk.elen = elen;
	if (dlen != 0) {
		dl2 = br_encode_rsa_raw_der(NULL, sk, &pk, d, dlen);
		if (dl2 > sizeof der
			|| br_encode_rsa_raw_der(der, sk, &pk, d, dlen) != dl2)
		{
			__builtin_trap();
		}
		dl2 = br_encode_rsa_pkcs8_der(NULL, sk, &pk, d, dlen);
		if (dl2 > sizeof der
			|| br_encode_rsa_pkcs8_der(der, sk, &pk, d, dlen) != dl2)
		{
			__builtin_trap();
		}
	}
	/* Private operation, only for small keys (speed). */
	if (sk->n_bitlen <= 1024 && nlen <= sizeof x) {
		memset(x, 0, nlen);
		x[nlen - 1] = 2;
		br_rsa_i31_private(x, sk);
		memset(x, 0, nlen);
		x[nlen - 1] = 2;
		br_rsa_i15_private(x, sk);
	}
}

static void
use_ec(const br_ec_private_key *sk)
{
	unsigned char pub[BR_EC_KBUF_PUB_MAX_SIZE];
	unsigned char sig[200];
	unsigned char hash[32];
	unsigned char der[300];
	br_ec_public_key pk;
	const br_ec_impl *ec;
	size_t len;

	ec = br_ec_get_default();
	len = br_ec_compute_pub(ec, &pk, pub, sk);
	if (len == 0) {
		return;
	}
	if (len > sizeof pub) {
		__builtin_trap();
	}
	len = br_encode_ec_raw_der(NULL, sk, &pk);
	if (len > sizeof der || br_encode_ec_raw_der(der, sk, &pk) != len) {
		__builtin_trap();
	}
	len = br_encode_ec_pkcs8_der(NULL, sk, &pk);
	if (len > sizeof der || br_encode_ec_pkcs8_der(der, sk, &pk) != len) {
		__builtin_trap();
	}
	if (sk->curve == BR_EC_secp256r1 || sk->curve == BR_EC_secp384r1
		|| sk->curve == BR_EC_secp521r1)
	{
		memset(hash, 0x5A, sizeof hash);
		len = br_ecdsa_i31_sign_raw(&br_ec_prime_i31,
			&br_sha256_vtable, hash, sk, sig);
		if (len != 0 && !br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31,
			hash, sizeof hash, &pk, sig, len))
		{
			__builtin_trap();
		}
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	br_skey_decoder_context dc;
	size_t chunk, u;

	if (len < 1) {
		return 0;
	}
	chunk = (size_t)(data[0] & 127) + 1;
	if (data[0] & 128) {
		chunk = (size_t)-1;
	}
	data ++;
	len --;

	br_skey_decoder_init(&dc);
	for (u = 0; u < len; u += chunk) {
		size_t n = len - u;

		if (n > chunk) {
			n = chunk;
		}
		br_skey_decoder_push(&dc, data + u, n);
	}
	if (br_skey_decoder_last_error(&dc) != 0) {
		return 0;
	}
	switch (br_skey_decoder_key_type(&dc)) {
	case BR_KEYTYPE_RSA:
		use_rsa(br_skey_decoder_get_rsa(&dc));
		break;
	case BR_KEYTYPE_EC:
		use_ec(br_skey_decoder_get_ec(&dc));
		break;
	default:
		__builtin_trap();
	}
	return 0;
}
