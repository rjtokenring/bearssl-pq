/*
 * Record layer decryption (CBC+HMAC, GCM, ChaCha20-Poly1305, CCM) with
 * several block cipher / MAC implementations, outside of the engine.
 *
 * Every record is decrypted from a heap buffer of exactly the record
 * length, so that AddressSanitizer catches any read or write outside
 * the record (inside the engine, records sit in a larger I/O buffer
 * and such overflows would go unnoticed).
 *
 * Input: one control byte, then a list of entries [type:1][len:2 BE]
 * [bytes]. Control byte: low nibble = cipher configuration, bit 4 =
 * mode.
 *  - raw mode: each entry is a record payload given to check_length()
 *    and, if accepted, to decrypt();
 *  - round-trip mode: each entry is a plaintext encrypted with the
 *    matching output context, then decrypted again; the result must
 *    match. If bit 7 of 'type' is set, one byte of the encrypted
 *    record is flipped first and decryption must then fail.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz_common.h"

static const unsigned char KEY[32] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20
};
static const unsigned char MACKEY[48] = { 0x42 };
static const unsigned char IV[16] = {
	0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
	0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
};

typedef union {
	const br_sslrec_in_class *vtable;
	br_sslrec_in_cbc_context cbc;
	br_sslrec_gcm_context gcm;
	br_sslrec_chapol_context chapol;
	br_sslrec_ccm_context ccm;
} in_ctx;

typedef union {
	const br_sslrec_out_class *vtable;
	br_sslrec_out_cbc_context cbc;
	br_sslrec_gcm_context gcm;
	br_sslrec_chapol_context chapol;
	br_sslrec_ccm_context ccm;
} out_ctx;

static void
setup_cbc(in_ctx *ic, out_ctx *oc,
	const br_block_cbcdec_class *dec, const br_block_cbcenc_class *enc,
	size_t klen, const br_hash_class *h, size_t mlen, int explicit_iv)
{
	const void *iv = explicit_iv ? NULL : IV;

	br_sslrec_in_cbc_vtable.init((void *)ic,
		dec, KEY, klen, h, MACKEY, mlen, mlen, iv);
	br_sslrec_out_cbc_vtable.init((void *)oc,
		enc, KEY, klen, h, MACKEY, mlen, mlen, iv);
}

/* Returns the protocol version to use, or 0 if unsupported. */
static unsigned
setup(in_ctx *ic, out_ctx *oc, unsigned sel)
{
	switch (sel & 15) {
	case 0:
		setup_cbc(ic, oc, &br_aes_ct_cbcdec_vtable,
			&br_aes_ct_cbcenc_vtable, 16, &br_sha1_vtable, 20, 1);
		return BR_TLS12;
	case 1:
		setup_cbc(ic, oc, &br_aes_small_cbcdec_vtable,
			&br_aes_small_cbcenc_vtable, 16,
			&br_sha256_vtable, 32, 1);
		return BR_TLS12;
	case 2:
		setup_cbc(ic, oc, &br_aes_big_cbcdec_vtable,
			&br_aes_big_cbcenc_vtable, 32,
			&br_sha384_vtable, 48, 0);
		return BR_TLS10;
	case 3:
		setup_cbc(ic, oc, &br_des_ct_cbcdec_vtable,
			&br_des_ct_cbcenc_vtable, 24, &br_sha1_vtable, 20, 1);
		return BR_TLS11;
	case 4:
		setup_cbc(ic, oc, &br_des_tab_cbcdec_vtable,
			&br_des_tab_cbcenc_vtable, 24,
			&br_sha1_vtable, 20, 0);
		return BR_TLS10;
	case 5:
		setup_cbc(ic, oc, &br_aes_ct64_cbcdec_vtable,
			&br_aes_ct64_cbcenc_vtable, 16,
			&br_sha256_vtable, 32, 1);
		return BR_TLS12;
	case 6:
		setup_cbc(ic, oc, &br_aes_small_cbcdec_vtable,
			&br_aes_small_cbcenc_vtable, 32,
			&br_sha1_vtable, 20, 0);
		return BR_TLS10;
	case 7:
		br_sslrec_in_gcm_vtable.init((void *)ic,
			&br_aes_ct_ctr_vtable, KEY, 16, &br_ghash_ctmul, IV);
		br_sslrec_out_gcm_vtable.init((void *)oc,
			&br_aes_ct_ctr_vtable, KEY, 16, &br_ghash_ctmul, IV);
		return BR_TLS12;
	case 8:
		br_sslrec_in_gcm_vtable.init((void *)ic,
			&br_aes_small_ctr_vtable, KEY, 32,
			&br_ghash_ctmul32, IV);
		br_sslrec_out_gcm_vtable.init((void *)oc,
			&br_aes_small_ctr_vtable, KEY, 32,
			&br_ghash_ctmul32, IV);
		return BR_TLS12;
	case 9:
		br_sslrec_in_chapol_vtable.init((void *)ic,
			&br_chacha20_ct_run, &br_poly1305_ctmul_run, KEY, IV);
		br_sslrec_out_chapol_vtable.init((void *)oc,
			&br_chacha20_ct_run, &br_poly1305_ctmul_run, KEY, IV);
		return BR_TLS12;
	case 10:
		br_sslrec_in_chapol_vtable.init((void *)ic,
			&br_chacha20_ct_run, &br_poly1305_i15_run, KEY, IV);
		br_sslrec_out_chapol_vtable.init((void *)oc,
			&br_chacha20_ct_run, &br_poly1305_i15_run, KEY, IV);
		return BR_TLS12;
	case 11:
		br_sslrec_in_ccm_vtable.init((void *)ic,
			&br_aes_ct_ctrcbc_vtable, KEY, 16, IV, 16);
		br_sslrec_out_ccm_vtable.init((void *)oc,
			&br_aes_ct_ctrcbc_vtable, KEY, 16, IV, 16);
		return BR_TLS12;
	case 12:
		br_sslrec_in_ccm_vtable.init((void *)ic,
			&br_aes_small_ctrcbc_vtable, KEY, 32, IV, 8);
		br_sslrec_out_ccm_vtable.init((void *)oc,
			&br_aes_small_ctrcbc_vtable, KEY, 32, IV, 8);
		return BR_TLS12;
	case 13:
		setup_cbc(ic, oc, &br_aes_big_cbcdec_vtable,
			&br_aes_big_cbcenc_vtable, 16, &br_md5_vtable, 16, 1);
		return BR_TLS12;
	default:
		return 0;
	}
}

/*
 * Decrypt one record payload from an exact-size heap copy. Returns 1 on
 * success (and copies the plaintext to out[] if not NULL), 0 on failure,
 * -1 if the length was rejected.
 */
static int
decrypt_exact(in_ctx *ic, int type, unsigned version,
	const unsigned char *rec, size_t rlen,
	unsigned char *out, size_t *out_len)
{
	unsigned char *copy, *p;
	size_t len;
	int ret;

	if (!ic->vtable->check_length(&ic->vtable, rlen)) {
		return -1;
	}
	copy = malloc(rlen ? rlen : 1);
	if (copy == NULL) {
		abort();
	}
	memcpy(copy, rec, rlen);
	len = rlen;
	p = ic->vtable->decrypt(&ic->vtable, type, version, copy, &len);
	ret = 0;
	if (p != NULL) {
		if (p < copy || len > rlen || (size_t)(p - copy) > rlen - len
			|| len > 16384)
		{
			__builtin_trap();
		}
		if (out != NULL) {
			memcpy(out, p, len);
			*out_len = len;
		}
		ret = 1;
	}
	free(copy);
	return ret;
}

#define OBUF_LEN   (16384 + 512)

static int
roundtrip(in_ctx *ic, out_ctx *oc, unsigned version, int type,
	const unsigned char *pt, size_t ptlen, int flip, size_t flip_pos)
{
	static unsigned char obuf[OBUF_LEN];
	static unsigned char dec[16384 + 16];
	size_t start, end, rlen, off, dlen, got;
	unsigned char *r;

	start = 5;
	end = sizeof obuf;
	oc->vtable->max_plaintext(&oc->vtable, &start, &end);
	if (ptlen > end - start) {
		ptlen = end - start;
	}
	memcpy(obuf + start, pt, ptlen);
	rlen = ptlen;
	r = oc->vtable->encrypt(&oc->vtable, type, version,
		obuf + start, &rlen);
	if (r < obuf || rlen > sizeof obuf
		|| (size_t)(r - obuf) > sizeof obuf - rlen)
	{
		__builtin_trap();
	}
	if (flip) {
		/*
		 * Flip one payload bit. Headers are skipped: they are not
		 * given to decrypt(), and there may be two records (TLS 1.0
		 * 1/n-1 split).
		 */
		size_t total, pos;

		total = 0;
		for (off = 0; off + 5 <= rlen;) {
			size_t len = ((size_t)r[off + 3] << 8) | r[off + 4];
			total += len;
			off += 5 + len;
		}
		if (total == 0) {
			flip = 0;
		} else {
			pos = flip_pos % total;
			for (off = 0; off + 5 <= rlen;) {
				size_t len = ((size_t)r[off + 3] << 8)
					| r[off + 4];
				if (pos < len) {
					r[off + 5 + pos] ^= 0x01;
					break;
				}
				pos -= len;
				off += 5 + len;
			}
		}
	}

	/* The output may hold two records (TLS 1.0 1/n-1 split). */
	got = 0;
	for (off = 0; off < rlen;) {
		size_t len;
		int ok;

		if (rlen - off < 5) {
			__builtin_trap();
		}
		len = ((size_t)r[off + 3] << 8) | r[off + 4];
		if (r[off] != type || len > rlen - off - 5) {
			__builtin_trap();
		}
		ok = decrypt_exact(ic, type, version, r + off + 5, len,
			dec + got, &dlen);
		if (ok != 1) {
			if (!flip) {
				__builtin_trap();
			}
			return 0;
		}
		got += dlen;
		off += 5 + len;
	}
	if (flip) {
		/* A modified record must not decrypt. */
		__builtin_trap();
	}
	if (got != ptlen || memcmp(dec, pt, ptlen) != 0) {
		__builtin_trap();
	}
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	in_ctx ic;
	out_ctx oc;
	unsigned version, ctl;
	size_t off;

	if (len < 1) {
		return 0;
	}
	ctl = data[0];
	version = setup(&ic, &oc, ctl);
	if (version == 0) {
		return 0;
	}
	off = 1;
	while (off + 3 <= len) {
		int type;
		size_t rlen;

		type = data[off];
		rlen = ((size_t)data[off + 1] << 8) | data[off + 2];
		off += 3;
		if (rlen > len - off) {
			rlen = len - off;
		}
		if (ctl & 16) {
			int t = 20 + (type & 3);
			if (!roundtrip(&ic, &oc, version, t,
				data + off, rlen, type & 0x80, (size_t)type * 7
				+ rlen))
			{
				break;
			}
		} else {
			decrypt_exact(&ic, type, version,
				data + off, rlen, NULL, NULL);
		}
		off += rlen;
	}
	return 0;
}
