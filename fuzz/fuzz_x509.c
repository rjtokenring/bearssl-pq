/*
 * X.509 decoding: arbitrary certificate chains through br_x509_minimal
 * (full validation against the sample trust anchors, fixed date, server
 * name check, name element extraction) and every certificate through
 * br_x509_decoder.
 *
 * Input: one control byte, then certificates as [len:2 BE][bytes]
 * (the last one may be truncated). The control byte selects the chunk
 * size used to push data (the decoders are streaming; chunk boundaries
 * must not matter).
 */
#include <string.h>

#include "fuzz_common.h"

static const unsigned char OID_CN[] = { 3, 0x55, 0x04, 0x03 };
static const unsigned char OID_O[] = { 3, 0x55, 0x04, 0x0A };
static const unsigned char OID_DNS[] = { 0, 2 };   /* SAN dNSName */
static const unsigned char OID_EMAIL[] = { 0, 1 }; /* SAN rfc822Name */

static size_t
chunk_size(unsigned ctl)
{
	static const size_t sizes[16] = {
		(size_t)-1, 1, 2, 3, 5, 7, 16, 31,
		64, 100, 127, 255, 256, 511, 1000, 4096
	};
	return sizes[ctl & 15];
}

static void
dn_cb(void *ctx, const void *buf, size_t len)
{
	(void)ctx;
	/* Touch the bytes so that ASan checks the range. */
	if (len > 0) {
		volatile unsigned char x;
		x = ((const unsigned char *)buf)[0];
		x = ((const unsigned char *)buf)[len - 1];
		(void)x;
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	static br_x509_minimal_context xc;
	static br_x509_decoder_context dc;
	char cn[64], o[16], dns[256], email[3];
	br_name_element elts[4];
	const br_x509_class **vt;
	size_t chunk, off;
	unsigned usages;

	if (len < 1) {
		return 0;
	}
	chunk = chunk_size(data[0]);
	data ++;
	len --;

	br_x509_minimal_init_full(&xc, fz_tas, FZ_TAS_NUM);
	br_x509_minimal_set_time(&xc, FZ_DAYS, FZ_SECONDS);
	elts[0].oid = OID_CN;    elts[0].buf = cn;    elts[0].len = sizeof cn;
	elts[1].oid = OID_O;     elts[1].buf = o;     elts[1].len = sizeof o;
	elts[2].oid = OID_DNS;   elts[2].buf = dns;   elts[2].len = sizeof dns;
	elts[3].oid = OID_EMAIL; elts[3].buf = email;
	elts[3].len = sizeof email;
	br_x509_minimal_set_name_elements(&xc, elts, 4);

	vt = &xc.vtable;
	(*vt)->start_chain(vt, "localhost");
	off = 0;
	while (off + 2 <= len) {
		size_t clen, u;

		clen = ((size_t)data[off] << 8) | data[off + 1];
		off += 2;
		if (clen > len - off) {
			clen = len - off;
		}
		(*vt)->start_cert(vt, (uint32_t)clen);
		br_x509_decoder_init(&dc, dn_cb, NULL);
		for (u = 0; u < clen; u += chunk) {
			size_t n = clen - u;

			if (n > chunk) {
				n = chunk;
			}
			(*vt)->append(vt, data + off + u, n);
			br_x509_decoder_push(&dc, data + off + u, n);
		}
		(*vt)->end_cert(vt);
		if (br_x509_decoder_last_error(&dc) == 0) {
			br_x509_pkey *pk = br_x509_decoder_get_pkey(&dc);
			if (pk == NULL) {
				__builtin_trap();
			}
		}
		off += clen;
	}
	if ((*vt)->end_chain(vt) == 0) {
		if ((*vt)->get_pkey(vt, &usages) == NULL) {
			__builtin_trap();
		}
	}
	/* Name element outputs must be NUL-terminated when status > 0. */
	for (off = 0; off < 4; off ++) {
		if (elts[off].status > 0
			&& memchr(elts[off].buf, 0, elts[off].len) == NULL)
		{
			__builtin_trap();
		}
	}
	return 0;
}
