/*
 * PEM decoder fed arbitrary text, pushed in chunks whose size is
 * selected by the first input byte.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bearssl.h"

static void
dest_cb(void *ctx, const void *buf, size_t len)
{
	size_t *total = ctx;

	if (len > 0) {
		volatile unsigned char x;
		x = ((const unsigned char *)buf)[0];
		x = ((const unsigned char *)buf)[len - 1];
		(void)x;
	}
	*total += len;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	br_pem_decoder_context pc;
	size_t chunk, total;
	int inobj;

	if (len < 1) {
		return 0;
	}
	chunk = (size_t)(data[0] & 63) + 1;
	if (data[0] & 64) {
		chunk = (size_t)-1;
	}
	data ++;
	len --;

	br_pem_decoder_init(&pc);
	inobj = 0;
	total = 0;
	while (len > 0) {
		size_t n, m;

		n = len < chunk ? len : chunk;
		m = br_pem_decoder_push(&pc, data, n);
		if (m > n) {
			__builtin_trap();
		}
		data += m;
		len -= m;
		switch (br_pem_decoder_event(&pc)) {
		case BR_PEM_BEGIN_OBJ: {
			const char *name = br_pem_decoder_name(&pc);
			if (strlen(name) >= 128) {
				__builtin_trap();
			}
			br_pem_decoder_setdest(&pc, dest_cb, &total);
			inobj = 1;
			break;
		}
		case BR_PEM_END_OBJ:
			inobj = 0;
			break;
		case BR_PEM_ERROR:
			/* The decoder is back outside any object. */
			inobj = 0;
			break;
		default:
			if (m == 0) {
				/* No progress and no event: decoder stuck. */
				__builtin_trap();
			}
			break;
		}
	}
	(void)inobj;
	return 0;
}
