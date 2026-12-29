/*
 * Copyright (c) 2026 bearssl-pq contributors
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
 * Work buffer allocator. mlkem-native takes its large temporaries
 * through MLK_CUSTOM_ALLOC / MLK_CUSTOM_FREE (src/kem/mlkem_config.h)
 * and frees them in reverse order, already cleared: the buffer is used
 * as a stack, so it cannot fragment. Blocks are aligned on 32 bytes
 * (MLK_DEFAULT_ALIGN).
 *
 * The order is checked: the offsets of the live blocks are kept, and a
 * block that is not the last one allocated is not released (the free
 * space never overlaps a live block). Such a call reports an error, as
 * does one that returns with blocks still allocated.
 */
#define MLKEM_WORK_DEPTH   16

struct br_mlkem768_work {
	unsigned char *buf;
	size_t len;
	size_t off;
	size_t live[MLKEM_WORK_DEPTH];
	unsigned depth;
	unsigned bad;
};

static int
mlkem_work_init(struct br_mlkem768_work *w,
	void *tmp_work_buffer, size_t tmp_work_len, size_t min_len)
{
	unsigned char *buf;
	size_t skip;

	if (tmp_work_len < min_len) {
		return 0;
	}
	buf = tmp_work_buffer;
	skip = (size_t)(-(uintptr_t)buf & 31);
	w->buf = buf + skip;
	w->len = tmp_work_len - skip;
	w->off = 0;
	w->depth = 0;
	w->bad = 0;
	return 1;
}

static void *
mlkem_work_alloc(struct br_mlkem768_work *w, size_t len)
{
	void *p;

	len = (len + 31) & ~(size_t)31;
	if (w->depth == MLKEM_WORK_DEPTH || len > w->len - w->off) {
		return NULL;
	}
	w->live[w->depth ++] = w->off;
	p = w->buf + w->off;
	w->off += len;
	return p;
}

static void
mlkem_work_free(struct br_mlkem768_work *w, void *p)
{
	size_t off;

	off = (size_t)((unsigned char *)p - w->buf);
	if (w->depth > 0 && w->live[w->depth - 1] == off) {
		w->depth --;
		w->off = off;
	} else {
		w->bad = 1;
	}
}

/*
 * Result of a call: success of mlkem-native, and every block released
 * in order. If mlkem-native succeeded but the order check failed, its
 * outputs (out1 and out2, out2 may be NULL) are cleared.
 */
static uint32_t
mlkem_work_result(const struct br_mlkem768_work *w, int r,
	void *out1, size_t len1, void *out2, size_t len2)
{
	if (r != 0) {
		return 0;
	}
	if (w->bad != 0 || w->depth != 0) {
		memset(out1, 0, len1);
		if (out2 != NULL) {
			memset(out2, 0, len2);
		}
		return 0;
	}
	return 1;
}

/*
 * mlkem-native is compiled here, as a single compilation unit, with the
 * configuration of src/kem/mlkem_config.h: all its functions are static.
 */
#define MLK_CONFIG_FILE   "kem/mlkem_config.h"
#include "kem/mlkem-native/mlkem_native.c"
#include "kem/mlkem-native/mlkem_native.h"

/* The buffer holds the largest operation, plus room for the alignment. */
typedef char br_mlkem768_work_size_check[
	BR_MLKEM768_TMP_WORK_BUFFER_SIZE >= MLK_TOTAL_ALLOC_768 + 31
	&& BR_MLKEM768_TMP_WORK_BUFFER_ENCAPS_SIZE
		>= MLK_TOTAL_ALLOC_768_ENCAPS + 31 ? 1 : -1];

#define MLK768(name)   br_mlkem768_impl_ ## name

/* see bearssl_kem.h */
uint32_t
br_mlkem768_keygen(void *ek, void *dk, const void *seed,
	void *tmp_work_buffer, size_t tmp_work_len)
{
	struct br_mlkem768_work w;

	if (!mlkem_work_init(&w, tmp_work_buffer, tmp_work_len,
		BR_MLKEM768_TMP_WORK_BUFFER_SIZE))
	{
		return 0;
	}
	return mlkem_work_result(&w,
		MLK768(keypair_derand)(ek, dk, seed, &w),
		ek, BR_MLKEM768_EK_SIZE, dk, BR_MLKEM768_DK_SIZE);
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_encaps(void *ct, void *ss, const void *ek, const void *rnd,
	void *tmp_work_buffer, size_t tmp_work_len)
{
	struct br_mlkem768_work w;

	if (!mlkem_work_init(&w, tmp_work_buffer, tmp_work_len,
		BR_MLKEM768_TMP_WORK_BUFFER_ENCAPS_SIZE))
	{
		return 0;
	}
	return mlkem_work_result(&w,
		MLK768(enc_derand)(ct, ss, ek, rnd, &w),
		ct, BR_MLKEM768_CT_SIZE, ss, BR_MLKEM768_SS_SIZE);
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_decaps(void *ss, const void *ct, const void *dk,
	void *tmp_work_buffer, size_t tmp_work_len)
{
	struct br_mlkem768_work w;

	if (!mlkem_work_init(&w, tmp_work_buffer, tmp_work_len,
		BR_MLKEM768_TMP_WORK_BUFFER_SIZE))
	{
		return 0;
	}
	return mlkem_work_result(&w, MLK768(dec)(ss, ct, dk, &w),
		ss, BR_MLKEM768_SS_SIZE, NULL, 0);
}

/* see bearssl_kem.h */
const br_mlkem768_impl br_mlkem768_portable = {
	&br_mlkem768_keygen,
	&br_mlkem768_encaps,
	&br_mlkem768_decaps
};
