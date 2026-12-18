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
 * as a stack. Blocks are aligned on 32 bytes (MLK_DEFAULT_ALIGN).
 */
struct br_mlkem768_work {
	unsigned char *buf;
	size_t len;
	size_t off;
};

static void
mlkem_work_init(struct br_mlkem768_work *w, void *tmp_work_buffer)
{
	unsigned char *buf;
	size_t skip;

	buf = tmp_work_buffer;
	skip = (size_t)(-(uintptr_t)buf & 31);
	w->buf = buf + skip;
	w->len = BR_MLKEM768_TMP_WORK_BUFFER_SIZE - skip;
	w->off = 0;
}

static void *
mlkem_work_alloc(struct br_mlkem768_work *w, size_t len)
{
	void *p;

	len = (len + 31) & ~(size_t)31;
	if (len > w->len - w->off) {
		return NULL;
	}
	p = w->buf + w->off;
	w->off += len;
	return p;
}

static void
mlkem_work_free(struct br_mlkem768_work *w, void *p)
{
	w->off = (size_t)((unsigned char *)p - w->buf);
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
	BR_MLKEM768_TMP_WORK_BUFFER_SIZE >= MLK_TOTAL_ALLOC_768 + 31 ? 1 : -1];

#define MLK768(name)   br_mlkem768_impl_ ## name

/* see bearssl_kem.h */
uint32_t
br_mlkem768_keygen(void *ek, void *dk, const void *seed,
	void *tmp_work_buffer)
{
	struct br_mlkem768_work w;

	mlkem_work_init(&w, tmp_work_buffer);
	return MLK768(keypair_derand)(ek, dk, seed, &w) == 0;
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_encaps(void *ct, void *ss, const void *ek, const void *rnd,
	void *tmp_work_buffer)
{
	struct br_mlkem768_work w;

	mlkem_work_init(&w, tmp_work_buffer);
	return MLK768(enc_derand)(ct, ss, ek, rnd, &w) == 0;
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_decaps(void *ss, const void *ct, const void *dk,
	void *tmp_work_buffer)
{
	struct br_mlkem768_work w;

	mlkem_work_init(&w, tmp_work_buffer);
	return MLK768(dec)(ss, ct, dk, &w) == 0;
}
