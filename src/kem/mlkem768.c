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
 * mlkem-native is compiled here, as a single compilation unit, with the
 * configuration of src/kem/mlkem_config.h: all its functions are static.
 */
#define MLK_CONFIG_FILE   "kem/mlkem_config.h"
#include "kem/mlkem-native/mlkem_native.c"
#include "kem/mlkem-native/mlkem_native.h"

#define MLK768(name)   br_mlkem768_impl_ ## name

/* see bearssl_kem.h */
uint32_t
br_mlkem768_keygen(void *ek, void *dk, const void *seed)
{
	return MLK768(keypair_derand)(ek, dk, seed) == 0;
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_encaps(void *ct, void *ss, const void *ek, const void *rnd)
{
	return MLK768(enc_derand)(ct, ss, ek, rnd) == 0;
}

/* see bearssl_kem.h */
uint32_t
br_mlkem768_decaps(void *ss, const void *ct, const void *dk)
{
	return MLK768(dec)(ss, ct, dk) == 0;
}
