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

/*
 * mlkem-native configuration for BearSSL: ML-KEM-768, single compilation
 * unit, deterministic API only, FIPS-202 from BearSSL. See the upstream
 * mlkem_native_config.h for the meaning of each option.
 */

#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET   768
#define MLK_CONFIG_NAMESPACE_PREFIX   br_mlkem768_impl

/*
 * Single compilation unit: every mlkem-native function is static, the
 * only exported symbols are the br_mlkem768_*() wrappers.
 */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER   static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER   static

/*
 * No randombytes(): BearSSL has no global RNG, the caller provides the
 * random seeds to the deterministic functions.
 */
#define MLK_CONFIG_NO_RANDOMIZED_API

/*
 * FIPS-202 from BearSSL (src/kdf/shake.c, src/hash/sha3.c). Serial mode:
 * one Keccak state at a time, no 4-way batched state (which would need
 * four contexts on the stack).
 */
#define MLK_CONFIG_FIPS202_CUSTOM_HEADER   "kem/mlkem_fips202.h"
#define MLK_CONFIG_SERIAL_FIPS202_ONLY

/*
 * Large temporaries (polynomial vectors, the matrix, the ciphertext
 * copy) come from the caller's work buffer instead of the stack. Every
 * function receives the buffer as its context parameter; allocations
 * are freed in reverse order and cleared by mlkem-native before their
 * release, so a stack-like allocator is enough (src/kem/mlkem768.c).
 */
struct br_mlkem768_work;
#define MLK_CONFIG_CONTEXT_PARAMETER
#define MLK_CONFIG_CONTEXT_PARAMETER_TYPE   struct br_mlkem768_work *
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N, work) \
	T *v = (T *)mlkem_work_alloc(work, sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N, work) \
	mlkem_work_free(work, v)

#endif
