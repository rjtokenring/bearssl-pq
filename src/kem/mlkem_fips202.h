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
 * FIPS-202 functions required by mlkem-native (see FIPS202.md in the
 * mlkem-native repository), implemented with BearSSL's SHAKE and SHA-3.
 * Replaces mlkem-native's src/fips202/fips202.h.
 */

#ifndef BR_MLKEM_FIPS202_H__
#define BR_MLKEM_FIPS202_H__

#include "inner.h"
#include "mlkem-native/src/common.h"
#include "mlkem-native/src/verify.h"

#define SHAKE128_RATE   168

typedef br_shake_context mlk_shake128ctx;

static MLK_INLINE void
mlk_shake128_init(mlk_shake128ctx *state)
{
	br_shake_init(state, 128);
}

static MLK_INLINE void
mlk_shake128_absorb_once(mlk_shake128ctx *state,
	const uint8_t *input, size_t inlen)
{
	br_shake_inject(state, input, inlen);
	br_shake_flip(state);
}

static MLK_INLINE void
mlk_shake128_squeezeblocks(uint8_t *output, size_t nblocks,
	mlk_shake128ctx *state)
{
	br_shake_produce(state, output, nblocks * SHAKE128_RATE);
}

static MLK_INLINE void
mlk_shake128_release(mlk_shake128ctx *state)
{
	mlk_zeroize(state, sizeof *state);
}

static MLK_INLINE void
mlk_shake256(uint8_t *output, size_t outlen,
	const uint8_t *input, size_t inlen)
{
	br_shake_context sc;

	br_shake_init(&sc, 256);
	br_shake_inject(&sc, input, inlen);
	br_shake_flip(&sc);
	br_shake_produce(&sc, output, outlen);
	mlk_zeroize(&sc, sizeof sc);
}

static MLK_INLINE void
mlk_sha3_256(uint8_t *output, const uint8_t *input, size_t inlen)
{
	br_sha3_context cc;

	br_sha3_init(&cc, 256);
	br_sha3_update(&cc, input, inlen);
	br_sha3_out(&cc, output);
	mlk_zeroize(&cc, sizeof cc);
}

static MLK_INLINE void
mlk_sha3_512(uint8_t *output, const uint8_t *input, size_t inlen)
{
	br_sha3_context cc;

	br_sha3_init(&cc, 512);
	br_sha3_update(&cc, input, inlen);
	br_sha3_out(&cc, output);
	mlk_zeroize(&cc, sizeof cc);
}

#endif
