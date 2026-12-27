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
 * SHA3-n is the Keccak sponge with capacity 2n bits, the domain
 * separation bits '01' and n bits of output (FIPS 202, section 6.1).
 * A SHAKE context initialized with security level n has that capacity.
 */

/* see bearssl_kdf.h */
void
br_sha3_init(br_sha3_context *cc, int size)
{
	br_shake_init(cc, size);
}

/* see bearssl_kdf.h */
void
br_sha3_update(br_sha3_context *cc, const void *data, size_t len)
{
	br_shake_inject(cc, data, len);
}

/* see bearssl_kdf.h */
void
br_sha3_out(br_sha3_context *cc, void *out)
{
	/*
	 * The rate is 200 - 2*(n/8) bytes, hence the output size n/8
	 * is (200 - rate) / 2.
	 */
	br_shake_pad(cc, 0x06);
	br_shake_produce(cc, out, (200 - cc->rate) >> 1);
}
