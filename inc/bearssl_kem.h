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

#ifndef BR_BEARSSL_KEM_H__
#define BR_BEARSSL_KEM_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** \file bearssl_kem.h
 *
 * # Key Encapsulation Mechanisms
 *
 * ## ML-KEM-768
 *
 * ML-KEM is the module-lattice-based key encapsulation mechanism of
 * [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). ML-KEM-768 is
 * the parameter set used by the hybrid TLS 1.3 key exchange
 * X25519MLKEM768. The implementation is
 * [mlkem-native](https://github.com/pq-code-package/mlkem-native),
 * portable C backend, with BearSSL's SHA-3 and SHAKE.
 *
 * The functions are deterministic: the caller provides the random
 * values, which must come from a cryptographically secure source (for
 * instance `br_hmac_drbg_generate()`) and must be kept secret:
 *
 *  - `br_mlkem768_keygen()`: compute the encapsulation key `ek` and the
 *    decapsulation key `dk` from a 64-byte seed `d || z`
 *    (ML-KEM.KeyGen_internal). The seed alone is enough to compute
 *    both keys again.
 *
 *  - `br_mlkem768_encaps()`: compute a ciphertext and a 32-byte shared
 *    secret from an encapsulation key and 32 random bytes `m`
 *    (ML-KEM.Encaps_internal). The encapsulation key is checked first
 *    (FIPS 203, section 7.2).
 *
 *  - `br_mlkem768_decaps()`: compute the shared secret from a
 *    ciphertext and the decapsulation key (ML-KEM.Decaps). An invalid
 *    ciphertext is not reported: it yields an unrelated, pseudorandom
 *    shared secret ("implicit rejection"), and the key exchange then
 *    fails at a later step.
 *
 * No dynamic allocation is performed. The large temporary values
 * (polynomial vectors, the public matrix, a copy of the ciphertext) go
 * in a work buffer of at least `BR_MLKEM768_TMP_WORK_BUFFER_SIZE` bytes
 * that the caller provides. The functions then use about 2 kB of stack
 * themselves (1980 to 2052 bytes measured on a Cortex-M33). The work
 * buffer:
 *
 *  - needs no alignment and no initialisation, and must not overlap the
 *    other arguments;
 *
 *  - holds secret values during the call and is cleared before the
 *    function returns; nothing in it is kept from one call to the next;
 *
 *  - is best a static buffer, or memory that is idle at that point (for
 *    instance a part of an I/O buffer that is not in use). Allocating it
 *    from a heap for each call works but can fragment that heap, as
 *    would any repeated allocation of 14 kB.
 *
 * Inside the work buffer, the temporary values are allocated and
 * released in stack order: the buffer itself does not fragment.
 */

/** \brief ML-KEM-768 key generation seed size (`d || z`, in bytes). */
#define BR_MLKEM768_SEED_SIZE   64

/** \brief ML-KEM-768 encapsulation key size (in bytes). */
#define BR_MLKEM768_EK_SIZE     1184

/** \brief ML-KEM-768 decapsulation key size (in bytes). */
#define BR_MLKEM768_DK_SIZE     2400

/** \brief ML-KEM-768 ciphertext size (in bytes). */
#define BR_MLKEM768_CT_SIZE     1088

/** \brief ML-KEM-768 encapsulation randomness size (`m`, in bytes). */
#define BR_MLKEM768_RAND_SIZE   32

/** \brief ML-KEM-768 shared secret size (in bytes). */
#define BR_MLKEM768_SS_SIZE     32

/**
 * \brief Size of the work buffer of the ML-KEM-768 functions (in bytes).
 *
 * Decapsulation needs the most: 14336 bytes, plus up to 31 bytes lost to
 * the alignment of the buffer. A shorter buffer is rejected.
 */
#define BR_MLKEM768_TMP_WORK_BUFFER_SIZE   14368

/**
 * \brief Size of the work buffer of `br_mlkem768_encaps()` (in bytes).
 *
 * Encapsulation alone needs less: 13248 bytes, plus the alignment.
 */
#define BR_MLKEM768_TMP_WORK_BUFFER_ENCAPS_SIZE   13280

/**
 * \brief ML-KEM-768 key pair generation from a seed.
 *
 * \param ek     destination for the encapsulation key
 *               (`BR_MLKEM768_EK_SIZE` bytes).
 * \param dk     destination for the decapsulation key
 *               (`BR_MLKEM768_DK_SIZE` bytes).
 * \param seed   random seed `d || z` (`BR_MLKEM768_SEED_SIZE` bytes).
 * \param tmp_work_buffer   work buffer.
 * \param tmp_work_len      work buffer length (in bytes), at least
 *                          `BR_MLKEM768_TMP_WORK_BUFFER_SIZE`.
 * \return  1 on success, 0 on error: the work buffer is too short (the
 *          keys are then not written), or an internal error (the keys
 *          are then cleared).
 */
uint32_t br_mlkem768_keygen(void *ek, void *dk, const void *seed,
	void *tmp_work_buffer, size_t tmp_work_len);

/**
 * \brief ML-KEM-768 encapsulation.
 *
 * \param ct    destination for the ciphertext (`BR_MLKEM768_CT_SIZE`
 *              bytes).
 * \param ss    destination for the shared secret (`BR_MLKEM768_SS_SIZE`
 *              bytes).
 * \param ek    encapsulation key (`BR_MLKEM768_EK_SIZE` bytes).
 * \param rnd   random bytes `m` (`BR_MLKEM768_RAND_SIZE` bytes).
 * \param tmp_work_buffer   work buffer.
 * \param tmp_work_len      work buffer length (in bytes), at least
 *                          `BR_MLKEM768_TMP_WORK_BUFFER_ENCAPS_SIZE`.
 * \return  1 on success, 0 if the encapsulation key is invalid or the
 *          work buffer too short (`ct` and `ss` are then not written),
 *          or on an internal error (`ct` and `ss` are then cleared).
 */
uint32_t br_mlkem768_encaps(void *ct, void *ss,
	const void *ek, const void *rnd,
	void *tmp_work_buffer, size_t tmp_work_len);

/**
 * \brief ML-KEM-768 decapsulation.
 *
 * An invalid ciphertext is not an error: the shared secret is then a
 * pseudorandom value derived from the ciphertext and the secret value
 * `z` of the key.
 *
 * \param ss   destination for the shared secret (`BR_MLKEM768_SS_SIZE`
 *             bytes).
 * \param ct   ciphertext (`BR_MLKEM768_CT_SIZE` bytes).
 * \param dk   decapsulation key (`BR_MLKEM768_DK_SIZE` bytes).
 * \param tmp_work_buffer   work buffer.
 * \param tmp_work_len      work buffer length (in bytes), at least
 *                          `BR_MLKEM768_TMP_WORK_BUFFER_SIZE`.
 * \return  1 on success, 0 if the decapsulation key is invalid (its
 *          hash check fails) or the work buffer too short (`ss` is then
 *          not written), or on an internal error (`ss` is then cleared).
 */
uint32_t br_mlkem768_decaps(void *ss, const void *ct, const void *dk,
	void *tmp_work_buffer, size_t tmp_work_len);

/**
 * \brief An ML-KEM-768 implementation, as a set of function pointers.
 *
 * The functions have the parameters and behaviour of
 * `br_mlkem768_keygen()`, `br_mlkem768_encaps()` and
 * `br_mlkem768_decaps()`. A TLS engine reaches ML-KEM only through such
 * a structure, so that the code is not linked in when it is not set.
 */
typedef struct {
	/** \brief Key pair generation from a seed. */
	uint32_t (*keygen)(void *ek, void *dk, const void *seed,
		void *tmp_work_buffer, size_t tmp_work_len);
	/** \brief Encapsulation. */
	uint32_t (*encaps)(void *ct, void *ss,
		const void *ek, const void *rnd,
		void *tmp_work_buffer, size_t tmp_work_len);
	/** \brief Decapsulation. */
	uint32_t (*decaps)(void *ss, const void *ct, const void *dk,
		void *tmp_work_buffer, size_t tmp_work_len);
} br_mlkem768_impl;

/**
 * \brief The ML-KEM-768 implementation of `br_mlkem768_keygen()`,
 * `br_mlkem768_encaps()` and `br_mlkem768_decaps()` (mlkem-native,
 * portable C).
 */
extern const br_mlkem768_impl br_mlkem768_portable;

#ifdef __cplusplus
}
#endif

#endif
