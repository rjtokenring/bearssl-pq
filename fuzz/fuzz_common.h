/*
 * Shared definitions for the libFuzzer harnesses in this directory.
 */

#ifndef FUZZ_COMMON_H__
#define FUZZ_COMMON_H__

#include <stddef.h>
#include <stdint.h>

#include "bearssl.h"

/* Trust anchors for the sample chains (RSA root and EC root). */
extern const br_x509_trust_anchor fz_tas[2];
#define FZ_TAS_NUM   2

/* Fixed validation date: 2026-01-01 (days since 0000-01-01). */
#define FZ_DAYS      739982
#define FZ_SECONDS   0

#endif
