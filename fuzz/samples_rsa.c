/*
 * Exports the RSA sample chain and key from samples/ under unique names
 * (the sample headers all use the same identifiers).
 */
#include "../samples/chain-rsa.h"
#include "../samples/key-rsa.h"
#include "fuzz_common.h"

const br_x509_certificate *const fz_rsa_chain = CHAIN;
const size_t fz_rsa_chain_len = CHAIN_LEN;
const br_rsa_private_key *const fz_rsa_key = &RSA;
