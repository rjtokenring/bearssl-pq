/*
 * Exports the EC sample chain and key from samples/ under unique names
 * (the sample headers all use the same identifiers).
 */
#include "../samples/chain-ec.h"
#include "../samples/key-ec.h"
#include "fuzz_common.h"

const br_x509_certificate *const fz_ec_chain = CHAIN;
const size_t fz_ec_chain_len = CHAIN_LEN;
const br_ec_private_key *const fz_ec_key = &EC;
