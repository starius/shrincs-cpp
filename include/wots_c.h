#ifndef WOTS_C_H
#define WOTS_C_H

#include <array>
#include <vector>
#include <cmath>
#include <openssl/sha.h>
#include <stdexcept>
#include "address.h"
#include "constants.h"
#include "hash.h"

using namespace Parameters;
using namespace AddressTypes;
using namespace Address;
using namespace HASH;

namespace WOTS_C
{
    void base_w(const unsigned char* message, unsigned char* out_buffer);
    void chain(const unsigned char* m, uint32_t start, uint32_t steps, SHA256_CTX hash_ctx, unsigned char* adrs, unsigned char* out);
    void wots_message_digest(const unsigned char* message, uint32_t message_len, const unsigned char* r, const unsigned char* pk_seed, const unsigned char* pk_root, unsigned char* adrs, bool sf, bool is_internal, unsigned char* digest_out);
    void wots_prepare_signature_inputs(const unsigned char* message, uint32_t message_len, const unsigned char* r, const unsigned char* pk_seed, const unsigned char* pk_root, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal, unsigned char* digest_out, uint32_t* ctr_out, unsigned char* msg_out);
    void wots_chain_cache_from_starts(const unsigned char* starts, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out);
    void wots_chain_cache(const unsigned char* sk_seed, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out);
    void wots_chain_values_from_starts(const unsigned char* starts, const unsigned char* msg, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out);
    void wots_chain_values(const unsigned char* sk_seed, const unsigned char* msg, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out);
    unsigned char* wots_public_key_from_endpoints(const unsigned char* endpoints, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf);
    unsigned char* wots_signature_from_parts(const unsigned char* r, uint32_t ctr, const unsigned char* chain_values);
    unsigned char* wots_pk_gen_from_starts(const unsigned char* starts, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf);
    unsigned char* wots_pk_gen(const unsigned char* sk_seed, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf);
    uint32_t wots_grind(const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, unsigned char* adrs, uint32_t keypair, unsigned char* msg_out, bool sf);
    bool wots_digest(const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, uint32_t ctr, unsigned char* adrs, uint32_t keypair, unsigned char* msg_out, bool sf);
    unsigned char* wots_sign_from_starts(const unsigned char* message, uint32_t message_len, const unsigned char* starts, const unsigned char* sk_prf, const unsigned char* pk_seed, const unsigned char* pk_root, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal);
    unsigned char* wots_sign(const unsigned char* message, uint32_t message_len, const unsigned char* sk_seed, const unsigned char* sk_prf, const unsigned char* pk_seed, const unsigned char* pk_root, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal);
    unsigned char* wots_pk_from_sig(const unsigned char* sig, const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, const unsigned char* pk_root, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal);
}

#endif
