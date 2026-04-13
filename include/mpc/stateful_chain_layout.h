#ifndef MPC_STATEFUL_CHAIN_LAYOUT_H
#define MPC_STATEFUL_CHAIN_LAYOUT_H

#include <array>

#include "constants.h"

using namespace Parameters;

namespace MPC
{
    struct StatefulChainHashLayout
    {
        std::array<unsigned char, 64> block0{};
        std::array<unsigned char, 64> block1_template{};
    };

    StatefulChainHashLayout build_stateful_chain_start_layout(
        const unsigned char* pk_seed,
        uint32_t q,
        uint32_t chain);

    StatefulChainHashLayout build_stateless_chain_start_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain);
    StatefulChainHashLayout build_stateless_chain_start_layout_in_tree(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain);

    StatefulChainHashLayout build_stateful_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t q,
        uint32_t chain,
        uint32_t hash_index);

    StatefulChainHashLayout build_stateless_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain,
        uint32_t hash_index);
    StatefulChainHashLayout build_stateless_chain_step_layout_in_tree(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain,
        uint32_t hash_index);

    std::array<unsigned char, N> derive_wots_start_share(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        uint32_t chain);
    std::array<unsigned char, N> derive_stateless_wots_start_share(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain);

    void derive_wots_start_share_batch(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        unsigned char* out);
    void derive_stateless_wots_start_share_batch(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        unsigned char* out);

    std::array<unsigned char, 64> assemble_stateful_chain_secret_block(
        const unsigned char* secret,
        const StatefulChainHashLayout& layout);
}

#endif
