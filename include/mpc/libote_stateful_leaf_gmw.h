#ifndef MPC_LIBOTE_STATEFUL_LEAF_GMW_H
#define MPC_LIBOTE_STATEFUL_LEAF_GMW_H

#include <array>
#include <vector>

#include "constants.h"
#include "mpc/libote_sha256_gmw.h"

using namespace Parameters;

namespace MPC
{
    struct LibOteStatefulLeafGmwMetrics
    {
        std::vector<LibOteSha256GmwBatchMetrics> step_rounds;
        long long total_ms = 0;
    };

    struct LibOteStatefulLeafBatchResult
    {
        std::vector<unsigned char> left_cache;
        std::vector<unsigned char> right_cache;
        std::vector<unsigned char> endpoints;
    };

    LibOteStatefulLeafBatchResult libote_secure_wots_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);
    std::vector<unsigned char> libote_secure_wots_leaf_endpoints_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);
    LibOteStatefulLeafBatchResult libote_secure_stateless_tree_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);
    std::vector<unsigned char> libote_secure_stateless_tree_leaf_endpoints_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);

    LibOteStatefulLeafBatchResult libote_secure_stateful_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t q,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);
}

#endif
