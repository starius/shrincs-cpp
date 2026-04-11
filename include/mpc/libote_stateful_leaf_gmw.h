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
        LibOteSha256GmwBatchMetrics start_round;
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
        const std::array<unsigned char, N>& lhs_seed_share,
        const std::array<unsigned char, N>& rhs_seed_share,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);

    LibOteStatefulLeafBatchResult libote_secure_stateful_leaf_chain_cache_gmw(
        const std::array<unsigned char, N>& lhs_seed_share,
        const std::array<unsigned char, N>& rhs_seed_share,
        const unsigned char* pk_seed,
        uint32_t q,
        LibOteStatefulLeafGmwMetrics* metrics = nullptr);
}

#endif
