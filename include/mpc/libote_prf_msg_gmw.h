#ifndef MPC_LIBOTE_PRF_MSG_GMW_H
#define MPC_LIBOTE_PRF_MSG_GMW_H

#include <array>
#include <vector>

#include "constants.h"
#include "mpc/libote_sha256_gmw.h"

using namespace Parameters;

namespace MPC
{
    struct LibOtePrfMsgGmwMetrics
    {
        size_t triples_used = 0;
        size_t triples_budget = 0;
        size_t base_ot_network_bytes = 0;
        size_t triple_ot_network_bytes = 0;
        size_t total_network_bytes = 0;
        long long base_ot_ms = 0;
        long long triple_ot_expand_ms = 0;
        long long triple_materialize_ms = 0;
        long long triple_generation_ms = 0;
        long long circuit_eval_ms = 0;
        long long total_ms = 0;
    };

    std::array<unsigned char, R_LEN> libote_secure_prf_msg_gmw(
        const std::array<unsigned char, N>& lhs_prf_share,
        const std::array<unsigned char, N>& rhs_prf_share,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message,
        LibOtePrfMsgGmwMetrics* metrics = nullptr);
}

#endif
