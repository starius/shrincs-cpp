#ifndef MPC_LIBOTE_SHA256_GMW_H
#define MPC_LIBOTE_SHA256_GMW_H

#include <array>
#include <cstddef>
#include <vector>

namespace MPC
{
    struct LibOteSha256TwoBlockJob
    {
        std::array<unsigned char, 64> block0_left{};
        std::array<unsigned char, 64> block0_right{};
        std::array<unsigned char, 64> block1_left{};
        std::array<unsigned char, 64> block1_right{};
        std::array<bool, 16> block0_public_words{};
        std::array<bool, 16> block1_public_words{};
    };

    struct LibOteSha256DigestShares
    {
        std::array<unsigned char, 32> left{};
        std::array<unsigned char, 32> right{};
    };

    struct LibOteSha256GmwBatchMetrics
    {
        std::size_t job_count = 0;
        std::size_t triples_used = 0;
        std::size_t triples_budget = 0;
        std::size_t base_ot_network_bytes = 0;
        std::size_t triple_ot_network_bytes = 0;
        std::size_t total_network_bytes = 0;
        long long base_ot_ms = 0;
        long long triple_ot_expand_ms = 0;
        long long triple_materialize_ms = 0;
        long long triple_generation_ms = 0;
        long long circuit_eval_ms = 0;
        long long total_ms = 0;
    };

    std::vector<LibOteSha256DigestShares> libote_secure_sha256_two_block_batch_gmw(
        const std::vector<LibOteSha256TwoBlockJob>& jobs,
        LibOteSha256GmwBatchMetrics* metrics = nullptr);
}

#endif
