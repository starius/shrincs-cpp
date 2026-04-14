#include "mpc/libote_stateful_leaf_gmw.h"

#include <chrono>
#include <cstring>
#include <stdexcept>

#include "mpc/stateful_chain_layout.h"

#ifdef MPC_ENABLE_LIBOTE_SECURE_KERNELS

namespace
{
    size_t leaf_cache_offset(uint32_t chain, uint32_t step)
    {
        return (static_cast<size_t>(chain) * W + step) * N;
    }

    size_t leaf_batch_share_offset(size_t item, uint32_t chain)
    {
        return (item * L + chain) * N;
    }

    MPC::LibOteSha256TwoBlockJob make_chain_job(
        const MPC::StatefulChainHashLayout& layout,
        const unsigned char* left_secret,
        const unsigned char* right_secret)
    {
        MPC::LibOteSha256TwoBlockJob job{};
        job.block0_left = layout.block0;
        auto left_block1 = MPC::assemble_stateful_chain_secret_block(left_secret, layout);
        auto right_block1 = MPC::assemble_stateful_chain_secret_block(right_secret, layout);
        job.block1_left = left_block1;
        std::copy(
            right_block1.begin() + 32,
            right_block1.begin() + 32 + N,
            job.block1_right.begin() + 32);
        job.block0_public_words.fill(true);
        job.block1_public_words.fill(true);
        for (size_t i = 8; i < 12; ++i)
        {
            job.block1_public_words[i] = false;
        }
        return job;
    }

    MPC::StatefulChainHashLayout step_layout(
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        uint32_t chain,
        uint32_t hash_index)
    {
        if (stateful)
        {
            return MPC::build_stateful_chain_step_layout(pk_seed, keypair, chain, hash_index);
        }

        return MPC::build_stateless_chain_step_layout(pk_seed, keypair, chain, hash_index);
    }

    MPC::StatefulChainHashLayout stateless_tree_step_layout(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain,
        uint32_t hash_index)
    {
        return MPC::build_stateless_chain_step_layout_in_tree(
            pk_seed,
            layer,
            tree_addr,
            keypair,
            chain,
            hash_index);
    }

    template <typename LayoutFn>
    std::vector<unsigned char> secure_leaf_endpoints_batch_impl(
        const unsigned char* lhs_start_shares_batch,
        const unsigned char* rhs_start_shares_batch,
        size_t keypair_count,
        LayoutFn&& layout_fn,
        MPC::LibOteStatefulLeafGmwMetrics* metrics)
    {
        const auto total_start = std::chrono::steady_clock::now();

        std::vector<unsigned char> left_state(
            keypair_count * L * N);
        std::vector<unsigned char> right_state(
            keypair_count * L * N);
        std::vector<unsigned char> endpoints(
            keypair_count * L * N);

        std::memcpy(
            left_state.data(),
            lhs_start_shares_batch,
            left_state.size());
        std::memcpy(
            right_state.data(),
            rhs_start_shares_batch,
            right_state.size());

        MPC::LibOteStatefulLeafGmwMetrics local_metrics{};
        local_metrics.step_rounds.resize(W - 1);
        for (uint32_t step = 1; step < W; ++step)
        {
            std::vector<MPC::LibOteSha256TwoBlockJob> step_jobs;
            step_jobs.reserve(keypair_count * L);
            for (size_t item = 0; item < keypair_count; ++item)
            {
                for (uint32_t chain = 0; chain < L; ++chain)
                {
                    const auto share_offset = leaf_batch_share_offset(item, chain);
                    step_jobs.push_back(make_chain_job(
                        layout_fn(item, chain, step - 1),
                        left_state.data() + share_offset,
                        right_state.data() + share_offset));
                }
            }

            auto step_outputs = MPC::libote_secure_sha256_two_block_batch_gmw(
                step_jobs,
                &local_metrics.step_rounds[step - 1]);
            if (step_outputs.size() != keypair_count * L)
            {
                throw std::runtime_error("unexpected leaf endpoint batch output size");
            }

            size_t output_index = 0;
            for (size_t item = 0; item < keypair_count; ++item)
            {
                for (uint32_t chain = 0; chain < L; ++chain, ++output_index)
                {
                    const auto share_offset = leaf_batch_share_offset(item, chain);
                    std::memcpy(
                        left_state.data() + share_offset,
                        step_outputs[output_index].left.data(),
                        N);
                    std::memcpy(
                        right_state.data() + share_offset,
                        step_outputs[output_index].right.data(),
                        N);
                }
            }
        }

        for (size_t item = 0; item < keypair_count; ++item)
        {
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const auto share_offset = leaf_batch_share_offset(item, chain);
                for (uint32_t i = 0; i < N; ++i)
                {
                    endpoints[share_offset + i] =
                        left_state[share_offset + i] ^
                        right_state[share_offset + i];
                }
            }
        }

        local_metrics.total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - total_start).count();
        if (metrics != nullptr)
        {
            *metrics = std::move(local_metrics);
        }

        return endpoints;
    }
}

namespace MPC
{
    LibOteStatefulLeafBatchResult libote_secure_wots_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        LibOteStatefulLeafGmwMetrics* metrics)
    {
        if (stateful && (keypair == 0 || keypair > HSF + 1))
        {
            throw std::runtime_error("stateful leaf batch expects q in [1, HSF + 1]");
        }

        const auto total_start = std::chrono::steady_clock::now();

        LibOteStatefulLeafBatchResult result;
        result.left_cache.resize(static_cast<size_t>(L) * W * N);
        result.right_cache.resize(static_cast<size_t>(L) * W * N);
        result.endpoints.resize(static_cast<size_t>(L) * N);

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t offset = leaf_cache_offset(chain, 0);
            std::memcpy(
                result.left_cache.data() + offset,
                lhs_start_shares + static_cast<size_t>(chain) * N,
                N);
            std::memcpy(
                result.right_cache.data() + offset,
                rhs_start_shares + static_cast<size_t>(chain) * N,
                N);
        }

        LibOteStatefulLeafGmwMetrics local_metrics{};
        local_metrics.step_rounds.resize(W - 1);
        for (uint32_t step = 1; step < W; ++step)
        {
            std::vector<LibOteSha256TwoBlockJob> step_jobs;
            step_jobs.reserve(L);
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const auto layout = step_layout(pk_seed, keypair, stateful, chain, step - 1);
                const auto prev_offset = leaf_cache_offset(chain, step - 1);
                step_jobs.push_back(make_chain_job(
                    layout,
                    result.left_cache.data() + prev_offset,
                    result.right_cache.data() + prev_offset));
            }

            auto step_outputs = libote_secure_sha256_two_block_batch_gmw(step_jobs, &local_metrics.step_rounds[step - 1]);
            if (step_outputs.size() != L)
            {
                throw std::runtime_error("unexpected stateful leaf step-round output size");
            }

            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const size_t offset = leaf_cache_offset(chain, step);
                std::memcpy(result.left_cache.data() + offset, step_outputs[chain].left.data(), N);
                std::memcpy(result.right_cache.data() + offset, step_outputs[chain].right.data(), N);
            }
        }

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t offset = leaf_cache_offset(chain, W - 1);
            for (uint32_t i = 0; i < N; ++i)
            {
                result.endpoints[chain * N + i] =
                    result.left_cache[offset + i] ^ result.right_cache[offset + i];
            }
        }

        local_metrics.total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - total_start).count();
        if (metrics != nullptr)
        {
            *metrics = std::move(local_metrics);
        }

        return result;
    }

    std::vector<unsigned char> libote_secure_wots_leaf_endpoints_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        LibOteStatefulLeafGmwMetrics* metrics)
    {
        if (stateful && (keypair == 0 || keypair > HSF + 1))
        {
            throw std::runtime_error("stateful leaf batch expects q in [1, HSF + 1]");
        }

        const uint32_t keypairs[1] = {keypair};
        return secure_leaf_endpoints_batch_impl(
            lhs_start_shares,
            rhs_start_shares,
            1,
            [&](size_t item, uint32_t chain, uint32_t hash_index) {
                return step_layout(
                    pk_seed,
                    keypairs[item],
                    stateful,
                    chain,
                    hash_index);
            },
            metrics);
    }

    LibOteStatefulLeafBatchResult libote_secure_stateless_tree_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        LibOteStatefulLeafGmwMetrics* metrics)
    {
        const auto total_start = std::chrono::steady_clock::now();

        LibOteStatefulLeafBatchResult result;
        result.left_cache.resize(static_cast<size_t>(L) * W * N);
        result.right_cache.resize(static_cast<size_t>(L) * W * N);
        result.endpoints.resize(static_cast<size_t>(L) * N);

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t offset = leaf_cache_offset(chain, 0);
            std::memcpy(
                result.left_cache.data() + offset,
                lhs_start_shares + static_cast<size_t>(chain) * N,
                N);
            std::memcpy(
                result.right_cache.data() + offset,
                rhs_start_shares + static_cast<size_t>(chain) * N,
                N);
        }

        LibOteStatefulLeafGmwMetrics local_metrics{};
        local_metrics.step_rounds.resize(W - 1);
        for (uint32_t step = 1; step < W; ++step)
        {
            std::vector<LibOteSha256TwoBlockJob> step_jobs;
            step_jobs.reserve(L);
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const auto layout = stateless_tree_step_layout(
                    pk_seed,
                    layer,
                    tree_addr,
                    keypair,
                    chain,
                    step - 1);
                const auto prev_offset = leaf_cache_offset(chain, step - 1);
                step_jobs.push_back(make_chain_job(
                    layout,
                    result.left_cache.data() + prev_offset,
                    result.right_cache.data() + prev_offset));
            }

            auto step_outputs = libote_secure_sha256_two_block_batch_gmw(
                step_jobs,
                &local_metrics.step_rounds[step - 1]);
            if (step_outputs.size() != L)
            {
                throw std::runtime_error("unexpected stateless tree leaf step-round output size");
            }

            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const size_t offset = leaf_cache_offset(chain, step);
                std::memcpy(result.left_cache.data() + offset, step_outputs[chain].left.data(), N);
                std::memcpy(result.right_cache.data() + offset, step_outputs[chain].right.data(), N);
            }
        }

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t offset = leaf_cache_offset(chain, W - 1);
            for (uint32_t i = 0; i < N; ++i)
            {
                result.endpoints[chain * N + i] =
                    result.left_cache[offset + i] ^ result.right_cache[offset + i];
            }
        }

        local_metrics.total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - total_start).count();
        if (metrics != nullptr)
        {
            *metrics = std::move(local_metrics);
        }

        return result;
    }

    std::vector<unsigned char> libote_secure_stateless_tree_leaf_endpoints_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        LibOteStatefulLeafGmwMetrics* metrics)
    {
        const uint32_t keypairs[1] = {keypair};
        return secure_leaf_endpoints_batch_impl(
            lhs_start_shares,
            rhs_start_shares,
            1,
            [&](size_t item, uint32_t chain, uint32_t hash_index) {
                return stateless_tree_step_layout(
                    pk_seed,
                    layer,
                    tree_addr,
                    keypairs[item],
                    chain,
                    hash_index);
            },
            metrics);
    }

    LibOteStatefulLeafBatchResult libote_secure_stateful_leaf_chain_cache_gmw(
        const unsigned char* lhs_start_shares,
        const unsigned char* rhs_start_shares,
        const unsigned char* pk_seed,
        uint32_t q,
        LibOteStatefulLeafGmwMetrics* metrics)
    {
        return libote_secure_wots_leaf_chain_cache_gmw(
            lhs_start_shares,
            rhs_start_shares,
            pk_seed,
            q,
            true,
            metrics);
    }
}

#else

namespace MPC
{
    LibOteStatefulLeafBatchResult libote_secure_wots_leaf_chain_cache_gmw(
        const unsigned char*,
        const unsigned char*,
        const unsigned char*,
        uint32_t,
        bool,
        LibOteStatefulLeafGmwMetrics*)
    {
        throw std::runtime_error("libOTe stateful leaf backend is not enabled in this build");
    }

    std::vector<unsigned char> libote_secure_wots_leaf_endpoints_gmw(
        const unsigned char*,
        const unsigned char*,
        const unsigned char*,
        uint32_t,
        bool,
        LibOteStatefulLeafGmwMetrics*)
    {
        throw std::runtime_error("libOTe stateful leaf backend is not enabled in this build");
    }

    LibOteStatefulLeafBatchResult libote_secure_stateful_leaf_chain_cache_gmw(
        const unsigned char*,
        const unsigned char*,
        const unsigned char*,
        uint32_t,
        LibOteStatefulLeafGmwMetrics*)
    {
        throw std::runtime_error("libOTe stateful leaf backend is not enabled in this build");
    }

    LibOteStatefulLeafBatchResult libote_secure_stateless_tree_leaf_chain_cache_gmw(
        const unsigned char*,
        const unsigned char*,
        const unsigned char*,
        uint32_t,
        uint64_t,
        uint32_t,
        LibOteStatefulLeafGmwMetrics*)
    {
        throw std::runtime_error("libOTe stateful leaf backend is not enabled in this build");
    }

    std::vector<unsigned char> libote_secure_stateless_tree_leaf_endpoints_gmw(
        const unsigned char*,
        const unsigned char*,
        const unsigned char*,
        uint32_t,
        uint64_t,
        uint32_t,
        LibOteStatefulLeafGmwMetrics*)
    {
        throw std::runtime_error("libOTe stateful leaf backend is not enabled in this build");
    }
}

#endif
