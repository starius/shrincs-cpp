#include "mpc/stateful_setup.h"

#include <chrono>
#include <stdexcept>

#include "mpc/progress.h"
#include "mpc/stateful_chain_layout.h"

namespace MPC
{
    namespace
    {
        size_t stateful_chain_commitment_count()
        {
            return static_cast<size_t>(HSF + 1) * L * W * TRANSCRIPT_HASH_LEN;
        }

        size_t stateful_chain_share_commitment_count()
        {
            return 2 * stateful_chain_commitment_count();
        }

        void validate_max_stateful_q(uint32_t max_stateful_q)
        {
            if (max_stateful_q < 1 || max_stateful_q > HSF + 1)
            {
                throw std::runtime_error("Invalid max stateful q");
            }
        }

        void validate_q(uint32_t q)
        {
            if (q < 1 || q > HSF + 1)
            {
                throw std::runtime_error("Invalid stateful q");
            }
        }

        void xor_bytes(
            const unsigned char* lhs,
            const unsigned char* rhs,
            size_t len,
            unsigned char* out)
        {
            for (size_t i = 0; i < len; ++i)
            {
                out[i] = lhs[i] ^ rhs[i];
            }
        }

        void populate_stateful_chain_share_commitments(
            const unsigned char* share_cache,
            uint32_t party_index,
            uint32_t max_stateful_q,
            std::vector<unsigned char>& out)
        {
            if (party_index > 1)
            {
                throw std::runtime_error("Invalid party index");
            }
            if (out.size() != stateful_chain_share_commitment_count())
            {
                throw std::runtime_error(
                    "Unexpected stateful share-commitment size");
            }

            for (uint32_t q = 1; q <= max_stateful_q; ++q)
            {
                for (uint32_t chain = 0; chain < L; ++chain)
                {
                    for (uint32_t step = 0; step < W; ++step)
                    {
                        const size_t cache_offset =
                            stateful_chain_cache_offset(q, chain, step);
                        const auto digest = sha3_256_digest(
                            share_cache + cache_offset,
                            N);
                        const size_t commitment_offset =
                            stateful_chain_share_commitment_offset(
                                party_index,
                                q,
                                chain,
                                step);
                        memcpy(
                            out.data() + commitment_offset,
                            digest.data(),
                            digest.size());
                    }
                }
            }
        }

        std::array<unsigned char, N> derive_stateful_placeholder_leaf(
            const unsigned char* pk_seed,
            uint32_t q)
        {
            constexpr char kLabel[] = "shrincs-stateful-placeholder-leaf/v1";

            std::array<unsigned char, N> out{};
            std::array<unsigned char, 4> q_bytes{
                static_cast<unsigned char>((q >> 24) & 0xff),
                static_cast<unsigned char>((q >> 16) & 0xff),
                static_cast<unsigned char>((q >> 8) & 0xff),
                static_cast<unsigned char>(q & 0xff),
            };

            SHA256_CTX ctx;
            SHA256_Init(&ctx);
            ctx = HASH::sha256_add_to_ctx(
                ctx,
                reinterpret_cast<const unsigned char*>(kLabel),
                sizeof(kLabel) - 1);
            ctx = HASH::sha256_add_to_ctx(ctx, pk_seed, N);
            ctx = HASH::sha256_add_to_ctx(ctx, q_bytes.data(), q_bytes.size());
            HASH::sha256_finalize(ctx, out.data());
            out[0] ^= 0x5A;
            return out;
        }

        StatefulSetupPublicMaterial derive_stateful_setup_public_material_from_chain_starts(
            const unsigned char* stateful_chain_starts,
            const unsigned char* pk_seed,
            uint32_t max_stateful_q,
            std::vector<unsigned char>* stateful_chain_cache_out)
        {
            validate_max_stateful_q(max_stateful_q);

            StatefulSetupPublicMaterial public_material;
            std::vector<unsigned char> stateful_chain_cache((HSF + 1) * L * W * N);
            unsigned char* adrs = new unsigned char[32]();

            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);

            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

            std::vector<unsigned char> endpoints(L * N);
            setLayerAddress(adrs, 0);
            setTreeAddress(adrs, 0, 0);
            for (uint32_t q = 1; q <= max_stateful_q; q++)
            {
                const size_t start_offset = static_cast<size_t>(q - 1) * L * N;
                const size_t chain_cache_offset = stateful_chain_cache_offset(q, 0, 0);
                WOTS_C::wots_chain_cache_from_starts(
                    stateful_chain_starts + start_offset,
                    hash_ctx,
                    adrs,
                    q,
                    true,
                    stateful_chain_cache.data() + chain_cache_offset);

                for (uint32_t i = 0; i < L; i++)
                {
                    const size_t endpoint_offset = stateful_chain_cache_offset(
                        q,
                        i,
                        W - 1);
                    memcpy(
                        endpoints.data() + i * N,
                        stateful_chain_cache.data() + endpoint_offset,
                        N);
                    memcpy(
                        public_material.stateful_endpoints.data() +
                            stateful_endpoint_offset(q, i),
                        endpoints.data() + i * N,
                        N);
                }
            }

            delete[] adrs;

            std::vector<unsigned char> zero_share(stateful_chain_cache.size(), 0);
            fill_stateful_chain_share_commitments(
                stateful_chain_cache,
                zero_share,
                max_stateful_q,
                public_material.stateful_chain_commitments);

            if (stateful_chain_cache_out != nullptr)
            {
                *stateful_chain_cache_out = std::move(stateful_chain_cache);
            }

            return public_material;
        }

        std::array<unsigned char, N> derive_stateless_xmss_leaf_from_endpoints_impl(
            const unsigned char* endpoints,
            const unsigned char* pk_seed,
            uint32_t layer,
            uint64_t tree_addr,
            uint32_t idx)
        {
            std::array<unsigned char, N> leaf_bytes{};
            unsigned char* adrs = new unsigned char[32]();

            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

            setLayerAddress(adrs, layer);
            setTreeAddress(adrs, 0, tree_addr);

            auto leaf = WOTS_C::wots_public_key_from_endpoints(
                endpoints,
                hash_ctx,
                adrs,
                idx,
                false);
            std::memcpy(leaf_bytes.data(), leaf, N);

            delete[] leaf;
            delete[] adrs;
            return leaf_bytes;
        }

        std::vector<unsigned char> derive_stateless_xmss_leaves_from_chain_starts(
            const unsigned char* stateless_chain_starts,
            const unsigned char* pk_seed,
            uint32_t layer,
            uint64_t tree_addr,
            uint32_t h_prime)
        {
            const uint32_t leaf_count = 1u << h_prime;
            std::vector<unsigned char> stateless_leaves(
                static_cast<size_t>(leaf_count) * N);
            std::vector<unsigned char> stateless_chain_cache(L * W * N);
            std::vector<unsigned char> endpoints(L * N);

            unsigned char* adrs = new unsigned char[32]();
            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

            setLayerAddress(adrs, layer);
            setTreeAddress(adrs, 0, tree_addr);
            for (uint32_t idx = 0; idx < leaf_count; idx++)
            {
                const size_t start_offset = static_cast<size_t>(idx) * L * N;
                WOTS_C::wots_chain_cache_from_starts(
                    stateless_chain_starts + start_offset,
                    hash_ctx,
                    adrs,
                    idx,
                    false,
                    stateless_chain_cache.data());
                for (uint32_t i = 0; i < L; i++)
                {
                    memcpy(
                        endpoints.data() + i * N,
                        stateless_chain_cache.data() + (i * W + (W - 1)) * N,
                        N);
                }

                const auto leaf = derive_stateless_xmss_leaf_from_endpoints_impl(
                    endpoints.data(),
                    pk_seed,
                    layer,
                    tree_addr,
                    idx);
                memcpy(
                    stateless_leaves.data() + static_cast<size_t>(idx) * N,
                    leaf.data(),
                    N);
            }

            delete[] adrs;
            return stateless_leaves;
        }

        StatefulSetupArtifacts assemble_stateful_setup_artifacts_common(
            const StatefulSetupPublicMaterial& public_material,
            const unsigned char* pk_seed,
            const unsigned char* sl_override,
            const std::vector<unsigned char>* top_stateless_leaves,
            uint32_t max_stateful_q)
        {
            validate_max_stateful_q(max_stateful_q);

            if (public_material.stateful_chain_commitments.size() !=
                    stateful_chain_share_commitment_count() ||
                public_material.stateful_endpoints.size() !=
                    static_cast<size_t>(HSF + 1) * L * N)
            {
                throw std::runtime_error("Unexpected public setup material size");
            }
            if (sl_override == nullptr &&
                (top_stateless_leaves == nullptr ||
                 top_stateless_leaves->size() != static_cast<size_t>(1u << H_PRIME) * N))
            {
                throw std::runtime_error("Unexpected top stateless leaf material size");
            }

            StatefulSetupArtifacts artifacts;
            artifacts.stateful_chain_commitments =
                public_material.stateful_chain_commitments;
            if (top_stateless_leaves != nullptr)
            {
                artifacts.top_stateless_leaves = *top_stateless_leaves;
            }

            unsigned char* adrs = new unsigned char[32]();
            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

            setLayerAddress(adrs, 0);
            setTreeAddress(adrs, 0, 0);
            log_setup_stage_start("assemble_stateful_leaves");
            auto stage_start = std::chrono::steady_clock::now();
            ThrottledStageProgress leaf_progress(
                "assemble_stateful_leaves",
                HSF + 1,
                "q");
            for (uint32_t q = 1; q <= HSF + 1; q++)
            {
                if (q <= max_stateful_q)
                {
                    auto leaf = WOTS_C::wots_public_key_from_endpoints(
                        public_material.stateful_endpoints.data() +
                            stateful_endpoint_offset(q, 0),
                        hash_ctx,
                        adrs,
                        q,
                        true);
                    memcpy(artifacts.stateful_leaves.data() + (q - 1) * N, leaf, N);
                    delete[] leaf;
                }
                else
                {
                    const auto leaf = derive_stateful_placeholder_leaf(pk_seed, q);
                    memcpy(artifacts.stateful_leaves.data() + (q - 1) * N, leaf.data(), N);
                }
                leaf_progress.increment();
            }
            leaf_progress.finish();
            log_setup_stage_finish(
                "assemble_stateful_leaves",
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count());

            log_setup_stage_start("assemble_sf_root");
            stage_start = std::chrono::steady_clock::now();
            auto sf = UXMSS::uxmss_root_from_leaves(
                artifacts.stateful_leaves.data(),
                hash_ctx,
                adrs);
            memcpy(artifacts.sf.data(), sf, N);
            delete[] sf;
            log_setup_stage_finish(
                "assemble_sf_root",
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count());

            log_setup_stage_start("assemble_stateful_auth_cache");
            stage_start = std::chrono::steady_clock::now();
            ThrottledStageProgress auth_progress(
                "assemble_stateful_auth_cache",
                HSF + 1,
                "q");
            for (uint32_t q = 1; q <= HSF + 1; q++)
            {
                auto auth = UXMSS::uxmss_auth_path_from_leaves(
                    artifacts.stateful_leaves.data(),
                    hash_ctx,
                    adrs,
                    q);
                memcpy(
                    artifacts.stateful_auth_cache.data() +
                        stateful_auth_cache_offset(q),
                    auth,
                    stateful_auth_length(q) * N);
                delete[] auth;
                auth_progress.increment();
            }
            auth_progress.finish();
            log_setup_stage_finish(
                "assemble_stateful_auth_cache",
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count());

            if (sl_override != nullptr)
            {
                log_setup_stage_start("set_stateful_only_sl");
                stage_start = std::chrono::steady_clock::now();
                memcpy(artifacts.sl.data(), sl_override, N);
                log_setup_stage_finish(
                    "set_stateful_only_sl",
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - stage_start).count());
            }
            else
            {
                setLayerAddress(adrs, D - 1);
                setTreeAddress(adrs, 0, 0);
                log_setup_stage_start("assemble_sl_root");
                stage_start = std::chrono::steady_clock::now();
                auto sl = XMSS::xmss_root_from_leaves(
                    artifacts.top_stateless_leaves.data(),
                    hash_ctx,
                    adrs,
                    H_PRIME);
                memcpy(artifacts.sl.data(), sl, N);
                delete[] sl;
                log_setup_stage_finish(
                    "assemble_sl_root",
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - stage_start).count());
            }

            memcpy(artifacts.pk.seed.data(), pk_seed, N);

            setLayerAddress(adrs, 0);
            setTreeAddress(adrs, 0, 0);
            setTypeAndClear(adrs, ROOT);
            log_setup_stage_start("assemble_final_root");
            stage_start = std::chrono::steady_clock::now();
            auto root_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
            root_ctx = HASH::sha256_add_to_ctx(root_ctx, artifacts.sf.data(), N);
            root_ctx = HASH::sha256_add_to_ctx(root_ctx, artifacts.sl.data(), N);
            HASH::sha256_finalize(root_ctx, artifacts.pk.root.data());
            log_setup_stage_finish(
                "assemble_final_root",
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count());

            delete[] adrs;
            return artifacts;
        }
    }

    std::array<unsigned char, N> derive_stateless_xmss_leaf_from_endpoints(
        const unsigned char* endpoints,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t idx)
    {
        return derive_stateless_xmss_leaf_from_endpoints_impl(
            endpoints,
            pk_seed,
            layer,
            tree_addr,
            idx);
    }

    void derive_stateless_xmss_auth_path_from_share_seeds(
        const unsigned char* lhs_stateless_seed_share,
        const unsigned char* rhs_stateless_seed_share,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t leaf_idx,
        unsigned char* out)
    {
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

        unsigned char lhs[N];
        unsigned char rhs[N];
        for (uint32_t height = 0; height < H_PRIME; ++height)
        {
            const uint32_t sibling_start =
                ((leaf_idx ^ (1u << height)) >> height) << height;
            const uint32_t node_idx = sibling_start >> height;

            setLayerAddress(adrs.data(), layer);
            setTreeAddress(adrs.data(), 0, tree_addr);
            setTypeAndClear(adrs.data(), SL_TREE);
            setTreeHeight(adrs.data(), height);
            setTreeIndex(adrs.data(), node_idx);

            auto ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
            ctx = HASH::sha256_add_to_ctx(ctx, lhs_stateless_seed_share, N);
            HASH::sha256_finalize(ctx, lhs);

            ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
            ctx = HASH::sha256_add_to_ctx(ctx, rhs_stateless_seed_share, N);
            HASH::sha256_finalize(ctx, rhs);

            xor_bytes(
                lhs,
                rhs,
                N,
                out + static_cast<size_t>(height) * N);
        }
    }

    StatefulSetupArtifacts::StatefulSetupArtifacts()
        : stateful_chain_cache((HSF + 1) * L * W * N),
          stateful_chain_commitments(stateful_chain_share_commitment_count()),
          stateful_leaves((HSF + 1) * N),
          stateful_auth_cache((HSF + 1) * HSF * N),
          top_stateless_leaves((1u << H_PRIME) * N),
          sf(N),
          sl(N),
          pk()
    {
    }

    StatefulSetupPublicMaterial::StatefulSetupPublicMaterial()
        : stateful_chain_commitments(stateful_chain_share_commitment_count()),
          stateful_endpoints((HSF + 1) * L * N)
    {
    }

    size_t stateful_chain_cache_offset(uint32_t q, uint32_t chain, uint32_t step)
    {
        validate_q(q);

        if (chain >= L)
        {
            throw std::runtime_error("Invalid WOTS chain index");
        }
        if (step >= W)
        {
            throw std::runtime_error("Invalid WOTS chain step");
        }

        return (((static_cast<size_t>(q) - 1) * L + chain) * W + step) * N;
    }

    size_t stateful_chain_commitment_offset(uint32_t q, uint32_t chain, uint32_t step)
    {
        validate_q(q);

        if (chain >= L)
        {
            throw std::runtime_error("Invalid WOTS chain index");
        }
        if (step >= W)
        {
            throw std::runtime_error("Invalid WOTS chain step");
        }

        return (((static_cast<size_t>(q) - 1) * L + chain) * W + step) * TRANSCRIPT_HASH_LEN;
    }

    size_t stateful_chain_share_commitment_offset(
        uint32_t party_index,
        uint32_t q,
        uint32_t chain,
        uint32_t step)
    {
        if (party_index > 1)
        {
            throw std::runtime_error("Invalid party index");
        }

        return static_cast<size_t>(party_index) *
                   stateful_chain_commitment_count() +
               stateful_chain_commitment_offset(q, chain, step);
    }

    size_t stateful_endpoint_offset(uint32_t q, uint32_t chain)
    {
        validate_q(q);

        if (chain >= L)
        {
            throw std::runtime_error("Invalid WOTS chain index");
        }

        return (((static_cast<size_t>(q) - 1) * L) + chain) * N;
    }

    size_t stateful_auth_cache_offset(uint32_t q)
    {
        validate_q(q);
        return (static_cast<size_t>(q) - 1) * HSF * N;
    }

    uint32_t stateful_auth_length(uint32_t q)
    {
        validate_q(q);
        return q > HSF ? HSF : q;
    }

    void copy_stateful_signature_chain_values(const std::vector<unsigned char>& cache, uint32_t q, const unsigned char* msg_digits, unsigned char* out)
    {
        if (cache.size() != static_cast<size_t>(HSF + 1) * L * W * N)
        {
            throw std::runtime_error("Unexpected stateful chain-cache size");
        }

        for (uint32_t i = 0; i < L; i++)
        {
            if (msg_digits[i] >= W)
            {
                throw std::runtime_error("Invalid WOTS message digit");
            }

            size_t offset = stateful_chain_cache_offset(q, i, msg_digits[i]);
            memcpy(out + i * N, cache.data() + offset, N);
        }
    }

    void fill_stateful_chain_share_commitments(
        const std::vector<unsigned char>& share0_cache,
        const std::vector<unsigned char>& share1_cache,
        uint32_t max_stateful_q,
        std::vector<unsigned char>& out)
    {
        validate_max_stateful_q(max_stateful_q);

        if (share0_cache.size() != static_cast<size_t>(HSF + 1) * L * W * N ||
            share1_cache.size() != static_cast<size_t>(HSF + 1) * L * W * N)
        {
            throw std::runtime_error(
                "Unexpected stateful chain-cache share size");
        }
        out.assign(stateful_chain_share_commitment_count(), 0);
        populate_stateful_chain_share_commitments(
            share0_cache.data(),
            0,
            max_stateful_q,
            out);
        populate_stateful_chain_share_commitments(
            share1_cache.data(),
            1,
            max_stateful_q,
            out);
    }

    void verify_stateful_signature_chain_value_shares(
        const StatefulSetupArtifacts& artifacts,
        uint32_t q,
        const unsigned char* msg_digits,
        const unsigned char* party0_chain_values,
        const unsigned char* party1_chain_values)
    {
        if (artifacts.stateful_chain_commitments.size() !=
            stateful_chain_share_commitment_count())
        {
            throw std::runtime_error(
                "Unexpected stateful chain-share commitment size");
        }

        for (uint32_t i = 0; i < L; i++)
        {
            if (msg_digits[i] >= W)
            {
                throw std::runtime_error("Invalid WOTS message digit");
            }

            const auto party0_digest =
                sha3_256_digest(party0_chain_values + i * N, N);
            const auto party1_digest =
                sha3_256_digest(party1_chain_values + i * N, N);
            const size_t party0_offset =
                stateful_chain_share_commitment_offset(
                    0,
                    q,
                    i,
                    msg_digits[i]);
            const size_t party1_offset =
                stateful_chain_share_commitment_offset(
                    1,
                    q,
                    i,
                    msg_digits[i]);
            if (memcmp(
                    party0_digest.data(),
                    artifacts.stateful_chain_commitments.data() +
                        party0_offset,
                    TRANSCRIPT_HASH_LEN) != 0)
            {
                throw std::runtime_error(
                    "Stateful party0 chain-share commitment mismatch");
            }
            if (memcmp(
                    party1_digest.data(),
                    artifacts.stateful_chain_commitments.data() +
                        party1_offset,
                    TRANSCRIPT_HASH_LEN) != 0)
            {
                throw std::runtime_error(
                    "Stateful party1 chain-share commitment mismatch");
            }
        }
    }

    StatefulSetupPublicMaterial derive_stateful_setup_public_material(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed,
        std::vector<unsigned char>* stateful_chain_cache_out,
        uint32_t max_stateful_q)
    {
        validate_max_stateful_q(max_stateful_q);

        std::vector<unsigned char> stateful_chain_starts((HSF + 1) * L * N);
        for (uint32_t q = 1; q <= max_stateful_q; q++)
        {
            derive_wots_start_share_batch(
                sk_seed,
                pk_seed,
                q,
                true,
                stateful_chain_starts.data() + static_cast<size_t>(q - 1) * L * N);
        }

        return derive_stateful_setup_public_material_from_chain_starts(
            stateful_chain_starts.data(),
            pk_seed,
            max_stateful_q,
            stateful_chain_cache_out);
    }

    StatefulSetupPublicMaterial derive_stateful_setup_public_material_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed,
        std::vector<unsigned char>* stateful_chain_cache_out,
        uint32_t max_stateful_q)
    {
        validate_max_stateful_q(max_stateful_q);

        std::vector<unsigned char> stateful_chain_starts((HSF + 1) * L * N);
        std::vector<unsigned char> lhs_starts(L * N);
        std::vector<unsigned char> rhs_starts(L * N);

        for (uint32_t q = 1; q <= max_stateful_q; q++)
        {
            derive_wots_start_share_batch(
                lhs_wots_start_share_seed,
                pk_seed,
                q,
                true,
                lhs_starts.data());
            derive_wots_start_share_batch(
                rhs_wots_start_share_seed,
                pk_seed,
                q,
                true,
                rhs_starts.data());
            xor_bytes(
                lhs_starts.data(),
                rhs_starts.data(),
                lhs_starts.size(),
                stateful_chain_starts.data() + static_cast<size_t>(q - 1) * L * N);
        }

        return derive_stateful_setup_public_material_from_chain_starts(
            stateful_chain_starts.data(),
            pk_seed,
            max_stateful_q,
            stateful_chain_cache_out);
    }

    std::array<unsigned char, N> derive_top_stateless_leaf_from_endpoints(
        const unsigned char* endpoints,
        const unsigned char* pk_seed,
        uint32_t idx)
    {
        return derive_stateless_xmss_leaf_from_endpoints(
            endpoints,
            pk_seed,
            D - 1,
            0,
            idx);
    }

    std::vector<unsigned char> derive_top_stateless_leaves(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed)
    {
        std::vector<unsigned char> top_stateless_leaves(
            static_cast<size_t>(1u << H_PRIME) * N);
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), D - 1);
        setTreeAddress(adrs.data(), 0, 0);

        for (uint32_t idx = 0; idx < (1u << H_PRIME); ++idx)
        {
            auto leaf = WOTS_C::wots_pk_gen(
                sk_seed,
                hash_ctx,
                adrs.data(),
                idx,
                false);
            std::memcpy(top_stateless_leaves.data() + static_cast<size_t>(idx) * N, leaf, N);
            delete[] leaf;
        }

        return top_stateless_leaves;
    }

    std::vector<unsigned char> derive_top_stateless_leaves_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed)
    {
        return derive_stateless_xmss_leaves_from_share_seeds(
            lhs_wots_start_share_seed,
            rhs_wots_start_share_seed,
            pk_seed,
            D - 1,
            0,
            H_PRIME);
    }

    std::vector<unsigned char> derive_stateless_xmss_leaves_from_share_seeds(
        const unsigned char* lhs_stateless_seed_share,
        const unsigned char* rhs_stateless_seed_share,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t h_prime)
    {
        const uint32_t leaf_count = 1u << h_prime;
        std::vector<unsigned char> stateless_chain_starts(
            static_cast<size_t>(leaf_count) * L * N);
        std::vector<unsigned char> lhs_starts(L * N);
        std::vector<unsigned char> rhs_starts(L * N);

        for (uint32_t idx = 0; idx < leaf_count; idx++)
        {
            derive_stateless_wots_start_share_batch(
                lhs_stateless_seed_share,
                pk_seed,
                layer,
                tree_addr,
                idx,
                lhs_starts.data());
            derive_stateless_wots_start_share_batch(
                rhs_stateless_seed_share,
                pk_seed,
                layer,
                tree_addr,
                idx,
                rhs_starts.data());
            xor_bytes(
                lhs_starts.data(),
                rhs_starts.data(),
                lhs_starts.size(),
                stateless_chain_starts.data() + static_cast<size_t>(idx) * L * N);
        }

        return derive_stateless_xmss_leaves_from_chain_starts(
            stateless_chain_starts.data(),
            pk_seed,
            layer,
            tree_addr,
            h_prime);
    }

    std::array<unsigned char, N> derive_stateful_only_sl_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed)
    {
        const auto lhs_sl_share = derive_stateful_only_sl_share(
            lhs_wots_start_share_seed,
            pk_seed);
        const auto rhs_sl_share = derive_stateful_only_sl_share(
            rhs_wots_start_share_seed,
            pk_seed);
        return derive_stateful_only_sl_from_derived_shares(
            lhs_sl_share.data(),
            rhs_sl_share.data(),
            pk_seed);
    }

    std::array<unsigned char, N> derive_stateful_only_sl_share(
        const unsigned char* local_wots_start_share_seed,
        const unsigned char* pk_seed)
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl-share/v1";

        std::array<unsigned char, N> out{};
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            reinterpret_cast<const unsigned char*>(kLabel),
            sizeof(kLabel) - 1);
        ctx = HASH::sha256_add_to_ctx(ctx, pk_seed, N);
        ctx = HASH::sha256_add_to_ctx(ctx, local_wots_start_share_seed, N);
        HASH::sha256_finalize(ctx, out.data());
        return out;
    }

    std::array<unsigned char, TRANSCRIPT_HASH_LEN>
    commit_stateful_only_sl_share(const unsigned char* sl_share)
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl-commit/v1";

        std::array<unsigned char, TRANSCRIPT_HASH_LEN> out{};
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            reinterpret_cast<const unsigned char*>(kLabel),
            sizeof(kLabel) - 1);
        ctx = HASH::sha256_add_to_ctx(ctx, sl_share, N);
        HASH::sha256_finalize(ctx, out.data());
        return out;
    }

    std::array<unsigned char, N> derive_stateful_only_sl_from_derived_shares(
        const unsigned char* lhs_sl_share,
        const unsigned char* rhs_sl_share,
        const unsigned char* pk_seed)
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl/v2";

        std::array<unsigned char, N> sl_material{};
        std::array<unsigned char, N> sl{};
        xor_bytes(
            lhs_sl_share,
            rhs_sl_share,
            sl_material.size(),
            sl_material.data());

        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            reinterpret_cast<const unsigned char*>(kLabel),
            sizeof(kLabel) - 1);
        ctx = HASH::sha256_add_to_ctx(ctx, pk_seed, N);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            sl_material.data(),
            sl_material.size());
        HASH::sha256_finalize(ctx, sl.data());
        sl[0] ^= 0x01;
        return sl;
    }

    StatefulSetupArtifacts assemble_stateful_setup_artifacts(
        const StatefulSetupPublicMaterial& public_material,
        const std::vector<unsigned char>& top_stateless_leaves,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q)
    {
        return assemble_stateful_setup_artifacts_common(
            public_material,
            pk_seed,
            nullptr,
            &top_stateless_leaves,
            max_stateful_q);
    }

    StatefulSetupArtifacts assemble_stateful_setup_artifacts(
        const StatefulSetupPublicMaterial& public_material,
        const unsigned char* sl,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q)
    {
        return assemble_stateful_setup_artifacts_common(
            public_material,
            pk_seed,
            sl,
            nullptr,
            max_stateful_q);
    }

    StatefulSetupArtifacts derive_stateful_setup_artifacts(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q)
    {
        std::vector<unsigned char> stateful_chain_cache;
        auto public_material = derive_stateful_setup_public_material(
            sk_seed,
            pk_seed,
            &stateful_chain_cache,
            max_stateful_q);
        auto top_stateless_leaves = derive_top_stateless_leaves(sk_seed, pk_seed);
        auto artifacts = assemble_stateful_setup_artifacts(
            public_material,
            top_stateless_leaves,
            pk_seed,
            max_stateful_q);
        artifacts.stateful_chain_cache = std::move(stateful_chain_cache);
        return artifacts;
    }
}
