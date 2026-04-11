#include "mpc/stateful_setup.h"

#include <stdexcept>

namespace MPC
{
    namespace
    {
        void validate_q(uint32_t q)
        {
            if (q < 1 || q > HSF + 1)
            {
                throw std::runtime_error("Invalid stateful q");
            }
        }
    }

    StatefulSetupArtifacts::StatefulSetupArtifacts()
        : stateful_chain_cache((HSF + 1) * L * W * N),
          stateful_chain_commitments((HSF + 1) * L * W * TRANSCRIPT_HASH_LEN),
          stateful_leaves((HSF + 1) * N),
          stateful_auth_cache((HSF + 1) * HSF * N),
          top_stateless_leaves((1u << H_PRIME) * N),
          sf(N),
          sl(N),
          pk()
    {
    }

    StatefulSetupPublicMaterial::StatefulSetupPublicMaterial()
        : stateful_chain_commitments((HSF + 1) * L * W * TRANSCRIPT_HASH_LEN),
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

    void verify_stateful_signature_chain_values(const StatefulSetupArtifacts& artifacts, uint32_t q, const unsigned char* msg_digits, const unsigned char* chain_values)
    {
        if (artifacts.stateful_chain_commitments.size() != static_cast<size_t>(HSF + 1) * L * W * TRANSCRIPT_HASH_LEN)
        {
            throw std::runtime_error("Unexpected stateful chain-commitment size");
        }

        for (uint32_t i = 0; i < L; i++)
        {
            if (msg_digits[i] >= W)
            {
                throw std::runtime_error("Invalid WOTS message digit");
            }

            auto digest = sha3_256_digest(chain_values + i * N, N);
            size_t commitment_offset = stateful_chain_commitment_offset(q, i, msg_digits[i]);
            if (memcmp(digest.data(), artifacts.stateful_chain_commitments.data() + commitment_offset, TRANSCRIPT_HASH_LEN) != 0)
            {
                throw std::runtime_error("Stateful chain-value commitment mismatch");
            }
        }
    }

    StatefulSetupPublicMaterial derive_stateful_setup_public_material(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed,
        std::vector<unsigned char>* stateful_chain_cache_out)
    {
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
        for (uint32_t q = 1; q <= HSF + 1; q++)
        {
            size_t chain_cache_offset = stateful_chain_cache_offset(q, 0, 0);
            WOTS_C::wots_chain_cache(sk_seed, hash_ctx, adrs, q, true, stateful_chain_cache.data() + chain_cache_offset);

            for (uint32_t i = 0; i < L; i++)
            {
                for (uint32_t step = 0; step < W; step++)
                {
                    size_t cache_offset = stateful_chain_cache_offset(q, i, step);
                    auto digest = sha3_256_digest(stateful_chain_cache.data() + cache_offset, N);
                    memcpy(
                        public_material.stateful_chain_commitments.data() + stateful_chain_commitment_offset(q, i, step),
                        digest.data(),
                        digest.size());
                }

                size_t endpoint_offset = stateful_chain_cache_offset(q, i, W - 1);
                memcpy(endpoints.data() + i * N, stateful_chain_cache.data() + endpoint_offset, N);
                memcpy(
                    public_material.stateful_endpoints.data() + stateful_endpoint_offset(q, i),
                    endpoints.data() + i * N,
                    N);
            }
        }

        delete[] adrs;

        if (stateful_chain_cache_out != nullptr)
        {
            *stateful_chain_cache_out = std::move(stateful_chain_cache);
        }

        return public_material;
    }

    std::array<unsigned char, N> derive_top_stateless_leaf_from_endpoints(
        const unsigned char* endpoints,
        const unsigned char* pk_seed,
        uint32_t idx)
    {
        std::array<unsigned char, N> leaf_bytes{};
        unsigned char* adrs = new unsigned char[32]();

        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

        setLayerAddress(adrs, D - 1);
        setTreeAddress(adrs, 0, 0);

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

    std::vector<unsigned char> derive_top_stateless_leaves(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed)
    {
        std::vector<unsigned char> top_stateless_leaves((1u << H_PRIME) * N);
        std::vector<unsigned char> stateless_chain_cache(L * W * N);
        std::vector<unsigned char> endpoints(L * N);

        unsigned char* adrs = new unsigned char[32]();
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

        setLayerAddress(adrs, D - 1);
        setTreeAddress(adrs, 0, 0);
        for (uint32_t idx = 0; idx < (1u << H_PRIME); idx++)
        {
            WOTS_C::wots_chain_cache(sk_seed, hash_ctx, adrs, idx, false, stateless_chain_cache.data());
            for (uint32_t i = 0; i < L; i++)
            {
                memcpy(endpoints.data() + i * N, stateless_chain_cache.data() + (i * W + (W - 1)) * N, N);
            }

            const auto leaf = derive_top_stateless_leaf_from_endpoints(
                endpoints.data(),
                pk_seed,
                idx);
            memcpy(top_stateless_leaves.data() + idx * N, leaf.data(), N);
        }

        delete[] adrs;
        return top_stateless_leaves;
    }

    StatefulSetupArtifacts assemble_stateful_setup_artifacts(
        const StatefulSetupPublicMaterial& public_material,
        const std::vector<unsigned char>& top_stateless_leaves,
        const unsigned char* pk_seed)
    {
        if (public_material.stateful_chain_commitments.size() != static_cast<size_t>(HSF + 1) * L * W * TRANSCRIPT_HASH_LEN ||
            public_material.stateful_endpoints.size() != static_cast<size_t>(HSF + 1) * L * N)
        {
            throw std::runtime_error("Unexpected public setup material size");
        }
        if (top_stateless_leaves.size() != static_cast<size_t>(1u << H_PRIME) * N)
        {
            throw std::runtime_error("Unexpected top stateless leaf material size");
        }

        StatefulSetupArtifacts artifacts;
        artifacts.stateful_chain_commitments = public_material.stateful_chain_commitments;
        artifacts.top_stateless_leaves = top_stateless_leaves;

        unsigned char* adrs = new unsigned char[32]();
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
        hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 16);

        setLayerAddress(adrs, 0);
        setTreeAddress(adrs, 0, 0);
        for (uint32_t q = 1; q <= HSF + 1; q++)
        {
            auto leaf = WOTS_C::wots_public_key_from_endpoints(
                public_material.stateful_endpoints.data() + stateful_endpoint_offset(q, 0),
                hash_ctx,
                adrs,
                q,
                true);
            memcpy(artifacts.stateful_leaves.data() + (q - 1) * N, leaf, N);
            delete[] leaf;
        }

        auto sf = UXMSS::uxmss_root_from_leaves(artifacts.stateful_leaves.data(), hash_ctx, adrs);
        memcpy(artifacts.sf.data(), sf, N);
        delete[] sf;

        for (uint32_t q = 1; q <= HSF + 1; q++)
        {
            auto auth = UXMSS::uxmss_auth_path_from_leaves(artifacts.stateful_leaves.data(), hash_ctx, adrs, q);
            memcpy(artifacts.stateful_auth_cache.data() + stateful_auth_cache_offset(q), auth, stateful_auth_length(q) * N);
            delete[] auth;
        }

        setLayerAddress(adrs, D - 1);
        setTreeAddress(adrs, 0, 0);
        auto sl = XMSS::xmss_root_from_leaves(artifacts.top_stateless_leaves.data(), hash_ctx, adrs, H_PRIME);
        memcpy(artifacts.sl.data(), sl, N);
        delete[] sl;

        memcpy(artifacts.pk.seed.data(), pk_seed, N);

        setLayerAddress(adrs, 0);
        setTreeAddress(adrs, 0, 0);
        setTypeAndClear(adrs, ROOT);
        auto root_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs, 32);
        root_ctx = HASH::sha256_add_to_ctx(root_ctx, artifacts.sf.data(), N);
        root_ctx = HASH::sha256_add_to_ctx(root_ctx, artifacts.sl.data(), N);
        HASH::sha256_finalize(root_ctx, artifacts.pk.root.data());

        delete[] adrs;
        return artifacts;
    }

    StatefulSetupArtifacts derive_stateful_setup_artifacts(const unsigned char* sk_seed, const unsigned char* pk_seed)
    {
        std::vector<unsigned char> stateful_chain_cache;
        auto public_material = derive_stateful_setup_public_material(sk_seed, pk_seed, &stateful_chain_cache);
        auto top_stateless_leaves = derive_top_stateless_leaves(sk_seed, pk_seed);
        auto artifacts = assemble_stateful_setup_artifacts(public_material, top_stateless_leaves, pk_seed);
        artifacts.stateful_chain_cache = std::move(stateful_chain_cache);
        return artifacts;
    }
}
