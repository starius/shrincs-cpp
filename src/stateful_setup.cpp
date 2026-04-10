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

    StatefulSetupArtifacts derive_stateful_setup_artifacts(const unsigned char* sk_seed, const unsigned char* pk_seed)
    {
        StatefulSetupArtifacts artifacts;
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
            WOTS_C::wots_chain_cache(sk_seed, hash_ctx, adrs, q, true, artifacts.stateful_chain_cache.data() + chain_cache_offset);

            for (uint32_t i = 0; i < L; i++)
            {
                for (uint32_t step = 0; step < W; step++)
                {
                    size_t cache_offset = stateful_chain_cache_offset(q, i, step);
                    auto digest = sha3_256_digest(artifacts.stateful_chain_cache.data() + cache_offset, N);
                    memcpy(
                        artifacts.stateful_chain_commitments.data() + stateful_chain_commitment_offset(q, i, step),
                        digest.data(),
                        digest.size());
                }

                size_t endpoint_offset = stateful_chain_cache_offset(q, i, W - 1);
                memcpy(endpoints.data() + i * N, artifacts.stateful_chain_cache.data() + endpoint_offset, N);
            }

            auto leaf = WOTS_C::wots_public_key_from_endpoints(endpoints.data(), hash_ctx, adrs, q, true);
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

        std::vector<unsigned char> stateless_chain_cache(L * W * N);
        setLayerAddress(adrs, D - 1);
        setTreeAddress(adrs, 0, 0);
        for (uint32_t idx = 0; idx < (1u << H_PRIME); idx++)
        {
            WOTS_C::wots_chain_cache(sk_seed, hash_ctx, adrs, idx, false, stateless_chain_cache.data());

            for (uint32_t i = 0; i < L; i++)
            {
                memcpy(endpoints.data() + i * N, stateless_chain_cache.data() + (i * W + (W - 1)) * N, N);
            }

            auto leaf = WOTS_C::wots_public_key_from_endpoints(endpoints.data(), hash_ctx, adrs, idx, false);
            memcpy(artifacts.top_stateless_leaves.data() + idx * N, leaf, N);
            delete[] leaf;
        }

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
}
