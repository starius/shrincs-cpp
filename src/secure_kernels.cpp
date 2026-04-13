#include "mpc/secure_kernels.h"

#include "mpc/stateful_chain_layout.h"
#include "shrincs.h"

namespace MPC
{
    DealerlessSecretShares CleartextSimulatorKernels::sample_secret_shares()
    {
        return sample_dealerless_secret_shares();
    }

    StatefulSetupPublicMaterial CleartextSimulatorKernels::secure_wots_chain_batch(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs,
        std::vector<unsigned char>& share0,
        std::vector<unsigned char>& share1)
    {
        std::vector<unsigned char> clear_cache;
        const auto combined = combine_dealerless_secret_shares(lhs, rhs);
        auto public_material = derive_stateful_setup_public_material_from_share_seeds(
            lhs.wots_start_share_seed.data(),
            rhs.wots_start_share_seed.data(),
            combined.pk_seed.data(),
            &clear_cache);

        share0.resize(clear_cache.size());
        share1.resize(clear_cache.size());

        SHRINCS::generate_random_bytes(share0.data(), share0.size());
        for (size_t i = 0; i < clear_cache.size(); i++)
        {
            share1[i] = share0[i] ^ clear_cache[i];
        }

        return public_material;
    }

    std::vector<unsigned char> CleartextSimulatorKernels::secure_top_xmss_leaf_batch(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs)
    {
        const auto combined = combine_dealerless_secret_shares(lhs, rhs);
        return derive_top_stateless_leaves_from_share_seeds(
            lhs.stateless_seed_share.data(),
            rhs.stateless_seed_share.data(),
            combined.pk_seed.data());
    }

    std::array<unsigned char, R_LEN> CleartextSimulatorKernels::secure_prf_msg(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message)
    {
        auto combined = combine_dealerless_secret_shares(lhs, rhs);

        std::array<unsigned char, N> opt_rand;
        memcpy(opt_rand.data(), pk_seed, N);

        std::array<unsigned char, R_LEN> r;
        prf_msg(
            combined.sk_prf.data(),
            pk_seed,
            opt_rand.data(),
            message.data(),
            message.size(),
            false,
            0,
            R_LEN,
            r.data());

        return r;
    }

    std::vector<unsigned char> CleartextSimulatorKernels::secure_fors_sign(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs,
        const unsigned char* pk_seed,
        const std::array<unsigned char, R_LEN>& r,
        const std::array<uint32_t, K>& indices,
        const std::vector<unsigned char>&)
    {
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

        auto sig = FORS_C::fors_sign_from_share_seeds(
            lhs.stateless_seed_share.data(),
            rhs.stateless_seed_share.data(),
            hash_ctx,
            adrs.data(),
            r.data(),
            indices.data());
        std::vector<unsigned char> out(sig, sig + FORS_SIGN_LEN);
        delete[] sig;
        return out;
    }

    std::array<unsigned char, XMSS_SIGN_LEN>
    CleartextSimulatorKernels::secure_stateless_xmss_sign_layer(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs,
        const unsigned char* pk_seed,
        const unsigned char* pk_root,
        const std::vector<unsigned char>& message,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t leaf_idx,
        const std::vector<unsigned char>& public_tree_leaves)
    {
        const auto combined = combine_dealerless_secret_shares(lhs, rhs);

        std::vector<unsigned char> lhs_starts(L * N);
        std::vector<unsigned char> rhs_starts(L * N);
        std::vector<unsigned char> starts(L * N);
        derive_stateless_wots_start_share_batch(
            lhs.stateless_seed_share.data(),
            pk_seed,
            layer,
            tree_addr,
            leaf_idx,
            lhs_starts.data());
        derive_stateless_wots_start_share_batch(
            rhs.stateless_seed_share.data(),
            pk_seed,
            layer,
            tree_addr,
            leaf_idx,
            rhs_starts.data());
        for (size_t i = 0; i < starts.size(); ++i)
        {
            starts[i] = lhs_starts[i] ^ rhs_starts[i];
        }

        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), layer);
        setTreeAddress(adrs.data(), 0, tree_addr);

        auto wots_sig = WOTS_C::wots_sign_from_starts(
            message.data(),
            message.size(),
            starts.data(),
            combined.sk_prf.data(),
            pk_seed,
            pk_root,
            hash_ctx,
            adrs.data(),
            leaf_idx,
            false,
            true);
        std::array<unsigned char, H_PRIME * N> auth_bytes{};
        unsigned char* auth = auth_bytes.data();
        if (public_tree_leaves.empty())
        {
            derive_stateless_xmss_auth_path_from_share_seeds(
                lhs.stateless_seed_share.data(),
                rhs.stateless_seed_share.data(),
                pk_seed,
                layer,
                tree_addr,
                leaf_idx,
                auth_bytes.data());
        }
        else
        {
            auth = XMSS::xmss_auth_path_from_leaves(
                public_tree_leaves.data(),
                hash_ctx,
                adrs.data(),
                H_PRIME,
                leaf_idx);
        }

        std::array<unsigned char, XMSS_SIGN_LEN> sig{};
        memcpy(sig.data(), wots_sig, WOTS_SIGN_LEN);
        memcpy(sig.data() + WOTS_SIGN_LEN, auth, H_PRIME * N);

        if (!public_tree_leaves.empty())
        {
            delete[] auth;
        }
        delete[] wots_sig;
        return sig;
    }

    SecureKernels& default_secure_kernels()
    {
        static CleartextSimulatorKernels kernels;
        return kernels;
    }
}
