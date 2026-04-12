#include "mpc/secure_kernels.h"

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
            lhs.wots_start_share_seed.data(),
            rhs.wots_start_share_seed.data(),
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

    SecureKernels& default_secure_kernels()
    {
        static CleartextSimulatorKernels kernels;
        return kernels;
    }
}
