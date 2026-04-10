#include "mpc/secure_kernels.h"

#include "shrincs.h"

namespace MPC
{
    DealerlessSeedShares CleartextSimulatorKernels::sample_seed_shares()
    {
        return sample_dealerless_seed_shares();
    }

    void CleartextSimulatorKernels::split_stateful_chain_cache(
        const std::vector<unsigned char>& clear_cache,
        std::vector<unsigned char>& share0,
        std::vector<unsigned char>& share1)
    {
        share0.resize(clear_cache.size());
        share1.resize(clear_cache.size());

        SHRINCS::generate_random_bytes(share0.data(), share0.size());
        for (size_t i = 0; i < clear_cache.size(); i++)
        {
            share1[i] = share0[i] ^ clear_cache[i];
        }
    }

    std::array<unsigned char, R_LEN> CleartextSimulatorKernels::secure_prf_msg(
        const DealerlessSeedShares& lhs,
        const DealerlessSeedShares& rhs,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message)
    {
        auto combined = combine_dealerless_seed_shares(lhs, rhs);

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
