#ifndef MPC_SECURE_KERNELS_H
#define MPC_SECURE_KERNELS_H

#include <array>
#include <memory>
#include <vector>

#include "mpc/protocol.h"
#include "mpc/stateful_setup.h"

namespace MPC
{
    class SecureKernels
    {
        public:
            virtual ~SecureKernels() = default;

            virtual DealerlessSecretShares sample_secret_shares() = 0;
            virtual StatefulSetupPublicMaterial secure_wots_chain_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1) = 0;
            virtual std::vector<unsigned char> secure_top_xmss_leaf_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs) = 0;
            virtual std::array<unsigned char, R_LEN> secure_prf_msg(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) = 0;
    };

    class CleartextSimulatorKernels : public SecureKernels
    {
        public:
            DealerlessSecretShares sample_secret_shares() override;
            StatefulSetupPublicMaterial secure_wots_chain_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1) override;
            std::vector<unsigned char> secure_top_xmss_leaf_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs) override;
            std::array<unsigned char, R_LEN> secure_prf_msg(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) override;
    };

    SecureKernels& default_secure_kernels();
    bool libote_prf_msg_gmw_available();
    std::unique_ptr<SecureKernels> make_libote_prf_msg_gmw_kernels();
}

#endif
