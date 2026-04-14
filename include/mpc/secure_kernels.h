#ifndef MPC_SECURE_KERNELS_H
#define MPC_SECURE_KERNELS_H

#include <array>
#include <memory>
#include <vector>

#include "mpc/protocol.h"
#include "mpc/stateful_setup.h"

namespace MPC
{
    struct SecureForsSignMetrics
    {
        long long total_us = 0;
    };

    struct SecureStatelessXmssSignLayerMetrics
    {
        long long prf_msg_ms = 0;
        long long wots_prepare_inputs_ms = 0;
        long long start_share_derivation_ms = 0;
        long long leaf_kernel_ms = 0;
        long long leaf_kernel_triple_generation_ms = 0;
        long long leaf_kernel_circuit_eval_ms = 0;
        long long reveal_chain_values_ms = 0;
        long long subtree_build_ms = 0;
        long long auth_path_ms = 0;
        long long total_ms = 0;
    };

    class SecureKernels
    {
        public:
            virtual ~SecureKernels() = default;

            virtual DealerlessSecretShares sample_secret_shares() = 0;
            virtual StatefulSetupPublicMaterial secure_wots_chain_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1,
                uint32_t max_stateful_q) = 0;
            virtual std::vector<unsigned char> secure_top_xmss_leaf_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs) = 0;
            virtual std::array<unsigned char, R_LEN> secure_prf_msg(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) = 0;
            virtual std::vector<unsigned char> secure_fors_sign(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::array<unsigned char, R_LEN>& r,
                const std::array<uint32_t, K>& indices,
                const std::vector<unsigned char>& public_fors_auth_tree,
                SecureForsSignMetrics* metrics = nullptr) = 0;
            virtual std::array<unsigned char, XMSS_SIGN_LEN> secure_stateless_xmss_sign_layer(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const unsigned char* pk_root,
                const std::vector<unsigned char>& message,
                uint32_t layer,
                uint64_t tree_addr,
                uint32_t leaf_idx,
                const std::vector<unsigned char>& public_tree_leaves,
                SecureStatelessXmssSignLayerMetrics* metrics = nullptr) = 0;
    };

    class CleartextSimulatorKernels : public SecureKernels
    {
        public:
            DealerlessSecretShares sample_secret_shares() override;
            StatefulSetupPublicMaterial secure_wots_chain_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1,
                uint32_t max_stateful_q) override;
            std::vector<unsigned char> secure_top_xmss_leaf_batch(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs) override;
            std::array<unsigned char, R_LEN> secure_prf_msg(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) override;
            std::vector<unsigned char> secure_fors_sign(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::array<unsigned char, R_LEN>& r,
                const std::array<uint32_t, K>& indices,
                const std::vector<unsigned char>& public_fors_auth_tree,
                SecureForsSignMetrics* metrics = nullptr) override;
            std::array<unsigned char, XMSS_SIGN_LEN> secure_stateless_xmss_sign_layer(
                const DealerlessSecretShares& lhs,
                const DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const unsigned char* pk_root,
                const std::vector<unsigned char>& message,
                uint32_t layer,
                uint64_t tree_addr,
                uint32_t leaf_idx,
                const std::vector<unsigned char>& public_tree_leaves,
                SecureStatelessXmssSignLayerMetrics* metrics = nullptr) override;
    };

    SecureKernels& default_secure_kernels();
    bool libote_prf_msg_gmw_available();
    std::unique_ptr<SecureKernels> make_libote_prf_msg_gmw_kernels();
}

#endif
