#ifndef MPC_SIMULATOR_H
#define MPC_SIMULATOR_H

#include <array>
#include <string>
#include <vector>

#include "mpc/protocol.h"
#include "mpc/secure_kernels.h"
#include "mpc/stateful_setup.h"

namespace MPC
{
    enum class LocalSimulatorMode
    {
        STATEFUL_ONLY,
        FULL
    };

    std::string local_simulator_mode_name(LocalSimulatorMode mode);
    LocalSimulatorMode parse_local_simulator_mode(const std::string& value);

    struct LocalSimulatorPartyState
    {
        DealerlessSecretShares secret_shares;
        std::vector<unsigned char> stateful_chain_cache_share;
        std::string state_log_path;
        std::string stateless_log_path;
    };

    struct LocalSimulatorSetupMetrics
    {
        long long sample_secret_shares_ms = 0;
        long long commitment_check_ms = 0;
        long long stateful_wots_ms = 0;
        long long top_stateless_wots_ms = 0;
        long long public_sl_ms = 0;
        long long public_assembly_ms = 0;
        long long total_ms = 0;
    };

    struct LocalSimulatorSetup
    {
        std::string key_id;
        LocalSimulatorMode mode = LocalSimulatorMode::STATEFUL_ONLY;
        uint32_t max_stateful_q = HSF + 1;
        LocalSimulatorPartyState party0;
        LocalSimulatorPartyState party1;
        StatefulSetupArtifacts public_artifacts;
        LocalSimulatorSetupMetrics metrics;
    };

    struct LocalSignerPrivateState
    {
        uint32_t party_index = 0;
        std::string key_id;
        DealerlessSecretShares secret_shares;
        std::vector<unsigned char> stateful_chain_cache_share;
        std::string state_store_path;
        std::string stateless_store_path;
    };

    struct SharedPublicSetup
    {
        std::string key_id;
        LocalSimulatorMode mode = LocalSimulatorMode::STATEFUL_ONLY;
        uint32_t max_stateful_q = HSF + 1;
        StatefulSetupArtifacts public_artifacts;
    };

    struct LocalSignerSetup
    {
        SharedPublicSetup shared;
        LocalSignerPrivateState local;
    };

    struct LocalSimulatorSignResult
    {
        std::vector<unsigned char> signature;
        uint32_t q;
        std::array<unsigned char, R_LEN> r;
        std::array<unsigned char, N> digest;
        uint32_t ctr;
        std::array<unsigned char, L> msg_digits;
        std::string transcript_hash;
    };

    struct LocalSimulatorStatelessSignMetrics
    {
        long long grind_commit_reveal_ms = 0;
        long long public_prf_derivation_ms = 0;
        long long fors_grind_ms = 0;
        long long transcript_bind_ms = 0;
        long long fors_auth_build_ms = 0;
        long long signature_assembly_ms = 0;
        long long self_verify_ms = 0;
        long long session_consume_ms = 0;
        long long xmss_ht_ms = 0;
        long long total_ms = 0;
        long long fors_kernel_us = 0;
        long long fors_pk_from_sig_us = 0;
        uint32_t fors_grind_iterations = 0;
        std::array<SecureStatelessXmssSignLayerMetrics, D> xmss_layer_metrics{};
        std::array<long long, D> xmss_layer_public_root_us{};
    };

    struct LocalSimulatorStatelessSignResult
    {
        std::vector<unsigned char> signature;
        uint32_t session_ordinal = 0;
        std::array<unsigned char, N> public_prf{};
        std::array<unsigned char, R_LEN> r{};
        std::array<unsigned char, 32> digest{};
        std::array<uint32_t, K> indices{};
        uint32_t ctr = 0;
        std::string transcript_hash;
        LocalSimulatorStatelessSignMetrics metrics;
    };

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        uint32_t max_stateful_q,
        SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        uint32_t max_stateful_q);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path);
    LocalSimulatorSignResult simulate_local_stateful_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid,
        SecureKernels& kernels);
    LocalSimulatorSignResult simulate_local_stateful_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid);
    LocalSimulatorStatelessSignResult simulate_local_stateless_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid,
        SecureKernels& kernels);
    LocalSimulatorStatelessSignResult simulate_local_stateless_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid);
}

#endif
