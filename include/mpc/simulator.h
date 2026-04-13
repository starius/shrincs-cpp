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
        LocalSimulatorPartyState party0;
        LocalSimulatorPartyState party1;
        StatefulSetupArtifacts public_artifacts;
        LocalSimulatorSetupMetrics metrics;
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

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode);
    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path, SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path);
    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid, SecureKernels& kernels);
    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid);
}

#endif
