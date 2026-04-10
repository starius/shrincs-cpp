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
    struct LocalSimulatorPartyState
    {
        DealerlessSeedShares seed_shares;
        std::vector<unsigned char> stateful_chain_cache_share;
        std::string state_log_path;
    };

    struct LocalSimulatorSetup
    {
        std::string key_id;
        LocalSimulatorPartyState party0;
        LocalSimulatorPartyState party1;
        StatefulSetupArtifacts public_artifacts;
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

    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path, SecureKernels& kernels);
    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path);
    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid, SecureKernels& kernels);
    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid);
}

#endif
