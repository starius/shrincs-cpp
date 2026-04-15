#ifndef MPC_PERSISTENCE_H
#define MPC_PERSISTENCE_H

#include <string>

#include "mpc/simulator.h"

namespace MPC
{
    SharedPublicSetup extract_shared_public_setup(
        const LocalSimulatorSetup& setup);
    LocalSignerPrivateState extract_local_signer_private_state(
        const LocalSimulatorSetup& setup,
        uint32_t party_index);

    void save_local_simulator_setup(const std::string& directory, const LocalSimulatorSetup& setup);
    LocalSimulatorSetup load_local_simulator_setup(const std::string& directory);
    std::string local_simulator_inspect(const std::string& directory);

    void save_shared_public_setup(
        const std::string& directory,
        const SharedPublicSetup& setup);
    void save_shared_public_setup(
        const std::string& directory,
        const LocalSimulatorSetup& setup);
    SharedPublicSetup load_shared_public_setup(const std::string& directory);
    std::string shared_public_setup_inspect(const std::string& directory);

    void save_local_signer_private_state(
        const std::string& directory,
        const LocalSignerPrivateState& state);
    void save_local_signer_private_state(
        const std::string& directory,
        const LocalSimulatorSetup& setup,
        uint32_t party_index);
    LocalSignerPrivateState load_local_signer_private_state(
        const std::string& directory);
    std::string local_signer_private_state_inspect(const std::string& directory);

    void save_split_local_simulator_setup(
        const std::string& public_directory,
        const std::string& party0_directory,
        const std::string& party1_directory,
        const LocalSimulatorSetup& setup);
    LocalSignerSetup load_local_signer_setup(
        const std::string& public_directory,
        const std::string& private_directory);
    std::string local_signer_setup_inspect(
        const std::string& public_directory,
        const std::string& private_directory);
}

#endif
