#ifndef MPC_PERSISTENCE_H
#define MPC_PERSISTENCE_H

#include <string>

#include "mpc/simulator.h"

namespace MPC
{
    void save_local_simulator_setup(const std::string& directory, const LocalSimulatorSetup& setup);
    LocalSimulatorSetup load_local_simulator_setup(const std::string& directory);
    std::string local_simulator_inspect(const std::string& directory);
}

#endif
