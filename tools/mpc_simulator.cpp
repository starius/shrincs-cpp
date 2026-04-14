#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <vector>

#include "mpc/persistence.h"

namespace
{
    uint32_t parse_max_stateful_q(const std::string& raw)
    {
        char* end = nullptr;
        const unsigned long parsed = std::strtoul(raw.c_str(), &end, 10);
        if (end == raw.c_str() || *end != '\0' || parsed < 1 ||
            parsed > static_cast<unsigned long>(HSF + 1))
        {
            throw std::runtime_error("max_stateful_q must be an integer in [1, HSF + 1]");
        }

        return static_cast<uint32_t>(parsed);
    }

    void print_usage()
    {
        std::cerr << "Usage:\n";
        std::cerr << "  mpc_simulator setup <directory> [stateful_only|full] [max_stateful_q]\n";
        std::cerr << "  mpc_simulator setup <directory> [max_stateful_q]\n";
        std::cerr << "  mpc_simulator inspect <directory>\n";
        std::cerr << "  mpc_simulator sign <directory> <sid> <message-hex>\n";
        std::cerr << "  mpc_simulator sign-stateless <directory> <sid> <message-hex>\n";
        std::cerr << "  mpc_simulator verify <directory> <message-hex> <signature-hex>\n";
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (argc < 3)
        {
            print_usage();
            return 1;
        }

        const std::string command = argv[1];
        const std::string directory = argv[2];

        if (command == "setup")
        {
            if (argc < 3 || argc > 5)
            {
                print_usage();
                return 1;
            }

            auto mode = MPC::LocalSimulatorMode::STATEFUL_ONLY;
            uint32_t max_stateful_q = HSF + 1;
            if (argc >= 4)
            {
                try
                {
                    mode = MPC::parse_local_simulator_mode(argv[3]);
                    if (argc == 5)
                    {
                        max_stateful_q = parse_max_stateful_q(argv[4]);
                    }
                }
                catch (const std::runtime_error&)
                {
                    if (argc != 4)
                    {
                        throw;
                    }
                    max_stateful_q = parse_max_stateful_q(argv[3]);
                }
            }
            auto setup = MPC::simulate_local_setup(
                (std::filesystem::path(directory) / "party0.log").string(),
                (std::filesystem::path(directory) / "party1.log").string(),
                mode,
                max_stateful_q);
            MPC::save_local_simulator_setup(directory, setup);

            std::cout << "directory=" << directory << "\n";
            std::cout << "mode=" << MPC::local_simulator_mode_name(setup.mode) << "\n";
            std::cout << "max_stateful_q=" << setup.max_stateful_q << "\n";
            std::cout << "key_id=" << setup.key_id << "\n";
            std::cout << "pk_seed=" << MPC::bytes_to_hex(setup.public_artifacts.pk.seed.data(), setup.public_artifacts.pk.seed.size()) << "\n";
            std::cout << "pk_root=" << MPC::bytes_to_hex(setup.public_artifacts.pk.root.data(), setup.public_artifacts.pk.root.size()) << "\n";
            return 0;
        }

        if (command == "inspect")
        {
            if (argc != 3)
            {
                print_usage();
                return 1;
            }

            std::cout << MPC::local_simulator_inspect(directory);
            return 0;
        }

        if (command == "sign")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            const std::string sid = argv[3];
            auto message = MPC::hex_to_bytes(argv[4]);
            auto setup = MPC::load_local_simulator_setup(directory);
            auto result = MPC::simulate_local_stateful_sign(setup, message, sid);

            std::cout << "sid=" << sid << "\n";
            std::cout << "q=" << result.q << "\n";
            std::cout << "transcript_hash=" << result.transcript_hash << "\n";
            std::cout << "signature=" << MPC::bytes_to_hex(result.signature.data(), result.signature.size()) << "\n";
            return 0;
        }

        if (command == "verify")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            auto message = MPC::hex_to_bytes(argv[3]);
            auto signature = MPC::hex_to_bytes(argv[4]);
            auto setup = MPC::load_local_simulator_setup(directory);
            bool is_valid = SHRINCS::shrincs_verify(message, signature.data(), signature.size(), setup.public_artifacts.pk);

            std::cout << "key_id=" << setup.key_id << "\n";
            std::cout << "valid=" << (is_valid ? "true" : "false") << "\n";
            return is_valid ? 0 : 2;
        }

        if (command == "sign-stateless")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            const std::string sid = argv[3];
            auto message = MPC::hex_to_bytes(argv[4]);
            auto setup = MPC::load_local_simulator_setup(directory);
            auto result = MPC::simulate_local_stateless_sign(setup, message, sid);

            std::cout << "sid=" << sid << "\n";
            std::cout << "session_ordinal=" << result.session_ordinal << "\n";
            std::cout << "ctr=" << result.ctr << "\n";
            std::cout << "fors_grind_iterations=" << result.metrics.fors_grind_iterations << "\n";
            std::cout << "transcript_hash=" << result.transcript_hash << "\n";
            std::cout << "signature=" << MPC::bytes_to_hex(result.signature.data(), result.signature.size()) << "\n";
            return 0;
        }

        print_usage();
        return 1;
    }
    catch (const std::exception& e)
    {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
