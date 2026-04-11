#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

#include "mpc/libote_prf_msg_gmw.h"
#include "mpc/persistence.h"
#include "mpc/secure_kernels.h"

namespace
{
    void print_usage()
    {
        std::cerr << "Usage:\n";
        std::cerr << "  mpc_simulator_libote setup <directory>\n";
        std::cerr << "  mpc_simulator_libote inspect <directory>\n";
        std::cerr << "  mpc_simulator_libote sign <directory> <sid> <message-hex>\n";
        std::cerr << "  mpc_simulator_libote verify <directory> <message-hex> <signature-hex>\n";
    }

    std::unique_ptr<MPC::SecureKernels> require_libote_backend()
    {
        if (!MPC::libote_prf_msg_gmw_available())
        {
            throw std::runtime_error("libOTe prf_msg backend is not enabled in this build");
        }

        return MPC::make_libote_prf_msg_gmw_kernels();
    }

    void clear_existing_setup_files(const std::filesystem::path& directory)
    {
        std::filesystem::remove(directory / "party0.bin");
        std::filesystem::remove(directory / "party1.bin");
        std::filesystem::remove(directory / "public.bin");
        std::filesystem::remove(directory / "party0.log");
        std::filesystem::remove(directory / "party1.log");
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
        const std::filesystem::path directory = argv[2];

        if (command == "setup")
        {
            if (argc != 3)
            {
                print_usage();
                return 1;
            }

            auto kernels = require_libote_backend();
            std::filesystem::create_directories(directory);
            clear_existing_setup_files(directory);

            auto setup = MPC::simulate_local_setup(
                (directory / "party0.log").string(),
                (directory / "party1.log").string(),
                *kernels);
            MPC::save_local_simulator_setup(directory.string(), setup);

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "directory=" << directory.string() << "\n";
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

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << MPC::local_simulator_inspect(directory.string());
            return 0;
        }

        if (command == "sign")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            auto kernels = require_libote_backend();
            const std::string sid = argv[3];
            auto message = MPC::hex_to_bytes(argv[4]);
            auto setup = MPC::load_local_simulator_setup(directory.string());
            auto result = MPC::simulate_local_stateful_sign(setup, message, sid, *kernels);

            std::cout << "backend=SilentOtTriple_GMW\n";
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
            auto setup = MPC::load_local_simulator_setup(directory.string());
            bool is_valid = SHRINCS::shrincs_verify(message, signature.data(), signature.size(), setup.public_artifacts.pk);

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "key_id=" << setup.key_id << "\n";
            std::cout << "valid=" << (is_valid ? "true" : "false") << "\n";
            return is_valid ? 0 : 2;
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
