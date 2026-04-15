#include <array>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <memory>
#include <stdexcept>
#include <vector>

#include "mpc/libote_prf_msg_gmw.h"
#include "mpc/persistence.h"
#include "mpc/protocol.h"
#include "mpc/secure_kernels.h"
#include "mpc/state_store.h"
#include "shrincs.h"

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
        std::cerr << "  mpc_simulator_libote setup <directory> [stateful_only|full] [max_stateful_q]\n";
        std::cerr << "  mpc_simulator_libote setup <directory> [max_stateful_q]\n";
        std::cerr << "  mpc_simulator_libote setup-split <public-dir> <party0-dir> <party1-dir> [stateful_only|full] [max_stateful_q]\n";
        std::cerr << "  mpc_simulator_libote inspect <directory>\n";
        std::cerr << "  mpc_simulator_libote inspect-public <public-dir>\n";
        std::cerr << "  mpc_simulator_libote inspect-signer <public-dir> <private-dir>\n";
        std::cerr << "  mpc_simulator_libote sign <directory> <sid> <message-hex>\n";
        std::cerr << "  mpc_simulator_libote sign-stateless <directory> <sid> <message-hex>\n";
        std::cerr << "  mpc_simulator_libote verify <directory> <message-hex> <signature-hex>\n";
        std::cerr << "  mpc_simulator_libote wrong-share-burn <directory> <sid> <message-hex>\n";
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
        std::filesystem::remove(directory / "mode.txt");
        std::filesystem::remove(directory / "max_stateful_q.txt");
        std::filesystem::remove(directory / "party0.log");
        std::filesystem::remove(directory / "party1.log");
        std::filesystem::remove(directory / "party0.stateless.log");
        std::filesystem::remove(directory / "party1.stateless.log");
    }

    void clear_existing_shared_public_files(
        const std::filesystem::path& directory)
    {
        std::filesystem::remove(directory / "public.bin");
        std::filesystem::remove(directory / "mode.txt");
        std::filesystem::remove(directory / "max_stateful_q.txt");
        std::filesystem::remove(directory / "key_id.txt");
    }

    void clear_existing_signer_private_files(
        const std::filesystem::path& directory)
    {
        std::filesystem::remove(directory / "private.bin");
        std::filesystem::remove(directory / "party_index.txt");
        std::filesystem::remove(directory / "key_id.txt");
        std::filesystem::remove(directory / "stateful.log");
        std::filesystem::remove(directory / "stateless.log");
    }

    std::array<unsigned char, R_LEN> prf_msg_reference(
        const std::array<unsigned char, N>& sk_prf,
        const std::array<unsigned char, N>& pk_seed,
        const std::vector<unsigned char>& message)
    {
        std::array<unsigned char, N> opt_rand{};
        std::memcpy(opt_rand.data(), pk_seed.data(), N);

        std::array<unsigned char, R_LEN> out{};
        prf_msg(
            sk_prf.data(),
            pk_seed.data(),
            opt_rand.data(),
            message.data(),
            message.size(),
            false,
            0,
            R_LEN,
            out.data());
        return out;
    }

    std::size_t compute_bad_offset(
        const MPC::LocalSimulatorSetup& setup,
        uint32_t q,
        const std::vector<unsigned char>& message)
    {
        auto combined = MPC::combine_dealerless_secret_shares(
            setup.party0.secret_shares,
            setup.party1.secret_shares);
        std::array<unsigned char, N> pk_seed{};
        std::memcpy(pk_seed.data(), setup.public_artifacts.pk.seed.data(), N);
        const auto r = prf_msg_reference(combined.sk_prf, pk_seed, message);

        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, setup.public_artifacts.pk.seed.data(), N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), 0);
        setTreeAddress(adrs.data(), 0, 0);

        unsigned char digest[N];
        unsigned char msg_digits[L];
        uint32_t ctr = 0;
        WOTS_C::wots_prepare_signature_inputs(
            message.data(),
            message.size(),
            r.data(),
            setup.public_artifacts.pk.seed.data(),
            setup.public_artifacts.pk.root.data(),
            adrs.data(),
            q,
            true,
            false,
            digest,
            &ctr,
            msg_digits);

        return MPC::stateful_chain_cache_offset(q, 0, msg_digits[0]);
    }

    std::optional<MPC::SessionRecord> find_session_by_sid(
        const MPC::StatefulSigningStore& store,
        const std::string& sid)
    {
        for (const auto& session : store.sessions())
        {
            if (session.sid == sid)
            {
                return session;
            }
        }

        return std::nullopt;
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
            if (argc < 3 || argc > 5)
            {
                print_usage();
                return 1;
            }

            auto kernels = require_libote_backend();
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
            std::filesystem::create_directories(directory);
            clear_existing_setup_files(directory);

            auto setup = MPC::simulate_local_setup(
                (directory / "party0.log").string(),
                (directory / "party1.log").string(),
                mode,
                max_stateful_q,
                *kernels);
            MPC::save_local_simulator_setup(directory.string(), setup);

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "directory=" << directory.string() << "\n";
            std::cout << "mode=" << MPC::local_simulator_mode_name(setup.mode) << "\n";
            std::cout << "max_stateful_q=" << setup.max_stateful_q << "\n";
            std::cout << "key_id=" << setup.key_id << "\n";
            std::cout << "sample_secret_shares_ms=" << setup.metrics.sample_secret_shares_ms << "\n";
            std::cout << "commitment_check_ms=" << setup.metrics.commitment_check_ms << "\n";
            std::cout << "stateful_wots_ms=" << setup.metrics.stateful_wots_ms << "\n";
            std::cout << "top_stateless_wots_ms=" << setup.metrics.top_stateless_wots_ms << "\n";
            std::cout << "public_sl_ms=" << setup.metrics.public_sl_ms << "\n";
            std::cout << "public_assembly_ms=" << setup.metrics.public_assembly_ms << "\n";
            std::cout << "setup_total_ms=" << setup.metrics.total_ms << "\n";
            std::cout << "pk_seed=" << MPC::bytes_to_hex(setup.public_artifacts.pk.seed.data(), setup.public_artifacts.pk.seed.size()) << "\n";
            std::cout << "pk_root=" << MPC::bytes_to_hex(setup.public_artifacts.pk.root.data(), setup.public_artifacts.pk.root.size()) << "\n";
            return 0;
        }

        if (command == "setup-split")
        {
            if (argc < 5 || argc > 7)
            {
                print_usage();
                return 1;
            }

            auto kernels = require_libote_backend();
            const std::filesystem::path public_directory = argv[2];
            const std::filesystem::path party0_directory = argv[3];
            const std::filesystem::path party1_directory = argv[4];
            auto mode = MPC::LocalSimulatorMode::STATEFUL_ONLY;
            uint32_t max_stateful_q = HSF + 1;
            if (argc >= 6)
            {
                try
                {
                    mode = MPC::parse_local_simulator_mode(argv[5]);
                    if (argc == 7)
                    {
                        max_stateful_q = parse_max_stateful_q(argv[6]);
                    }
                }
                catch (const std::runtime_error&)
                {
                    if (argc != 6)
                    {
                        throw;
                    }
                    max_stateful_q = parse_max_stateful_q(argv[5]);
                }
            }

            std::filesystem::create_directories(public_directory);
            std::filesystem::create_directories(party0_directory);
            std::filesystem::create_directories(party1_directory);
            clear_existing_shared_public_files(public_directory);
            clear_existing_signer_private_files(party0_directory);
            clear_existing_signer_private_files(party1_directory);
            const auto import_party0_log =
                (party0_directory / "import-party0.log").string();
            const auto import_party1_log =
                (party1_directory / "import-party1.log").string();
            std::filesystem::remove(import_party0_log);
            std::filesystem::remove(import_party1_log);
            std::filesystem::remove(import_party0_log + ".stateless");
            std::filesystem::remove(import_party1_log + ".stateless");

            auto setup = MPC::simulate_local_setup(
                import_party0_log,
                import_party1_log,
                mode,
                max_stateful_q,
                *kernels);
            std::filesystem::remove(import_party0_log);
            std::filesystem::remove(import_party1_log);
            std::filesystem::remove(import_party0_log + ".stateless");
            std::filesystem::remove(import_party1_log + ".stateless");
            MPC::save_split_local_simulator_setup(
                public_directory.string(),
                party0_directory.string(),
                party1_directory.string(),
                setup);

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "public_directory=" << public_directory.string()
                      << "\n";
            std::cout << "party0_directory=" << party0_directory.string()
                      << "\n";
            std::cout << "party1_directory=" << party1_directory.string()
                      << "\n";
            std::cout << "mode="
                      << MPC::local_simulator_mode_name(setup.mode) << "\n";
            std::cout << "max_stateful_q=" << setup.max_stateful_q << "\n";
            std::cout << "key_id=" << setup.key_id << "\n";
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

        if (command == "inspect-public")
        {
            if (argc != 3)
            {
                print_usage();
                return 1;
            }

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << MPC::shared_public_setup_inspect(directory.string());
            return 0;
        }

        if (command == "inspect-signer")
        {
            if (argc != 4)
            {
                print_usage();
                return 1;
            }

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << MPC::local_signer_setup_inspect(
                directory.string(),
                argv[3]);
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

        if (command == "sign-stateless")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            const std::string sid = argv[3];
            auto message = MPC::hex_to_bytes(argv[4]);
            auto setup = MPC::load_local_simulator_setup(directory.string());
            auto kernels = require_libote_backend();
            auto result = MPC::simulate_local_stateless_sign(setup, message, sid, *kernels);

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "sid=" << sid << "\n";
            std::cout << "session_ordinal=" << result.session_ordinal << "\n";
            std::cout << "ctr=" << result.ctr << "\n";
            std::cout << "fors_grind_iterations=" << result.metrics.fors_grind_iterations << "\n";
            std::cout << "transcript_hash=" << result.transcript_hash << "\n";
            std::cout << "grind_commit_reveal_ms=" << result.metrics.grind_commit_reveal_ms << "\n";
            std::cout << "public_prf_derivation_ms=" << result.metrics.public_prf_derivation_ms << "\n";
            std::cout << "fors_grind_ms=" << result.metrics.fors_grind_ms << "\n";
            std::cout << "transcript_bind_ms=" << result.metrics.transcript_bind_ms << "\n";
            std::cout << "fors_auth_build_ms=" << result.metrics.fors_auth_build_ms << "\n";
            std::cout << "fors_kernel_us=" << result.metrics.fors_kernel_us << "\n";
            std::cout << "fors_pk_from_sig_us=" << result.metrics.fors_pk_from_sig_us << "\n";
            std::cout << "xmss_ht_ms=" << result.metrics.xmss_ht_ms << "\n";
            for (uint32_t layer = 0; layer < D; ++layer)
            {
                const auto& layer_metrics = result.metrics.xmss_layer_metrics[layer];
                std::cout << "xmss_layer" << layer << "_total_ms=" << layer_metrics.total_ms << "\n";
                std::cout << "xmss_layer" << layer << "_prf_msg_ms=" << layer_metrics.prf_msg_ms << "\n";
                std::cout << "xmss_layer" << layer << "_wots_prepare_inputs_ms=" << layer_metrics.wots_prepare_inputs_ms << "\n";
                std::cout << "xmss_layer" << layer << "_start_share_derivation_ms=" << layer_metrics.start_share_derivation_ms << "\n";
                std::cout << "xmss_layer" << layer << "_leaf_kernel_ms=" << layer_metrics.leaf_kernel_ms << "\n";
                std::cout << "xmss_layer" << layer << "_leaf_triple_generation_ms=" << layer_metrics.leaf_kernel_triple_generation_ms << "\n";
                std::cout << "xmss_layer" << layer << "_leaf_circuit_eval_ms=" << layer_metrics.leaf_kernel_circuit_eval_ms << "\n";
                std::cout << "xmss_layer" << layer << "_reveal_chain_values_ms=" << layer_metrics.reveal_chain_values_ms << "\n";
                std::cout << "xmss_layer" << layer << "_subtree_build_ms=" << layer_metrics.subtree_build_ms << "\n";
                std::cout << "xmss_layer" << layer << "_auth_path_ms=" << layer_metrics.auth_path_ms << "\n";
                std::cout << "xmss_layer" << layer << "_public_root_us=" << result.metrics.xmss_layer_public_root_us[layer] << "\n";
            }
            std::cout << "signature_assembly_ms=" << result.metrics.signature_assembly_ms << "\n";
            std::cout << "self_verify_ms=" << result.metrics.self_verify_ms << "\n";
            std::cout << "session_consume_ms=" << result.metrics.session_consume_ms << "\n";
            std::cout << "stateless_sign_total_ms=" << result.metrics.total_ms << "\n";
            std::cout << "signature=" << MPC::bytes_to_hex(result.signature.data(), result.signature.size()) << "\n";
            return 0;
        }

        if (command == "wrong-share-burn")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }

            auto kernels = require_libote_backend();
            const std::string sid = argv[3];
            auto message = MPC::hex_to_bytes(argv[4]);
            if (message.size() != 32)
            {
                throw std::runtime_error("wrong-share-burn expects a 32-byte message hex string");
            }

            auto setup = MPC::load_local_simulator_setup(directory.string());
            MPC::StatefulSigningStore pre_store0((directory / "party0.log").string());
            const auto q = pre_store0.next_q();
            const auto bad_offset = compute_bad_offset(setup, q, message);
            setup.party0.stateful_chain_cache_share[bad_offset] ^= 0x01;

            bool saw_failure = false;
            try
            {
                (void)MPC::simulate_local_stateful_sign(setup, message, sid, *kernels);
            }
            catch (const std::exception& ex)
            {
                saw_failure = true;
                std::cout << "expected_failure=" << ex.what() << "\n";
            }

            if (!saw_failure)
            {
                throw std::runtime_error("wrong-share-burn unexpectedly produced a signature");
            }

            MPC::StatefulSigningStore store0((directory / "party0.log").string());
            MPC::StatefulSigningStore store1((directory / "party1.log").string());

            auto session0 = find_session_by_sid(store0, sid);
            auto session1 = find_session_by_sid(store1, sid);
            if (!session0.has_value() || !session1.has_value())
            {
                throw std::runtime_error("wrong-share-burn expected the burned session in each state log");
            }
            if (session0->status != MPC::SessionStatus::BURNED ||
                session1->status != MPC::SessionStatus::BURNED)
            {
                throw std::runtime_error("wrong-share-burn expected both sessions to be burned");
            }
            if (!session0->transcript_hash.has_value() || !session1->transcript_hash.has_value())
            {
                throw std::runtime_error("wrong-share-burn expected transcript hashes to remain bound after late failure");
            }
            if (*session0->transcript_hash != *session1->transcript_hash)
            {
                throw std::runtime_error("wrong-share-burn expected matching transcript hashes across parties");
            }

            std::cout << "backend=SilentOtTriple_GMW\n";
            std::cout << "sid=" << sid << "\n";
            std::cout << "mode=wrong_share_burn\n";
            std::cout << "party0_status=burned\n";
            std::cout << "party1_status=burned\n";
            std::cout << "transcript_hash=" << *session0->transcript_hash << "\n";
            std::cout << "party0_next_q=" << store0.next_q() << "\n";
            std::cout << "party1_next_q=" << store1.next_q() << "\n";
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
