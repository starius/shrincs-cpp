#include <array>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <cstring>
#include <vector>

#include "mpc/libote_prf_msg_gmw.h"
#include "mpc/persistence.h"
#include "mpc/protocol.h"
#include "mpc/state_store.h"
#include "shrincs.h"

namespace
{
    void print_usage()
    {
        std::cerr << "Usage:\n";
        std::cerr << "  mpc_prf_msg_gmw [prf-smoke]\n";
        std::cerr << "  mpc_prf_msg_gmw sign <state_dir> <sid> <32-byte-hex-message>\n";
        std::cerr << "  mpc_prf_msg_gmw wrong-share-burn <state_dir> <sid> <32-byte-hex-message>\n";
    }

    std::array<unsigned char, R_LEN> prf_msg_reference(
        const std::array<unsigned char, N>& sk_prf,
        const std::array<unsigned char, N>& pk_seed,
        const std::vector<unsigned char>& message)
    {
        std::array<unsigned char, N> opt_rand;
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

    int run_prf_smoke()
    {
        std::array<unsigned char, N> left_share{};
        std::array<unsigned char, N> right_share{};
        std::array<unsigned char, N> sk_prf{};
        std::array<unsigned char, N> pk_seed{};
        std::vector<unsigned char> message(32);

        for (std::size_t i = 0; i < sk_prf.size(); ++i)
        {
            sk_prf[i] = static_cast<unsigned char>(0x80 + i);
            left_share[i] = static_cast<unsigned char>(0x11 + 3 * i);
            right_share[i] = static_cast<unsigned char>(left_share[i] ^ sk_prf[i]);
            pk_seed[i] = static_cast<unsigned char>(0x40 + i);
        }
        for (std::size_t i = 0; i < message.size(); ++i)
        {
            message[i] = static_cast<unsigned char>(0xa0 + i);
        }

        MPC::LibOtePrfMsgGmwMetrics metrics{};
        const auto actual = MPC::libote_secure_prf_msg_gmw(left_share, right_share, pk_seed.data(), message, &metrics);
        const auto expected = prf_msg_reference(sk_prf, pk_seed, message);

        if (actual != expected)
        {
            throw std::runtime_error("gmw prf_msg output mismatch");
        }

        std::cout << "triple_security=malicious\n";
        std::cout << "base_ot=MR_KYBER\n";
        std::cout << "backend=SilentOtTriple_GMW\n";
        std::cout << "prf_msg=ok\n";
        std::cout << "triples_used=" << metrics.triples_used << '\n';
        std::cout << "triples_budget=" << metrics.triples_budget << '\n';
        std::cout << "base_ot_network_bytes=" << metrics.base_ot_network_bytes << '\n';
        std::cout << "triple_ot_network_bytes=" << metrics.triple_ot_network_bytes << '\n';
        std::cout << "total_network_bytes=" << metrics.total_network_bytes << '\n';
        std::cout << "base_ot_ms=" << metrics.base_ot_ms << '\n';
        std::cout << "triple_ot_expand_ms=" << metrics.triple_ot_expand_ms << '\n';
        std::cout << "triple_materialize_ms=" << metrics.triple_materialize_ms << '\n';
        std::cout << "triple_generation_ms=" << metrics.triple_generation_ms << '\n';
        std::cout << "circuit_eval_ms=" << metrics.circuit_eval_ms << '\n';
        std::cout << "total_ms=" << metrics.total_ms << '\n';
        return 0;
    }

    MPC::LocalSimulatorSetup setup_with_real_backend(const std::filesystem::path& root, MPC::SecureKernels& kernels)
    {
        std::filesystem::create_directories(root);
        std::filesystem::remove(root / "party0.log");
        std::filesystem::remove(root / "party1.log");
        std::filesystem::remove(root / "party0.bin");
        std::filesystem::remove(root / "party1.bin");
        std::filesystem::remove(root / "public.bin");
        const auto party0_path = (root / "party0.log").string();
        const auto party1_path = (root / "party1.log").string();
        auto setup = MPC::simulate_local_setup(party0_path, party1_path, kernels);
        MPC::save_local_simulator_setup(root.string(), setup);
        return setup;
    }

    int run_sign(const std::string& state_dir, const std::string& sid, const std::string& message_hex)
    {
        auto message = MPC::hex_to_bytes(message_hex);
        if (message.size() != 32)
        {
            throw std::runtime_error("sign mode expects a 32-byte message hex string");
        }

        auto kernels = MPC::make_libote_prf_msg_gmw_kernels();
        auto setup = setup_with_real_backend(state_dir, *kernels);
        auto result = MPC::simulate_local_stateful_sign(setup, message, sid, *kernels);

        std::cout << "backend=SilentOtTriple_GMW\n";
        std::cout << "mode=stateful_sign\n";
        std::cout << "key_id=" << setup.key_id << '\n';
        std::cout << "sid=" << sid << '\n';
        std::cout << "q=" << result.q << '\n';
        std::cout << "transcript_hash=" << result.transcript_hash << '\n';
        std::cout << "signature_len=" << result.signature.size() << '\n';
        std::cout << "signature_hex=" << MPC::bytes_to_hex(result.signature.data(), result.signature.size()) << '\n';
        return 0;
    }

    std::size_t compute_bad_offset(
        const MPC::LocalSimulatorSetup& setup,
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
            1,
            true,
            false,
            digest,
            &ctr,
            msg_digits);

        return MPC::stateful_chain_cache_offset(1, 0, msg_digits[0]);
    }

    int run_wrong_share_burn(const std::string& state_dir, const std::string& sid, const std::string& message_hex)
    {
        auto message = MPC::hex_to_bytes(message_hex);
        if (message.size() != 32)
        {
            throw std::runtime_error("wrong-share-burn mode expects a 32-byte message hex string");
        }

        auto kernels = MPC::make_libote_prf_msg_gmw_kernels();
        auto setup = setup_with_real_backend(state_dir, *kernels);

        const auto bad_offset = compute_bad_offset(setup, message);
        setup.party0.stateful_chain_cache_share[bad_offset] ^= 0x01;

        bool saw_failure = false;
        try
        {
            (void)MPC::simulate_local_stateful_sign(setup, message, sid, *kernels);
        }
        catch (const std::exception& ex)
        {
            saw_failure = true;
            std::cout << "expected_failure=" << ex.what() << '\n';
        }

        if (!saw_failure)
        {
            throw std::runtime_error("wrong-share-burn unexpectedly produced a signature");
        }

        const auto party0_path = (std::filesystem::path(state_dir) / "party0.log").string();
        const auto party1_path = (std::filesystem::path(state_dir) / "party1.log").string();
        MPC::StatefulSigningStore store0(party0_path);
        MPC::StatefulSigningStore store1(party1_path);

        if (store0.sessions().size() != 1 || store1.sessions().size() != 1)
        {
            throw std::runtime_error("wrong-share-burn expected exactly one session in each state log");
        }
        if (store0.sessions()[0].status != MPC::SessionStatus::BURNED ||
            store1.sessions()[0].status != MPC::SessionStatus::BURNED)
        {
            throw std::runtime_error("wrong-share-burn expected both sessions to be burned");
        }
        if (!store0.sessions()[0].transcript_hash.has_value() || !store1.sessions()[0].transcript_hash.has_value())
        {
            throw std::runtime_error("wrong-share-burn expected transcript hashes to remain bound after late failure");
        }
        if (*store0.sessions()[0].transcript_hash != *store1.sessions()[0].transcript_hash)
        {
            throw std::runtime_error("wrong-share-burn expected matching transcript hashes across parties");
        }

        std::cout << "backend=SilentOtTriple_GMW\n";
        std::cout << "mode=wrong_share_burn\n";
        std::cout << "sid=" << sid << '\n';
        std::cout << "party0_status=burned\n";
        std::cout << "party1_status=burned\n";
        std::cout << "transcript_hash=" << *store0.sessions()[0].transcript_hash << '\n';
        std::cout << "party0_next_q=" << store0.next_q() << '\n';
        std::cout << "party1_next_q=" << store1.next_q() << '\n';
        return 0;
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (!MPC::libote_prf_msg_gmw_available())
        {
            throw std::runtime_error("libOTe prf_msg backend is not enabled in this build");
        }

        if (argc == 1 || std::string(argv[1]) == "prf-smoke")
        {
            if (argc != 1 && argc != 2)
            {
                print_usage();
                return 1;
            }
            return run_prf_smoke();
        }

        if (std::string(argv[1]) == "sign")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }
            return run_sign(argv[2], argv[3], argv[4]);
        }

        if (std::string(argv[1]) == "wrong-share-burn")
        {
            if (argc != 5)
            {
                print_usage();
                return 1;
            }
            return run_wrong_share_burn(argv[2], argv[3], argv[4]);
        }

        print_usage();
        return 1;
    }
    catch (const std::exception& ex)
    {
        std::cerr << "mpc_prf_msg_gmw failed: " << ex.what() << '\n';
        return 1;
    }
}
