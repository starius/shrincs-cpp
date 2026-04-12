#include <array>
#include <cstring>
#include <iostream>
#include <string>
#include <stdexcept>
#include <vector>

#include "mpc/libote_stateful_leaf_gmw.h"
#include "mpc/stateful_chain_layout.h"
#include "shrincs.h"

namespace
{
    void print_usage()
    {
        std::cerr << "Usage:\n";
        std::cerr << "  mpc_stateful_leaf_gmw [leaf-smoke [q]]\n";
    }

    int run_leaf_smoke(uint32_t q)
    {
        std::array<unsigned char, N> left_start_share_seed{};
        std::array<unsigned char, N> right_start_share_seed{};
        std::array<unsigned char, N> pk_seed{};
        std::vector<unsigned char> left_start_shares(L * N);
        std::vector<unsigned char> right_start_shares(L * N);
        std::vector<unsigned char> combined_starts(L * N);

        for (std::size_t i = 0; i < N; ++i)
        {
            left_start_share_seed[i] = static_cast<unsigned char>(0x13 + 5 * i);
            right_start_share_seed[i] = static_cast<unsigned char>(0x60 + i);
            pk_seed[i] = static_cast<unsigned char>(0x90 + i);
        }
        MPC::derive_wots_start_share_batch(
            left_start_share_seed.data(),
            pk_seed.data(),
            q,
            true,
            left_start_shares.data());
        MPC::derive_wots_start_share_batch(
            right_start_share_seed.data(),
            pk_seed.data(),
            q,
            true,
            right_start_shares.data());
        for (size_t i = 0; i < combined_starts.size(); ++i)
        {
            combined_starts[i] = left_start_shares[i] ^ right_start_shares[i];
        }

        MPC::LibOteStatefulLeafGmwMetrics metrics{};
        auto actual = MPC::libote_secure_stateful_leaf_chain_cache_gmw(
            left_start_shares.data(),
            right_start_shares.data(),
            pk_seed.data(),
            q,
            &metrics);

        std::vector<unsigned char> recombined(actual.left_cache.size());
        for (size_t i = 0; i < recombined.size(); ++i)
        {
            recombined[i] = actual.left_cache[i] ^ actual.right_cache[i];
        }

        std::vector<unsigned char> expected(L * W * N);
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed.data(), N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), 0);
        setTreeAddress(adrs.data(), 0, 0);
        WOTS_C::wots_chain_cache_from_starts(
            combined_starts.data(),
            hash_ctx,
            adrs.data(),
            q,
            true,
            expected.data());

        if (recombined != expected)
        {
            throw std::runtime_error("gmw stateful leaf cache mismatch");
        }

        std::vector<unsigned char> expected_endpoints(L * N);
        for (uint32_t chain = 0; chain < L; ++chain)
        {
            std::memcpy(
                expected_endpoints.data() + chain * N,
                expected.data() + (chain * W + (W - 1)) * N,
                N);
        }

        if (actual.endpoints != expected_endpoints)
        {
            throw std::runtime_error("gmw stateful leaf endpoints mismatch");
        }

        size_t total_triples_used = 0;
        size_t total_base_ot_network_bytes = 0;
        size_t total_triple_ot_network_bytes = 0;
        size_t total_network_bytes = 0;
        long long total_base_ot_ms = 0;
        long long total_triple_ot_expand_ms = 0;
        long long total_triple_materialize_ms = 0;
        long long total_triple_generation_ms = 0;
        long long total_circuit_eval_ms = 0;
        for (const auto& step_metrics : metrics.step_rounds)
        {
            total_triples_used += step_metrics.triples_used;
            total_base_ot_network_bytes += step_metrics.base_ot_network_bytes;
            total_triple_ot_network_bytes += step_metrics.triple_ot_network_bytes;
            total_network_bytes += step_metrics.total_network_bytes;
            total_base_ot_ms += step_metrics.base_ot_ms;
            total_triple_ot_expand_ms += step_metrics.triple_ot_expand_ms;
            total_triple_materialize_ms += step_metrics.triple_materialize_ms;
            total_triple_generation_ms += step_metrics.triple_generation_ms;
            total_circuit_eval_ms += step_metrics.circuit_eval_ms;
        }

        std::cout << "triple_security=malicious\n";
        std::cout << "base_ot=MR_KYBER\n";
        std::cout << "backend=SilentOtTriple_GMW\n";
        std::cout << "leaf_batch=ok\n";
        std::cout << "q=" << q << '\n';
        std::cout << "chain_count=" << L << '\n';
        std::cout << "chain_steps=" << W << '\n';
        for (size_t i = 0; i < metrics.step_rounds.size(); ++i)
        {
            std::cout << "step" << (i + 1) << "_jobs=" << metrics.step_rounds[i].job_count << '\n';
            std::cout << "step" << (i + 1) << "_triples_used=" << metrics.step_rounds[i].triples_used << '\n';
            std::cout << "step" << (i + 1) << "_base_ot_ms=" << metrics.step_rounds[i].base_ot_ms << '\n';
            std::cout << "step" << (i + 1) << "_triple_ot_expand_ms="
                      << metrics.step_rounds[i].triple_ot_expand_ms << '\n';
            std::cout << "step" << (i + 1) << "_triple_materialize_ms="
                      << metrics.step_rounds[i].triple_materialize_ms << '\n';
            std::cout << "step" << (i + 1) << "_triple_generation_ms="
                      << metrics.step_rounds[i].triple_generation_ms << '\n';
            std::cout << "step" << (i + 1) << "_circuit_eval_ms="
                      << metrics.step_rounds[i].circuit_eval_ms << '\n';
            std::cout << "step" << (i + 1) << "_total_ms=" << metrics.step_rounds[i].total_ms << '\n';
        }
        std::cout << "total_triples_used=" << total_triples_used << '\n';
        std::cout << "base_ot_ms=" << total_base_ot_ms << '\n';
        std::cout << "triple_ot_expand_ms=" << total_triple_ot_expand_ms << '\n';
        std::cout << "triple_materialize_ms=" << total_triple_materialize_ms << '\n';
        std::cout << "triple_generation_ms=" << total_triple_generation_ms << '\n';
        std::cout << "circuit_eval_ms=" << total_circuit_eval_ms << '\n';
        std::cout << "base_ot_network_bytes=" << total_base_ot_network_bytes << '\n';
        std::cout << "triple_ot_network_bytes=" << total_triple_ot_network_bytes << '\n';
        std::cout << "total_network_bytes=" << total_network_bytes << '\n';
        std::cout << "total_ms=" << metrics.total_ms << '\n';
        return 0;
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (argc == 1 || std::string(argv[1]) == "leaf-smoke")
        {
            if (argc != 1 && argc != 2 && argc != 3)
            {
                print_usage();
                return 1;
            }

            const uint32_t q = (argc == 3) ? static_cast<uint32_t>(std::stoul(argv[2])) : 1u;
            return run_leaf_smoke(q);
        }

        print_usage();
        return 1;
    }
    catch (const std::exception& ex)
    {
        std::cerr << "mpc_stateful_leaf_gmw failed: " << ex.what() << '\n';
        return 1;
    }
}
