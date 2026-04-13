#include "mpc/simulator.h"

#include <chrono>
#include <stdexcept>

#include "mpc/progress.h"
#include "mpc/state_store.h"

namespace MPC
{
    std::string local_simulator_mode_name(LocalSimulatorMode mode)
    {
        switch (mode)
        {
            case LocalSimulatorMode::STATEFUL_ONLY:
                return "stateful_only";
            case LocalSimulatorMode::FULL:
                return "full";
        }

        throw std::runtime_error("Unknown local simulator mode");
    }

    LocalSimulatorMode parse_local_simulator_mode(const std::string& value)
    {
        std::string trimmed = value;
        while (!trimmed.empty() &&
               (trimmed.back() == '\n' ||
                trimmed.back() == '\r' ||
                trimmed.back() == ' ' ||
                trimmed.back() == '\t'))
        {
            trimmed.pop_back();
        }

        if (trimmed == "stateful_only")
        {
            return LocalSimulatorMode::STATEFUL_ONLY;
        }
        if (trimmed == "full")
        {
            return LocalSimulatorMode::FULL;
        }

        throw std::runtime_error("Unknown local simulator mode: " + value);
    }

    namespace
    {
        void xor_vectors(const std::vector<unsigned char>& lhs, const std::vector<unsigned char>& rhs, unsigned char* out)
        {
            if (lhs.size() != rhs.size())
            {
                throw std::runtime_error("Share vectors must have the same size");
            }

            for (size_t i = 0; i < lhs.size(); i++)
            {
                out[i] = lhs[i] ^ rhs[i];
            }
        }

        void ensure_empty_store(const std::string& path)
        {
            StatefulSigningStore store(path);
            if (!store.sessions().empty())
            {
                throw std::runtime_error("Local simulator setup expects empty state logs");
            }
        }

        void burn_if_reserved(StatefulSigningStore& store, const std::string& sid)
        {
            try
            {
                auto active = store.active_session();
                if (active.has_value() && active->sid == sid)
                {
                    store.burn(sid);
                }
            }
            catch (...)
            {
            }
        }

        bool same_optional_string(
            const std::optional<std::string>& lhs,
            const std::optional<std::string>& rhs)
        {
            return lhs.has_value() == rhs.has_value() &&
                (!lhs.has_value() || *lhs == *rhs);
        }

        void ensure_matching_session_history(
            const StatefulSigningStore& store0,
            const StatefulSigningStore& store1)
        {
            if (store0.key_id() != store1.key_id())
            {
                throw std::runtime_error("Party state logs disagree on key id");
            }

            if (store0.sessions().size() != store1.sessions().size())
            {
                throw std::runtime_error("Party state logs disagree on session history");
            }

            for (size_t i = 0; i < store0.sessions().size(); i++)
            {
                const auto& lhs = store0.sessions()[i];
                const auto& rhs = store1.sessions()[i];
                if (lhs.sid != rhs.sid ||
                    lhs.q != rhs.q ||
                    lhs.message_hash != rhs.message_hash ||
                    !same_optional_string(lhs.transcript_hash, rhs.transcript_hash) ||
                    lhs.status != rhs.status)
                {
                    throw std::runtime_error("Party state logs disagree on session history");
                }
            }
        }
    }

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        SecureKernels& kernels)
    {
        const auto total_start = std::chrono::steady_clock::now();
        log_setup_stage_start("setup");
        ensure_empty_store(party0_log_path);
        ensure_empty_store(party1_log_path);

        LocalSimulatorSetup setup;
        setup.mode = mode;
        setup.party0.state_log_path = party0_log_path;
        setup.party1.state_log_path = party1_log_path;
        setup.party0.stateless_log_path = party0_log_path + ".stateless";
        setup.party1.stateless_log_path = party1_log_path + ".stateless";
        ensure_empty_store(setup.party0.stateless_log_path);
        ensure_empty_store(setup.party1.stateless_log_path);

        log_setup_stage_start("sample_secret_shares");
        auto stage_start = std::chrono::steady_clock::now();
        setup.party0.secret_shares = kernels.sample_secret_shares();
        setup.party1.secret_shares = kernels.sample_secret_shares();
        setup.metrics.sample_secret_shares_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stage_start).count();
        log_setup_stage_finish(
            "sample_secret_shares",
            setup.metrics.sample_secret_shares_ms);

        log_setup_stage_start("commitment_check");
        stage_start = std::chrono::steady_clock::now();
        const auto commitment0 =
            commit_dealerless_secret_shares(setup.party0.secret_shares);
        const auto commitment1 =
            commit_dealerless_secret_shares(setup.party1.secret_shares);
        verify_dealerless_secret_commitment(setup.party0.secret_shares, commitment0);
        verify_dealerless_secret_commitment(setup.party1.secret_shares, commitment1);
        setup.metrics.commitment_check_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stage_start).count();
        log_setup_stage_finish(
            "commitment_check",
            setup.metrics.commitment_check_ms);

        auto combined = combine_dealerless_secret_shares(
            setup.party0.secret_shares,
            setup.party1.secret_shares);
        log_setup_stage_start("stateful_wots");
        stage_start = std::chrono::steady_clock::now();
        auto public_material = kernels.secure_wots_chain_batch(
            setup.party0.secret_shares,
            setup.party1.secret_shares,
            setup.party0.stateful_chain_cache_share,
            setup.party1.stateful_chain_cache_share);
        setup.metrics.stateful_wots_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stage_start).count();
        log_setup_stage_finish("stateful_wots", setup.metrics.stateful_wots_ms);

        std::vector<unsigned char> top_stateless_leaves;
        std::array<unsigned char, N> sl{};
        if (mode == LocalSimulatorMode::FULL)
        {
            log_setup_stage_start("top_stateless_wots");
            stage_start = std::chrono::steady_clock::now();
            top_stateless_leaves = kernels.secure_top_xmss_leaf_batch(
                setup.party0.secret_shares,
                setup.party1.secret_shares);
            setup.metrics.top_stateless_wots_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count();
            log_setup_stage_finish(
                "top_stateless_wots",
                setup.metrics.top_stateless_wots_ms);
        }
        else
        {
            log_setup_stage_start("derive_public_sl");
            stage_start = std::chrono::steady_clock::now();
            sl = derive_stateful_only_sl_from_share_seeds(
                setup.party0.secret_shares.wots_start_share_seed.data(),
                setup.party1.secret_shares.wots_start_share_seed.data(),
                combined.pk_seed.data());
            setup.metrics.public_sl_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count();
            log_setup_stage_finish(
                "derive_public_sl",
                setup.metrics.public_sl_ms);
        }

        log_setup_stage_start("public_assembly");
        stage_start = std::chrono::steady_clock::now();
        if (mode == LocalSimulatorMode::FULL)
        {
            setup.public_artifacts = assemble_stateful_setup_artifacts(
                public_material,
                top_stateless_leaves,
                combined.pk_seed.data());
        }
        else
        {
            setup.public_artifacts = assemble_stateful_setup_artifacts(
                public_material,
                sl.data(),
                combined.pk_seed.data());
        }
        setup.metrics.public_assembly_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stage_start).count();
        log_setup_stage_finish(
            "public_assembly",
            setup.metrics.public_assembly_ms);
        setup.key_id = public_key_id_hex(setup.public_artifacts.pk.seed.data(), setup.public_artifacts.pk.root.data());
        setup.metrics.total_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - total_start).count();
        log_setup_stage_finish("setup", setup.metrics.total_ms);

        return setup;
    }

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            mode,
            default_secure_kernels());
    }

    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            LocalSimulatorMode::STATEFUL_ONLY,
            default_secure_kernels());
    }

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        SecureKernels& kernels)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            LocalSimulatorMode::STATEFUL_ONLY,
            kernels);
    }

    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid, SecureKernels& kernels)
    {
        if (message.size() != 32)
        {
            throw std::runtime_error("Local simulator v0 expects 32-byte messages");
        }

        StatefulSigningStore store0(setup.party0.state_log_path);
        StatefulSigningStore store1(setup.party1.state_log_path);
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        ensure_matching_session_history(store0, store1);

        if (store0.active_session().has_value() || store1.active_session().has_value())
        {
            throw std::runtime_error("Concurrent reserved signing sessions are not supported");
        }
        if (store0.next_q() != store1.next_q())
        {
            throw std::runtime_error("Party state logs disagree on q");
        }

        LocalSimulatorSignResult result{};
        result.q = store0.next_q();

        const std::string message_hash = hash_message_hex(message);
        store0.reserve(sid, result.q, message_hash);
        store1.reserve(sid, result.q, message_hash);

        try
        {
            auto r = kernels.secure_prf_msg(
                setup.party0.secret_shares,
                setup.party1.secret_shares,
                setup.public_artifacts.pk.seed.data(),
                message);
            result.r = r;

            std::array<unsigned char, 32> adrs{};
            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = sha256_add_to_ctx(hash_ctx, setup.public_artifacts.pk.seed.data(), N);
            hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
            hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

            setLayerAddress(adrs.data(), 0);
            setTreeAddress(adrs.data(), 0, 0);
            WOTS_C::wots_prepare_signature_inputs(
                message.data(),
                message.size(),
                result.r.data(),
                setup.public_artifacts.pk.seed.data(),
                setup.public_artifacts.pk.root.data(),
                adrs.data(),
                result.q,
                true,
                false,
                result.digest.data(),
                &result.ctr,
                result.msg_digits.data());

            SigningTranscript transcript{};
            transcript.sid = sid;
            transcript.q = result.q;
            transcript.message = message;
            transcript.r = result.r;
            transcript.digest = result.digest;
            transcript.ctr = result.ctr;
            transcript.msg_digits = result.msg_digits;
            result.transcript_hash = signing_transcript_hash_hex(transcript);
            store0.bind_transcript(sid, result.transcript_hash);
            store1.bind_transcript(sid, result.transcript_hash);

            std::vector<unsigned char> party0_chain_values(L * N);
            std::vector<unsigned char> party1_chain_values(L * N);
            copy_stateful_signature_chain_values(
                setup.party0.stateful_chain_cache_share,
                result.q,
                result.msg_digits.data(),
                party0_chain_values.data());
            copy_stateful_signature_chain_values(
                setup.party1.stateful_chain_cache_share,
                result.q,
                result.msg_digits.data(),
                party1_chain_values.data());

            std::vector<unsigned char> chain_values(L * N);
            xor_vectors(party0_chain_values, party1_chain_values, chain_values.data());
            verify_stateful_signature_chain_values(
                setup.public_artifacts,
                result.q,
                result.msg_digits.data(),
                chain_values.data());

            unsigned char* sig = SHRINCS::shrincs_sign_stateful_from_precomputed(
                message,
                setup.public_artifacts.pk,
                setup.public_artifacts.sl.data(),
                result.q,
                result.r.data(),
                chain_values.data(),
                setup.public_artifacts.stateful_auth_cache.data() + stateful_auth_cache_offset(result.q));

            size_t sig_len = N + WOTS_SIGN_LEN + stateful_auth_length(result.q) * N;
            result.signature.assign(sig, sig + sig_len);

            delete[] sig;

            if (!SHRINCS::shrincs_verify(message, result.signature.data(), result.signature.size(), setup.public_artifacts.pk))
            {
                throw std::runtime_error("Local simulator produced an invalid signature");
            }

            store0.consume(sid);
            store1.consume(sid);

            return result;
        }
        catch (...)
        {
            burn_if_reserved(store0, sid);
            burn_if_reserved(store1, sid);
            throw;
        }
    }

    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid)
    {
        return simulate_local_stateful_sign(setup, message, sid, default_secure_kernels());
    }
}
