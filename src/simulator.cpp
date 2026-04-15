#include "mpc/simulator.h"

#include <chrono>
#include <memory>
#include <stdexcept>

#include "mpc/progress.h"
#include "mpc/stateful_chain_layout.h"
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
        void validate_max_stateful_q(uint32_t max_stateful_q)
        {
            if (max_stateful_q < 1 || max_stateful_q > HSF + 1)
            {
                throw std::runtime_error("max_stateful_q must be in [1, HSF + 1]");
            }
        }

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

        std::array<unsigned char, N> derive_stateless_public_prf(
            const std::array<unsigned char, N>& share0,
            const std::array<unsigned char, N>& share1)
        {
            constexpr char kLabel[] = "shrincs-fors-public-prf/v1";

            std::array<unsigned char, N> mixed{};
            std::array<unsigned char, N> out{};
            for (size_t i = 0; i < N; ++i)
            {
                mixed[i] = share0[i] ^ share1[i];
            }

            SHA256_CTX ctx;
            SHA256_Init(&ctx);
            ctx = sha256_add_to_ctx(
                ctx,
                reinterpret_cast<const unsigned char*>(kLabel),
                sizeof(kLabel) - 1);
            ctx = sha256_add_to_ctx(ctx, mixed.data(), mixed.size());
            sha256_finalize(ctx, out.data());
            out[0] ^= 0x01;
            return out;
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
        uint32_t max_stateful_q,
        SecureKernels& kernels)
    {
        validate_max_stateful_q(max_stateful_q);

        const auto total_start = std::chrono::steady_clock::now();
        log_setup_stage_start("setup");
        ensure_empty_store(party0_log_path);
        ensure_empty_store(party1_log_path);

        LocalSimulatorSetup setup;
        setup.mode = mode;
        setup.max_stateful_q = max_stateful_q;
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
            setup.party1.stateful_chain_cache_share,
            setup.max_stateful_q);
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
            // In full mode, the active stateless source of truth is the
            // share-start/XOR path, not the legacy combined-seed helper.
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
                combined.pk_seed.data(),
                setup.max_stateful_q);
        }
        else
        {
            setup.public_artifacts = assemble_stateful_setup_artifacts(
                public_material,
                sl.data(),
                combined.pk_seed.data(),
                setup.max_stateful_q);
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
            HSF + 1,
            default_secure_kernels());
    }

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        uint32_t max_stateful_q)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            mode,
            max_stateful_q,
            default_secure_kernels());
    }

    LocalSimulatorSetup simulate_local_setup(
        const std::string& party0_log_path,
        const std::string& party1_log_path,
        LocalSimulatorMode mode,
        SecureKernels& kernels)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            mode,
            HSF + 1,
            kernels);
    }

    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path)
    {
        return simulate_local_setup(
            party0_log_path,
            party1_log_path,
            LocalSimulatorMode::STATEFUL_ONLY,
            HSF + 1,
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
            HSF + 1,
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
        StatefulSigningStore stateless_store0(setup.party0.stateless_log_path);
        StatefulSigningStore stateless_store1(setup.party1.stateless_log_path);
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        stateless_store0.initialize_key(setup.key_id);
        stateless_store1.initialize_key(setup.key_id);
        ensure_matching_session_history(store0, store1);
        ensure_matching_session_history(stateless_store0, stateless_store1);

        if (store0.active_session().has_value() ||
            store1.active_session().has_value() ||
            stateless_store0.active_session().has_value() ||
            stateless_store1.active_session().has_value())
        {
            throw std::runtime_error("Concurrent reserved signing sessions are not supported");
        }
        if (store0.next_q() != store1.next_q())
        {
            throw std::runtime_error("Party state logs disagree on q");
        }

        LocalSimulatorSignResult result{};
        result.q = store0.next_q();
        if (result.q > setup.max_stateful_q)
        {
            throw std::runtime_error(
                "Stateful signature capacity exhausted at q=" + std::to_string(result.q) +
                " with max_stateful_q=" + std::to_string(setup.max_stateful_q));
        }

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
            verify_stateful_signature_chain_value_shares(
                setup.public_artifacts,
                result.q,
                result.msg_digits.data(),
                party0_chain_values.data(),
                party1_chain_values.data());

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

    LocalSimulatorStatelessSignResult simulate_local_stateless_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid,
        SecureKernels& kernels)
    {
        if (setup.mode != LocalSimulatorMode::FULL)
        {
            throw std::runtime_error(
                "Stateless signing requires a setup created in full mode");
        }

        StatefulSigningStore stateful_store0(setup.party0.state_log_path);
        StatefulSigningStore stateful_store1(setup.party1.state_log_path);
        StatefulSigningStore store0(setup.party0.stateless_log_path);
        StatefulSigningStore store1(setup.party1.stateless_log_path);
        stateful_store0.initialize_key(setup.key_id);
        stateful_store1.initialize_key(setup.key_id);
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        ensure_matching_session_history(stateful_store0, stateful_store1);
        ensure_matching_session_history(store0, store1);

        if (stateful_store0.active_session().has_value() ||
            stateful_store1.active_session().has_value() ||
            store0.active_session().has_value() ||
            store1.active_session().has_value())
        {
            throw std::runtime_error("Concurrent reserved signing sessions are not supported");
        }

        LocalSimulatorStatelessSignResult result{};
        result.session_ordinal = store0.next_q();

        const std::string message_hash = hash_message_hex(message);
        store0.reserve(sid, result.session_ordinal, message_hash);
        store1.reserve(sid, result.session_ordinal, message_hash);

        const auto total_start = std::chrono::steady_clock::now();

        try
        {
            const auto commit_start = std::chrono::steady_clock::now();
            std::array<unsigned char, N> share0{};
            std::array<unsigned char, N> share1{};
            SHRINCS::generate_random_bytes(share0.data(), share0.size());
            SHRINCS::generate_random_bytes(share1.data(), share1.size());
            const auto share_commitment0 =
                sha3_256_digest(share0.data(), share0.size());
            const auto share_commitment1 =
                sha3_256_digest(share1.data(), share1.size());
            result.metrics.grind_commit_reveal_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - commit_start).count();

            const auto public_prf_start = std::chrono::steady_clock::now();
            result.public_prf = derive_stateless_public_prf(share0, share1);
            result.metrics.public_prf_derivation_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - public_prf_start).count();

            std::array<unsigned char, 32> adrs{};
            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = sha256_add_to_ctx(
                hash_ctx,
                setup.public_artifacts.pk.seed.data(),
                N);
            hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
            hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

            const auto grind_start = std::chrono::steady_clock::now();
            result.ctr = FORS_C::fors_grind(
                message.data(),
                message.size(),
                result.public_prf.data(),
                setup.public_artifacts.pk.seed.data(),
                setup.public_artifacts.pk.root.data(),
                adrs.data(),
                result.indices.data(),
                result.digest.data(),
                result.r.data());
            result.metrics.fors_grind_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - grind_start).count();
            result.metrics.fors_grind_iterations = result.ctr + 1;

            StatelessSigningTranscript transcript{};
            transcript.sid = sid;
            transcript.session_ordinal = result.session_ordinal;
            transcript.message = message;
            transcript.share_commitment0 = share_commitment0;
            transcript.share_commitment1 = share_commitment1;
            transcript.share0 = share0;
            transcript.share1 = share1;
            transcript.public_prf = result.public_prf;
            transcript.r = result.r;
            transcript.digest = result.digest;
            transcript.ctr = result.ctr;
            transcript.indices = result.indices;
            const auto transcript_bind_start = std::chrono::steady_clock::now();
            result.transcript_hash =
                stateless_signing_transcript_hash_hex(transcript);
            store0.bind_transcript(sid, result.transcript_hash);
            store1.bind_transcript(sid, result.transcript_hash);
            result.metrics.transcript_bind_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - transcript_bind_start).count();

            const auto fors_auth_start = std::chrono::steady_clock::now();
            SecureForsSignMetrics fors_metrics{};
            auto fors_sig = kernels.secure_fors_sign(
                setup.party0.secret_shares,
                setup.party1.secret_shares,
                setup.public_artifacts.pk.seed.data(),
                result.r,
                result.indices,
                {},
                &fors_metrics);
            result.metrics.fors_auth_build_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - fors_auth_start).count();
            result.metrics.fors_kernel_us = fors_metrics.total_us;

            std::array<uint32_t, D> tree_idx{};
            std::array<uint32_t, D> leaf_idx{};
            SHRINCS::parse_idx(
                result.digest.data(),
                tree_idx.data(),
                leaf_idx.data());

            setLayerAddress(adrs.data(), 0);
            setTreeAddress(
                adrs.data(),
                0,
                tree_idx[0] * static_cast<uint32_t>(1u << H_PRIME) + leaf_idx[0]);
            const auto fors_pk_start = std::chrono::steady_clock::now();
            auto msg = FORS_C::fors_pk_from_sig(
                fors_sig.data(),
                result.indices.data(),
                hash_ctx,
                adrs.data());
            result.metrics.fors_pk_from_sig_us =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - fors_pk_start).count();

            const auto xmss_start = std::chrono::steady_clock::now();
            auto ht_sig = std::make_unique<unsigned char[]>(XMSS_SIGN_LEN * D);
            std::vector<unsigned char> current_msg(msg, msg + N);
            delete[] msg;
            for (uint32_t layer = 0; layer < D; ++layer)
            {
                setLayerAddress(adrs.data(), layer);
                setTreeAddress(adrs.data(), 0, tree_idx[layer]);
                const std::vector<unsigned char> empty_tree_leaves;
                const auto& public_tree_leaves =
                    layer + 1 == D ? setup.public_artifacts.top_stateless_leaves
                                   : empty_tree_leaves;
                auto& layer_metrics = result.metrics.xmss_layer_metrics[layer];
                auto xmss_sig = kernels.secure_stateless_xmss_sign_layer(
                    setup.party0.secret_shares,
                    setup.party1.secret_shares,
                    setup.public_artifacts.pk.seed.data(),
                    setup.public_artifacts.pk.root.data(),
                    current_msg,
                    layer,
                    tree_idx[layer],
                    leaf_idx[layer],
                    public_tree_leaves,
                    &layer_metrics);
                memcpy(
                    ht_sig.get() + XMSS_SIGN_LEN * layer,
                    xmss_sig.data(),
                    XMSS_SIGN_LEN);

                if (layer < D - 1)
                {
                    const auto next_msg_start = std::chrono::steady_clock::now();
                    auto next_msg = XMSS::xmss_pk_from_sig(
                        xmss_sig.data(),
                        xmss_sig.data() + WOTS_SIGN_LEN,
                        current_msg.data(),
                        setup.public_artifacts.pk.seed.data(),
                        setup.public_artifacts.pk.root.data(),
                        hash_ctx,
                        adrs.data(),
                        H_PRIME,
                        leaf_idx[layer]);
                    result.metrics.xmss_layer_public_root_us[layer] =
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - next_msg_start).count();
                    current_msg.assign(next_msg, next_msg + N);
                    delete[] next_msg;
                }
            }
            result.metrics.xmss_ht_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - xmss_start).count();

            const auto assembly_start = std::chrono::steady_clock::now();
            result.signature.resize(SL_SIZE);
            memcpy(
                result.signature.data(),
                setup.public_artifacts.sf.data(),
                N);
            memcpy(
                result.signature.data() + N,
                fors_sig.data(),
                FORS_SIGN_LEN);
            memcpy(
                result.signature.data() + N + FORS_SIGN_LEN,
                ht_sig.get(),
                XMSS_SIGN_LEN * D);
            result.metrics.signature_assembly_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - assembly_start).count();

            const auto verify_start = std::chrono::steady_clock::now();
            if (!SHRINCS::shrincs_verify(
                    message,
                    result.signature.data(),
                    result.signature.size(),
                    setup.public_artifacts.pk))
            {
                throw std::runtime_error("Local simulator produced an invalid stateless signature");
            }
            result.metrics.self_verify_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - verify_start).count();

            const auto consume_start = std::chrono::steady_clock::now();
            store0.consume(sid);
            store1.consume(sid);
            result.metrics.session_consume_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - consume_start).count();

            result.metrics.total_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - total_start).count();
            return result;
        }
        catch (...)
        {
            burn_if_reserved(store0, sid);
            burn_if_reserved(store1, sid);
            throw;
        }
    }

    LocalSimulatorStatelessSignResult simulate_local_stateless_sign(
        LocalSimulatorSetup& setup,
        const std::vector<unsigned char>& message,
        const std::string& sid)
    {
        return simulate_local_stateless_sign(
            setup,
            message,
            sid,
            default_secure_kernels());
    }
}
