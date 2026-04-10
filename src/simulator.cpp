#include "mpc/simulator.h"

#include <stdexcept>

#include "mpc/state_store.h"

namespace MPC
{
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

        void split_secret_xor(const std::vector<unsigned char>& secret, std::vector<unsigned char>& share0, std::vector<unsigned char>& share1)
        {
            share0.resize(secret.size());
            share1.resize(secret.size());

            SHRINCS::generate_random_bytes(share0.data(), share0.size());
            for (size_t i = 0; i < secret.size(); i++)
            {
                share1[i] = share0[i] ^ secret[i];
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
    }

    LocalSimulatorSetup simulate_local_setup(const std::string& party0_log_path, const std::string& party1_log_path)
    {
        ensure_empty_store(party0_log_path);
        ensure_empty_store(party1_log_path);

        LocalSimulatorSetup setup;
        setup.party0.state_log_path = party0_log_path;
        setup.party1.state_log_path = party1_log_path;

        setup.party0.seed_shares = sample_dealerless_seed_shares();
        setup.party1.seed_shares = sample_dealerless_seed_shares();

        auto commitment0 = commit_dealerless_seed_shares(setup.party0.seed_shares);
        auto commitment1 = commit_dealerless_seed_shares(setup.party1.seed_shares);
        verify_dealerless_seed_commitment(setup.party0.seed_shares, commitment0);
        verify_dealerless_seed_commitment(setup.party1.seed_shares, commitment1);

        auto combined = combine_dealerless_seed_shares(setup.party0.seed_shares, setup.party1.seed_shares);
        setup.public_artifacts = derive_stateful_setup_artifacts(combined.sk_seed.data(), combined.pk_seed.data());
        split_secret_xor(
            setup.public_artifacts.stateful_chain_cache,
            setup.party0.stateful_chain_cache_share,
            setup.party1.stateful_chain_cache_share);

        return setup;
    }

    LocalSimulatorSignResult simulate_local_stateful_sign(LocalSimulatorSetup& setup, const std::vector<unsigned char>& message, const std::string& sid)
    {
        if (message.size() != 32)
        {
            throw std::runtime_error("Local simulator v0 expects 32-byte messages");
        }

        StatefulSigningStore store0(setup.party0.state_log_path);
        StatefulSigningStore store1(setup.party1.state_log_path);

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
            auto combined = combine_dealerless_seed_shares(setup.party0.seed_shares, setup.party1.seed_shares);

            std::array<unsigned char, N> opt_rand;
            memcpy(opt_rand.data(), setup.public_artifacts.pk.seed.data(), N);
            prf_msg(
                combined.sk_prf.data(),
                setup.public_artifacts.pk.seed.data(),
                opt_rand.data(),
                message.data(),
                message.size(),
                false,
                0,
                R_LEN,
                result.r.data());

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
}
