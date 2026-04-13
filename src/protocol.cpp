#include "mpc/protocol.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <cstring>
#include <stdexcept>

#include "shrincs.h"

namespace MPC
{
    namespace
    {
        void sha3_256(const unsigned char* data, size_t len, unsigned char* out)
        {
            unsigned int out_len = 0;
            if (EVP_Digest(data, len, out, &out_len, EVP_sha3_256(), nullptr) != 1 || out_len != TRANSCRIPT_HASH_LEN)
            {
                throw std::runtime_error("SHA3-256 failed");
            }
        }

        void update_bytes(EVP_MD_CTX* ctx, const void* data, size_t len)
        {
            if (EVP_DigestUpdate(ctx, data, len) != 1)
            {
                throw std::runtime_error("SHA3-256 update failed");
            }
        }

        void update_labeled_bytes(EVP_MD_CTX* ctx, const char* label, const unsigned char* data, size_t len)
        {
            uint32_t label_len = htonl(static_cast<uint32_t>(strlen(label)));
            uint32_t data_len = htonl(static_cast<uint32_t>(len));
            update_bytes(ctx, &label_len, sizeof(label_len));
            update_bytes(ctx, label, strlen(label));
            update_bytes(ctx, &data_len, sizeof(data_len));
            update_bytes(ctx, data, len);
        }

        void update_labeled_u32(EVP_MD_CTX* ctx, const char* label, uint32_t value)
        {
            uint32_t be_value = htonl(value);
            update_labeled_bytes(ctx, label, reinterpret_cast<const unsigned char*>(&be_value), sizeof(be_value));
        }

        void xor_buffers(const unsigned char* lhs, const unsigned char* rhs, size_t len, unsigned char* out)
        {
            for (size_t i = 0; i < len; i++)
            {
                out[i] = lhs[i] ^ rhs[i];
            }
        }

        unsigned char decode_nibble(char c)
        {
            if (c >= '0' && c <= '9')
            {
                return static_cast<unsigned char>(c - '0');
            }
            if (c >= 'a' && c <= 'f')
            {
                return static_cast<unsigned char>(c - 'a' + 10);
            }
            if (c >= 'A' && c <= 'F')
            {
                return static_cast<unsigned char>(c - 'A' + 10);
            }

            throw std::runtime_error("Invalid hex character");
        }
    }

    DealerlessSecretShares sample_dealerless_secret_shares()
    {
        DealerlessSecretShares shares;
        SHRINCS::generate_random_bytes(
            shares.wots_start_share_seed.data(),
            shares.wots_start_share_seed.size());
        SHRINCS::generate_random_bytes(
            shares.stateless_seed_share.data(),
            shares.stateless_seed_share.size());
        SHRINCS::generate_random_bytes(shares.prf_share.data(), shares.prf_share.size());
        SHRINCS::generate_random_bytes(shares.pk_seed_share.data(), shares.pk_seed_share.size());

        return shares;
    }

    DealerlessSecretCommitment commit_dealerless_secret_shares(const DealerlessSecretShares& shares)
    {
        DealerlessSecretCommitment commitment;
        std::array<unsigned char, 4 * N> serialized;
        memcpy(serialized.data(), shares.wots_start_share_seed.data(), N);
        memcpy(serialized.data() + N, shares.stateless_seed_share.data(), N);
        memcpy(serialized.data() + 2 * N, shares.prf_share.data(), N);
        memcpy(serialized.data() + 3 * N, shares.pk_seed_share.data(), N);
        sha3_256(serialized.data(), serialized.size(), commitment.digest.data());

        return commitment;
    }

    void verify_dealerless_secret_commitment(
        const DealerlessSecretShares& shares,
        const DealerlessSecretCommitment& commitment)
    {
        auto recomputed = commit_dealerless_secret_shares(shares);
        if (recomputed.digest != commitment.digest)
        {
            throw std::runtime_error("Dealerless secret commitment mismatch");
        }
    }

    CombinedSecrets combine_dealerless_secret_shares(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs)
    {
        CombinedSecrets combined;
        xor_buffers(
            lhs.stateless_seed_share.data(),
            rhs.stateless_seed_share.data(),
            N,
            combined.stateless_sk_seed.data());
        xor_buffers(lhs.prf_share.data(), rhs.prf_share.data(), N, combined.sk_prf.data());
        xor_buffers(lhs.pk_seed_share.data(), rhs.pk_seed_share.data(), N, combined.pk_seed.data());

        return combined;
    }

    std::array<unsigned char, TRANSCRIPT_HASH_LEN> sha3_256_digest(const unsigned char* data, size_t len)
    {
        std::array<unsigned char, TRANSCRIPT_HASH_LEN> digest;
        sha3_256(data, len, digest.data());
        return digest;
    }

    std::string bytes_to_hex(const unsigned char* data, size_t len)
    {
        static const char* alphabet = "0123456789abcdef";
        std::string out;
        out.resize(len * 2);

        for (size_t i = 0; i < len; i++)
        {
            out[2 * i] = alphabet[data[i] >> 4];
            out[2 * i + 1] = alphabet[data[i] & 0x0F];
        }

        return out;
    }

    std::vector<unsigned char> hex_to_bytes(const std::string& hex)
    {
        if (hex.size() % 2 != 0)
        {
            throw std::runtime_error("Hex string must have even length");
        }

        std::vector<unsigned char> out(hex.size() / 2);
        for (size_t i = 0; i < out.size(); i++)
        {
            unsigned char high = decode_nibble(hex[2 * i]);
            unsigned char low = decode_nibble(hex[2 * i + 1]);
            out[i] = static_cast<unsigned char>((high << 4) | low);
        }

        return out;
    }

    std::string public_key_id_hex(const unsigned char* pk_seed, const unsigned char* pk_root)
    {
        std::array<unsigned char, 2 * N> data;
        memcpy(data.data(), pk_seed, N);
        memcpy(data.data() + N, pk_root, N);
        auto digest = sha3_256_digest(data.data(), data.size());
        return bytes_to_hex(digest.data(), digest.size());
    }

    std::string hash_message_hex(const std::vector<unsigned char>& message)
    {
        auto digest = sha3_256_digest(message.data(), message.size());
        return bytes_to_hex(digest.data(), digest.size());
    }

    std::string signing_transcript_hash_hex(const SigningTranscript& transcript)
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
        {
            throw std::runtime_error("Unable to allocate SHA3-256 context");
        }

        if (EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr) != 1)
        {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("Unable to initialize SHA3-256 context");
        }

        try
        {
            update_labeled_bytes(ctx, "sid", reinterpret_cast<const unsigned char*>(transcript.sid.data()), transcript.sid.size());
            update_labeled_u32(ctx, "q", transcript.q);
            update_labeled_bytes(ctx, "message", transcript.message.data(), transcript.message.size());
            update_labeled_bytes(ctx, "r", transcript.r.data(), transcript.r.size());
            update_labeled_bytes(ctx, "digest", transcript.digest.data(), transcript.digest.size());
            update_labeled_u32(ctx, "ctr", transcript.ctr);
            update_labeled_bytes(ctx, "msg_digits", transcript.msg_digits.data(), transcript.msg_digits.size());

            std::array<unsigned char, TRANSCRIPT_HASH_LEN> digest;
            unsigned int out_len = 0;
            if (EVP_DigestFinal_ex(ctx, digest.data(), &out_len) != 1 || out_len != TRANSCRIPT_HASH_LEN)
            {
                throw std::runtime_error("Unable to finalize SHA3-256 transcript");
            }

            EVP_MD_CTX_free(ctx);
            return bytes_to_hex(digest.data(), digest.size());
        }
        catch (...)
        {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }

    std::string stateless_signing_transcript_hash_hex(
        const StatelessSigningTranscript& transcript)
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
        {
            throw std::runtime_error("Unable to allocate SHA3-256 context");
        }

        if (EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr) != 1)
        {
            EVP_MD_CTX_free(ctx);
            throw std::runtime_error("Unable to initialize SHA3-256 context");
        }

        try
        {
            update_labeled_bytes(
                ctx,
                "sid",
                reinterpret_cast<const unsigned char*>(transcript.sid.data()),
                transcript.sid.size());
            update_labeled_u32(ctx, "session_ordinal", transcript.session_ordinal);
            update_labeled_bytes(
                ctx,
                "message",
                transcript.message.data(),
                transcript.message.size());
            update_labeled_bytes(
                ctx,
                "share_commitment0",
                transcript.share_commitment0.data(),
                transcript.share_commitment0.size());
            update_labeled_bytes(
                ctx,
                "share_commitment1",
                transcript.share_commitment1.data(),
                transcript.share_commitment1.size());
            update_labeled_bytes(
                ctx,
                "share0",
                transcript.share0.data(),
                transcript.share0.size());
            update_labeled_bytes(
                ctx,
                "share1",
                transcript.share1.data(),
                transcript.share1.size());
            update_labeled_bytes(
                ctx,
                "public_prf",
                transcript.public_prf.data(),
                transcript.public_prf.size());
            update_labeled_bytes(ctx, "r", transcript.r.data(), transcript.r.size());
            update_labeled_bytes(
                ctx,
                "digest",
                transcript.digest.data(),
                transcript.digest.size());
            update_labeled_u32(ctx, "ctr", transcript.ctr);
            for (uint32_t i = 0; i < K; ++i)
            {
                update_labeled_u32(
                    ctx,
                    ("index" + std::to_string(i)).c_str(),
                    transcript.indices[i]);
            }

            std::array<unsigned char, TRANSCRIPT_HASH_LEN> digest;
            unsigned int out_len = 0;
            if (EVP_DigestFinal_ex(ctx, digest.data(), &out_len) != 1 ||
                out_len != TRANSCRIPT_HASH_LEN)
            {
                throw std::runtime_error("Unable to finalize SHA3-256 transcript");
            }

            EVP_MD_CTX_free(ctx);
            return bytes_to_hex(digest.data(), digest.size());
        }
        catch (...)
        {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }
}
