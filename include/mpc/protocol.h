#ifndef MPC_PROTOCOL_H
#define MPC_PROTOCOL_H

#include <array>
#include <string>
#include <vector>

#include "constants.h"

using namespace Parameters;

namespace MPC
{
    inline constexpr size_t TRANSCRIPT_HASH_LEN = 32;

    struct DealerlessSecretShares
    {
        std::array<unsigned char, N> wots_start_share_seed;
        std::array<unsigned char, N> stateless_seed_share;
        std::array<unsigned char, N> prf_share;
        std::array<unsigned char, N> pk_seed_share;
    };

    struct DealerlessSecretCommitment
    {
        std::array<unsigned char, TRANSCRIPT_HASH_LEN> digest;
    };

    struct CombinedSecrets
    {
        std::array<unsigned char, N> stateless_sk_seed;
        std::array<unsigned char, N> sk_prf;
        std::array<unsigned char, N> pk_seed;
    };

    struct SigningTranscript
    {
        std::string sid;
        uint32_t q;
        std::vector<unsigned char> message;
        std::array<unsigned char, R_LEN> r;
        std::array<unsigned char, N> digest;
        uint32_t ctr;
        std::array<unsigned char, L> msg_digits;
    };

    struct StatelessSigningTranscript
    {
        std::string sid;
        uint32_t session_ordinal;
        std::vector<unsigned char> message;
        std::array<unsigned char, TRANSCRIPT_HASH_LEN> share_commitment0;
        std::array<unsigned char, TRANSCRIPT_HASH_LEN> share_commitment1;
        std::array<unsigned char, N> share0;
        std::array<unsigned char, N> share1;
        std::array<unsigned char, N> public_prf;
        std::array<unsigned char, R_LEN> r;
        std::array<unsigned char, 32> digest;
        uint32_t ctr;
        std::array<uint32_t, K> indices;
    };

    DealerlessSecretShares sample_dealerless_secret_shares();
    DealerlessSecretCommitment commit_dealerless_secret_shares(const DealerlessSecretShares& shares);
    void verify_dealerless_secret_commitment(
        const DealerlessSecretShares& shares,
        const DealerlessSecretCommitment& commitment);
    CombinedSecrets combine_dealerless_secret_shares(
        const DealerlessSecretShares& lhs,
        const DealerlessSecretShares& rhs);

    std::array<unsigned char, TRANSCRIPT_HASH_LEN> sha3_256_digest(const unsigned char* data, size_t len);
    std::string bytes_to_hex(const unsigned char* data, size_t len);
    std::vector<unsigned char> hex_to_bytes(const std::string& hex);
    std::string public_key_id_hex(const unsigned char* pk_seed, const unsigned char* pk_root);
    std::string hash_message_hex(const std::vector<unsigned char>& message);
    std::string signing_transcript_hash_hex(const SigningTranscript& transcript);
    std::string stateless_signing_transcript_hash_hex(
        const StatelessSigningTranscript& transcript);
}

#endif
