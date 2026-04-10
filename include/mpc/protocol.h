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

    struct DealerlessSeedShares
    {
        std::array<unsigned char, N> seed_share;
        std::array<unsigned char, N> prf_share;
        std::array<unsigned char, N> pk_seed_share;
    };

    struct DealerlessSeedCommitment
    {
        std::array<unsigned char, TRANSCRIPT_HASH_LEN> digest;
    };

    struct CombinedSeeds
    {
        std::array<unsigned char, N> sk_seed;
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

    DealerlessSeedShares sample_dealerless_seed_shares();
    DealerlessSeedCommitment commit_dealerless_seed_shares(const DealerlessSeedShares& shares);
    void verify_dealerless_seed_commitment(const DealerlessSeedShares& shares, const DealerlessSeedCommitment& commitment);
    CombinedSeeds combine_dealerless_seed_shares(const DealerlessSeedShares& lhs, const DealerlessSeedShares& rhs);

    std::array<unsigned char, TRANSCRIPT_HASH_LEN> sha3_256_digest(const unsigned char* data, size_t len);
    std::string bytes_to_hex(const unsigned char* data, size_t len);
    std::vector<unsigned char> hex_to_bytes(const std::string& hex);
    std::string public_key_id_hex(const unsigned char* pk_seed, const unsigned char* pk_root);
    std::string hash_message_hex(const std::vector<unsigned char>& message);
    std::string signing_transcript_hash_hex(const SigningTranscript& transcript);
}

#endif
