#include <gtest/gtest.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <unistd.h>
#include "shrincs.h"
#include "mpc/persistence.h"
#include "mpc/prf_msg_layout.h"
#include "mpc/protocol.h"
#include "mpc/simulator.h"
#include "mpc/stateful_chain_layout.h"
#include "mpc/stateful_setup.h"
#include "mpc/state_store.h"
#include "mpc/watermark_store.h"

using namespace SHRINCS;

namespace {
    std::string unique_state_log_path(const std::string& name) {
        auto path = std::filesystem::temp_directory_path() /
            (name + "-" + std::to_string(::getpid()) + "-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".log");
        return path.string();
    }

    class ThrowingPrfKernels : public MPC::CleartextSimulatorKernels {
        public:
            std::array<unsigned char, R_LEN> secure_prf_msg(
                const MPC::DealerlessSecretShares&,
                const MPC::DealerlessSecretShares&,
                const unsigned char*,
                const std::vector<unsigned char>&) override
            {
                throw std::runtime_error("injected secure_prf_msg failure");
            }
    };

    std::string read_text_file(const std::string& path) {
        std::ifstream in(path);
        if (!in.is_open()) {
            throw std::runtime_error("failed to open test file for reading");
        }

        return std::string(
            std::istreambuf_iterator<char>(in),
            std::istreambuf_iterator<char>());
    }

    void write_text_file(const std::string& path, const std::string& contents) {
        std::ofstream out(path, std::ios::trunc);
        if (!out.is_open()) {
            throw std::runtime_error("failed to open test file for writing");
        }

        out << contents;
        out.flush();
        if (!out.good()) {
            throw std::runtime_error("failed to flush test file");
        }
    }

    std::string replace_first_or_throw(
        const std::string& input,
        const std::string& needle,
        const std::string& replacement) {
        auto pos = input.find(needle);
        if (pos == std::string::npos) {
            throw std::runtime_error("failed to find expected test substring");
        }

        auto out = input;
        out.replace(pos, needle.size(), replacement);
        return out;
    }

    std::string replace_line_with_prefix_or_throw(
        const std::string& input,
        const std::string& prefix,
        const std::string& replacement_line) {
        auto pos = input.find(prefix);
        if (pos == std::string::npos) {
            throw std::runtime_error("failed to find expected test line prefix");
        }

        auto end = input.find('\n', pos);
        auto out = input;
        if (end == std::string::npos) {
            out.replace(pos, input.size() - pos, replacement_line);
        } else {
            out.replace(pos, end - pos + 1, replacement_line);
        }
        return out;
    }
}

TEST(WOTSTest, SignVerify) {
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0);

    unsigned char sk_seed[N];
    unsigned char sk_prf[N];
    unsigned char pk_seed[N];
    unsigned char pk_root[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    auto signature = WOTS_C::wots_sign(message.data(), message.size(), sk_seed, sk_prf, pk_seed, pk_root, hash_ctx, adrs, 10, true, false);
    auto pkey = WOTS_C::wots_pk_from_sig(signature, message.data(), message.size(), pk_seed, pk_root, hash_ctx, adrs, 10, true, false);
    auto ex_pkey = WOTS_C::wots_pk_gen(sk_seed, hash_ctx, adrs, 10, true);

    EXPECT_TRUE((memcmp(pkey, ex_pkey, N) == 0));

    delete[] adrs;
    delete[] signature;
    delete[] pkey;
    delete[] ex_pkey;
}

TEST(WOTSTest, PublicKeyFromEndpointsMatchesDirectGeneration) {
    unsigned char sk_seed[N];
    unsigned char pk_seed[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    std::vector<unsigned char> cache(L * W * N);
    std::vector<unsigned char> endpoints(L * N);

    WOTS_C::wots_chain_cache(sk_seed, hash_ctx, adrs, 10, true, cache.data());
    for (uint32_t i = 0; i < L; i++) {
        memcpy(endpoints.data() + i * N, cache.data() + (i * W + (W - 1)) * N, N);
    }

    auto pkey_from_endpoints = WOTS_C::wots_public_key_from_endpoints(endpoints.data(), hash_ctx, adrs, 10, true);
    auto direct_pkey = WOTS_C::wots_pk_gen(sk_seed, hash_ctx, adrs, 10, true);

    EXPECT_TRUE(memcmp(pkey_from_endpoints, direct_pkey, N) == 0);

    delete[] adrs;
    delete[] pkey_from_endpoints;
    delete[] direct_pkey;
}

TEST(XMSSTest, SignVerify) {
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0);

    unsigned char sk_seed[N];
    unsigned char sk_prf[N];
    unsigned char pk_seed[N];
    unsigned char pk_root[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    auto signature = XMSS::xmss_sign(message.data(), sk_seed, sk_prf, pk_seed, pk_root, hash_ctx, adrs, H_PRIME, 2);
    auto pkey = XMSS::xmss_pk_from_sig(signature, signature + WOTS_SIGN_LEN, message.data(), pk_seed, pk_root, hash_ctx, adrs, H_PRIME, 2);
    auto root = XMSS::xmss_root(sk_seed, hash_ctx, adrs, H_PRIME);

    EXPECT_TRUE((memcmp(pkey, root, N) == 0));

    delete[] adrs;
    delete[] signature;
    delete[] pkey;
    delete[] root;
}

TEST(XMSSTest, RootAndAuthFromLeaves) {
    unsigned char sk_seed[N];
    unsigned char pk_seed[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    uint32_t leaf_count = 1u << H_PRIME;
    std::vector<unsigned char> leaves(leaf_count * N);
    for (uint32_t i = 0; i < leaf_count; i++) {
        auto leaf = WOTS_C::wots_pk_gen(sk_seed, hash_ctx, adrs, i, false);
        memcpy(leaves.data() + i * N, leaf, N);
        delete[] leaf;
    }

    auto root = XMSS::xmss_root(sk_seed, hash_ctx, adrs, H_PRIME);
    auto root_from_leaves = XMSS::xmss_root_from_leaves(leaves.data(), hash_ctx, adrs, H_PRIME);
    EXPECT_TRUE(memcmp(root, root_from_leaves, N) == 0);

    uint32_t idx = 123;
    auto auth = XMSS::xmss_auth_path(sk_seed, hash_ctx, adrs, H_PRIME, idx);
    auto auth_from_leaves = XMSS::xmss_auth_path_from_leaves(leaves.data(), hash_ctx, adrs, H_PRIME, idx);
    EXPECT_TRUE(memcmp(auth, auth_from_leaves, H_PRIME * N) == 0);

    delete[] adrs;
    delete[] root;
    delete[] root_from_leaves;
    delete[] auth;
    delete[] auth_from_leaves;
}

TEST(UXMSSTest, SignVerify) {
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0);

    unsigned char sk_seed[N];
    unsigned char sk_prf[N];
    unsigned char pk_seed[N];
    unsigned char pk_root[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    auto signature = UXMSS::uxmss_sign(message.data(), message.size(), sk_seed, sk_prf, pk_seed, pk_root, hash_ctx, adrs, 2);
    auto pkey = UXMSS::uxmss_pk_from_sig(signature, signature + WOTS_SIGN_LEN, message.data(), message.size(), pk_seed, pk_root, hash_ctx, adrs, 2);
    auto root = UXMSS::uxmss_root(sk_seed, hash_ctx, adrs);

    EXPECT_TRUE((memcmp(pkey, root, N) == 0));

    delete[] adrs;
    delete[] signature;
    delete[] pkey;
    delete[] root;
}

TEST(UXMSSTest, RootAndAuthFromLeaves) {
    unsigned char sk_seed[N];
    unsigned char pk_seed[N];
    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    std::vector<unsigned char> leaves((HSF + 1) * N);
    for (uint32_t q = 1; q <= HSF + 1; q++) {
        auto leaf = WOTS_C::wots_pk_gen(sk_seed, hash_ctx, adrs, q, true);
        memcpy(leaves.data() + (q - 1) * N, leaf, N);
        delete[] leaf;
    }

    auto root = UXMSS::uxmss_root(sk_seed, hash_ctx, adrs);
    auto root_from_leaves = UXMSS::uxmss_root_from_leaves(leaves.data(), hash_ctx, adrs);
    EXPECT_TRUE(memcmp(root, root_from_leaves, N) == 0);

    uint32_t q = 10;
    auto auth = UXMSS::uxmss_auth_path(sk_seed, hash_ctx, adrs, q);
    auto auth_from_leaves = UXMSS::uxmss_auth_path_from_leaves(leaves.data(), hash_ctx, adrs, q);
    EXPECT_TRUE(memcmp(auth, auth_from_leaves, q * N) == 0);

    uint32_t last_q = HSF + 1;
    auto last_auth = UXMSS::uxmss_auth_path(sk_seed, hash_ctx, adrs, last_q);
    auto last_auth_from_leaves = UXMSS::uxmss_auth_path_from_leaves(leaves.data(), hash_ctx, adrs, last_q);
    EXPECT_TRUE(memcmp(last_auth, last_auth_from_leaves, HSF * N) == 0);

    delete[] adrs;
    delete[] root;
    delete[] root_from_leaves;
    delete[] auth;
    delete[] auth_from_leaves;
    delete[] last_auth;
    delete[] last_auth_from_leaves;
}

TEST(FORSTest, ExtractBits) {
    unsigned char* message = new unsigned char[16] {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    // 1111111111111111111111 bin = 4194303 dec
    auto bits_22 = FORS_C::extract_bits(message, 34, 22);
    EXPECT_EQ(bits_22, 4194303);

    bits_22 = FORS_C::extract_bits(message, 35, 22);
    EXPECT_EQ(bits_22, 4194303);

    delete[] message;
}

TEST(StateStoreTest, ReserveConsumeAndReload) {
    auto path = unique_state_log_path("state-store-consume");

    {
        MPC::StatefulSigningStore store(path);
        EXPECT_EQ(store.next_q(), 1u);

        store.reserve("sid-1", 1, "deadbeef");
        ASSERT_TRUE(store.active_session().has_value());
        EXPECT_EQ(store.active_session()->q, 1u);
        EXPECT_EQ(store.next_q(), 2u);

        store.consume("sid-1");
        EXPECT_FALSE(store.active_session().has_value());
        EXPECT_EQ(store.sessions().size(), 1u);
        EXPECT_EQ(store.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    }

    {
        MPC::StatefulSigningStore reloaded(path);
        EXPECT_FALSE(reloaded.active_session().has_value());
        EXPECT_EQ(reloaded.next_q(), 2u);
        ASSERT_EQ(reloaded.sessions().size(), 1u);
        EXPECT_EQ(reloaded.sessions()[0].sid, "sid-1");
        EXPECT_EQ(reloaded.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, KeyIdMustMatch) {
    auto path = unique_state_log_path("state-store-key");

    {
        MPC::StatefulSigningStore store(path);
        store.initialize_key("key-1");
        EXPECT_EQ(store.key_id(), std::optional<std::string>("key-1"));
        EXPECT_NO_THROW(store.initialize_key("key-1"));
        EXPECT_THROW(store.initialize_key("key-2"), std::runtime_error);
    }

    {
        MPC::StatefulSigningStore reloaded(path);
        EXPECT_EQ(reloaded.key_id(), std::optional<std::string>("key-1"));
        EXPECT_NO_THROW(reloaded.initialize_key("key-1"));
        EXPECT_THROW(reloaded.initialize_key("key-2"), std::runtime_error);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, BurnedSessionConsumesQ) {
    auto path = unique_state_log_path("state-store-burn");

    {
        MPC::StatefulSigningStore store(path);
        store.reserve("sid-1", 1, "cafe");
        store.burn("sid-1");
        EXPECT_FALSE(store.active_session().has_value());
        EXPECT_EQ(store.next_q(), 2u);
        EXPECT_EQ(store.sessions()[0].status, MPC::SessionStatus::BURNED);
    }

    {
        MPC::StatefulSigningStore reloaded(path);
        EXPECT_EQ(reloaded.next_q(), 2u);
        EXPECT_EQ(reloaded.sessions()[0].status, MPC::SessionStatus::BURNED);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, BindTranscriptAndReload) {
    auto path = unique_state_log_path("state-store-transcript");

    {
        MPC::StatefulSigningStore store(path);
        store.reserve("sid-1", 1, "face");
        store.bind_transcript("sid-1", "abcd1234");
        ASSERT_TRUE(store.active_session().has_value());
        ASSERT_TRUE(store.active_session()->transcript_hash.has_value());
        EXPECT_EQ(*store.active_session()->transcript_hash, "abcd1234");
        EXPECT_THROW(store.bind_transcript("sid-1", "zz"), std::runtime_error);
        store.consume("sid-1");
    }

    {
        MPC::StatefulSigningStore reloaded(path);
        ASSERT_EQ(reloaded.sessions().size(), 1u);
        ASSERT_TRUE(reloaded.sessions()[0].transcript_hash.has_value());
        EXPECT_EQ(*reloaded.sessions()[0].transcript_hash, "abcd1234");
        EXPECT_EQ(reloaded.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, RejectsConcurrentOrOutOfOrderReservations) {
    auto path = unique_state_log_path("state-store-order");

    MPC::StatefulSigningStore store(path);
    store.reserve("sid-1", 1, "a1");

    EXPECT_THROW(store.reserve("sid-2", 1, "a2"), std::runtime_error);
    EXPECT_THROW(store.reserve("sid-2", 2, "a2"), std::runtime_error);

    store.consume("sid-1");
    EXPECT_THROW(store.reserve("sid-2", 3, "a2"), std::runtime_error);
    EXPECT_NO_THROW(store.reserve("sid-2", 2, "a2"));

    std::filesystem::remove(path);
}

TEST(StateStoreTest, RejectsMalformedTranscriptLineOnLoad) {
    auto path = unique_state_log_path("state-store-malformed-transcript");
    write_text_file(path, "key key-1\nreserved sid-1 1 deadbeef\ntranscript sid-1\n");

    try {
        MPC::StatefulSigningStore store(path);
        FAIL() << "malformed transcript line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed transcript line in state log"), std::string::npos);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, RejectsMalformedReservationLineOnLoad) {
    auto path = unique_state_log_path("state-store-malformed-reservation");
    write_text_file(path, "key key-1\nreserved sid-1\n");

    try {
        MPC::StatefulSigningStore store(path);
        FAIL() << "malformed reservation line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed reservation line in state log"), std::string::npos);
    }

    std::filesystem::remove(path);
}

TEST(StateStoreTest, RejectsMalformedTerminalLineOnLoad) {
    auto path = unique_state_log_path("state-store-malformed-terminal");
    write_text_file(path, "key key-1\nreserved sid-1 1 deadbeef\nconsumed\n");

    try {
        MPC::StatefulSigningStore store(path);
        FAIL() << "malformed terminal line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed terminal line in state log"), std::string::npos);
    }

    std::filesystem::remove(path);
}

TEST(WatermarkStoreTest, ReserveConsumeAndReload) {
    auto path = unique_state_log_path("watermark-store-consume");

    {
        MPC::WatermarkSigningStore store(path);
        EXPECT_EQ(store.watermark_q(), 0u);
        EXPECT_EQ(store.next_q(), 1u);
        store.initialize_key("key-1");
        store.reserve("sid-1", 1u, "deadbeef");
        ASSERT_TRUE(store.pending_session().has_value());
        EXPECT_EQ(store.pending_session()->q, 1u);
        store.bind_transcript("sid-1", "abcd1234");
        ASSERT_TRUE(store.pending_session()->transcript_hash.has_value());
        store.consume("sid-1");
        EXPECT_EQ(store.watermark_q(), 1u);
        EXPECT_FALSE(store.pending_session().has_value());
    }

    {
        MPC::WatermarkSigningStore reloaded(path);
        EXPECT_EQ(reloaded.key_id(), std::optional<std::string>("key-1"));
        EXPECT_EQ(reloaded.watermark_q(), 1u);
        EXPECT_EQ(reloaded.next_q(), 2u);
        EXPECT_FALSE(reloaded.pending_session().has_value());
    }

    std::filesystem::remove(path);
}

TEST(WatermarkStoreTest, SupportsManualRecoveryQAboveWatermark) {
    auto path = unique_state_log_path("watermark-store-recovery");

    MPC::WatermarkSigningStore store(path);
    store.reserve("sid-1", 1u, "aa");
    store.burn("sid-1");
    EXPECT_EQ(store.watermark_q(), 1u);
    EXPECT_THROW(store.reserve("sid-2", 1u, "bb"), std::runtime_error);
    EXPECT_NO_THROW(store.reserve("sid-2", 3u, "bb"));
    ASSERT_TRUE(store.pending_session().has_value());
    EXPECT_EQ(store.pending_session()->q, 3u);

    std::filesystem::remove(path);
}

TEST(WatermarkStoreTest, BurnPendingAdvancesWatermark) {
    auto path = unique_state_log_path("watermark-store-burn-pending");

    MPC::WatermarkSigningStore store(path);
    store.reserve("sid-1", 4u, "feed");
    store.burn_pending();
    EXPECT_EQ(store.watermark_q(), 4u);
    EXPECT_EQ(store.next_q(), 5u);
    EXPECT_FALSE(store.pending_session().has_value());

    std::filesystem::remove(path);
}

TEST(StateStoreTest, RejectsRepeatedKeyMetadataOnLoad) {
    auto path = unique_state_log_path("state-store-repeated-key");
    write_text_file(path, "key key-1\nkey key-1\n");

    try {
        MPC::StatefulSigningStore store(path);
        FAIL() << "repeated key metadata should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("State log repeats key metadata"), std::string::npos);
    }

    std::filesystem::remove(path);
}

TEST(MPCProtocolTest, DealerlessSecretCommitmentDetectsTampering) {
    MPC::DealerlessSecretShares shares{};
    shares.wots_start_share_seed.fill(0x11);
    shares.stateless_seed_share.fill(0x12);
    shares.prf_share.fill(0x22);
    shares.pk_seed_share.fill(0x33);

    auto commitment = MPC::commit_dealerless_secret_shares(shares);
    EXPECT_NO_THROW(MPC::verify_dealerless_secret_commitment(shares, commitment));

    shares.prf_share[0] ^= 0x01;
    EXPECT_THROW(MPC::verify_dealerless_secret_commitment(shares, commitment), std::runtime_error);
}

TEST(MPCProtocolTest, DealerlessSecretCombinationIsXor) {
    MPC::DealerlessSecretShares lhs{};
    MPC::DealerlessSecretShares rhs{};

    for (size_t i = 0; i < N; i++) {
        lhs.wots_start_share_seed[i] = static_cast<unsigned char>(i);
        lhs.stateless_seed_share[i] = static_cast<unsigned char>(0x08 + i);
        lhs.prf_share[i] = static_cast<unsigned char>(0x10 + i);
        lhs.pk_seed_share[i] = static_cast<unsigned char>(0x20 + i);
        rhs.wots_start_share_seed[i] = static_cast<unsigned char>(0xF7 - i);
        rhs.stateless_seed_share[i] = static_cast<unsigned char>(0xFF - i);
        rhs.prf_share[i] = static_cast<unsigned char>(0xEF - i);
        rhs.pk_seed_share[i] = static_cast<unsigned char>(0xDF - i);
    }

    auto combined = MPC::combine_dealerless_secret_shares(lhs, rhs);
    for (size_t i = 0; i < N; i++) {
        EXPECT_EQ(
            combined.stateless_sk_seed[i],
            static_cast<unsigned char>(
                lhs.stateless_seed_share[i] ^ rhs.stateless_seed_share[i]));
        EXPECT_EQ(combined.sk_prf[i], static_cast<unsigned char>(lhs.prf_share[i] ^ rhs.prf_share[i]));
        EXPECT_EQ(combined.pk_seed[i], static_cast<unsigned char>(lhs.pk_seed_share[i] ^ rhs.pk_seed_share[i]));
    }
}

TEST(MPCProtocolTest, SigningTranscriptHashIsDeterministicAndBound) {
    MPC::SigningTranscript transcript{};
    transcript.sid = "sid-42";
    transcript.q = 7;
    transcript.message = std::vector<unsigned char>(32, 0xAB);
    transcript.r.fill(0xCD);
    transcript.digest.fill(0xEF);
    transcript.ctr = 1234;
    transcript.msg_digits.fill(0x02);

    auto h1 = MPC::signing_transcript_hash_hex(transcript);
    auto h2 = MPC::signing_transcript_hash_hex(transcript);
    EXPECT_EQ(h1, h2);

    transcript.ctr += 1;
    auto h3 = MPC::signing_transcript_hash_hex(transcript);
    EXPECT_NE(h1, h3);

    auto decoded = MPC::hex_to_bytes(h1);
    EXPECT_EQ(decoded.size(), MPC::TRANSCRIPT_HASH_LEN);
    EXPECT_EQ(MPC::bytes_to_hex(decoded.data(), decoded.size()), h1);
}

TEST(MPCProtocolTest, PublicKeyIdBindsSeedAndRoot) {
    std::array<unsigned char, N> pk_seed{};
    std::array<unsigned char, N> pk_root{};
    pk_seed.fill(0x11);
    pk_root.fill(0x22);

    auto id1 = MPC::public_key_id_hex(pk_seed.data(), pk_root.data());
    auto id2 = MPC::public_key_id_hex(pk_seed.data(), pk_root.data());
    EXPECT_EQ(id1, id2);

    pk_root[0] ^= 0x01;
    auto id3 = MPC::public_key_id_hex(pk_seed.data(), pk_root.data());
    EXPECT_NE(id1, id3);
}

TEST(MPCKernelTest, CleartextSecurePrfMatchesDirect) {
    MPC::DealerlessSecretShares lhs{};
    MPC::DealerlessSecretShares rhs{};
    for (size_t i = 0; i < N; i++) {
        lhs.wots_start_share_seed[i] = static_cast<unsigned char>(i);
        lhs.stateless_seed_share[i] = static_cast<unsigned char>(0x10 + i);
        lhs.prf_share[i] = static_cast<unsigned char>(0x30 + i);
        lhs.pk_seed_share[i] = static_cast<unsigned char>(0x60 + i);
        rhs.wots_start_share_seed[i] = static_cast<unsigned char>(0x80 + i);
        rhs.stateless_seed_share[i] = static_cast<unsigned char>(0x90 + i);
        rhs.prf_share[i] = static_cast<unsigned char>(0xA0 + i);
        rhs.pk_seed_share[i] = static_cast<unsigned char>(0xC0 + i);
    }

    auto combined = MPC::combine_dealerless_secret_shares(lhs, rhs);
    std::array<unsigned char, N> opt_rand;
    memcpy(opt_rand.data(), combined.pk_seed.data(), N);

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x35);
    std::array<unsigned char, R_LEN> expected;
    prf_msg(
        combined.sk_prf.data(),
        combined.pk_seed.data(),
        opt_rand.data(),
        message.data(),
        message.size(),
        false,
        0,
        R_LEN,
        expected.data());

    MPC::CleartextSimulatorKernels kernels;
    auto actual = kernels.secure_prf_msg(lhs, rhs, combined.pk_seed.data(), message);
    EXPECT_EQ(actual, expected);
}

TEST(MPCKernelTest, CleartextOfflineBatchMatchesReference) {
    MPC::DealerlessSecretShares lhs{};
    MPC::DealerlessSecretShares rhs{};
    for (size_t i = 0; i < N; i++) {
        lhs.wots_start_share_seed[i] = static_cast<unsigned char>(0x11 + i);
        lhs.stateless_seed_share[i] = static_cast<unsigned char>(0x21 + i);
        lhs.prf_share[i] = static_cast<unsigned char>(0x31 + i);
        lhs.pk_seed_share[i] = static_cast<unsigned char>(0x51 + i);
        rhs.wots_start_share_seed[i] = static_cast<unsigned char>(0x91 + i);
        rhs.stateless_seed_share[i] = static_cast<unsigned char>(0xA1 + i);
        rhs.prf_share[i] = static_cast<unsigned char>(0xB1 + i);
        rhs.pk_seed_share[i] = static_cast<unsigned char>(0xD1 + i);
    }

    auto combined = MPC::combine_dealerless_secret_shares(lhs, rhs);
    std::vector<unsigned char> share0;
    std::vector<unsigned char> share1;
    MPC::CleartextSimulatorKernels kernels;
    auto public_material = kernels.secure_wots_chain_batch(
        lhs,
        rhs,
        share0,
        share1,
        HSF + 1);
    auto top_stateless_leaves = kernels.secure_top_xmss_leaf_batch(lhs, rhs);
    auto assembled = MPC::assemble_stateful_setup_artifacts(public_material, top_stateless_leaves, combined.pk_seed.data());
    std::vector<unsigned char> stateful_chain_cache;
    auto direct_public_material = MPC::derive_stateful_setup_public_material_from_share_seeds(
        lhs.wots_start_share_seed.data(),
        rhs.wots_start_share_seed.data(),
        combined.pk_seed.data(),
        &stateful_chain_cache);
    auto direct_top_stateless_leaves = MPC::derive_top_stateless_leaves_from_share_seeds(
        lhs.stateless_seed_share.data(),
        rhs.stateless_seed_share.data(),
        combined.pk_seed.data());
    auto direct = MPC::assemble_stateful_setup_artifacts(
        direct_public_material,
        direct_top_stateless_leaves,
        combined.pk_seed.data());
    direct.stateful_chain_cache = stateful_chain_cache;

    ASSERT_EQ(share0.size(), direct.stateful_chain_cache.size());
    ASSERT_EQ(share1.size(), direct.stateful_chain_cache.size());

    std::vector<unsigned char> recombined(share0.size());
    for (size_t i = 0; i < share0.size(); i++) {
        recombined[i] = share0[i] ^ share1[i];
    }
    std::vector<unsigned char> expected_commitments;
    MPC::fill_stateful_chain_share_commitments(
        share0,
        share1,
        HSF + 1,
        expected_commitments);

    EXPECT_EQ(recombined, direct.stateful_chain_cache);
    EXPECT_EQ(public_material.stateful_chain_commitments, expected_commitments);
    EXPECT_EQ(assembled.stateful_chain_commitments, expected_commitments);
    EXPECT_EQ(assembled.stateful_leaves, direct.stateful_leaves);
    EXPECT_EQ(assembled.stateful_auth_cache, direct.stateful_auth_cache);
    EXPECT_EQ(assembled.top_stateless_leaves, direct.top_stateless_leaves);
    EXPECT_EQ(assembled.sf, direct.sf);
    EXPECT_EQ(assembled.sl, direct.sl);
    EXPECT_EQ(assembled.pk.root, direct.pk.root);
}

TEST(MPCKernelTest, CleartextLowerStatelessXmssRootIsStableAcrossLeafIndices) {
    MPC::DealerlessSecretShares lhs{};
    MPC::DealerlessSecretShares rhs{};
    for (size_t i = 0; i < N; i++) {
        lhs.wots_start_share_seed[i] = static_cast<unsigned char>(0x12 + i);
        lhs.stateless_seed_share[i] = static_cast<unsigned char>(0x32 + i);
        lhs.prf_share[i] = static_cast<unsigned char>(0x52 + i);
        lhs.pk_seed_share[i] = static_cast<unsigned char>(0x72 + i);
        rhs.wots_start_share_seed[i] = static_cast<unsigned char>(0x92 + i);
        rhs.stateless_seed_share[i] = static_cast<unsigned char>(0xB2 + i);
        rhs.prf_share[i] = static_cast<unsigned char>(0xD2 + i);
        rhs.pk_seed_share[i] = static_cast<unsigned char>(0xF2 + i);
    }

    auto combined = MPC::combine_dealerless_secret_shares(lhs, rhs);
    auto public_material = MPC::derive_stateful_setup_public_material_from_share_seeds(
        lhs.wots_start_share_seed.data(),
        rhs.wots_start_share_seed.data(),
        combined.pk_seed.data());
    auto top_stateless_leaves = MPC::derive_top_stateless_leaves_from_share_seeds(
        lhs.stateless_seed_share.data(),
        rhs.stateless_seed_share.data(),
        combined.pk_seed.data());
    auto artifacts = MPC::assemble_stateful_setup_artifacts(
        public_material,
        top_stateless_leaves,
        combined.pk_seed.data());

    constexpr uint32_t kLayer = 0;
    constexpr uint64_t kTreeAddr = 17;
    constexpr uint32_t kLeafIdxA = 5;
    constexpr uint32_t kLeafIdxB = 6;
    std::vector<unsigned char> message(N, 0x44);

    auto subtree_leaves = MPC::derive_stateless_xmss_leaves_from_share_seeds(
        lhs.stateless_seed_share.data(),
        rhs.stateless_seed_share.data(),
        artifacts.pk.seed.data(),
        kLayer,
        kTreeAddr,
        H_PRIME);

    auto expected_root = [&]() {
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, artifacts.pk.seed.data(), N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), kLayer);
        setTreeAddress(adrs.data(), 0, kTreeAddr);
        auto root = XMSS::xmss_root_from_leaves(
            subtree_leaves.data(),
            hash_ctx,
            adrs.data(),
            H_PRIME);
        std::array<unsigned char, N> out{};
        std::memcpy(out.data(), root, N);
        delete[] root;
        return out;
    }();

    MPC::CleartextSimulatorKernels kernels;
    auto sig_a = kernels.secure_stateless_xmss_sign_layer(
        lhs,
        rhs,
        artifacts.pk.seed.data(),
        artifacts.pk.root.data(),
        message,
        kLayer,
        kTreeAddr,
        kLeafIdxA,
        {},
        nullptr);
    auto sig_b = kernels.secure_stateless_xmss_sign_layer(
        lhs,
        rhs,
        artifacts.pk.seed.data(),
        artifacts.pk.root.data(),
        message,
        kLayer,
        kTreeAddr,
        kLeafIdxB,
        {},
        nullptr);

    auto reconstruct_root = [&](const std::array<unsigned char, XMSS_SIGN_LEN>& sig, uint32_t leaf_idx) {
        std::array<unsigned char, 32> adrs{};
        SHA256_CTX hash_ctx;
        SHA256_Init(&hash_ctx);
        hash_ctx = sha256_add_to_ctx(hash_ctx, artifacts.pk.seed.data(), N);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
        hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
        setLayerAddress(adrs.data(), kLayer);
        setTreeAddress(adrs.data(), 0, kTreeAddr);
        auto root = XMSS::xmss_pk_from_sig(
            sig.data(),
            sig.data() + WOTS_SIGN_LEN,
            message.data(),
            artifacts.pk.seed.data(),
            artifacts.pk.root.data(),
            hash_ctx,
            adrs.data(),
            H_PRIME,
            leaf_idx);
        std::array<unsigned char, N> out{};
        std::memcpy(out.data(), root, N);
        delete[] root;
        return out;
    };

    const auto root_a = reconstruct_root(sig_a, kLeafIdxA);
    const auto root_b = reconstruct_root(sig_b, kLeafIdxB);
    EXPECT_EQ(root_a, expected_root);
    EXPECT_EQ(root_b, expected_root);
    EXPECT_EQ(root_a, root_b);
}

TEST(MPCPrfMsgLayoutTest, StatefulLayoutMatchesCurrentTwoBlockEncoding) {
    std::array<unsigned char, N> sk_prf{};
    std::array<unsigned char, N> pk_seed{};
    std::vector<unsigned char> message(32);

    for (size_t i = 0; i < N; i++) {
        sk_prf[i] = static_cast<unsigned char>(0x10 + i);
        pk_seed[i] = static_cast<unsigned char>(0x40 + i);
    }
    for (size_t i = 0; i < message.size(); i++) {
        message[i] = static_cast<unsigned char>(0x80 + i);
    }

    auto layout = MPC::build_stateful_prf_msg_layout(pk_seed.data(), message);
    auto block0 = MPC::assemble_stateful_prf_msg_block0(sk_prf.data(), layout);

    std::array<unsigned char, 128> padded{};
    memcpy(padded.data(), sk_prf.data(), N);
    memcpy(padded.data() + N, pk_seed.data(), N);
    memcpy(padded.data() + 2 * N, pk_seed.data(), N);
    memcpy(padded.data() + 3 * N, message.data(), 32);
    padded[80] = 0x00;
    padded[81] = 0x00;
    padded[82] = 0x00;
    padded[83] = 0x00;
    padded[84] = 0x80;
    padded[126] = 0x02;
    padded[127] = 0xA0;

    EXPECT_TRUE(memcmp(block0.data(), padded.data(), 64) == 0);
    EXPECT_TRUE(memcmp(layout.block1.data(), padded.data() + 64, 64) == 0);
}

TEST(MPCPrfMsgLayoutTest, RejectsUnexpectedMessageLength) {
    std::array<unsigned char, N> pk_seed{};
    std::vector<unsigned char> short_message(31, 0xAA);

    EXPECT_THROW(MPC::build_stateful_prf_msg_layout(pk_seed.data(), short_message), std::runtime_error);
}

TEST(MPCStatefulChainLayoutTest, StartAndStepLayoutsMatchCurrentChainCache) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> chain_cache(L * W * N);
    std::array<unsigned char, 32> adrs{};
    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);
    hash_ctx = sha256_add_to_ctx(hash_ctx, pk.seed.data(), N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
    setLayerAddress(adrs.data(), 0);
    setTreeAddress(adrs.data(), 0, 0);
    WOTS_C::wots_chain_cache(sk.seed.data(), hash_ctx, adrs.data(), 5, true, chain_cache.data());

    auto leaf_offset = [](uint32_t chain, uint32_t step) -> size_t
    {
        return ((static_cast<size_t>(chain) * W) + step) * N;
    };

    const auto start_layout = MPC::build_stateful_chain_start_layout(pk.seed.data(), 5, 7);
    const auto start_block1 = MPC::assemble_stateful_chain_secret_block(sk.seed.data(), start_layout);

    std::array<unsigned char, 32> start_hash{};
    SHA256_CTX start_ctx;
    SHA256_Init(&start_ctx);
    SHA256_Update(&start_ctx, start_layout.block0.data(), start_layout.block0.size());
    SHA256_Update(&start_ctx, start_block1.data(), 32 + N);
    SHA256_Final(start_hash.data(), &start_ctx);

    EXPECT_TRUE(memcmp(
        start_hash.data(),
        chain_cache.data() + leaf_offset(7, 0),
        N) == 0);

    const auto step_layout = MPC::build_stateful_chain_step_layout(pk.seed.data(), 5, 7, 0);
    const auto step_block1 = MPC::assemble_stateful_chain_secret_block(
        chain_cache.data() + leaf_offset(7, 0),
        step_layout);

    std::array<unsigned char, 32> step_hash{};
    SHA256_CTX step_ctx;
    SHA256_Init(&step_ctx);
    SHA256_Update(&step_ctx, step_layout.block0.data(), step_layout.block0.size());
    SHA256_Update(&step_ctx, step_block1.data(), 32 + N);
    SHA256_Final(step_hash.data(), &step_ctx);

    EXPECT_TRUE(memcmp(
        step_hash.data(),
        chain_cache.data() + leaf_offset(7, 1),
        N) == 0);
}

TEST(MPCStatefulChainLayoutTest, StatelessStartAndStepLayoutsMatchCurrentChainCache) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> chain_cache(L * W * N);
    std::array<unsigned char, 32> adrs{};
    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);
    hash_ctx = sha256_add_to_ctx(hash_ctx, pk.seed.data(), N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
    setLayerAddress(adrs.data(), D - 1);
    setTreeAddress(adrs.data(), 0, 0);
    WOTS_C::wots_chain_cache(sk.seed.data(), hash_ctx, adrs.data(), 9, false, chain_cache.data());

    auto leaf_offset = [](uint32_t chain, uint32_t step) -> size_t
    {
        return ((static_cast<size_t>(chain) * W) + step) * N;
    };

    const auto start_layout = MPC::build_stateless_chain_start_layout(pk.seed.data(), 9, 11);
    const auto start_block1 = MPC::assemble_stateful_chain_secret_block(sk.seed.data(), start_layout);

    std::array<unsigned char, 32> start_hash{};
    SHA256_CTX start_ctx;
    SHA256_Init(&start_ctx);
    SHA256_Update(&start_ctx, start_layout.block0.data(), start_layout.block0.size());
    SHA256_Update(&start_ctx, start_block1.data(), 32 + N);
    SHA256_Final(start_hash.data(), &start_ctx);

    EXPECT_TRUE(memcmp(
        start_hash.data(),
        chain_cache.data() + leaf_offset(11, 0),
        N) == 0);

    const auto step_layout = MPC::build_stateless_chain_step_layout(pk.seed.data(), 9, 11, 0);
    const auto step_block1 = MPC::assemble_stateful_chain_secret_block(
        chain_cache.data() + leaf_offset(11, 0),
        step_layout);

    std::array<unsigned char, 32> step_hash{};
    SHA256_CTX step_ctx;
    SHA256_Init(&step_ctx);
    SHA256_Update(&step_ctx, step_layout.block0.data(), step_layout.block0.size());
    SHA256_Update(&step_ctx, step_block1.data(), 32 + N);
    SHA256_Final(step_hash.data(), &step_ctx);

    EXPECT_TRUE(memcmp(
        step_hash.data(),
        chain_cache.data() + leaf_offset(11, 1),
        N) == 0);
}

TEST(MPCSetupTest, StatefulCacheAssemblesExpectedSignature) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);
    auto artifacts = MPC::derive_stateful_setup_artifacts(sk.seed.data(), pk.seed.data());

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x5A);
    state.q = 14;
    uint32_t q = state.q + 1;

    unsigned char opt_rand[N];
    memcpy(opt_rand, pk.seed.data(), N);

    unsigned char r[R_LEN];
    prf_msg(
        sk.prf.data(),
        artifacts.pk.seed.data(),
        opt_rand,
        message.data(),
        message.size(),
        false,
        0,
        R_LEN,
        r);

    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, artifacts.pk.seed.data(), N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);

    unsigned char digest[N];
    unsigned char msg_digits[L];
    uint32_t ctr;
    WOTS_C::wots_prepare_signature_inputs(
        message.data(),
        message.size(),
        r,
        artifacts.pk.seed.data(),
        artifacts.pk.root.data(),
        adrs,
        q,
        true,
        false,
        digest,
        &ctr,
        msg_digits);

    unsigned char chain_values[L * N];
    MPC::copy_stateful_signature_chain_values(artifacts.stateful_chain_cache, q, msg_digits, chain_values);

    auto cached_signature = shrincs_sign_stateful_from_precomputed(
        message,
        artifacts.pk,
        artifacts.sl.data(),
        q,
        r,
        chain_values,
        artifacts.stateful_auth_cache.data() + MPC::stateful_auth_cache_offset(q));

    uint32_t sig_len = N + WOTS_SIGN_LEN + MPC::stateful_auth_length(q) * N;
    EXPECT_TRUE(shrincs_verify(message, cached_signature, sig_len, artifacts.pk));

    delete[] adrs;
    delete[] cached_signature;
}

TEST(MPCSetupTest, StatefulChainCommitmentsDetectTampering) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);
    auto artifacts = MPC::derive_stateful_setup_artifacts(sk.seed.data(), pk.seed.data());

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x6B);
    uint32_t q = 3;

    unsigned char opt_rand[N];
    memcpy(opt_rand, pk.seed.data(), N);

    unsigned char r[R_LEN];
    prf_msg(sk.prf.data(), pk.seed.data(), opt_rand, message.data(), message.size(), false, 0, R_LEN, r);

    std::array<unsigned char, 32> adrs{};
    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);
    hash_ctx = sha256_add_to_ctx(hash_ctx, pk.seed.data(), N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

    setLayerAddress(adrs.data(), 0);
    setTreeAddress(adrs.data(), 0, 0);

    unsigned char digest[N];
    unsigned char msg_digits[L];
    uint32_t ctr;
    WOTS_C::wots_prepare_signature_inputs(message.data(), message.size(), r, pk.seed.data(), pk.root.data(), adrs.data(), q, true, false, digest, &ctr, msg_digits);

    std::vector<unsigned char> zero_share(artifacts.stateful_chain_cache.size(), 0);
    artifacts.stateful_chain_commitments.clear();
    MPC::fill_stateful_chain_share_commitments(
        artifacts.stateful_chain_cache,
        zero_share,
        HSF + 1,
        artifacts.stateful_chain_commitments);

    unsigned char party0_chain_values[L * N];
    unsigned char party1_chain_values[L * N]{};
    MPC::copy_stateful_signature_chain_values(
        artifacts.stateful_chain_cache,
        q,
        msg_digits,
        party0_chain_values);
    EXPECT_NO_THROW(
        MPC::verify_stateful_signature_chain_value_shares(
            artifacts,
            q,
            msg_digits,
            party0_chain_values,
            party1_chain_values));

    party0_chain_values[0] ^= 0x01;
    EXPECT_THROW(
        MPC::verify_stateful_signature_chain_value_shares(
            artifacts,
            q,
            msg_digits,
            party0_chain_values,
            party1_chain_values),
        std::runtime_error);
}

TEST(MPCSetupTest, PublicAssemblyMatchesDirectDerivation) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> stateful_chain_cache;
    auto public_material = MPC::derive_stateful_setup_public_material(
        sk.seed.data(),
        pk.seed.data(),
        &stateful_chain_cache);
    auto top_stateless_leaves = MPC::derive_top_stateless_leaves(sk.seed.data(), pk.seed.data());
    auto assembled = MPC::assemble_stateful_setup_artifacts(public_material, top_stateless_leaves, pk.seed.data());
    auto direct = MPC::derive_stateful_setup_artifacts(sk.seed.data(), pk.seed.data());

    EXPECT_EQ(stateful_chain_cache, direct.stateful_chain_cache);
    EXPECT_EQ(assembled.stateful_chain_commitments, direct.stateful_chain_commitments);
    EXPECT_EQ(assembled.stateful_leaves, direct.stateful_leaves);
    EXPECT_EQ(assembled.stateful_auth_cache, direct.stateful_auth_cache);
    EXPECT_EQ(assembled.top_stateless_leaves, direct.top_stateless_leaves);
    EXPECT_EQ(assembled.sf, direct.sf);
    EXPECT_EQ(assembled.sl, direct.sl);
    EXPECT_EQ(assembled.pk.seed, direct.pk.seed);
    EXPECT_EQ(assembled.pk.root, direct.pk.root);
}

TEST(MPCSimulatorTest, SetupAndStatefulSignProduceStandardSignatures) {
    auto party0_log = unique_state_log_path("mpc-sim-party0");
    auto party1_log = unique_state_log_path("mpc-sim-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x44);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-1");
    EXPECT_EQ(first.q, 1u);
    EXPECT_TRUE(shrincs_verify(message, first.signature.data(), first.signature.size(), setup.public_artifacts.pk));
    EXPECT_FALSE(first.transcript_hash.empty());

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store0.key_id(), std::optional<std::string>(setup.key_id));
    EXPECT_EQ(store1.key_id(), std::optional<std::string>(setup.key_id));
    EXPECT_EQ(store0.next_q(), 2u);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store0.sessions().size(), 1u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    ASSERT_TRUE(store0.sessions()[0].transcript_hash.has_value());
    ASSERT_TRUE(store1.sessions()[0].transcript_hash.has_value());
    EXPECT_EQ(*store0.sessions()[0].transcript_hash, first.transcript_hash);
    EXPECT_EQ(*store1.sessions()[0].transcript_hash, first.transcript_hash);

    auto second = MPC::simulate_local_stateful_sign(setup, message, "sid-2");
    EXPECT_EQ(second.q, 2u);
    EXPECT_TRUE(shrincs_verify(message, second.signature.data(), second.signature.size(), setup.public_artifacts.pk));

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, TruncatedStatefulCapacityRejectsQPastCap) {
    auto party0_log = unique_state_log_path("mpc-sim-truncated-party0");
    auto party1_log = unique_state_log_path("mpc-sim-truncated-party1");

    auto setup = MPC::simulate_local_setup(
        party0_log,
        party1_log,
        MPC::LocalSimulatorMode::STATEFUL_ONLY,
        1u);
    EXPECT_EQ(setup.max_stateful_q, 1u);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x41);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-1");
    EXPECT_EQ(first.q, 1u);
    EXPECT_TRUE(shrincs_verify(
        message,
        first.signature.data(),
        first.signature.size(),
        setup.public_artifacts.pk));

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-2");
        FAIL() << "stateful signing past max_stateful_q should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(
            std::string(ex.what()).find("Stateful signature capacity exhausted"),
            std::string::npos);
    }

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store0.next_q(), 2u);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store0.sessions().size(), 1u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    EXPECT_EQ(store0.sessions()[0].sid, "sid-1");
    EXPECT_EQ(store1.sessions()[0].sid, "sid-1");
    EXPECT_EQ(store0.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    EXPECT_EQ(store1.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    EXPECT_EQ(read_text_file(party0_log).find("sid-2"), std::string::npos);
    EXPECT_EQ(read_text_file(party1_log).find("sid-2"), std::string::npos);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, WrongShareBurnsQ) {
    auto party0_log = unique_state_log_path("mpc-sim-burn-party0");
    auto party1_log = unique_state_log_path("mpc-sim-burn-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x77);

    auto combined = MPC::combine_dealerless_secret_shares(
        setup.party0.secret_shares,
        setup.party1.secret_shares);
    std::array<unsigned char, N> opt_rand;
    memcpy(opt_rand.data(), setup.public_artifacts.pk.seed.data(), N);

    unsigned char r[R_LEN];
    prf_msg(
        combined.sk_prf.data(),
        setup.public_artifacts.pk.seed.data(),
        opt_rand.data(),
        message.data(),
        message.size(),
        false,
        0,
        R_LEN,
        r);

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
    uint32_t ctr;
    WOTS_C::wots_prepare_signature_inputs(
        message.data(),
        message.size(),
        r,
        setup.public_artifacts.pk.seed.data(),
        setup.public_artifacts.pk.root.data(),
        adrs.data(),
        1,
        true,
        false,
        digest,
        &ctr,
        msg_digits);

    size_t bad_offset = MPC::stateful_chain_cache_offset(1, 0, msg_digits[0]);
    setup.party0.stateful_chain_cache_share[bad_offset] ^= 0x01;
    EXPECT_THROW(MPC::simulate_local_stateful_sign(setup, message, "sid-bad"), std::runtime_error);

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    ASSERT_EQ(store0.sessions().size(), 1u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    EXPECT_EQ(store0.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_EQ(store1.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_EQ(store0.next_q(), 2u);
    EXPECT_EQ(store1.next_q(), 2u);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, FullSetupAndStatelessSignProduceStandardSignatures) {
    auto workdir = std::filesystem::temp_directory_path() /
        ("mpc-sim-full-" + std::to_string(::getpid()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto party0_log = (workdir / "party0.log").string();
    auto party1_log = (workdir / "party1.log").string();
    auto setup_dir = workdir / "saved";

    auto setup = MPC::simulate_local_setup(
        party0_log,
        party1_log,
        MPC::LocalSimulatorMode::FULL);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x5C);

    auto result = MPC::simulate_local_stateless_sign(setup, message, "sid-stateless-1");
    EXPECT_TRUE(shrincs_verify(
        message,
        result.signature.data(),
        result.signature.size(),
        setup.public_artifacts.pk));
    EXPECT_FALSE(result.transcript_hash.empty());
    EXPECT_EQ(setup.mode, MPC::LocalSimulatorMode::FULL);

    MPC::save_local_simulator_setup(setup_dir.string(), setup);
    auto loaded = MPC::load_local_simulator_setup(setup_dir.string());
    EXPECT_EQ(loaded.mode, MPC::LocalSimulatorMode::FULL);
    EXPECT_EQ(loaded.public_artifacts.top_stateless_leaves, setup.public_artifacts.top_stateless_leaves);

    auto second = MPC::simulate_local_stateless_sign(
        loaded,
        message,
        "sid-stateless-2");
    EXPECT_TRUE(shrincs_verify(
        message,
        second.signature.data(),
        second.signature.size(),
        loaded.public_artifacts.pk));

    std::filesystem::remove_all(workdir);
}

TEST(MPCSimulatorTest, SecurePrfFailureBurnsQAndNextSignAdvances) {
    auto party0_log = unique_state_log_path("mpc-sim-prf-fail-party0");
    auto party1_log = unique_state_log_path("mpc-sim-prf-fail-party1");

    ThrowingPrfKernels failing_kernels;
    auto setup = MPC::simulate_local_setup(party0_log, party1_log, failing_kernels);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x58);

    EXPECT_THROW(MPC::simulate_local_stateful_sign(setup, message, "sid-fail", failing_kernels), std::runtime_error);

    MPC::StatefulSigningStore burned0(party0_log);
    MPC::StatefulSigningStore burned1(party1_log);
    ASSERT_EQ(burned0.sessions().size(), 1u);
    ASSERT_EQ(burned1.sessions().size(), 1u);
    EXPECT_EQ(burned0.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_EQ(burned1.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_FALSE(burned0.sessions()[0].transcript_hash.has_value());
    EXPECT_FALSE(burned1.sessions()[0].transcript_hash.has_value());
    EXPECT_EQ(burned0.next_q(), 2u);
    EXPECT_EQ(burned1.next_q(), 2u);

    MPC::CleartextSimulatorKernels recovery_kernels;
    auto recovered = MPC::simulate_local_stateful_sign(setup, message, "sid-recover", recovery_kernels);
    EXPECT_EQ(recovered.q, 2u);
    EXPECT_TRUE(shrincs_verify(message, recovered.signature.data(), recovered.signature.size(), setup.public_artifacts.pk));

    MPC::StatefulSigningStore final0(party0_log);
    MPC::StatefulSigningStore final1(party1_log);
    ASSERT_EQ(final0.sessions().size(), 2u);
    ASSERT_EQ(final1.sessions().size(), 2u);
    EXPECT_EQ(final0.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_EQ(final1.sessions()[0].status, MPC::SessionStatus::BURNED);
    EXPECT_EQ(final0.sessions()[1].status, MPC::SessionStatus::CONSUMED);
    EXPECT_EQ(final1.sessions()[1].status, MPC::SessionStatus::CONSUMED);
    ASSERT_TRUE(final0.sessions()[1].transcript_hash.has_value());
    ASSERT_TRUE(final1.sessions()[1].transcript_hash.has_value());
    EXPECT_EQ(*final0.sessions()[1].transcript_hash, recovered.transcript_hash);
    EXPECT_EQ(*final1.sessions()[1].transcript_hash, recovered.transcript_hash);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, DuplicateSidReplayIsRejectedWithoutConsumingQ) {
    auto party0_log = unique_state_log_path("mpc-sim-dup-party0");
    auto party1_log = unique_state_log_path("mpc-sim-dup-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x4C);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-dup");
    EXPECT_EQ(first.q, 1u);

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-dup");
        FAIL() << "duplicate sid replay should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Session id already exists"), std::string::npos);
    }

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    ASSERT_EQ(store0.sessions().size(), 1u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    EXPECT_EQ(store0.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    EXPECT_EQ(store1.sessions()[0].status, MPC::SessionStatus::CONSUMED);
    EXPECT_EQ(store0.next_q(), 2u);
    EXPECT_EQ(store1.next_q(), 2u);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, LogRollbackMismatchStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-rollback-party0");
    auto party1_log = unique_state_log_path("mpc-sim-rollback-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    const bool initial_party0_exists = std::filesystem::exists(party0_log);
    const auto initial_party0_log = initial_party0_exists ? read_text_file(party0_log) : std::string();
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x2D);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-good");
    EXPECT_EQ(first.q, 1u);

    if (initial_party0_exists) {
        write_text_file(party0_log, initial_party0_log);
    } else {
        std::filesystem::remove(party0_log);
    }

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-after-rollback");
        FAIL() << "mismatched q logs should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Party state logs disagree on session history"), std::string::npos);
    }

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store0.next_q(), 1u);
    EXPECT_EQ(store1.next_q(), 2u);
    EXPECT_TRUE(store0.sessions().empty());
    ASSERT_EQ(store1.sessions().size(), 1u);
    EXPECT_EQ(store1.sessions()[0].sid, "sid-good");
    EXPECT_EQ(store1.sessions()[0].status, MPC::SessionStatus::CONSUMED);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, TranscriptHistoryMismatchStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-history-party0");
    auto party1_log = unique_state_log_path("mpc-sim-history-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x61);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-history-good");
    auto tampered_party0_log = replace_first_or_throw(
        read_text_file(party0_log),
        first.transcript_hash,
        std::string(first.transcript_hash.size(), '0'));
    write_text_file(party0_log, tampered_party0_log);

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-history-next");
        FAIL() << "tampered transcript history should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Party state logs disagree on session history"), std::string::npos);
    }

    MPC::StatefulSigningStore store0(party0_log);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store0.next_q(), 2u);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store0.sessions().size(), 1u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    EXPECT_NE(store0.sessions()[0].transcript_hash, store1.sessions()[0].transcript_hash);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, MalformedTranscriptLineStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-malformed-transcript-party0");
    auto party1_log = unique_state_log_path("mpc-sim-malformed-transcript-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x71);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-malformed-good");
    auto malformed_party0_log = replace_line_with_prefix_or_throw(
        read_text_file(party0_log),
        "transcript sid-malformed-good ",
        "transcript sid-malformed-good\n");
    write_text_file(party0_log, malformed_party0_log);

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-malformed-next");
        FAIL() << "malformed transcript line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed transcript line in state log"), std::string::npos);
    }

    EXPECT_EQ(read_text_file(party0_log).find("sid-malformed-next"), std::string::npos);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    ASSERT_TRUE(store1.sessions()[0].transcript_hash.has_value());
    EXPECT_EQ(*store1.sessions()[0].transcript_hash, first.transcript_hash);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, MalformedReservationLineStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-malformed-reservation-party0");
    auto party1_log = unique_state_log_path("mpc-sim-malformed-reservation-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x72);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-reservation-good");
    auto malformed_party0_log = replace_line_with_prefix_or_throw(
        read_text_file(party0_log),
        "reserved sid-reservation-good ",
        "reserved sid-reservation-good\n");
    write_text_file(party0_log, malformed_party0_log);

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-reservation-next");
        FAIL() << "malformed reservation line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed reservation line in state log"), std::string::npos);
    }

    EXPECT_EQ(read_text_file(party0_log).find("sid-reservation-next"), std::string::npos);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    ASSERT_TRUE(store1.sessions()[0].transcript_hash.has_value());
    EXPECT_EQ(*store1.sessions()[0].transcript_hash, first.transcript_hash);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, MalformedTerminalLineStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-malformed-terminal-party0");
    auto party1_log = unique_state_log_path("mpc-sim-malformed-terminal-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x72);

    auto first = MPC::simulate_local_stateful_sign(setup, message, "sid-terminal-good");
    auto malformed_party0_log = replace_line_with_prefix_or_throw(
        read_text_file(party0_log),
        "consumed sid-terminal-good",
        "consumed\n");
    write_text_file(party0_log, malformed_party0_log);

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-terminal-next");
        FAIL() << "malformed terminal line should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Malformed terminal line in state log"), std::string::npos);
    }

    EXPECT_EQ(read_text_file(party0_log).find("sid-terminal-next"), std::string::npos);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store1.next_q(), 2u);
    ASSERT_EQ(store1.sessions().size(), 1u);
    ASSERT_TRUE(store1.sessions()[0].transcript_hash.has_value());
    EXPECT_EQ(*store1.sessions()[0].transcript_hash, first.transcript_hash);

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCSimulatorTest, RepeatedKeyMetadataStopsBeforeReserve) {
    auto party0_log = unique_state_log_path("mpc-sim-repeated-key-party0");
    auto party1_log = unique_state_log_path("mpc-sim-repeated-key-party1");

    auto setup = MPC::simulate_local_setup(party0_log, party1_log);
    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x73);

    {
        MPC::StatefulSigningStore store0(party0_log);
        store0.initialize_key(setup.key_id);
        MPC::StatefulSigningStore store1(party1_log);
        store1.initialize_key(setup.key_id);
    }

    write_text_file(party0_log, read_text_file(party0_log) + "key " + setup.key_id + "\n");

    try {
        (void)MPC::simulate_local_stateful_sign(setup, message, "sid-repeated-key");
        FAIL() << "repeated key metadata should fail";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("State log repeats key metadata"), std::string::npos);
    }

    EXPECT_EQ(read_text_file(party0_log).find("sid-repeated-key"), std::string::npos);
    MPC::StatefulSigningStore store1(party1_log);
    EXPECT_EQ(store1.key_id(), std::optional<std::string>(setup.key_id));
    EXPECT_EQ(store1.next_q(), 1u);
    EXPECT_TRUE(store1.sessions().empty());

    std::filesystem::remove(party0_log);
    std::filesystem::remove(party1_log);
}

TEST(MPCPersistenceTest, SaveLoadSimulatorSetupRoundTrip) {
    auto workdir = std::filesystem::temp_directory_path() /
        ("mpc-sim-" + std::to_string(::getpid()) + "-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    auto party0_log = (workdir / "party0.log").string();
    auto party1_log = (workdir / "party1.log").string();
    auto setup_dir = workdir / "saved";

    auto setup = MPC::simulate_local_setup(
        party0_log,
        party1_log,
        MPC::LocalSimulatorMode::STATEFUL_ONLY,
        7u);
    MPC::save_local_simulator_setup(setup_dir.string(), setup);
    auto loaded = MPC::load_local_simulator_setup(setup_dir.string());

    EXPECT_EQ(loaded.key_id, setup.key_id);
    EXPECT_EQ(loaded.max_stateful_q, 7u);
    EXPECT_EQ(loaded.party0.state_log_path, (setup_dir / "party0.log").string());
    EXPECT_EQ(loaded.party1.state_log_path, (setup_dir / "party1.log").string());
    EXPECT_EQ(loaded.party0.stateful_chain_cache_share, setup.party0.stateful_chain_cache_share);
    EXPECT_EQ(loaded.party1.stateful_chain_cache_share, setup.party1.stateful_chain_cache_share);
    EXPECT_EQ(loaded.public_artifacts.pk.seed, setup.public_artifacts.pk.seed);
    EXPECT_EQ(loaded.public_artifacts.pk.root, setup.public_artifacts.pk.root);
    EXPECT_EQ(loaded.public_artifacts.sl, setup.public_artifacts.sl);
    EXPECT_EQ(loaded.public_artifacts.sf, setup.public_artifacts.sf);
    EXPECT_EQ(loaded.public_artifacts.stateful_chain_commitments, setup.public_artifacts.stateful_chain_commitments);

    auto inspect = MPC::local_simulator_inspect(setup_dir.string());
    EXPECT_NE(inspect.find("key_id=" + setup.key_id), std::string::npos);
    EXPECT_NE(inspect.find("max_stateful_q=7"), std::string::npos);
    EXPECT_NE(inspect.find("next_q_party0=1"), std::string::npos);

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x55);
    auto result = MPC::simulate_local_stateful_sign(loaded, message, "sid-load-1");
    EXPECT_TRUE(shrincs_verify(message, result.signature.data(), result.signature.size(), loaded.public_artifacts.pk));

    std::filesystem::remove_all(workdir);
}

TEST(MPCPersistenceTest, SaveLoadSplitSignerSetupRoundTrip) {
    auto workdir = std::filesystem::temp_directory_path() /
        ("mpc-split-" + std::to_string(::getpid()) + "-" +
         std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()));
    auto party0_log = (workdir / "party0.log").string();
    auto party1_log = (workdir / "party1.log").string();
    auto public_dir = workdir / "public";
    auto party0_dir = workdir / "party0";
    auto party1_dir = workdir / "party1";

    auto setup = MPC::simulate_local_setup(
        party0_log,
        party1_log,
        MPC::LocalSimulatorMode::STATEFUL_ONLY,
        7u);
    MPC::save_split_local_simulator_setup(
        public_dir.string(),
        party0_dir.string(),
        party1_dir.string(),
        setup);

    auto shared = MPC::load_shared_public_setup(public_dir.string());
    auto signer0 = MPC::load_local_signer_setup(
        public_dir.string(),
        party0_dir.string());
    auto signer1 = MPC::load_local_signer_setup(
        public_dir.string(),
        party1_dir.string());

    EXPECT_EQ(shared.key_id, setup.key_id);
    EXPECT_EQ(shared.mode, MPC::LocalSimulatorMode::STATEFUL_ONLY);
    EXPECT_EQ(shared.max_stateful_q, 7u);
    EXPECT_EQ(shared.public_artifacts.pk.seed, setup.public_artifacts.pk.seed);
    EXPECT_EQ(shared.public_artifacts.pk.root, setup.public_artifacts.pk.root);
    EXPECT_EQ(shared.public_artifacts.sl, setup.public_artifacts.sl);
    EXPECT_EQ(signer0.shared.key_id, setup.key_id);
    EXPECT_EQ(signer1.shared.key_id, setup.key_id);
    EXPECT_EQ(signer0.local.party_index, 0u);
    EXPECT_EQ(signer1.local.party_index, 1u);
    EXPECT_EQ(
        signer0.local.stateful_chain_cache_share,
        setup.party0.stateful_chain_cache_share);
    EXPECT_EQ(
        signer1.local.stateful_chain_cache_share,
        setup.party1.stateful_chain_cache_share);
    EXPECT_EQ(
        signer0.local.secret_shares.wots_start_share_seed,
        setup.party0.secret_shares.wots_start_share_seed);
    EXPECT_EQ(
        signer1.local.secret_shares.wots_start_share_seed,
        setup.party1.secret_shares.wots_start_share_seed);

    auto inspect = MPC::local_signer_setup_inspect(
        public_dir.string(),
        party0_dir.string());
    EXPECT_NE(inspect.find("party_index=0"), std::string::npos);
    EXPECT_NE(inspect.find("max_stateful_q=7"), std::string::npos);
    EXPECT_NE(inspect.find("watermark_q=0"), std::string::npos);
    EXPECT_NE(inspect.find("next_q=1"), std::string::npos);

    std::filesystem::remove_all(workdir);
}

TEST(MPCPersistenceTest, SplitSignerSetupRejectsMismatchedKeyId) {
    auto workdir = std::filesystem::temp_directory_path() /
        ("mpc-split-mismatch-" + std::to_string(::getpid()) + "-" +
         std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()));
    auto party0_log = (workdir / "party0.log").string();
    auto party1_log = (workdir / "party1.log").string();
    auto public_dir = workdir / "public";
    auto party0_dir = workdir / "party0";

    auto setup = MPC::simulate_local_setup(
        party0_log,
        party1_log,
        MPC::LocalSimulatorMode::STATEFUL_ONLY,
        3u);
    MPC::save_shared_public_setup(public_dir.string(), setup);
    MPC::save_local_signer_private_state(party0_dir.string(), setup, 0u);

    {
        std::ofstream out(party0_dir / "key_id.txt");
        ASSERT_TRUE(out.is_open());
        out << "deadbeef\n";
    }

    EXPECT_THROW(
        (void)MPC::load_local_signer_setup(
            public_dir.string(),
            party0_dir.string()),
        std::runtime_error);

    std::filesystem::remove_all(workdir);
}

TEST(SHRINCSTest, StatefulSignVerify) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0);

    auto signature = shrincs_sign_stateful(message, sk, state);
    auto is_valid = shrincs_verify(message, signature, WOTS_SIGN_LEN + state.q * N + N, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;

    state.q = 10;
    signature = shrincs_sign_stateful(message, sk, state);
    is_valid = shrincs_verify(message, signature, WOTS_SIGN_LEN + state.q * N + N, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;

    state.q = 100;
    signature = shrincs_sign_stateful(message, sk, state);
    is_valid = shrincs_verify(message, signature, WOTS_SIGN_LEN + state.q * N + N, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;

    state.q = HSF - 1;
    signature = shrincs_sign_stateful(message, sk, state);
    is_valid = shrincs_verify(message, signature, WOTS_SIGN_LEN + state.q * N + N, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;

    state.q = HSF;
    signature = shrincs_sign_stateful(message, sk, state);
    is_valid = shrincs_verify(message, signature, WOTS_SIGN_LEN + (state.q - 1) * N + N, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;

    // Must fail
    state.q = HSF + 1;
    try
    {
        signature = shrincs_sign_stateful(message, sk, state);
        delete[] signature;
        EXPECT_TRUE(false);
    }
    catch(const std::exception& e)
    {
        // ...
    }
}

TEST(SHRINCSTest, StatefulSignFromPrecomputedMatchesDefault) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0x42);
    state.q = 9;

    auto direct_signature = shrincs_sign_stateful(message, sk, state);
    uint32_t q = state.q;

    unsigned char opt_rand[N];
    memcpy(opt_rand, pk.seed.data(), N);

    unsigned char r[R_LEN];
    prf_msg(sk.prf.data(), pk.seed.data(), opt_rand, message.data(), message.size(), false, 0, R_LEN, r);

    unsigned char* adrs = new unsigned char[32]();

    SHA256_CTX hash_ctx;
    SHA256_Init(&hash_ctx);

    hash_ctx = sha256_add_to_ctx(hash_ctx, pk.seed.data(), N);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
    hash_ctx = sha256_add_to_ctx(hash_ctx, adrs, 16);

    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);

    unsigned char digest[N];
    unsigned char msg_digits[L];
    uint32_t ctr;
    WOTS_C::wots_prepare_signature_inputs(message.data(), message.size(), r, pk.seed.data(), pk.root.data(), adrs, q, true, false, digest, &ctr, msg_digits);

    unsigned char chain_values[L * N];
    WOTS_C::wots_chain_values(sk.seed.data(), msg_digits, hash_ctx, adrs, q, true, chain_values);

    auto auth = UXMSS::uxmss_auth_path(sk.seed.data(), hash_ctx, adrs, q);
    auto cached_signature = shrincs_sign_stateful_from_precomputed(message, pk, sk.sl.data(), q, r, chain_values, auth);

    uint32_t sig_len = N + WOTS_SIGN_LEN + q * N;
    EXPECT_EQ(memcmp(direct_signature, cached_signature, sig_len), 0);

    delete[] adrs;
    delete[] auth;
    delete[] direct_signature;
    delete[] cached_signature;
}

TEST(SHRINCSTest, StatelessSignVerify) {
    PublicKey pk = PublicKey();
    SecretKey sk = SecretKey();
    State state = State();

    shrincs_key_gen(pk, sk, state);

    std::vector<unsigned char> message = std::vector<unsigned char>(32, 0);

    auto signature = shrincs_sign_stateless(message, sk);
    bool is_valid = shrincs_verify(message, signature, N + FORS_SIGN_LEN + XMSS_SIGN_LEN * D, pk);

    EXPECT_TRUE(is_valid);

    delete[] signature;
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
