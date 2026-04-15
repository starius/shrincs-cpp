#include "mpc/libote_prf_msg_gmw.h"

#include <stdexcept>

#include "mpc/libote_remote_triples.h"
#include "mpc/libote_stateful_leaf_gmw.h"
#include "mpc/progress.h"
#include "mpc/prf_msg_layout.h"
#include "mpc/protocol.h"
#include "mpc/secure_kernels.h"
#include "mpc/stateful_chain_layout.h"
#include "shrincs.h"

#ifdef MPC_ENABLE_LIBOTE_SECURE_KERNELS

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include <utility>

#include "coproto/Socket/LocalAsyncSock.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Base/BaseOT.h"
#include "libOTe/Triple/SilentOtTriple/SilentOtTriple.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"

namespace
{
    using namespace osuCrypto;

    long long sum_leaf_step_metric(
        const MPC::LibOteStatefulLeafGmwMetrics& metrics,
        long long MPC::LibOteSha256GmwBatchMetrics::* field)
    {
        long long total = 0;
        for (const auto& round : metrics.step_rounds)
        {
            total += round.*field;
        }
        return total;
    }

    struct BitShare
    {
        bool left = false;
        bool right = false;
    };

    struct TripleBit
    {
        BitShare a;
        BitShare b;
        BitShare c;
    };

    using SharedWord = std::array<BitShare, 32>;
    using SharedState = std::array<SharedWord, 8>;
    using SharedBlock = std::array<SharedWord, 16>;
    using PublicBlock = std::array<std::uint32_t, 16>;
    using PublicMask = std::array<bool, 16>;

    constexpr std::uint32_t SHA256_K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    constexpr std::uint32_t SHA256_IV[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    class TriplePool
    {
        public:
            explicit TriplePool(std::vector<TripleBit> triples)
                : m_triples(std::move(triples))
            {
            }

            TripleBit next()
            {
                if (m_index >= m_triples.size())
                {
                    throw std::runtime_error("ran out of Beaver triples");
                }
                return m_triples[m_index++];
            }

            std::size_t used() const
            {
                return m_index;
            }

            std::size_t available() const
            {
                return m_triples.size();
            }

        private:
            std::vector<TripleBit> m_triples;
            std::size_t m_index = 0;
    };

    template <typename LeftTask, typename RightTask>
    void run_pair(LeftTask left, RightTask right)
    {
        auto results = macoro::sync_wait(macoro::when_all_ready(std::move(left), std::move(right)));

        std::string left_error;
        std::string right_error;
        bool threw = false;

        try
        {
            std::get<0>(results).result();
        }
        catch (const std::exception& ex)
        {
            left_error = ex.what();
            threw = true;
        }

        try
        {
            std::get<1>(results).result();
        }
        catch (const std::exception& ex)
        {
            right_error = ex.what();
            threw = true;
        }

        if (threw)
        {
            throw std::runtime_error(
                "two-party libOTe run failed\nleft:\n" + left_error + "\nright:\n" + right_error);
        }
    }

    bool extract_block_bit(const block& value, std::size_t bit_index)
    {
        std::array<unsigned char, 16> bytes{};
        std::memcpy(bytes.data(), &value, bytes.size());
        return ((bytes[bit_index / 8] >> (bit_index % 8)) & 1u) != 0;
    }

    struct TripleGenerationResult
    {
        std::vector<TripleBit> triples;
        std::size_t base_ot_network_bytes = 0;
        std::size_t triple_ot_network_bytes = 0;
        std::size_t total_network_bytes = 0;
        long long base_ot_ms = 0;
        long long triple_ot_expand_ms = 0;
        long long triple_materialize_ms = 0;
    };

    block random_prng_seed()
    {
        std::array<unsigned char, sizeof(block)> seed_bytes{};
        SHRINCS::generate_random_bytes(seed_bytes.data(), seed_bytes.size());

        block seed{};
        std::memcpy(&seed, seed_bytes.data(), seed_bytes.size());
        return seed;
    }

    class ReusableSilentTripleGenerator
    {
        public:
            explicit ReusableSilentTripleGenerator(std::size_t triple_count)
                : m_triple_count(triple_count),
                  m_remote(MPC::libote_remote_triple_worker_configured()),
                  m_prng0(random_prng_seed())
            {
                m_triple0.init(
                    0,
                    triple_count,
                    SilentSecType::Malicious,
                    SilentOtTriple::Type::Triple);

                if (!m_remote)
                {
                    m_peer_prng = std::make_unique<PRNG>(random_prng_seed());
                    m_triple1 = std::make_unique<SilentOtTriple>();
                    m_triple1->init(
                        1,
                        triple_count,
                        SilentSecType::Malicious,
                        SilentOtTriple::Type::Triple);
                }
            }

            std::size_t triple_count() const
            {
                return m_triple_count;
            }

            TripleGenerationResult generate()
            {
                TripleGenerationResult result;

                const std::size_t blocks = (m_triple_count + 127) / 128;
                std::vector<block> a0(blocks), b0(blocks), c0(blocks);
                std::vector<block> a1(blocks), b1(blocks), c1(blocks);
                if (m_remote)
                {
                    const auto remote =
                        MPC::libote_remote_generate_triple_blocks(
                            MPC::libote_remote_triple_worker_config_from_env(),
                            m_triple_count,
                            m_triple0,
                            m_prng0,
                            a0,
                            b0,
                            c0,
                            &result.base_ot_ms,
                            &result.triple_ot_expand_ms);
                    a1 = remote.a_blocks;
                    b1 = remote.b_blocks;
                    c1 = remote.c_blocks;
                    result.base_ot_network_bytes =
                        remote.remote_base_ot_network_bytes;
                    result.triple_ot_network_bytes =
                        remote.remote_triple_ot_network_bytes;
                }
                else
                {
                    const auto base_ot_start = std::chrono::steady_clock::now();
                    auto base_socket = coproto::LocalAsyncSocket::makePair();
                    run_pair(
                        m_triple0.genBaseOts(
                            m_prng0,
                            base_socket[0],
                            SilentBaseType::BaseExtend),
                        m_triple1->genBaseOts(
                            *m_peer_prng,
                            base_socket[1],
                            SilentBaseType::BaseExtend));
                    const auto base_ot_end = std::chrono::steady_clock::now();
                    result.base_ot_network_bytes = static_cast<std::size_t>(
                        base_socket[0].bytesSent() + base_socket[1].bytesSent());
                    result.base_ot_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            base_ot_end - base_ot_start).count();

                    const auto triple_expand_start = std::chrono::steady_clock::now();
                    auto socket = coproto::LocalAsyncSocket::makePair();
                    run_pair(
                        m_triple0.expand(a0, b0, c0, m_prng0, socket[0]),
                        m_triple1->expand(
                            a1,
                            b1,
                            c1,
                            *m_peer_prng,
                            socket[1]));
                    const auto triple_expand_end = std::chrono::steady_clock::now();
                    result.triple_ot_network_bytes = static_cast<std::size_t>(
                        socket[0].bytesSent() + socket[1].bytesSent());
                    result.triple_ot_expand_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            triple_expand_end - triple_expand_start).count();
                }
                result.total_network_bytes =
                    result.base_ot_network_bytes + result.triple_ot_network_bytes;

                const auto materialize_start = std::chrono::steady_clock::now();
                result.triples.resize(m_triple_count);
                for (std::size_t i = 0; i < m_triple_count; ++i)
                {
                    const std::size_t block_index = i / 128;
                    const std::size_t bit_index = i % 128;

                    result.triples[i].a = BitShare{
                        extract_block_bit(a0[block_index], bit_index),
                        extract_block_bit(a1[block_index], bit_index),
                    };
                    result.triples[i].b = BitShare{
                        extract_block_bit(b0[block_index], bit_index),
                        extract_block_bit(b1[block_index], bit_index),
                    };
                    result.triples[i].c = BitShare{
                        extract_block_bit(c0[block_index], bit_index),
                        extract_block_bit(c1[block_index], bit_index),
                    };

                    const bool lhs = result.triples[i].c.left ^ result.triples[i].c.right;
                    const bool rhs =
                        (result.triples[i].a.left ^ result.triples[i].a.right) &
                        (result.triples[i].b.left ^ result.triples[i].b.right);
                    if (lhs != rhs)
                    {
                        throw std::runtime_error(
                            "generated triple failed local correlation check");
                    }
                }
                const auto materialize_end = std::chrono::steady_clock::now();
                result.triple_materialize_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        materialize_end - materialize_start).count();

                return result;
            }

        private:
            std::size_t m_triple_count;
            bool m_remote;
            SilentOtTriple m_triple0;
            std::unique_ptr<SilentOtTriple> m_triple1;
            PRNG m_prng0;
            std::unique_ptr<PRNG> m_peer_prng;
    };

    ReusableSilentTripleGenerator& reusable_triple_generator(std::size_t triple_count)
    {
        thread_local std::vector<std::unique_ptr<ReusableSilentTripleGenerator>> generators;

        for (const auto& generator : generators)
        {
            if (generator->triple_count() == triple_count)
            {
                return *generator;
            }
        }

        generators.push_back(std::make_unique<ReusableSilentTripleGenerator>(triple_count));
        return *generators.back();
    }

    TripleGenerationResult generate_malicious_triples(std::size_t triple_count)
    {
        return reusable_triple_generator(triple_count).generate();
    }

    BitShare make_public_bit(bool bit)
    {
        return BitShare{bit, false};
    }

    BitShare xor_bit(const BitShare& lhs, const BitShare& rhs)
    {
        return BitShare{static_cast<bool>(lhs.left ^ rhs.left), static_cast<bool>(lhs.right ^ rhs.right)};
    }

    BitShare xor_public(const BitShare& lhs, bool bit)
    {
        return BitShare{static_cast<bool>(lhs.left ^ bit), lhs.right};
    }

    bool reveal_bit(const BitShare& bit)
    {
        return bit.left ^ bit.right;
    }

    BitShare and_beaver(const BitShare& lhs, const BitShare& rhs, TriplePool& pool)
    {
        const auto triple = pool.next();
        const bool d = reveal_bit(xor_bit(lhs, triple.a));
        const bool e = reveal_bit(xor_bit(rhs, triple.b));

        return BitShare{
            static_cast<bool>(triple.c.left ^ (e && triple.a.left) ^ (d && triple.b.left) ^ (d && e)),
            static_cast<bool>(triple.c.right ^ (e && triple.a.right) ^ (d && triple.b.right))
        };
    }

    SharedWord make_public_word(std::uint32_t value)
    {
        SharedWord out{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = make_public_bit(((value >> i) & 1u) != 0);
        }
        return out;
    }

    std::uint32_t reveal_word(const SharedWord& word)
    {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < 32; ++i)
        {
            if (reveal_bit(word[i]))
            {
                value |= (1u << i);
            }
        }
        return value;
    }

    SharedWord xor_word(const SharedWord& lhs, const SharedWord& rhs)
    {
        SharedWord out{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = xor_bit(lhs[i], rhs[i]);
        }
        return out;
    }

    SharedWord xor_public_word(const SharedWord& lhs, std::uint32_t value)
    {
        SharedWord out = lhs;
        for (std::size_t i = 0; i < 32; ++i)
        {
            if (((value >> i) & 1u) != 0)
            {
                out[i] = xor_public(out[i], true);
            }
        }
        return out;
    }

    SharedWord rotr_word(const SharedWord& value, std::size_t amount)
    {
        SharedWord out{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = value[(i + amount) % 32];
        }
        return out;
    }

    SharedWord shr_word(const SharedWord& value, std::size_t amount)
    {
        SharedWord out{};
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = (i + amount < 32) ? value[i + amount] : BitShare{};
        }
        return out;
    }

    SharedWord not_word(const SharedWord& value)
    {
        return xor_public_word(value, 0xffffffffu);
    }

    SharedWord add_word(const SharedWord& lhs, const SharedWord& rhs, TriplePool& pool)
    {
        SharedWord out{};
        BitShare carry{};

        for (std::size_t i = 0; i < 32; ++i)
        {
            const auto axb = xor_bit(lhs[i], rhs[i]);
            out[i] = xor_bit(axb, carry);

            const auto carry0 = and_beaver(lhs[i], rhs[i], pool);
            const auto carry1 = and_beaver(carry, axb, pool);
            carry = xor_bit(carry0, carry1);
        }

        return out;
    }

    SharedWord add_public_word(const SharedWord& lhs, std::uint32_t value, TriplePool& pool)
    {
        return add_word(lhs, make_public_word(value), pool);
    }

    SharedWord ch_word(const SharedWord& x, const SharedWord& y, const SharedWord& z, TriplePool& pool)
    {
        SharedWord out{};
        const auto not_x = not_word(x);
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = xor_bit(and_beaver(x[i], y[i], pool), and_beaver(not_x[i], z[i], pool));
        }
        return out;
    }

    SharedWord maj_word(const SharedWord& x, const SharedWord& y, const SharedWord& z, TriplePool& pool)
    {
        SharedWord out{};
        const auto x_xor_y = xor_word(x, y);
        for (std::size_t i = 0; i < 32; ++i)
        {
            out[i] = xor_bit(and_beaver(x[i], y[i], pool), and_beaver(z[i], x_xor_y[i], pool));
        }
        return out;
    }

    SharedWord big_sigma0(const SharedWord& value)
    {
        return xor_word(xor_word(rotr_word(value, 2), rotr_word(value, 13)), rotr_word(value, 22));
    }

    SharedWord big_sigma1(const SharedWord& value)
    {
        return xor_word(xor_word(rotr_word(value, 6), rotr_word(value, 11)), rotr_word(value, 25));
    }

    SharedWord small_sigma0(const SharedWord& value)
    {
        return xor_word(xor_word(rotr_word(value, 7), rotr_word(value, 18)), shr_word(value, 3));
    }

    SharedWord small_sigma1(const SharedWord& value)
    {
        return xor_word(xor_word(rotr_word(value, 17), rotr_word(value, 19)), shr_word(value, 10));
    }

    SharedWord word_from_shared_bytes(
        const std::array<unsigned char, 64>& left_bytes,
        const std::array<unsigned char, 64>& right_bytes,
        std::size_t word_index)
    {
        SharedWord out{};
        const std::size_t base = word_index * 4;

        for (std::size_t bit = 0; bit < 32; ++bit)
        {
            const std::size_t source_byte = base + (3 - (bit / 8));
            const std::size_t source_bit = bit % 8;
            out[bit] = BitShare{
                static_cast<bool>((left_bytes[source_byte] >> source_bit) & 1u),
                static_cast<bool>((right_bytes[source_byte] >> source_bit) & 1u),
            };
        }

        return out;
    }

    std::uint32_t word_from_xored_bytes(
        const std::array<unsigned char, 64>& left_bytes,
        const std::array<unsigned char, 64>& right_bytes,
        std::size_t word_index)
    {
        const std::size_t base = word_index * 4;
        return
            (static_cast<std::uint32_t>(left_bytes[base] ^ right_bytes[base]) << 24) |
            (static_cast<std::uint32_t>(left_bytes[base + 1] ^ right_bytes[base + 1]) << 16) |
            (static_cast<std::uint32_t>(left_bytes[base + 2] ^ right_bytes[base + 2]) << 8) |
            static_cast<std::uint32_t>(left_bytes[base + 3] ^ right_bytes[base + 3]);
    }

    SharedState sha256_compress_mixed_block(
        const SharedState& initial_state,
        const SharedBlock& shared_schedule_prefix,
        const PublicBlock& public_schedule_prefix,
        const PublicMask& public_schedule_mask,
        TriplePool& pool)
    {
        std::array<SharedWord, 64> schedule{};

        for (std::size_t i = 0; i < 16; ++i)
        {
            if (public_schedule_mask[i])
            {
                schedule[i] = make_public_word(public_schedule_prefix[i]);
            }
            else
            {
                schedule[i] = shared_schedule_prefix[i];
            }
        }

        for (std::size_t i = 16; i < 64; ++i)
        {
            auto word = add_word(small_sigma1(schedule[i - 2]), schedule[i - 7], pool);
            word = add_word(word, small_sigma0(schedule[i - 15]), pool);
            word = add_word(word, schedule[i - 16], pool);
            schedule[i] = word;
        }

        auto a = initial_state[0];
        auto b = initial_state[1];
        auto c = initial_state[2];
        auto d = initial_state[3];
        auto e = initial_state[4];
        auto f = initial_state[5];
        auto g = initial_state[6];
        auto h = initial_state[7];

        for (std::size_t i = 0; i < 64; ++i)
        {
            auto t1 = add_word(h, big_sigma1(e), pool);
            t1 = add_word(t1, ch_word(e, f, g, pool), pool);
            t1 = add_public_word(t1, SHA256_K[i], pool);
            t1 = add_word(t1, schedule[i], pool);

            auto t2 = add_word(big_sigma0(a), maj_word(a, b, c, pool), pool);

            h = g;
            g = f;
            f = e;
            e = add_word(d, t1, pool);
            d = c;
            c = b;
            b = a;
            a = add_word(t1, t2, pool);
        }

        SharedState out{};
        out[0] = add_word(initial_state[0], a, pool);
        out[1] = add_word(initial_state[1], b, pool);
        out[2] = add_word(initial_state[2], c, pool);
        out[3] = add_word(initial_state[3], d, pool);
        out[4] = add_word(initial_state[4], e, pool);
        out[5] = add_word(initial_state[5], f, pool);
        out[6] = add_word(initial_state[6], g, pool);
        out[7] = add_word(initial_state[7], h, pool);
        return out;
    }

    MPC::LibOteSha256DigestShares share_digest(const SharedState& state)
    {
        MPC::LibOteSha256DigestShares shares{};
        for (std::size_t i = 0; i < 8; ++i)
        {
            std::uint32_t left_word = 0;
            std::uint32_t right_word = 0;
            for (std::size_t bit = 0; bit < 32; ++bit)
            {
                if (state[i][bit].left)
                {
                    left_word |= (1u << bit);
                }
                if (state[i][bit].right)
                {
                    right_word |= (1u << bit);
                }
            }

            shares.left[i * 4] = static_cast<unsigned char>((left_word >> 24) & 0xffu);
            shares.left[i * 4 + 1] = static_cast<unsigned char>((left_word >> 16) & 0xffu);
            shares.left[i * 4 + 2] = static_cast<unsigned char>((left_word >> 8) & 0xffu);
            shares.left[i * 4 + 3] = static_cast<unsigned char>(left_word & 0xffu);

            shares.right[i * 4] = static_cast<unsigned char>((right_word >> 24) & 0xffu);
            shares.right[i * 4 + 1] = static_cast<unsigned char>((right_word >> 16) & 0xffu);
            shares.right[i * 4 + 2] = static_cast<unsigned char>((right_word >> 8) & 0xffu);
            shares.right[i * 4 + 3] = static_cast<unsigned char>(right_word & 0xffu);
        }

        return shares;
    }

    void self_test_boolean_adder(TriplePool& pool)
    {
        const auto lhs = make_public_word(0x13579bdfu);
        const auto rhs = make_public_word(0x2468ace0u);
        const auto sum = add_word(lhs, rhs, pool);
        if (reveal_word(sum) != 0x37c048bfu)
        {
            throw std::runtime_error("boolean adder self-test failed");
        }
    }

    uint32_t configured_stateful_leaf_q_range()
    {
        constexpr uint32_t kDefaultRange = HSF + 1;

        const char* raw = std::getenv("SHRINCS_LIBOTE_STATEFUL_Q_RANGE");
        if (raw == nullptr || *raw == '\0')
        {
            return kDefaultRange;
        }

        char* end = nullptr;
        const unsigned long parsed = std::strtoul(raw, &end, 10);
        if (end == raw || *end != '\0' || parsed == 0 || parsed > static_cast<unsigned long>(HSF + 1))
        {
            throw std::runtime_error("SHRINCS_LIBOTE_STATEFUL_Q_RANGE must be an integer in [1, HSF + 1]");
        }

        return static_cast<uint32_t>(parsed);
    }

    uint32_t configured_setup_parallelism()
    {
        const uint32_t hardware_threads = std::thread::hardware_concurrency();
        const uint32_t default_threads = hardware_threads == 0 ? 1u : hardware_threads;

        const char* raw = std::getenv("SHRINCS_LIBOTE_SETUP_THREADS");
        if (raw == nullptr || *raw == '\0')
        {
            return default_threads;
        }

        char* end = nullptr;
        const unsigned long parsed = std::strtoul(raw, &end, 10);
        if (end == raw || *end != '\0' || parsed == 0)
        {
            throw std::runtime_error("SHRINCS_LIBOTE_SETUP_THREADS must be a positive integer");
        }

        return static_cast<uint32_t>(parsed);
    }

    uint32_t configured_top_stateless_leaf_range()
    {
        constexpr uint32_t kDefaultRange = 1u << H_PRIME;

        const char* raw = std::getenv("SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE");
        if (raw == nullptr || *raw == '\0')
        {
            return kDefaultRange;
        }

        char* end = nullptr;
        const unsigned long parsed = std::strtoul(raw, &end, 10);
        if (end == raw || *end != '\0' || parsed == 0 || parsed > static_cast<unsigned long>(kDefaultRange))
        {
            throw std::runtime_error("SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE must be an integer in [1, 1 << H_PRIME]");
        }

        return static_cast<uint32_t>(parsed);
    }

    std::vector<unsigned char> reveal_leaf_chain_values(
        const MPC::LibOteStatefulLeafBatchResult& leaf_result,
        const unsigned char* msg_digits)
    {
        std::vector<unsigned char> chain_values(L * N);
        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t cache_offset =
                (static_cast<size_t>(chain) * W + msg_digits[chain]) * N;
            for (uint32_t i = 0; i < N; ++i)
            {
                chain_values[static_cast<size_t>(chain) * N + i] =
                    leaf_result.left_cache[cache_offset + i] ^
                    leaf_result.right_cache[cache_offset + i];
            }
        }
        return chain_values;
    }

    template <typename Task>
    void parallel_indexed(uint32_t item_count, Task&& task)
    {
        if (item_count == 0)
        {
            return;
        }

        const uint32_t worker_count = std::min(item_count, configured_setup_parallelism());
        if (worker_count <= 1)
        {
            for (uint32_t i = 0; i < item_count; ++i)
            {
                task(i);
            }
            return;
        }

        std::atomic<uint32_t> next_index{0};
        std::atomic<bool> stop{false};
        std::exception_ptr first_error;
        std::mutex error_mutex;
        std::vector<std::thread> workers;
        workers.reserve(worker_count);

        for (uint32_t worker = 0; worker < worker_count; ++worker)
        {
            workers.emplace_back([&]() {
                while (!stop.load(std::memory_order_relaxed))
                {
                    const uint32_t index = next_index.fetch_add(1, std::memory_order_relaxed);
                    if (index >= item_count)
                    {
                        break;
                    }

                    try
                    {
                        task(index);
                    }
                    catch (...)
                    {
                        {
                            std::lock_guard<std::mutex> lock(error_mutex);
                            if (first_error == nullptr)
                            {
                                first_error = std::current_exception();
                            }
                        }
                        stop.store(true, std::memory_order_relaxed);
                        break;
                    }
                }
            });
        }

        for (auto& worker : workers)
        {
            worker.join();
        }

        if (first_error != nullptr)
        {
            std::rethrow_exception(first_error);
        }
    }

    void inject_stateful_leaf_batch(
        uint32_t q,
        const MPC::LibOteStatefulLeafBatchResult& leaf_result,
        std::vector<unsigned char>& share0,
        std::vector<unsigned char>& share1,
        MPC::StatefulSetupPublicMaterial& public_material)
    {
        const size_t base_offset = MPC::stateful_chain_cache_offset(q, 0, 0);
        std::copy(
            leaf_result.left_cache.begin(),
            leaf_result.left_cache.end(),
            share0.begin() + base_offset);
        std::copy(
            leaf_result.right_cache.begin(),
            leaf_result.right_cache.end(),
            share1.begin() + base_offset);

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const size_t endpoint_offset = MPC::stateful_endpoint_offset(q, chain);
            std::copy_n(
                leaf_result.endpoints.begin() + chain * N,
                N,
                public_material.stateful_endpoints.begin() + endpoint_offset);

            for (uint32_t step = 0; step < W; ++step)
            {
                const size_t local_offset = (static_cast<size_t>(chain) * W + step) * N;
                const auto left_digest = MPC::sha3_256_digest(
                    leaf_result.left_cache.data() + local_offset,
                    N);
                const auto right_digest = MPC::sha3_256_digest(
                    leaf_result.right_cache.data() + local_offset,
                    N);
                const size_t left_offset =
                    MPC::stateful_chain_share_commitment_offset(
                        0,
                        q,
                        chain,
                        step);
                const size_t right_offset =
                    MPC::stateful_chain_share_commitment_offset(
                        1,
                        q,
                        chain,
                        step);
                std::copy(
                    left_digest.begin(),
                    left_digest.end(),
                    public_material.stateful_chain_commitments.begin() +
                        left_offset);
                std::copy(
                    right_digest.begin(),
                    right_digest.end(),
                    public_material.stateful_chain_commitments.begin() +
                        right_offset);
            }
        }
    }

    void validate_stateful_leaf_batch(
        uint32_t q,
        const MPC::LibOteStatefulLeafBatchResult& leaf_result,
        const std::vector<unsigned char>& share0,
        const std::vector<unsigned char>& share1,
        const MPC::StatefulSetupPublicMaterial& public_material)
    {
        const size_t base_offset = MPC::stateful_chain_cache_offset(q, 0, 0);
        std::vector<unsigned char> reference_cache(leaf_result.left_cache.size());
        for (size_t i = 0; i < reference_cache.size(); ++i)
        {
            reference_cache[i] = share0[base_offset + i] ^ share1[base_offset + i];
        }

        std::vector<unsigned char> recombined_cache(leaf_result.left_cache.size());
        for (size_t i = 0; i < recombined_cache.size(); ++i)
        {
            recombined_cache[i] = leaf_result.left_cache[i] ^ leaf_result.right_cache[i];
        }

        if (recombined_cache != reference_cache)
        {
            throw std::runtime_error(
                "libOTe stateful leaf backend mismatch for q=" + std::to_string(q));
        }

        const size_t endpoint_offset = MPC::stateful_endpoint_offset(q, 0);
        if (!std::equal(
                leaf_result.endpoints.begin(),
                leaf_result.endpoints.end(),
                public_material.stateful_endpoints.begin() + endpoint_offset))
        {
            throw std::runtime_error(
                "libOTe stateful leaf endpoints mismatch for q=" + std::to_string(q));
        }

        for (uint32_t chain = 0; chain < L; ++chain)
        {
            for (uint32_t step = 0; step < W; ++step)
            {
                const size_t local_offset =
                    (static_cast<size_t>(chain) * W + step) * N;
                const auto left_digest = MPC::sha3_256_digest(
                    leaf_result.left_cache.data() + local_offset,
                    N);
                const auto right_digest = MPC::sha3_256_digest(
                    leaf_result.right_cache.data() + local_offset,
                    N);
                const size_t left_offset =
                    MPC::stateful_chain_share_commitment_offset(
                        0,
                        q,
                        chain,
                        step);
                const size_t right_offset =
                    MPC::stateful_chain_share_commitment_offset(
                        1,
                        q,
                        chain,
                        step);
                if (!std::equal(
                        left_digest.begin(),
                        left_digest.end(),
                        public_material.stateful_chain_commitments.begin() +
                            left_offset) ||
                    !std::equal(
                        right_digest.begin(),
                        right_digest.end(),
                        public_material.stateful_chain_commitments.begin() +
                            right_offset))
                {
                    throw std::runtime_error(
                        "libOTe stateful leaf share commitments mismatch for q=" +
                        std::to_string(q));
                }
            }
        }
    }

    class LibOtePrfMsgGmwKernels : public MPC::SecureKernels
    {
        public:
            MPC::DealerlessSecretShares sample_secret_shares() override
            {
                return m_cleartext.sample_secret_shares();
            }

            MPC::StatefulSetupPublicMaterial secure_wots_chain_batch(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1,
                uint32_t max_stateful_q) override
            {
                const auto combined = combine_dealerless_secret_shares(lhs, rhs);
                if (max_stateful_q < 1 || max_stateful_q > HSF + 1)
                {
                    throw std::runtime_error("max_stateful_q must be in [1, HSF + 1]");
                }

                const uint32_t q_range = std::min(
                    configured_stateful_leaf_q_range(),
                    max_stateful_q);
                const bool hybrid_range = q_range < max_stateful_q;
                const uint32_t setup_threads = configured_setup_parallelism();
                const auto stage_start = std::chrono::steady_clock::now();

                MPC::StatefulSetupPublicMaterial public_material;
                if (hybrid_range)
                {
                    public_material = m_cleartext.secure_wots_chain_batch(
                        lhs,
                        rhs,
                        share0,
                        share1,
                        max_stateful_q);
                }
                else
                {
                    share0.resize(static_cast<size_t>(HSF + 1) * L * W * N);
                    share1.resize(static_cast<size_t>(HSF + 1) * L * W * N);
                }

                MPC::log_setup_stage_start(
                    "stateful_wots_leaf_batches",
                    "range=" + std::to_string(q_range) +
                        " cap=" + std::to_string(max_stateful_q) +
                        " threads=" + std::to_string(setup_threads));
                MPC::ThrottledStageProgress progress("stateful_wots_leaf_batches", q_range, "q");
                parallel_indexed(q_range, [&](uint32_t index) {
                    const uint32_t q = index + 1;
                    std::vector<unsigned char> lhs_start_shares(L * N);
                    std::vector<unsigned char> rhs_start_shares(L * N);
                    MPC::derive_wots_start_share_batch(
                        lhs.wots_start_share_seed.data(),
                        combined.pk_seed.data(),
                        q,
                        true,
                        lhs_start_shares.data());
                    MPC::derive_wots_start_share_batch(
                        rhs.wots_start_share_seed.data(),
                        combined.pk_seed.data(),
                        q,
                        true,
                        rhs_start_shares.data());
                    auto leaf_result = MPC::libote_secure_stateful_leaf_chain_cache_gmw(
                        lhs_start_shares.data(),
                        rhs_start_shares.data(),
                        combined.pk_seed.data(),
                        q,
                        nullptr);

                    if (hybrid_range)
                    {
                        validate_stateful_leaf_batch(q, leaf_result, share0, share1, public_material);
                    }

                    inject_stateful_leaf_batch(q, leaf_result, share0, share1, public_material);
                    progress.increment();
                });
                progress.finish();
                const auto stage_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count();
                MPC::log_setup_stage_finish(
                    "stateful_wots_leaf_batches",
                    stage_ms,
                    "range=" + std::to_string(q_range));

                return public_material;
            }

            std::vector<unsigned char> secure_top_xmss_leaf_batch(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs) override
            {
                const auto combined = combine_dealerless_secret_shares(lhs, rhs);
                const uint32_t leaf_range = configured_top_stateless_leaf_range();
                const bool hybrid_range = leaf_range < (1u << H_PRIME);
                const uint32_t setup_threads = configured_setup_parallelism();
                const auto stage_start = std::chrono::steady_clock::now();
                std::vector<unsigned char> top_stateless_leaves;

                if (hybrid_range)
                {
                    top_stateless_leaves = m_cleartext.secure_top_xmss_leaf_batch(lhs, rhs);
                }
                else
                {
                    top_stateless_leaves.resize((1u << H_PRIME) * N);
                }

                MPC::log_setup_stage_start(
                    "top_stateless_leaf_batches",
                    "range=" + std::to_string(leaf_range) +
                        " threads=" + std::to_string(setup_threads));
                MPC::ThrottledStageProgress progress(
                    "top_stateless_leaf_batches",
                    leaf_range,
                    "leaf");
                parallel_indexed(leaf_range, [&](uint32_t idx) {
                    std::vector<unsigned char> lhs_start_shares(L * N);
                    std::vector<unsigned char> rhs_start_shares(L * N);
                    MPC::derive_wots_start_share_batch(
                        lhs.stateless_seed_share.data(),
                        combined.pk_seed.data(),
                        idx,
                        false,
                        lhs_start_shares.data());
                    MPC::derive_wots_start_share_batch(
                        rhs.stateless_seed_share.data(),
                        combined.pk_seed.data(),
                        idx,
                        false,
                        rhs_start_shares.data());
                    auto endpoints = MPC::libote_secure_wots_leaf_endpoints_gmw(
                        lhs_start_shares.data(),
                        rhs_start_shares.data(),
                        combined.pk_seed.data(),
                        idx,
                        false,
                        nullptr);
                    const auto leaf = MPC::derive_top_stateless_leaf_from_endpoints(
                        endpoints.data(),
                        combined.pk_seed.data(),
                        idx);

                    if (hybrid_range &&
                        !std::equal(
                            leaf.begin(),
                            leaf.end(),
                            top_stateless_leaves.begin() + static_cast<size_t>(idx) * N))
                    {
                        throw std::runtime_error(
                            "libOTe top stateless leaf mismatch for idx=" + std::to_string(idx));
                    }

                    std::copy(
                        leaf.begin(),
                        leaf.end(),
                        top_stateless_leaves.begin() + static_cast<size_t>(idx) * N);
                    progress.increment();
                });
                progress.finish();
                const auto stage_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - stage_start).count();
                MPC::log_setup_stage_finish(
                    "top_stateless_leaf_batches",
                    stage_ms,
                    "range=" + std::to_string(leaf_range));

                return top_stateless_leaves;
            }

            std::array<unsigned char, R_LEN> secure_prf_msg(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) override
            {
                return MPC::libote_secure_prf_msg_gmw(lhs.prf_share, rhs.prf_share, pk_seed, message, nullptr);
            }

            std::vector<unsigned char> secure_fors_sign(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const std::array<unsigned char, R_LEN>& r,
                const std::array<uint32_t, K>& indices,
                const std::vector<unsigned char>&,
                MPC::SecureForsSignMetrics* metrics) override
            {
                const auto total_start = std::chrono::steady_clock::now();
                std::array<unsigned char, 32> adrs{};
                SHA256_CTX hash_ctx;
                SHA256_Init(&hash_ctx);
                hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
                hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
                hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

                auto sig = FORS_C::fors_sign_from_share_seeds(
                    lhs.stateless_seed_share.data(),
                    rhs.stateless_seed_share.data(),
                    hash_ctx,
                    adrs.data(),
                    r.data(),
                    indices.data());
                std::vector<unsigned char> out(sig, sig + FORS_SIGN_LEN);
                delete[] sig;
                if (metrics != nullptr)
                {
                    metrics->total_us = std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - total_start).count();
                }
                return out;
            }

            std::array<unsigned char, XMSS_SIGN_LEN> secure_stateless_xmss_sign_layer(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                const unsigned char* pk_root,
                const std::vector<unsigned char>& message,
                uint32_t layer,
                uint64_t tree_addr,
                uint32_t leaf_idx,
                const std::vector<unsigned char>& public_tree_leaves,
                MPC::SecureStatelessXmssSignLayerMetrics* metrics) override
            {
                const auto total_start = std::chrono::steady_clock::now();

                MPC::LibOtePrfMsgGmwMetrics prf_metrics{};
                auto r = MPC::libote_secure_prf_msg_gmw(
                    lhs.prf_share,
                    rhs.prf_share,
                    pk_seed,
                    message,
                    &prf_metrics);
                if (metrics != nullptr)
                {
                    metrics->prf_msg_ms = prf_metrics.total_ms;
                }

                std::array<unsigned char, 32> adrs{};
                SHA256_CTX hash_ctx;
                SHA256_Init(&hash_ctx);
                hash_ctx = sha256_add_to_ctx(hash_ctx, pk_seed, N);
                hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
                hash_ctx = sha256_add_to_ctx(hash_ctx, adrs.data(), 16);
                setLayerAddress(adrs.data(), layer);
                setTreeAddress(adrs.data(), 0, tree_addr);

                unsigned char digest[N];
                unsigned char msg_digits[L];
                uint32_t ctr = 0;
                const auto prepare_start = std::chrono::steady_clock::now();
                WOTS_C::wots_prepare_signature_inputs(
                    message.data(),
                    message.size(),
                    r.data(),
                    pk_seed,
                    pk_root,
                    adrs.data(),
                    leaf_idx,
                    false,
                    true,
                    digest,
                    &ctr,
                    msg_digits);
                if (metrics != nullptr)
                {
                    metrics->wots_prepare_inputs_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - prepare_start).count();
                }

                const auto start_share_start = std::chrono::steady_clock::now();
                std::vector<unsigned char> lhs_start_shares(L * N);
                std::vector<unsigned char> rhs_start_shares(L * N);
                MPC::derive_stateless_wots_start_share_batch(
                    lhs.stateless_seed_share.data(),
                    pk_seed,
                    layer,
                    tree_addr,
                    leaf_idx,
                    lhs_start_shares.data());
                MPC::derive_stateless_wots_start_share_batch(
                    rhs.stateless_seed_share.data(),
                    pk_seed,
                    layer,
                    tree_addr,
                    leaf_idx,
                    rhs_start_shares.data());
                if (metrics != nullptr)
                {
                    metrics->start_share_derivation_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start_share_start).count();
                }
                MPC::LibOteStatefulLeafGmwMetrics leaf_metrics{};
                auto selected_result =
                    MPC::libote_secure_stateless_tree_leaf_chain_cache_gmw(
                        lhs_start_shares.data(),
                        rhs_start_shares.data(),
                        pk_seed,
                        layer,
                        tree_addr,
                        leaf_idx,
                        &leaf_metrics);
                if (metrics != nullptr)
                {
                    metrics->leaf_kernel_ms = leaf_metrics.total_ms;
                    metrics->leaf_kernel_triple_generation_ms =
                        sum_leaf_step_metric(leaf_metrics, &MPC::LibOteSha256GmwBatchMetrics::triple_generation_ms);
                    metrics->leaf_kernel_circuit_eval_ms =
                        sum_leaf_step_metric(leaf_metrics, &MPC::LibOteSha256GmwBatchMetrics::circuit_eval_ms);
                }

                const auto reveal_start = std::chrono::steady_clock::now();
                auto chain_values = reveal_leaf_chain_values(
                    selected_result,
                    msg_digits);
                auto wots_sig = WOTS_C::wots_signature_from_parts(
                    r.data(),
                    ctr,
                    chain_values.data());
                if (metrics != nullptr)
                {
                    metrics->reveal_chain_values_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - reveal_start).count();
                }
                unsigned char* auth = nullptr;
                if (public_tree_leaves.empty())
                {
                    const auto subtree_start = std::chrono::steady_clock::now();
                    auto subtree_leaves = build_stateless_subtree_leaves(
                        lhs,
                        rhs,
                        pk_seed,
                        layer,
                        tree_addr);
                    if (metrics != nullptr)
                    {
                        metrics->subtree_build_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - subtree_start).count();
                    }

                    const auto auth_start = std::chrono::steady_clock::now();
                    auth = XMSS::xmss_auth_path_from_leaves(
                        subtree_leaves.data(),
                        hash_ctx,
                        adrs.data(),
                        H_PRIME,
                        leaf_idx);
                    if (metrics != nullptr)
                    {
                        metrics->auth_path_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - auth_start).count();
                    }
                }
                else
                {
                    const auto auth_start = std::chrono::steady_clock::now();
                    auth = XMSS::xmss_auth_path_from_leaves(
                        public_tree_leaves.data(),
                        hash_ctx,
                        adrs.data(),
                        H_PRIME,
                        leaf_idx);
                    if (metrics != nullptr)
                    {
                        metrics->auth_path_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - auth_start).count();
                    }
                }

                std::array<unsigned char, XMSS_SIGN_LEN> sig{};
                std::memcpy(sig.data(), wots_sig, WOTS_SIGN_LEN);
                std::memcpy(sig.data() + WOTS_SIGN_LEN, auth, H_PRIME * N);
                delete[] auth;
                delete[] wots_sig;
                if (metrics != nullptr)
                {
                    metrics->total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - total_start).count();
                }
                return sig;
            }

        private:
            std::vector<unsigned char> build_stateless_subtree_leaves(
                const MPC::DealerlessSecretShares& lhs,
                const MPC::DealerlessSecretShares& rhs,
                const unsigned char* pk_seed,
                uint32_t layer,
                uint64_t tree_addr)
            {
                const uint32_t leaf_count = 1u << H_PRIME;
                std::vector<unsigned char> subtree_leaves(
                    static_cast<size_t>(leaf_count) * N);

                parallel_indexed(leaf_count, [&](uint32_t idx) {
                    std::vector<unsigned char> lhs_start_shares(L * N);
                    std::vector<unsigned char> rhs_start_shares(L * N);
                    MPC::derive_stateless_wots_start_share_batch(
                        lhs.stateless_seed_share.data(),
                        pk_seed,
                        layer,
                        tree_addr,
                        idx,
                        lhs_start_shares.data());
                    MPC::derive_stateless_wots_start_share_batch(
                        rhs.stateless_seed_share.data(),
                        pk_seed,
                        layer,
                        tree_addr,
                        idx,
                        rhs_start_shares.data());

                    auto endpoints =
                        MPC::libote_secure_stateless_tree_leaf_endpoints_gmw(
                            lhs_start_shares.data(),
                            rhs_start_shares.data(),
                            pk_seed,
                            layer,
                            tree_addr,
                            idx,
                            nullptr);
                    const auto leaf = MPC::derive_stateless_xmss_leaf_from_endpoints(
                        endpoints.data(),
                        pk_seed,
                        layer,
                        tree_addr,
                        idx);
                    std::copy(
                        leaf.begin(),
                        leaf.end(),
                        subtree_leaves.begin() + static_cast<size_t>(idx) * N);
                });

                return subtree_leaves;
            }

            MPC::CleartextSimulatorKernels m_cleartext;
    };
}

namespace MPC
{
    bool libote_prf_msg_gmw_available()
    {
        return true;
    }

    std::vector<LibOteSha256DigestShares> libote_secure_sha256_two_block_batch_gmw(
        const std::vector<LibOteSha256TwoBlockJob>& jobs,
        LibOteSha256GmwBatchMetrics* metrics)
    {
        // The current two-block SHA-256 GMW circuit consumes 93,184 Beaver
        // triples per job, plus 64 triples for the adder self-test that runs
        // once per batch.
        constexpr std::size_t kTripleBudgetSelfTest = 64;
        constexpr std::size_t kTripleBudgetPerJob = 93184;

        if (jobs.empty())
        {
            if (metrics != nullptr)
            {
                *metrics = LibOteSha256GmwBatchMetrics{};
            }
            return {};
        }

        const auto total_start = std::chrono::steady_clock::now();
        const std::size_t triple_budget =
            kTripleBudgetSelfTest + (kTripleBudgetPerJob * jobs.size());

        SharedState initial_state{};
        for (std::size_t i = 0; i < 8; ++i)
        {
            initial_state[i] = make_public_word(SHA256_IV[i]);
        }

        const auto triple_start = std::chrono::steady_clock::now();
        auto triple_generation = generate_malicious_triples(triple_budget);
        TriplePool pool(std::move(triple_generation.triples));
        const auto triple_end = std::chrono::steady_clock::now();

        self_test_boolean_adder(pool);

        const auto circuit_start = std::chrono::steady_clock::now();
        std::vector<LibOteSha256DigestShares> outputs;
        outputs.reserve(jobs.size());

        for (const auto& job : jobs)
        {
            SharedBlock block0_shared_words{};
            SharedBlock block1_shared_words{};
            PublicBlock block0_public_words{};
            PublicBlock block1_public_words{};

            for (std::size_t i = 0; i < 16; ++i)
            {
                block0_shared_words[i] = word_from_shared_bytes(job.block0_left, job.block0_right, i);
                block1_shared_words[i] = word_from_shared_bytes(job.block1_left, job.block1_right, i);
                block0_public_words[i] = word_from_xored_bytes(job.block0_left, job.block0_right, i);
                block1_public_words[i] = word_from_xored_bytes(job.block1_left, job.block1_right, i);
            }

            auto after_block0 = sha256_compress_mixed_block(
                initial_state,
                block0_shared_words,
                block0_public_words,
                job.block0_public_words,
                pool);
            auto final_state = sha256_compress_mixed_block(
                after_block0,
                block1_shared_words,
                block1_public_words,
                job.block1_public_words,
                pool);

            outputs.push_back(share_digest(final_state));
        }
        const auto circuit_end = std::chrono::steady_clock::now();

        if (metrics != nullptr)
        {
            metrics->job_count = jobs.size();
            metrics->triples_used = pool.used();
            metrics->triples_budget = pool.available();
            metrics->base_ot_network_bytes = triple_generation.base_ot_network_bytes;
            metrics->triple_ot_network_bytes = triple_generation.triple_ot_network_bytes;
            metrics->total_network_bytes = triple_generation.total_network_bytes;
            metrics->base_ot_ms = triple_generation.base_ot_ms;
            metrics->triple_ot_expand_ms = triple_generation.triple_ot_expand_ms;
            metrics->triple_materialize_ms = triple_generation.triple_materialize_ms;
            metrics->triple_generation_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    triple_end - triple_start).count();
            metrics->circuit_eval_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    circuit_end - circuit_start).count();
            metrics->total_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    circuit_end - total_start).count();
        }

        return outputs;
    }

    std::array<unsigned char, R_LEN> libote_secure_prf_msg_gmw(
        const std::array<unsigned char, N>& lhs_prf_share,
        const std::array<unsigned char, N>& rhs_prf_share,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message,
        LibOtePrfMsgGmwMetrics* metrics)
    {
        const auto layout = build_stateful_prf_msg_layout(pk_seed, message);

        LibOteSha256TwoBlockJob job{};
        std::memcpy(job.block0_left.data(), lhs_prf_share.data(), lhs_prf_share.size());
        std::memcpy(job.block0_right.data(), rhs_prf_share.data(), rhs_prf_share.size());
        std::memcpy(job.block0_left.data() + N, layout.block0_template.data() + N, 48);
        std::memcpy(job.block1_left.data(), layout.block1.data(), layout.block1.size());

        job.block0_public_words.fill(true);
        for (std::size_t i = 0; i < 4; ++i)
        {
            job.block0_public_words[i] = false;
        }
        job.block1_public_words.fill(true);

        LibOteSha256GmwBatchMetrics batch_metrics{};
        auto outputs = libote_secure_sha256_two_block_batch_gmw({job}, &batch_metrics);
        if (outputs.size() != 1)
        {
            throw std::runtime_error("unexpected prf_msg batch result size");
        }

        std::array<unsigned char, R_LEN> actual{};
        for (std::size_t i = 0; i < actual.size(); ++i)
        {
            actual[i] = outputs[0].left[i] ^ outputs[0].right[i];
        }

        if (metrics != nullptr)
        {
            metrics->triples_used = batch_metrics.triples_used;
            metrics->triples_budget = batch_metrics.triples_budget;
            metrics->base_ot_network_bytes = batch_metrics.base_ot_network_bytes;
            metrics->triple_ot_network_bytes = batch_metrics.triple_ot_network_bytes;
            metrics->total_network_bytes = batch_metrics.total_network_bytes;
            metrics->base_ot_ms = batch_metrics.base_ot_ms;
            metrics->triple_ot_expand_ms = batch_metrics.triple_ot_expand_ms;
            metrics->triple_materialize_ms = batch_metrics.triple_materialize_ms;
            metrics->triple_generation_ms = batch_metrics.triple_generation_ms;
            metrics->circuit_eval_ms = batch_metrics.circuit_eval_ms;
            metrics->total_ms = batch_metrics.total_ms;
        }

        return actual;
    }

    std::unique_ptr<SecureKernels> make_libote_prf_msg_gmw_kernels()
    {
        return std::make_unique<LibOtePrfMsgGmwKernels>();
    }
}

#else

namespace MPC
{
    bool libote_prf_msg_gmw_available()
    {
        return false;
    }

    std::vector<LibOteSha256DigestShares> libote_secure_sha256_two_block_batch_gmw(
        const std::vector<LibOteSha256TwoBlockJob>&,
        LibOteSha256GmwBatchMetrics*)
    {
        throw std::runtime_error("libOTe SHA-256 batch backend is not enabled in this build");
    }

    std::array<unsigned char, R_LEN> libote_secure_prf_msg_gmw(
        const std::array<unsigned char, N>&,
        const std::array<unsigned char, N>&,
        const unsigned char*,
        const std::vector<unsigned char>&,
        LibOtePrfMsgGmwMetrics*)
    {
        throw std::runtime_error("libOTe prf_msg backend is not enabled in this build");
    }

    std::unique_ptr<SecureKernels> make_libote_prf_msg_gmw_kernels()
    {
        throw std::runtime_error("libOTe prf_msg backend is not enabled in this build");
    }
}

#endif
