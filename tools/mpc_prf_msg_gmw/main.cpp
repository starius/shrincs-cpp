#include <array>
#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <openssl/sha.h>

#include "mpc/prf_msg_layout.h"
#include "mpc/simulator.h"

#include "coproto/Socket/LocalAsyncSock.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Base/BaseOT.h"
#include "libOTe/Triple/SilentOtTriple/SilentOtTriple.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"

namespace {
    using namespace osuCrypto;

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

    std::vector<TripleBit> generate_malicious_triples(std::size_t triple_count)
    {
        std::array<SilentOtTriple, 2> triples;
        triples[0].init(0, triple_count, SilentSecType::Malicious, SilentOtTriple::Type::Triple);
        triples[1].init(1, triple_count, SilentSecType::Malicious, SilentOtTriple::Type::Triple);

        PRNG prng0(toBlock(0x123456789abcdef0ULL, 0x0fedcba987654321ULL));
        PRNG prng1(toBlock(0x0badf00ddeadbeefULL, 0x13579bdf2468ace0ULL));

        const auto base_count0 = triples[0].baseCount(prng0);
        const auto base_count1 = triples[1].baseCount(prng1);
        auto receiver_choices = base_count0.mRecvChoice;
        while (receiver_choices.size() < base_count1.mSendCount)
        {
            receiver_choices.pushBack(prng0.getBit());
        }
        if (receiver_choices.size() != base_count1.mSendCount)
        {
            throw std::runtime_error("silent triple base-OT counts do not match");
        }
        triples[0].mChoice = receiver_choices;

        DefaultBaseOT base_sender;
        DefaultBaseOT base_receiver;
        std::vector<std::array<block, 2>> base_send(base_count1.mSendCount);
        std::vector<block> base_recv(receiver_choices.size());

        auto base_socket = coproto::LocalAsyncSocket::makePair();
        run_pair(
            base_sender.send(base_send, prng1, base_socket[0]),
            base_receiver.receive(receiver_choices, base_recv, prng0, base_socket[1]));

        triples[0].setBaseOts(base_send, base_recv);
        triples[1].setBaseOts(base_send, base_recv);

        const std::size_t blocks = (triple_count + 127) / 128;

        std::vector<block> a0(blocks), b0(blocks), c0(blocks);
        std::vector<block> a1(blocks), b1(blocks), c1(blocks);

        auto socket = coproto::LocalAsyncSocket::makePair();
        run_pair(
            triples[0].expand(a0, b0, c0, prng0, socket[0]),
            triples[1].expand(a1, b1, c1, prng1, socket[1]));

        std::vector<TripleBit> result(triple_count);
        for (std::size_t i = 0; i < triple_count; ++i)
        {
            const std::size_t block_index = i / 128;
            const std::size_t bit_index = i % 128;

            result[i].a = BitShare{
                extract_block_bit(a0[block_index], bit_index),
                extract_block_bit(a1[block_index], bit_index),
            };
            result[i].b = BitShare{
                extract_block_bit(b0[block_index], bit_index),
                extract_block_bit(b1[block_index], bit_index),
            };
            result[i].c = BitShare{
                extract_block_bit(c0[block_index], bit_index),
                extract_block_bit(c1[block_index], bit_index),
            };

            const bool lhs = result[i].c.left ^ result[i].c.right;
            const bool rhs = (result[i].a.left ^ result[i].a.right) & (result[i].b.left ^ result[i].b.right);
            if (lhs != rhs)
            {
                throw std::runtime_error("generated triple failed local correlation check");
            }
        }

        return result;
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

    BitShare and_public(const BitShare& lhs, bool bit)
    {
        return bit ? lhs : BitShare{};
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

    SharedWord make_zero_word()
    {
        return SharedWord{};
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

    std::uint32_t word_from_public_bytes(const std::array<unsigned char, 64>& bytes, std::size_t word_index)
    {
        const std::size_t base = word_index * 4;
        return
            (static_cast<std::uint32_t>(bytes[base]) << 24) |
            (static_cast<std::uint32_t>(bytes[base + 1]) << 16) |
            (static_cast<std::uint32_t>(bytes[base + 2]) << 8) |
            static_cast<std::uint32_t>(bytes[base + 3]);
    }

    SharedState sha256_compress_block(
        const SharedState& initial_state,
        const std::array<SharedWord, 16>& secret_schedule_prefix,
        const std::array<std::uint32_t, 16>& public_schedule_prefix,
        TriplePool& pool)
    {
        std::array<SharedWord, 64> schedule{};

        for (std::size_t i = 0; i < 16; ++i)
        {
            if (i < 4)
            {
                schedule[i] = secret_schedule_prefix[i];
            }
            else
            {
                schedule[i] = make_public_word(public_schedule_prefix[i]);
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

    SharedState sha256_compress_public_block(
        const SharedState& initial_state,
        const std::array<std::uint32_t, 16>& block_words,
        TriplePool& pool)
    {
        std::array<SharedWord, 64> schedule{};
        for (std::size_t i = 0; i < 16; ++i)
        {
            schedule[i] = make_public_word(block_words[i]);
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

    std::array<unsigned char, 32> reveal_digest(const SharedState& state)
    {
        std::array<unsigned char, 32> out{};
        for (std::size_t i = 0; i < 8; ++i)
        {
            const auto word = reveal_word(state[i]);
            out[i * 4] = static_cast<unsigned char>((word >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<unsigned char>((word >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<unsigned char>((word >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<unsigned char>(word & 0xffu);
        }
        return out;
    }

    std::array<unsigned char, 32> prf_msg_reference(
        const std::array<unsigned char, 16>& sk_prf,
        const std::array<unsigned char, 16>& pk_seed,
        const std::vector<unsigned char>& message)
    {
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        SHA256_Update(&ctx, sk_prf.data(), sk_prf.size());
        SHA256_Update(&ctx, pk_seed.data(), pk_seed.size());
        SHA256_Update(&ctx, pk_seed.data(), pk_seed.size());
        SHA256_Update(&ctx, message.data(), message.size());

        std::uint32_t expand_counter = 0;
        const std::uint32_t expand_counter_be = htonl(expand_counter);
        SHA256_Update(&ctx, &expand_counter_be, sizeof(expand_counter_be));

        std::array<unsigned char, 32> out{};
        SHA256_Final(out.data(), &ctx);
        return out;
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

    struct PrfMsgMetrics
    {
        std::size_t triples_used = 0;
        std::size_t triples_budget = 0;
        long long triple_generation_ms = 0;
        long long circuit_eval_ms = 0;
        long long total_ms = 0;
    };

    std::array<unsigned char, 32> secure_prf_msg_with_metrics(
        const std::array<unsigned char, 16>& left_share,
        const std::array<unsigned char, 16>& right_share,
        const std::array<unsigned char, 16>& pk_seed,
        const std::vector<unsigned char>& message,
        PrfMsgMetrics* metrics)
    {
        constexpr std::size_t kTripleBudget = 100000;

        const auto total_start = std::chrono::steady_clock::now();
        const auto layout = MPC::build_stateful_prf_msg_layout(pk_seed.data(), message);

        std::array<unsigned char, 64> block0_left{};
        std::array<unsigned char, 64> block0_right{};
        std::memcpy(block0_left.data(), left_share.data(), left_share.size());
        std::memcpy(block0_right.data(), right_share.data(), right_share.size());
        std::memcpy(block0_left.data() + 16, layout.block0_template.data() + 16, 48);

        std::array<SharedWord, 16> block0_words{};
        std::array<std::uint32_t, 16> block0_public_words{};
        std::array<std::uint32_t, 16> block1_words{};

        for (std::size_t i = 0; i < 16; ++i)
        {
            block0_words[i] = word_from_shared_bytes(block0_left, block0_right, i);
            block0_public_words[i] = word_from_public_bytes(block0_left, i);
            block1_words[i] = word_from_public_bytes(layout.block1, i);
        }

        SharedState initial_state{};
        for (std::size_t i = 0; i < 8; ++i)
        {
            initial_state[i] = make_public_word(SHA256_IV[i]);
        }

        const auto triple_start = std::chrono::steady_clock::now();
        auto triples = generate_malicious_triples(kTripleBudget);
        TriplePool pool(std::move(triples));
        const auto triple_end = std::chrono::steady_clock::now();

        self_test_boolean_adder(pool);

        const auto circuit_start = std::chrono::steady_clock::now();
        auto after_block0 = sha256_compress_block(initial_state, block0_words, block0_public_words, pool);
        auto final_state = sha256_compress_public_block(after_block0, block1_words, pool);
        const auto actual = reveal_digest(final_state);
        const auto circuit_end = std::chrono::steady_clock::now();

        if (metrics != nullptr)
        {
            metrics->triples_used = pool.used();
            metrics->triples_budget = pool.available();
            metrics->triple_generation_ms = std::chrono::duration_cast<std::chrono::milliseconds>(triple_end - triple_start).count();
            metrics->circuit_eval_ms = std::chrono::duration_cast<std::chrono::milliseconds>(circuit_end - circuit_start).count();
            metrics->total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(circuit_end - total_start).count();
        }

        return actual;
    }

    int run_prf_smoke()
    {
        std::array<unsigned char, 16> left_share{};
        std::array<unsigned char, 16> right_share{};
        std::array<unsigned char, 16> sk_prf{};
        std::array<unsigned char, 16> pk_seed{};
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

        PrfMsgMetrics metrics{};
        const auto actual = secure_prf_msg_with_metrics(left_share, right_share, pk_seed, message, &metrics);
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
        std::cout << "triple_generation_ms=" << metrics.triple_generation_ms << '\n';
        std::cout << "circuit_eval_ms=" << metrics.circuit_eval_ms << '\n';
        std::cout << "total_ms=" << metrics.total_ms << '\n';
        return 0;
    }

    class LibOtePrfMsgKernels : public MPC::SecureKernels
    {
        public:
            MPC::DealerlessSeedShares sample_seed_shares() override
            {
                return m_cleartext.sample_seed_shares();
            }

            void split_stateful_chain_cache(
                const std::vector<unsigned char>& clear_cache,
                std::vector<unsigned char>& share0,
                std::vector<unsigned char>& share1) override
            {
                m_cleartext.split_stateful_chain_cache(clear_cache, share0, share1);
            }

            std::array<unsigned char, R_LEN> secure_prf_msg(
                const MPC::DealerlessSeedShares& lhs,
                const MPC::DealerlessSeedShares& rhs,
                const unsigned char* pk_seed,
                const std::vector<unsigned char>& message) override
            {
                std::array<unsigned char, 16> pk_seed_array{};
                std::memcpy(pk_seed_array.data(), pk_seed, pk_seed_array.size());
                return secure_prf_msg_with_metrics(lhs.prf_share, rhs.prf_share, pk_seed_array, message, nullptr);
            }

        private:
            MPC::CleartextSimulatorKernels m_cleartext;
    };

    int run_simulator_sign(const std::string& state_dir, const std::string& sid, const std::string& message_hex)
    {
        auto message = MPC::hex_to_bytes(message_hex);
        if (message.size() != 32)
        {
            throw std::runtime_error("sign mode expects a 32-byte message hex string");
        }

        const std::filesystem::path root(state_dir);
        std::filesystem::create_directories(root);

        const auto party0_path = (root / "party0.log").string();
        const auto party1_path = (root / "party1.log").string();
        std::filesystem::remove(party0_path);
        std::filesystem::remove(party1_path);

        LibOtePrfMsgKernels kernels;
        auto setup = MPC::simulate_local_setup(party0_path, party1_path, kernels);
        auto result = MPC::simulate_local_stateful_sign(setup, message, sid, kernels);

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
}

int main(int argc, char** argv)
{
    try
    {
        if (argc == 1 || std::string(argv[1]) == "prf-smoke")
        {
            return run_prf_smoke();
        }

        if (std::string(argv[1]) == "sign")
        {
            if (argc != 5)
            {
                throw std::runtime_error("usage: mpc_prf_msg_gmw sign <state_dir> <sid> <32-byte-hex-message>");
            }
            return run_simulator_sign(argv[2], argv[3], argv[4]);
        }

        throw std::runtime_error("usage: mpc_prf_msg_gmw [prf-smoke | sign <state_dir> <sid> <32-byte-hex-message>]");
    }
    catch (const std::exception& ex)
    {
        std::cerr << "mpc_prf_msg_gmw failed: " << ex.what() << '\n';
        return 1;
    }
}
