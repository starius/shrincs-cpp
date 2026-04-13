#include "mpc/prf_msg_layout.h"

#include <cstring>
#include <stdexcept>

namespace
{
    void store_be64(uint64_t value, unsigned char* out)
    {
        for (int i = 7; i >= 0; --i)
        {
            out[i] = static_cast<unsigned char>(value & 0xFFu);
            value >>= 8;
        }
    }
}

namespace MPC
{
    StatefulPrfMsgLayout build_stateful_prf_msg_layout(
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message)
    {
        if (message.size() > 67)
        {
            throw std::runtime_error("two-block prf_msg layout expects a message length in [0, 67]");
        }

        StatefulPrfMsgLayout layout{};
        layout.block0_template.fill(0);
        layout.block1.fill(0);

        // Block 0 is:
        //   sk_prf[16] || pk_seed[16] || opt_rand[16] || message prefix
        // For the current stateful path, opt_rand == pk_seed.
        memcpy(layout.block0_template.data() + N, pk_seed, N);
        memcpy(layout.block0_template.data() + 2 * N, pk_seed, N);
        const size_t block0_message_len = std::min<size_t>(16, message.size());
        if (block0_message_len != 0)
        {
            memcpy(
                layout.block0_template.data() + 3 * N,
                message.data(),
                block0_message_len);
        }

        // Block 1 is:
        //   remaining message bytes || expand_counter_be(0) || 0x80 || zero padding || bitlen
        size_t block1_offset = 0;
        if (message.size() > 16)
        {
            const size_t block1_message_len = message.size() - 16;
            memcpy(
                layout.block1.data(),
                message.data() + 16,
                block1_message_len);
            block1_offset += block1_message_len;
        }
        block1_offset += 4; // expand_counter_be(0)
        layout.block1[block1_offset] = 0x80;
        store_be64((52ull + message.size()) * 8ull, layout.block1.data() + 56);

        return layout;
    }

    std::array<unsigned char, 64> assemble_stateful_prf_msg_block0(
        const unsigned char* sk_prf,
        const StatefulPrfMsgLayout& layout)
    {
        auto block0 = layout.block0_template;
        memcpy(block0.data(), sk_prf, N);
        return block0;
    }
}
