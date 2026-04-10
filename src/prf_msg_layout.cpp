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
        if (message.size() != 32)
        {
            throw std::runtime_error("stateful prf_msg layout currently expects a 32-byte message");
        }

        StatefulPrfMsgLayout layout{};
        layout.block0_template.fill(0);
        layout.block1.fill(0);

        // Block 0 is:
        //   sk_prf[16] || pk_seed[16] || opt_rand[16] || message[0..15]
        // For the current stateful path, opt_rand == pk_seed.
        memcpy(layout.block0_template.data() + N, pk_seed, N);
        memcpy(layout.block0_template.data() + 2 * N, pk_seed, N);
        memcpy(layout.block0_template.data() + 3 * N, message.data(), 16);

        // Block 1 is:
        //   message[16..31] || expand_counter_be(0) || 0x80 || zero padding || bitlen(84 * 8)
        memcpy(layout.block1.data(), message.data() + 16, 16);
        layout.block1[19] = 0x00;
        layout.block1[18] = 0x00;
        layout.block1[17] = 0x00;
        layout.block1[16] = 0x00;
        layout.block1[20] = 0x80;
        store_be64(84ull * 8ull, layout.block1.data() + 56);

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
