#ifndef MPC_PRF_MSG_LAYOUT_H
#define MPC_PRF_MSG_LAYOUT_H

#include <array>
#include <vector>

#include "constants.h"

using namespace Parameters;

namespace MPC
{
    struct StatefulPrfMsgLayout
    {
        std::array<unsigned char, 64> block0_template;
        std::array<unsigned char, 64> block1;
    };

    StatefulPrfMsgLayout build_stateful_prf_msg_layout(
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message);

    std::array<unsigned char, 64> assemble_stateful_prf_msg_block0(
        const unsigned char* sk_prf,
        const StatefulPrfMsgLayout& layout);
}

#endif
