#include "mpc/stateful_chain_layout.h"

#include <cstring>

#include "address.h"

using namespace AddressTypes;
using namespace Address;

namespace
{
    void store_be64(uint64_t value, unsigned char* out)
    {
        for (int i = 7; i >= 0; --i)
        {
            out[i] = static_cast<unsigned char>(value & 0xffu);
            value >>= 8;
        }
    }

    MPC::StatefulChainHashLayout make_layout(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint32_t type,
        uint32_t keypair,
        uint32_t chain,
        uint32_t hash_index)
    {
        MPC::StatefulChainHashLayout layout{};
        std::array<unsigned char, 32> adrs{};

        std::memcpy(layout.block0.data(), pk_seed, N);

        setLayerAddress(adrs.data(), layer);
        setTreeAddress(adrs.data(), 0, 0);
        setTypeAndClear(adrs.data(), type);
        setKeyPairAddress(adrs.data(), keypair);
        setChainAddress(adrs.data(), chain);
        if (type == SF_WOTS_HASH)
        {
            setHashAddress(adrs.data(), hash_index);
        }
        if (type == SL_WOTS_HASH)
        {
            setHashAddress(adrs.data(), hash_index);
        }

        std::memcpy(layout.block1_template.data(), adrs.data(), adrs.size());
        layout.block1_template[48] = 0x80;
        store_be64(112ull * 8ull, layout.block1_template.data() + 56);

        return layout;
    }
}

namespace MPC
{
    StatefulChainHashLayout build_stateful_chain_start_layout(
        const unsigned char* pk_seed,
        uint32_t q,
        uint32_t chain)
    {
        return make_layout(pk_seed, 0, SF_WOTS_PRF, q, chain, 0);
    }

    StatefulChainHashLayout build_stateless_chain_start_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain)
    {
        return make_layout(pk_seed, D - 1, SL_WOTS_PRF, idx, chain, 0);
    }

    StatefulChainHashLayout build_stateful_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t q,
        uint32_t chain,
        uint32_t hash_index)
    {
        return make_layout(pk_seed, 0, SF_WOTS_HASH, q, chain, hash_index);
    }

    StatefulChainHashLayout build_stateless_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain,
        uint32_t hash_index)
    {
        return make_layout(pk_seed, D - 1, SL_WOTS_HASH, idx, chain, hash_index);
    }

    std::array<unsigned char, 64> assemble_stateful_chain_secret_block(
        const unsigned char* secret,
        const StatefulChainHashLayout& layout)
    {
        auto block1 = layout.block1_template;
        std::memcpy(block1.data() + 32, secret, N);
        return block1;
    }
}
