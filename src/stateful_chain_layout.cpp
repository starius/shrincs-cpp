#include "mpc/stateful_chain_layout.h"

#include <cstring>

#include "address.h"
#include "hash.h"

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
        uint64_t tree_addr,
        uint32_t type,
        uint32_t keypair,
        uint32_t chain,
        uint32_t hash_index)
    {
        MPC::StatefulChainHashLayout layout{};
        std::array<unsigned char, 32> adrs{};

        std::memcpy(layout.block0.data(), pk_seed, N);

        setLayerAddress(adrs.data(), layer);
        setTreeAddress(adrs.data(), 0, tree_addr);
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
        return make_layout(pk_seed, 0, 0, SF_WOTS_PRF, q, chain, 0);
    }

    StatefulChainHashLayout build_stateless_chain_start_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain)
    {
        return build_stateless_chain_start_layout_in_tree(
            pk_seed,
            D - 1,
            0,
            idx,
            chain);
    }

    StatefulChainHashLayout build_stateless_chain_start_layout_in_tree(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain)
    {
        return make_layout(
            pk_seed,
            layer,
            tree_addr,
            SL_WOTS_PRF,
            keypair,
            chain,
            0);
    }

    StatefulChainHashLayout build_stateful_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t q,
        uint32_t chain,
        uint32_t hash_index)
    {
        return make_layout(pk_seed, 0, 0, SF_WOTS_HASH, q, chain, hash_index);
    }

    StatefulChainHashLayout build_stateless_chain_step_layout(
        const unsigned char* pk_seed,
        uint32_t idx,
        uint32_t chain,
        uint32_t hash_index)
    {
        return build_stateless_chain_step_layout_in_tree(
            pk_seed,
            D - 1,
            0,
            idx,
            chain,
            hash_index);
    }

    StatefulChainHashLayout build_stateless_chain_step_layout_in_tree(
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain,
        uint32_t hash_index)
    {
        return make_layout(
            pk_seed,
            layer,
            tree_addr,
            SL_WOTS_HASH,
            keypair,
            chain,
            hash_index);
    }

    std::array<unsigned char, N> derive_wots_start_share(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        uint32_t chain)
    {
        const auto layout = stateful
            ? build_stateful_chain_start_layout(pk_seed, keypair, chain)
            : build_stateless_chain_start_layout(pk_seed, keypair, chain);
        const auto block1 = assemble_stateful_chain_secret_block(
            wots_start_share_seed,
            layout);

        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            layout.block0.data(),
            layout.block0.size());
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            block1.data(),
            block1.size());

        std::array<unsigned char, N> out{};
        HASH::sha256_finalize(ctx, out.data());
        return out;
    }

    std::array<unsigned char, N> derive_stateless_wots_start_share(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        uint32_t chain)
    {
        const auto layout = build_stateless_chain_start_layout_in_tree(
            pk_seed,
            layer,
            tree_addr,
            keypair,
            chain);
        const auto block1 = assemble_stateful_chain_secret_block(
            wots_start_share_seed,
            layout);

        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            layout.block0.data(),
            layout.block0.size());
        ctx = HASH::sha256_add_to_ctx(
            ctx,
            block1.data(),
            block1.size());

        std::array<unsigned char, N> out{};
        HASH::sha256_finalize(ctx, out.data());
        return out;
    }

    void derive_wots_start_share_batch(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t keypair,
        bool stateful,
        unsigned char* out)
    {
        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const auto share = derive_wots_start_share(
                wots_start_share_seed,
                pk_seed,
                keypair,
                stateful,
                chain);
            std::memcpy(out + static_cast<size_t>(chain) * N, share.data(), N);
        }
    }

    void derive_stateless_wots_start_share_batch(
        const unsigned char* wots_start_share_seed,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t keypair,
        unsigned char* out)
    {
        for (uint32_t chain = 0; chain < L; ++chain)
        {
            const auto share = derive_stateless_wots_start_share(
                wots_start_share_seed,
                pk_seed,
                layer,
                tree_addr,
                keypair,
                chain);
            std::memcpy(out + static_cast<size_t>(chain) * N, share.data(), N);
        }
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
