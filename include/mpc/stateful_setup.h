#ifndef MPC_STATEFUL_SETUP_H
#define MPC_STATEFUL_SETUP_H

#include <cstddef>
#include <vector>

#include "mpc/protocol.h"
#include "shrincs.h"

namespace MPC
{
    struct StatefulSetupArtifacts
    {
        std::vector<unsigned char> stateful_chain_cache;
        std::vector<unsigned char> stateful_chain_commitments;
        std::vector<unsigned char> stateful_leaves;
        std::vector<unsigned char> stateful_auth_cache;
        std::vector<unsigned char> top_stateless_leaves;
        std::vector<unsigned char> sf;
        std::vector<unsigned char> sl;
        SHRINCS::PublicKey pk;

        StatefulSetupArtifacts();
    };

    struct StatefulSetupPublicMaterial
    {
        std::vector<unsigned char> stateful_chain_commitments;
        std::vector<unsigned char> stateful_endpoints;

        StatefulSetupPublicMaterial();
    };

    size_t stateful_chain_cache_offset(uint32_t q, uint32_t chain, uint32_t step);
    size_t stateful_chain_commitment_offset(uint32_t q, uint32_t chain, uint32_t step);
    size_t stateful_chain_share_commitment_offset(
        uint32_t party_index,
        uint32_t q,
        uint32_t chain,
        uint32_t step);
    size_t stateful_endpoint_offset(uint32_t q, uint32_t chain);
    size_t stateful_auth_cache_offset(uint32_t q);
    uint32_t stateful_auth_length(uint32_t q);
    void copy_stateful_signature_chain_values(const std::vector<unsigned char>& cache, uint32_t q, const unsigned char* msg_digits, unsigned char* out);
    void fill_stateful_chain_share_commitments(
        const std::vector<unsigned char>& share0_cache,
        const std::vector<unsigned char>& share1_cache,
        uint32_t max_stateful_q,
        std::vector<unsigned char>& out);
    void verify_stateful_signature_chain_value_shares(
        const StatefulSetupArtifacts& artifacts,
        uint32_t q,
        const unsigned char* msg_digits,
        const unsigned char* party0_chain_values,
        const unsigned char* party1_chain_values);
    StatefulSetupPublicMaterial derive_stateful_setup_public_material(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed,
        std::vector<unsigned char>* stateful_chain_cache_out = nullptr,
        uint32_t max_stateful_q = HSF + 1);
    StatefulSetupPublicMaterial derive_stateful_setup_public_material_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed,
        std::vector<unsigned char>* stateful_chain_cache_out = nullptr,
        uint32_t max_stateful_q = HSF + 1);
    std::array<unsigned char, N> derive_stateless_xmss_leaf_from_endpoints(
        const unsigned char* endpoints,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t idx);
    void derive_stateless_xmss_auth_path_from_share_seeds(
        const unsigned char* lhs_stateless_seed_share,
        const unsigned char* rhs_stateless_seed_share,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t leaf_idx,
        unsigned char* out);
    std::array<unsigned char, N> derive_top_stateless_leaf_from_endpoints(
        const unsigned char* endpoints,
        const unsigned char* pk_seed,
        uint32_t idx);
    std::vector<unsigned char> derive_stateless_xmss_leaves_from_share_seeds(
        const unsigned char* lhs_stateless_seed_share,
        const unsigned char* rhs_stateless_seed_share,
        const unsigned char* pk_seed,
        uint32_t layer,
        uint64_t tree_addr,
        uint32_t h_prime);
    std::vector<unsigned char> derive_top_stateless_leaves(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed);
    std::vector<unsigned char> derive_top_stateless_leaves_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed);
    std::array<unsigned char, N> derive_stateful_only_sl_share(
        const unsigned char* local_wots_start_share_seed,
        const unsigned char* pk_seed);
    std::array<unsigned char, TRANSCRIPT_HASH_LEN>
    commit_stateful_only_sl_share(const unsigned char* sl_share);
    std::array<unsigned char, N> derive_stateful_only_sl_from_derived_shares(
        const unsigned char* lhs_sl_share,
        const unsigned char* rhs_sl_share,
        const unsigned char* pk_seed);
    std::array<unsigned char, N> derive_stateful_only_sl_from_share_seeds(
        const unsigned char* lhs_wots_start_share_seed,
        const unsigned char* rhs_wots_start_share_seed,
        const unsigned char* pk_seed);
    StatefulSetupArtifacts assemble_stateful_setup_artifacts(
        const StatefulSetupPublicMaterial& public_material,
        const std::vector<unsigned char>& top_stateless_leaves,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q = HSF + 1);
    StatefulSetupArtifacts assemble_stateful_setup_artifacts(
        const StatefulSetupPublicMaterial& public_material,
        const unsigned char* sl,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q = HSF + 1);
    StatefulSetupArtifacts derive_stateful_setup_artifacts(
        const unsigned char* sk_seed,
        const unsigned char* pk_seed,
        uint32_t max_stateful_q = HSF + 1);
}

#endif
