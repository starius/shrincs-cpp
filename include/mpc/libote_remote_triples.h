#ifndef MPC_LIBOTE_REMOTE_TRIPLES_H
#define MPC_LIBOTE_REMOTE_TRIPLES_H

#include <cstddef>
#include <string>
#include <vector>

#ifdef MPC_ENABLE_LIBOTE_SECURE_KERNELS

#include "cryptoTools/Common/block.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Triple/SilentOtTriple/SilentOtTriple.h"

namespace MPC
{
    struct LibOteRemoteTripleWorkerConfig
    {
        std::string address;
        std::string cert_path;
        std::string key_path;
        std::string peer_cert_path;
    };

    struct LibOteRemoteTripleBlocks
    {
        std::vector<osuCrypto::block> a_blocks;
        std::vector<osuCrypto::block> b_blocks;
        std::vector<osuCrypto::block> c_blocks;
        std::size_t remote_base_ot_network_bytes = 0;
        std::size_t remote_triple_ot_network_bytes = 0;
    };

    bool libote_remote_triple_worker_configured();
    LibOteRemoteTripleWorkerConfig libote_remote_triple_worker_config_from_env();
    LibOteRemoteTripleBlocks libote_remote_generate_triple_blocks(
        const LibOteRemoteTripleWorkerConfig& config,
        std::size_t triple_count,
        osuCrypto::SilentOtTriple& local_party,
        osuCrypto::PRNG& local_prng,
        std::vector<osuCrypto::block>& local_a_blocks,
        std::vector<osuCrypto::block>& local_b_blocks,
        std::vector<osuCrypto::block>& local_c_blocks,
        long long* base_ot_ms = nullptr,
        long long* triple_ot_expand_ms = nullptr);
    void run_libote_remote_triple_worker(
        const std::string& address,
        const std::string& cert_path,
        const std::string& key_path,
        const std::string& peer_cert_path);
}

#else

namespace MPC
{
    struct LibOteRemoteTripleWorkerConfig;
    struct LibOteRemoteTripleBlocks;
}

#endif

#endif
