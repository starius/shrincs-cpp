#include "wots_c.h"

namespace WOTS_C 
{
    namespace
    {
        void resolve_wots_types(bool sf, uint32_t& wots_hash, uint32_t& wots_pk, uint32_t& wots_prf_type, uint32_t& h_msg_type)
        {
            if (sf)
            {
                wots_hash = SF_WOTS_HASH;
                wots_pk = SF_WOTS_PK;
                wots_prf_type = SF_WOTS_PRF;
                h_msg_type = SF_H_MSG;
            }
            else
            {
                wots_hash = SL_WOTS_HASH;
                wots_pk = SL_WOTS_PK;
                wots_prf_type = SL_WOTS_PRF;
                h_msg_type = SL_H_MSG;
            }
        }
    }

    void base_w(const unsigned char* message, unsigned char* out_buffer) 
    {
        int w_log = log2(W);
        int w_mod = W - 1;

        int in_idx = 0;
        int bits = 0;
        int total = 0;

        for (uint32_t i = 0; i < L; i++)
        {
            if (bits == 0) 
            {
                total = message[in_idx];
                in_idx++;
                bits = 8;
            }
            bits -= w_log;
            out_buffer[i] = (total >> bits) & (w_mod);
        }
    }

    void chain(const unsigned char* m, uint32_t start, uint32_t steps, SHA256_CTX hash_ctx, unsigned char* adrs, unsigned char* out) 
    {
        memcpy(out, m, N);

        for (uint32_t i = start; i < start + steps; i++)
        {
            setHashAddress(adrs, i);
            auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
            ctx = sha256_add_to_ctx(ctx, out, N);
            sha256_finalize(ctx, out);
        }
    }

    void wots_message_digest(const unsigned char* message, uint32_t message_len, const unsigned char* r, const unsigned char* pk_seed, const unsigned char* pk_root, unsigned char* adrs, bool sf, bool is_internal, unsigned char* digest_out)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);

        if (is_internal)
        {
            memcpy(digest_out, message, message_len);
            return;
        }

        SHA256_CTX ctx;
        SHA256_Init(&ctx);

        setTypeAndClear(adrs, h_msg_type);
        ctx = sha256_add_to_ctx(ctx, adrs, 32);
        ctx = sha256_add_to_ctx(ctx, r, R_LEN);
        ctx = sha256_add_to_ctx(ctx, pk_seed, N);
        ctx = sha256_add_to_ctx(ctx, pk_root, N);
        ctx = sha256_add_to_ctx(ctx, message, message_len);
        sha256_finalize(ctx, digest_out);
    }

    void wots_prepare_signature_inputs(const unsigned char* message, uint32_t message_len, const unsigned char* r, const unsigned char* pk_seed, const unsigned char* pk_root, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal, unsigned char* digest_out, uint32_t* ctr_out, unsigned char* msg_out)
    {
        wots_message_digest(message, message_len, r, pk_seed, pk_root, adrs, sf, is_internal, digest_out);
        *ctr_out = wots_grind(digest_out, N, pk_seed, adrs, keypair, msg_out, sf);
    }

    void wots_chain_values(const unsigned char* sk_seed, const unsigned char* msg, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_hash;
        (void)wots_pk;
        (void)h_msg_type;

        std::vector<unsigned char> starts(L * N);
        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, wots_prf_type);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
            ctx = sha256_add_to_ctx(ctx, sk_seed, N);

            sha256_finalize(ctx, starts.data() + static_cast<size_t>(i) * N);
        }

        wots_chain_values_from_starts(
            starts.data(),
            msg,
            hash_ctx,
            adrs,
            keypair,
            sf,
            out);
    }

    void wots_chain_values_from_starts(
        const unsigned char* starts,
        const unsigned char* msg,
        SHA256_CTX hash_ctx,
        unsigned char* adrs,
        uint32_t keypair,
        bool sf,
        unsigned char* out)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_pk;
        (void)wots_prf_type;
        (void)h_msg_type;

        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, wots_hash);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);
            chain(
                starts + static_cast<size_t>(i) * N,
                0,
                msg[i],
                hash_ctx,
                adrs,
                out + static_cast<size_t>(i) * N);
        }
    }

    void wots_chain_cache(const unsigned char* sk_seed, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, unsigned char* out)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_pk;
        (void)h_msg_type;

        std::vector<unsigned char> starts(L * N);
        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, wots_prf_type);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
            ctx = sha256_add_to_ctx(ctx, sk_seed, N);

            unsigned char current[N];
            sha256_finalize(ctx, current);
            memcpy(starts.data() + i * N, current, N);
        }

        wots_chain_cache_from_starts(starts.data(), hash_ctx, adrs, keypair, sf, out);
    }

    void wots_chain_cache_from_starts(
        const unsigned char* starts,
        SHA256_CTX hash_ctx,
        unsigned char* adrs,
        uint32_t keypair,
        bool sf,
        unsigned char* out)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_pk;
        (void)wots_prf_type;
        (void)h_msg_type;

        for (uint32_t i = 0; i < L; i++)
        {
            unsigned char current[N];
            memcpy(current, starts + static_cast<size_t>(i) * N, N);
            memcpy(out + (i * W) * N, current, N);

            setTypeAndClear(adrs, wots_hash);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            for (uint32_t step = 1; step < W; step++)
            {
                setHashAddress(adrs, step - 1);
                auto chain_ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
                chain_ctx = sha256_add_to_ctx(chain_ctx, current, N);
                sha256_finalize(chain_ctx, current);
                memcpy(out + (i * W + step) * N, current, N);
            }
        }
    }

    unsigned char* wots_public_key_from_endpoints(const unsigned char* endpoints, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_hash;
        (void)wots_prf_type;
        (void)h_msg_type;

        setTypeAndClear(adrs, wots_pk);
        setKeyPairAddress(adrs, keypair);

        auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
        for (uint32_t i = 0; i < L; i++)
        {
            ctx = sha256_add_to_ctx(ctx, endpoints + i * N, N);
        }

        unsigned char* res = new unsigned char[N];
        sha256_finalize(ctx, res);

        return res;
    }

    unsigned char* wots_signature_from_parts(const unsigned char* r, uint32_t ctr, const unsigned char* chain_values)
    {
        unsigned char* sig = new unsigned char[WOTS_SIGN_LEN];
        memcpy(sig, r, R_LEN);

        uint32_t ctr_be = htonl(ctr);
        memcpy(sig + R_LEN, reinterpret_cast<const unsigned char*>(&ctr_be), 4);
        memcpy(sig + R_LEN + 4, chain_values, L * N);

        return sig;
    }

    unsigned char* wots_pk_gen(const unsigned char* sk_seed, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf)
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_hash;
        (void)wots_pk;
        (void)h_msg_type;

        std::vector<unsigned char> starts(L * N);
        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, wots_prf_type);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
            ctx = sha256_add_to_ctx(ctx, sk_seed, N);
            sha256_finalize(ctx, starts.data() + static_cast<size_t>(i) * N);
        }

        return wots_pk_gen_from_starts(starts.data(), hash_ctx, adrs, keypair, sf);
    }

    unsigned char* wots_pk_gen_from_starts(
        const unsigned char* starts,
        SHA256_CTX hash_ctx,
        unsigned char* adrs,
        uint32_t keypair,
        bool sf)
    {
        std::vector<unsigned char> cache(L * W * N);
        std::vector<unsigned char> endpoints(L * N);
        wots_chain_cache_from_starts(starts, hash_ctx, adrs, keypair, sf, cache.data());

        for (uint32_t i = 0; i < L; i++)
        {
            memcpy(endpoints.data() + i * N, cache.data() + (i * W + (W - 1)) * N, N);
        }

        return wots_public_key_from_endpoints(endpoints.data(), hash_ctx, adrs, keypair, sf);
    }

    uint32_t wots_grind(const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, unsigned char* adrs, uint32_t keypair, unsigned char* msg_out, bool sf)
    {
        SHA256_CTX ctx;
        SHA256_Init(&ctx);

        if (sf)
        {
            setTypeAndClear(adrs, SF_WOTS_GRIND);
        }
        else
        {
            setTypeAndClear(adrs, SL_WOTS_GRIND);
        }

        setKeyPairAddress(adrs, keypair);
        ctx = sha256_add_to_ctx(ctx, adrs, 32);
        ctx = sha256_add_to_ctx(ctx, pk_seed, N);
        ctx = sha256_add_to_ctx(ctx, message, message_len);

        unsigned char res[N];
        unsigned char tmp_msg[L];

        for (uint32_t ctr = 0; ctr < UINT32_MAX; ctr++)
        {
            uint32_t ctr_be = htonl(ctr);
            auto ctx_ = sha256_add_to_ctx(ctx, reinterpret_cast<const unsigned char*>(&ctr_be), 4);

            sha256_finalize(ctx_, res);

            base_w(res, tmp_msg);

            uint32_t sum = 0;
            for (uint32_t i = 0; i < L; i++) sum += tmp_msg[i];
            
            if (sum == SWN) 
            {
                memcpy(msg_out, tmp_msg, L);
                return ctr;
            }
        }
        
        throw std::runtime_error("Unnable to find valid wots message digest");
    }

    bool wots_digest(const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, uint32_t ctr, unsigned char* adrs, uint32_t keypair, unsigned char* msg_out, bool sf)
    {
        SHA256_CTX ctx;
        SHA256_Init(&ctx);

        if (sf)
        {
            setTypeAndClear(adrs, SF_WOTS_GRIND);
        }
        else
        {
            setTypeAndClear(adrs, SL_WOTS_GRIND);
        }

        setKeyPairAddress(adrs, keypair);
        ctx = sha256_add_to_ctx(ctx, adrs, 32);
        ctx = sha256_add_to_ctx(ctx, pk_seed, N);
        ctx = sha256_add_to_ctx(ctx, message, message_len);

        uint32_t ctr_be = htonl(ctr);
        ctx = sha256_add_to_ctx(ctx, reinterpret_cast<const unsigned char*>(&ctr_be), 4);

        unsigned char res[N];
        sha256_finalize(ctx, res);

        base_w(res, msg_out);

        uint32_t sum = 0;
        for (uint32_t i = 0; i < L; i++) sum += msg_out[i];

        return sum == SWN;
    }

    unsigned char* wots_sign(const unsigned char* message, uint32_t message_len, const unsigned char* sk_seed, const unsigned char* sk_prf, const unsigned char* pk_seed, const unsigned char* pk_root, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal) 
    {
        uint32_t wots_hash, wots_pk, wots_prf_type, h_msg_type;
        resolve_wots_types(sf, wots_hash, wots_pk, wots_prf_type, h_msg_type);
        (void)wots_hash;
        (void)wots_pk;
        (void)h_msg_type;

        std::vector<unsigned char> starts(L * N);
        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, wots_prf_type);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);
            ctx = sha256_add_to_ctx(ctx, sk_seed, N);
            sha256_finalize(ctx, starts.data() + static_cast<size_t>(i) * N);
        }

        return wots_sign_from_starts(
            message,
            message_len,
            starts.data(),
            sk_prf,
            pk_seed,
            pk_root,
            hash_ctx,
            adrs,
            keypair,
            sf,
            is_internal);
    }

    unsigned char* wots_sign_from_starts(
        const unsigned char* message,
        uint32_t message_len,
        const unsigned char* starts,
        const unsigned char* sk_prf,
        const unsigned char* pk_seed,
        const unsigned char* pk_root,
        SHA256_CTX hash_ctx,
        unsigned char* adrs,
        uint32_t keypair,
        bool sf,
        bool is_internal)
    {
        unsigned char opt_rand[N];
        memcpy(opt_rand, pk_seed, N);
        unsigned char* r = new unsigned char[R_LEN];
        prf_msg(sk_prf, pk_seed, opt_rand, message, message_len, false, 0, R_LEN, r);

        unsigned char digest[N];
        unsigned char msg[L];
        uint32_t ctr;
        wots_prepare_signature_inputs(
            message,
            message_len,
            r,
            pk_seed,
            pk_root,
            adrs,
            keypair,
            sf,
            is_internal,
            digest,
            &ctr,
            msg);

        unsigned char chain_values[L * N];
        wots_chain_values_from_starts(
            starts,
            msg,
            hash_ctx,
            adrs,
            keypair,
            sf,
            chain_values);

        auto sig = wots_signature_from_parts(r, ctr, chain_values);
        delete[] r;
        return sig;
    }

    unsigned char* wots_pk_from_sig(const unsigned char* sig, const unsigned char* message, uint32_t message_len, const unsigned char* pk_seed, const unsigned char* pk_root, SHA256_CTX hash_ctx, unsigned char* adrs, uint32_t keypair, bool sf, bool is_internal)
    {
        uint32_t WOTS_HASH, WOTS_PK;
        if (sf)
        {
            WOTS_HASH = SF_WOTS_HASH;
            WOTS_PK = SF_WOTS_PK;
        }
        else
        {
            WOTS_HASH = SL_WOTS_HASH;
            WOTS_PK = SL_WOTS_PK;
        }

        unsigned char r[R_LEN];
        memcpy(r, sig, R_LEN);
        uint32_t offset = R_LEN;

        uint32_t ctr;
        memcpy(&ctr, sig + offset, 4);
        ctr = ntohl(ctr);
        offset += 4;

        unsigned char digest[N];
        wots_message_digest(message, message_len, r, pk_seed, pk_root, adrs, sf, is_internal, digest);

        unsigned char msg[L];
        bool valid = wots_digest(digest, N, pk_seed, ctr, adrs, keypair, msg, sf);

        if (!valid)
        {
            throw std::runtime_error("Wots message digest is not valid");
        }

        uint32_t to_step = W - 1;
        unsigned char pk[L][N];
        unsigned char sig_i[N];
        for (uint32_t i = 0; i < L; i++)
        {
            setTypeAndClear(adrs, WOTS_HASH);
            setKeyPairAddress(adrs, keypair);
            setChainAddress(adrs, i);

            memcpy(sig_i, sig + offset, N);
            offset += N;
            
            chain(sig_i, msg[i], to_step - msg[i], hash_ctx, adrs, pk[i]);
        }

        setTypeAndClear(adrs, WOTS_PK);
        setKeyPairAddress(adrs, keypair);
        
        auto ctx = sha256_add_to_ctx(hash_ctx, adrs, 32);

        for(auto i : pk) 
        {
            ctx = sha256_add_to_ctx(ctx, i, N);
        }

        unsigned char* res = new unsigned char[N];
        sha256_finalize(ctx, res);

        return res;
    }
}
