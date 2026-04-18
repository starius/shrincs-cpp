#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/file.h>
#include <unistd.h>

#include "coproto/Socket/AsioSocket.h"
#include "cryptoTools/Circuit/BetaCircuit.h"
#include "cryptoTools/Circuit/BetaLibrary.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Base/BaseOT.h"
#include "libOTe/Triple/SilentOtTriple/SilentOtTriple.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include "mpc/persistence.h"
#include "mpc/prf_msg_layout.h"
#include "mpc/protocol.h"
#include "mpc/stateful_chain_layout.h"
#include "mpc/stateful_setup.h"
#include "mpc/watermark_store.h"
#include "shrincs.h"

#ifdef SHRINCS_HAVE_EMP_AG2PC
#include <emp-ag2pc/emp-ag2pc.h>
#endif

#ifndef MPC_ENABLE_LIBOTE_SECURE_KERNELS
#error "mpc_stateful_oneshot requires libOTe secure kernels support"
#endif

#ifndef ENABLE_CIRCUITS
#error "mpc_stateful_oneshot requires cryptoTools circuits support"
#endif

#ifndef COPROTO_ENABLE_OPENSSL
#error "mpc_stateful_oneshot requires coproto OpenSSL support"
#endif

namespace
{
    using namespace osuCrypto;
    namespace cp = coproto;

    enum class ShaBackend
    {
        GMW,
        EMP_AG2PC
    };

    const char* sha_backend_name(ShaBackend backend)
    {
        switch (backend)
        {
            case ShaBackend::GMW:
                return "gmw";
            case ShaBackend::EMP_AG2PC:
                return "emp-ag2pc";
        }
        throw std::runtime_error("Unknown SHA backend");
    }

    ShaBackend parse_sha_backend(const std::string& value)
    {
        if (value == "gmw")
        {
            return ShaBackend::GMW;
        }
        if (value == "emp-ag2pc")
        {
            return ShaBackend::EMP_AG2PC;
        }
        throw std::runtime_error(
            "Unknown SHA backend: " + value +
            " (expected gmw or emp-ag2pc)");
    }

    struct DirectoryLock
    {
        explicit DirectoryLock(const std::string& directory)
        {
            std::filesystem::create_directories(directory);
            path = (std::filesystem::path(directory) / ".lock").string();
            fd = ::open(path.c_str(), O_CREAT | O_RDONLY, 0600);
            if (fd < 0)
            {
                throw std::runtime_error("Unable to open lock file: " + path);
            }
            if (flock(fd, LOCK_EX) != 0)
            {
                const int saved_errno = errno;
                ::close(fd);
                fd = -1;
                throw std::runtime_error(
                    "Unable to acquire state lock: " + path + ": " +
                    std::strerror(saved_errno));
            }
        }

        ~DirectoryLock()
        {
            if (fd >= 0)
            {
                flock(fd, LOCK_UN);
                ::close(fd);
            }
        }

        DirectoryLock(const DirectoryLock&) = delete;
        DirectoryLock& operator=(const DirectoryLock&) = delete;

        int fd = -1;
        std::string path;
    };

    class TlsIoRuntime
    {
        public:
            explicit TlsIoRuntime(std::size_t thread_count)
                : guard_(boost::asio::make_work_guard(io_context_))
            {
                if (thread_count == 0)
                {
                    thread_count = std::thread::hardware_concurrency();
                }
                if (thread_count == 0)
                {
                    thread_count = 1;
                }

                threads_.reserve(thread_count);
                for (std::size_t i = 0; i < thread_count; ++i)
                {
                    threads_.emplace_back([this]() {
                        io_context_.run();
                    });
                }
            }

            ~TlsIoRuntime()
            {
                guard_.reset();
                io_context_.stop();
                for (auto& thread : threads_)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            }

            boost::asio::io_context& io_context()
            {
                return io_context_;
            }

        private:
            boost::asio::io_context io_context_;
            boost::asio::executor_work_guard<
                boost::asio::io_context::executor_type> guard_;
            std::vector<std::thread> threads_;
    };

    boost::asio::io_context& tls_io_context()
    {
        static TlsIoRuntime runtime(std::thread::hardware_concurrency());
        return runtime.io_context();
    }

    bool oneshot_debug_enabled()
    {
        static const bool enabled = []() {
            const char* raw = std::getenv("SHRINCS_ONESHOT_DEBUG");
            return raw != nullptr && *raw != '\0' && std::strcmp(raw, "0") != 0;
        }();
        return enabled;
    }

    osuCrypto::block random_prng_seed()
    {
        std::array<unsigned char, sizeof(osuCrypto::block)> seed_bytes{};
        SHRINCS::generate_random_bytes(seed_bytes.data(), seed_bytes.size());

        osuCrypto::block seed{};
        std::memcpy(&seed, seed_bytes.data(), seed_bytes.size());
        return seed;
    }

    std::array<unsigned char, 32> x509_sha256_digest(X509* cert)
    {
        if (cert == nullptr)
        {
            throw std::runtime_error("TLS peer certificate is missing");
        }

        std::array<unsigned char, 32> digest{};
        unsigned int digest_len = 0;
        if (X509_digest(cert, EVP_sha256(), digest.data(), &digest_len) != 1 ||
            digest_len != digest.size())
        {
            throw std::runtime_error("Unable to hash TLS certificate");
        }

        return digest;
    }

    std::array<unsigned char, 32> load_pinned_cert_digest(
        const std::string& cert_path)
    {
        FILE* file = std::fopen(cert_path.c_str(), "rb");
        if (file == nullptr)
        {
            throw std::runtime_error(
                "Unable to open pinned certificate: " + cert_path);
        }

        X509* cert = PEM_read_X509(file, nullptr, nullptr, nullptr);
        std::fclose(file);
        if (cert == nullptr)
        {
            throw std::runtime_error(
                "Unable to parse pinned certificate: " + cert_path);
        }

        const auto digest = x509_sha256_digest(cert);
        X509_free(cert);
        return digest;
    }

    bool verify_leaf_cert_pin(
        const std::array<unsigned char, 32>& expected_digest,
        boost::asio::ssl::verify_context& verify_ctx)
    {
        X509_STORE_CTX* store_ctx = verify_ctx.native_handle();
        if (store_ctx == nullptr)
        {
            return false;
        }

        if (X509_STORE_CTX_get_error_depth(store_ctx) != 0)
        {
            return true;
        }

        X509* cert = X509_STORE_CTX_get_current_cert(store_ctx);
        if (cert == nullptr)
        {
            return false;
        }

        return x509_sha256_digest(cert) == expected_digest;
    }

    boost::asio::ssl::context make_tls_context(
        bool server,
        const std::string& cert_path,
        const std::string& key_path,
        const std::string& peer_cert_path)
    {
        const auto expected_peer_digest = load_pinned_cert_digest(peer_cert_path);
        boost::asio::ssl::context ctx(
            server ? boost::asio::ssl::context::tls_server
                   : boost::asio::ssl::context::tls_client);

        ctx.set_options(
            boost::asio::ssl::context::default_workarounds |
            boost::asio::ssl::context::no_sslv2 |
            boost::asio::ssl::context::no_sslv3 |
            boost::asio::ssl::context::single_dh_use);
        ctx.use_certificate_chain_file(cert_path);
        ctx.use_private_key_file(key_path, boost::asio::ssl::context::pem);
        // The pinned peer certificate is self-signed in the current workflow,
        // so it must also be installed as a trust anchor for OpenSSL's
        // built-in handshake validation before the pin callback runs.
        ctx.load_verify_file(peer_cert_path);
        ctx.set_verify_mode(
            server
                ? (boost::asio::ssl::verify_peer |
                   boost::asio::ssl::verify_fail_if_no_peer_cert)
                : boost::asio::ssl::verify_peer);
        ctx.set_verify_callback(
            [expected_peer_digest](
                bool,
                boost::asio::ssl::verify_context& verify_ctx) {
                return verify_leaf_cert_pin(expected_peer_digest, verify_ctx);
            });

        return ctx;
    }

    void ensure_tls_pin_match(
        cp::AsioTlsSocket& socket,
        const std::string& peer_cert_path)
    {
        const auto expected_digest = load_pinned_cert_digest(peer_cert_path);
        auto peer_cert = cp::getX509(socket);
        if (x509_sha256_digest(peer_cert.mPtr) != expected_digest)
        {
            throw std::runtime_error("Pinned TLS peer certificate mismatch");
        }
    }

    std::vector<unsigned char> recv_resized(cp::Socket& socket)
    {
        std::vector<unsigned char> out;
        macoro::sync_wait(socket.recvResize(out));
        return out;
    }

    void send_exact(cp::Socket& socket, std::vector<unsigned char>&& data)
    {
        macoro::sync_wait(socket.send(std::move(data)));
        macoro::sync_wait(socket.flush());
    }

    void append_u32_be(std::vector<unsigned char>& out, std::uint32_t value)
    {
        out.push_back(static_cast<unsigned char>((value >> 24) & 0xffu));
        out.push_back(static_cast<unsigned char>((value >> 16) & 0xffu));
        out.push_back(static_cast<unsigned char>((value >> 8) & 0xffu));
        out.push_back(static_cast<unsigned char>(value & 0xffu));
    }

    std::uint32_t read_u32_be(const unsigned char* data)
    {
        return
            (static_cast<std::uint32_t>(data[0]) << 24) |
            (static_cast<std::uint32_t>(data[1]) << 16) |
            (static_cast<std::uint32_t>(data[2]) << 8) |
            static_cast<std::uint32_t>(data[3]);
    }

    void append_blob(
        std::vector<unsigned char>& out,
        const unsigned char* data,
        std::size_t len)
    {
        append_u32_be(out, static_cast<std::uint32_t>(len));
        out.insert(out.end(), data, data + len);
    }

    std::vector<unsigned char> read_blob(
        const std::vector<unsigned char>& in,
        std::size_t* offset)
    {
        if (*offset + 4 > in.size())
        {
            throw std::runtime_error("Malformed session message");
        }
        const auto len = read_u32_be(in.data() + *offset);
        *offset += 4;
        if (*offset + len > in.size())
        {
            throw std::runtime_error("Malformed session message");
        }
        std::vector<unsigned char> out(
            in.begin() + static_cast<std::ptrdiff_t>(*offset),
            in.begin() + static_cast<std::ptrdiff_t>(*offset + len));
        *offset += len;
        return out;
    }

    std::vector<unsigned char> exchange_bytes(
        cp::Socket& socket,
        uint32_t party_index,
        const std::vector<unsigned char>& local)
    {
        if (party_index == 0)
        {
            send_exact(socket, std::vector<unsigned char>(local.begin(), local.end()));
            return recv_resized(socket);
        }

        auto remote = recv_resized(socket);
        send_exact(socket, std::vector<unsigned char>(local.begin(), local.end()));
        return remote;
    }

    struct OneshotSession
    {
        cp::Socket socket;
    };

    OneshotSession open_oneshot_session(
        uint32_t party_index,
        const std::string& bind_addr,
        const std::string& peer_addr,
        const std::string& cert_path,
        const std::string& key_path,
        const std::string& peer_cert_path)
    {
        if (party_index > 1)
        {
            throw std::runtime_error("party_index must be 0 or 1");
        }

        auto& io_context = tls_io_context();
        if (party_index == 0)
        {
            auto context = make_tls_context(
                true,
                cert_path,
                key_path,
                peer_cert_path);
            cp::AsioTlsAcceptor acceptor(bind_addr, io_context, context);
            auto socket = macoro::sync_wait(acceptor.accept());
            ensure_tls_pin_match(socket, peer_cert_path);
            return OneshotSession{cp::Socket(std::move(socket))};
        }

        auto context = make_tls_context(
            false,
            cert_path,
            key_path,
            peer_cert_path);
        std::exception_ptr last_error;
        for (int attempt = 0; attempt < 60; ++attempt)
        {
            try
            {
                auto socket = macoro::sync_wait(
                    cp::AsioTlsConnect(peer_addr, io_context, context));
                ensure_tls_pin_match(socket, peer_cert_path);
                return OneshotSession{cp::Socket(std::move(socket))};
            }
            catch (...)
            {
                last_error = std::current_exception();
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }

        if (last_error)
        {
            std::rethrow_exception(last_error);
        }
        throw std::runtime_error("Unable to connect to peer");
    }

    struct SignHello
    {
        uint32_t version = 1;
        uint32_t party_index = 0;
        uint32_t q = 0;
        std::string key_id;
        std::string message_hash;
        std::array<unsigned char, 16> nonce{};
    };

    std::vector<unsigned char> serialize_sign_hello(const SignHello& hello)
    {
        std::vector<unsigned char> out;
        append_u32_be(out, hello.version);
        append_u32_be(out, hello.party_index);
        append_u32_be(out, hello.q);
        append_blob(
            out,
            reinterpret_cast<const unsigned char*>(hello.key_id.data()),
            hello.key_id.size());
        append_blob(
            out,
            reinterpret_cast<const unsigned char*>(hello.message_hash.data()),
            hello.message_hash.size());
        append_blob(out, hello.nonce.data(), hello.nonce.size());
        return out;
    }

    SignHello parse_sign_hello(const std::vector<unsigned char>& raw)
    {
        if (raw.size() < 12)
        {
            throw std::runtime_error("Malformed sign hello");
        }

        SignHello hello;
        std::size_t offset = 0;
        hello.version = read_u32_be(raw.data() + offset);
        offset += 4;
        hello.party_index = read_u32_be(raw.data() + offset);
        offset += 4;
        hello.q = read_u32_be(raw.data() + offset);
        offset += 4;
        const auto key_id = read_blob(raw, &offset);
        const auto message_hash = read_blob(raw, &offset);
        const auto nonce = read_blob(raw, &offset);
        if (offset != raw.size() || nonce.size() != hello.nonce.size())
        {
            throw std::runtime_error("Malformed sign hello");
        }

        hello.key_id.assign(
            reinterpret_cast<const char*>(key_id.data()),
            key_id.size());
        hello.message_hash.assign(
            reinterpret_cast<const char*>(message_hash.data()),
            message_hash.size());
        std::memcpy(hello.nonce.data(), nonce.data(), nonce.size());
        return hello;
    }

    struct SetupHello
    {
        uint32_t version = 1;
        uint32_t party_index = 0;
        uint32_t max_stateful_q = 0;
        std::array<unsigned char, MPC::TRANSCRIPT_HASH_LEN>
            secret_commitment{};
        std::array<unsigned char, N> pk_seed_share{};
        std::array<unsigned char, 16> nonce{};
    };

    std::vector<unsigned char> serialize_setup_hello(const SetupHello& hello)
    {
        std::vector<unsigned char> out;
        append_u32_be(out, hello.version);
        append_u32_be(out, hello.party_index);
        append_u32_be(out, hello.max_stateful_q);
        append_blob(
            out,
            hello.secret_commitment.data(),
            hello.secret_commitment.size());
        append_blob(out, hello.pk_seed_share.data(), hello.pk_seed_share.size());
        append_blob(out, hello.nonce.data(), hello.nonce.size());
        return out;
    }

    SetupHello parse_setup_hello(const std::vector<unsigned char>& raw)
    {
        if (raw.size() < 12)
        {
            throw std::runtime_error("Malformed setup hello");
        }

        SetupHello hello;
        std::size_t offset = 0;
        hello.version = read_u32_be(raw.data() + offset);
        offset += 4;
        hello.party_index = read_u32_be(raw.data() + offset);
        offset += 4;
        hello.max_stateful_q = read_u32_be(raw.data() + offset);
        offset += 4;
        const auto secret_commitment = read_blob(raw, &offset);
        const auto pk_seed_share = read_blob(raw, &offset);
        const auto nonce = read_blob(raw, &offset);
        if (offset != raw.size() ||
            secret_commitment.size() != hello.secret_commitment.size() ||
            pk_seed_share.size() != hello.pk_seed_share.size() ||
            nonce.size() != hello.nonce.size())
        {
            throw std::runtime_error("Malformed setup hello");
        }

        std::memcpy(
            hello.secret_commitment.data(),
            secret_commitment.data(),
            secret_commitment.size());
        std::memcpy(
            hello.pk_seed_share.data(),
            pk_seed_share.data(),
            pk_seed_share.size());
        std::memcpy(hello.nonce.data(), nonce.data(), nonce.size());
        return hello;
    }

    std::string derive_setup_sid(
        uint32_t max_stateful_q,
        const std::array<unsigned char, MPC::TRANSCRIPT_HASH_LEN>& commitment0,
        const std::array<unsigned char, MPC::TRANSCRIPT_HASH_LEN>& commitment1,
        const std::array<unsigned char, 16>& nonce0,
        const std::array<unsigned char, 16>& nonce1)
    {
        std::vector<unsigned char> data;
        append_u32_be(data, max_stateful_q);
        append_blob(data, commitment0.data(), commitment0.size());
        append_blob(data, commitment1.data(), commitment1.size());
        append_blob(data, nonce0.data(), nonce0.size());
        append_blob(data, nonce1.data(), nonce1.size());
        const auto digest = MPC::sha3_256_digest(data.data(), data.size());
        return MPC::bytes_to_hex(digest.data(), digest.size());
    }

    std::string derive_sid(
        const std::string& key_id,
        uint32_t q,
        const std::vector<unsigned char>& message,
        const std::array<unsigned char, 16>& nonce0,
        const std::array<unsigned char, 16>& nonce1)
    {
        std::vector<unsigned char> data;
        append_blob(
            data,
            reinterpret_cast<const unsigned char*>(key_id.data()),
            key_id.size());
        append_u32_be(data, q);
        append_blob(data, message.data(), message.size());
        append_blob(data, nonce0.data(), nonce0.size());
        append_blob(data, nonce1.data(), nonce1.size());
        const auto digest = MPC::sha3_256_digest(data.data(), data.size());
        return MPC::bytes_to_hex(digest.data(), digest.size());
    }

    struct LocalTripleBits
    {
        std::vector<unsigned char> a;
        std::vector<unsigned char> b;
        std::vector<unsigned char> c;
        std::size_t base_ot_network_bytes = 0;
        std::size_t triple_ot_network_bytes = 0;
        long long base_ot_ms = 0;
        long long triple_ot_expand_ms = 0;
    };

    osuCrypto::block random_prng_seed();
    bool extract_block_bit(
        const osuCrypto::block& value,
        std::size_t bit_index);

    class SessionSilentTripleGenerator
    {
        public:
            SessionSilentTripleGenerator(
                uint32_t party_index,
                cp::Socket& root_socket,
                std::size_t triple_count)
                : party_index_(party_index),
                  root_socket_(root_socket),
                  triple_count_(triple_count),
                  prng_(random_prng_seed())
            {
                triple_.init(
                    party_index,
                    triple_count,
                    SilentSecType::Malicious,
                    SilentOtTriple::Type::Triple);
            }

            std::size_t triple_count() const
            {
                return triple_count_;
            }

            LocalTripleBits generate()
            {
                LocalTripleBits out;
                out.a.resize(triple_count_);
                out.b.resize(triple_count_);
                out.c.resize(triple_count_);
                if (triple_count_ == 0)
                {
                    return out;
                }

                const std::size_t blocks = (triple_count_ + 127) / 128;
                std::vector<osuCrypto::block> a(blocks), b(blocks), c(blocks);

                if (!base_ots_ready_)
                {
                    auto base_socket = root_socket_.fork();
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "[triples] party=" << party_index_
                            << " root=" << root_socket_.mId
                            << " base=" << base_socket.mId
                            << " triples=" << triple_count_ << "\n";
                    }
                    const auto base_ot_start = std::chrono::steady_clock::now();
                    macoro::sync_wait(
                        triple_.genBaseOts(
                            prng_,
                            base_socket,
                            SilentBaseType::BaseExtend));
                    macoro::sync_wait(base_socket.flush());
                    const auto base_ot_end = std::chrono::steady_clock::now();

                    out.base_ot_network_bytes = base_socket.bytesSent();
                    out.base_ot_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            base_ot_end - base_ot_start).count();
                    base_ots_ready_ = true;
                }

                auto expand_socket = root_socket_.fork();
                if (oneshot_debug_enabled())
                {
                    std::cerr
                        << "[triples] party=" << party_index_
                        << " expand=" << expand_socket.mId << "\n";
                }
                const auto expand_start = std::chrono::steady_clock::now();
                macoro::sync_wait(
                    triple_.expand(a, b, c, prng_, expand_socket));
                macoro::sync_wait(expand_socket.flush());
                const auto expand_end = std::chrono::steady_clock::now();

                out.triple_ot_network_bytes = expand_socket.bytesSent();
                out.triple_ot_expand_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        expand_end - expand_start).count();

                for (std::size_t i = 0; i < triple_count_; ++i)
                {
                    const std::size_t block_index = i / 128;
                    const std::size_t bit_index = i % 128;
                    out.a[i] = static_cast<unsigned char>(
                        extract_block_bit(a[block_index], bit_index));
                    out.b[i] = static_cast<unsigned char>(
                        extract_block_bit(b[block_index], bit_index));
                    out.c[i] = static_cast<unsigned char>(
                        extract_block_bit(c[block_index], bit_index));
                }

                return out;
            }

        private:
            uint32_t party_index_;
            cp::Socket& root_socket_;
            std::size_t triple_count_ = 0;
            SilentOtTriple triple_;
            PRNG prng_;
            bool base_ots_ready_ = false;
    };

    class SessionTripleCache
    {
        public:
            SessionTripleCache(uint32_t party_index, cp::Socket& root_socket)
                : party_index_(party_index),
                  root_socket_(root_socket)
            {
            }

            uint32_t party_index() const
            {
                return party_index_;
            }

            cp::Socket& root_socket()
            {
                return root_socket_;
            }

            LocalTripleBits generate(std::size_t triple_count)
            {
                if (triple_count == 0)
                {
                    return LocalTripleBits{};
                }

                for (const auto& generator : generators_)
                {
                    if (generator->triple_count() == triple_count)
                    {
                        return generator->generate();
                    }
                }

                generators_.push_back(
                    std::make_unique<SessionSilentTripleGenerator>(
                        party_index_,
                        root_socket_,
                        triple_count));
                return generators_.back()->generate();
            }

        private:
            uint32_t party_index_;
            cp::Socket& root_socket_;
            std::vector<std::unique_ptr<SessionSilentTripleGenerator>>
                generators_;
    };

    void run_pair(auto&& left, auto&& right)
    {
        auto results = macoro::sync_wait(
            macoro::when_all_ready(std::move(left), std::move(right)));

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
                "two-party libOTe run failed\nleft:\n" + left_error +
                "\nright:\n" + right_error);
        }
    }

    bool extract_block_bit(
        const osuCrypto::block& value,
        std::size_t bit_index)
    {
        std::array<unsigned char, 16> bytes{};
        std::memcpy(bytes.data(), &value, bytes.size());
        return ((bytes[bit_index / 8] >> (bit_index % 8)) & 1u) != 0;
    }

    struct GateAnf
    {
        unsigned char a0 = 0;
        unsigned char a1 = 0;
        unsigned char a2 = 0;
        unsigned char a3 = 0;
    };

    GateAnf gate_anf(GateType type)
    {
        const unsigned char t0 = GateEval(type, false, false);
        const unsigned char t1 = GateEval(type, true, false);
        const unsigned char t2 = GateEval(type, false, true);
        const unsigned char t3 = GateEval(type, true, true);
        return GateAnf{
            t0,
            static_cast<unsigned char>(t0 ^ t1),
            static_cast<unsigned char>(t0 ^ t2),
            static_cast<unsigned char>(t0 ^ t1 ^ t2 ^ t3),
        };
    }

    struct LocalSha256TwoBlockJob
    {
        std::array<unsigned char, 64> block0{};
        std::array<unsigned char, 64> block1{};
    };

    void set_job_message_byte(
        LocalSha256TwoBlockJob& job,
        std::size_t offset,
        unsigned char value);

    struct DistributedSha256Metrics
    {
        std::size_t job_count = 0;
        std::size_t triples_used = 0;
        std::size_t base_ot_network_bytes = 0;
        std::size_t triple_ot_network_bytes = 0;
        std::size_t total_network_bytes = 0;
        long long base_ot_ms = 0;
        long long triple_ot_expand_ms = 0;
        long long circuit_eval_ms = 0;
        long long total_ms = 0;
    };

    constexpr std::array<std::uint32_t, 64> SHA256_K_WORDS = {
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

    constexpr std::array<std::uint32_t, 8> SHA256_IV_WORDS = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    class Sha256CircuitBuilder
    {
        public:
            Sha256CircuitBuilder()
            {
                for (auto& word : inputs_)
                {
                    word = make_input_word();
                }
                zero_input_ = BetaBundle(1);
                circuit_.addInputBundle(zero_input_);
                zero_wire_ = zero_input_[0];
                for (auto& word : iv_inputs_)
                {
                    word = make_input_word();
                }
                for (auto& word : round_constants_)
                {
                    word = make_input_word();
                }
                for (auto& word : outputs_)
                {
                    word = BetaBundle(32);
                    circuit_.addOutputBundle(word);
                }

                auto state = initial_state_words();
                std::array<BetaBundle, 16> block0{};
                std::array<BetaBundle, 16> block1{};
                for (std::size_t i = 0; i < 16; ++i)
                {
                    block0[i] = inputs_[i];
                    block1[i] = inputs_[16 + i];
                }

                state = compress_block(state, block0);
                compress_block_into(state, block1, outputs_);
                circuit_.levelByAndDepth();
            }

            const BetaCircuit& circuit() const
            {
                return circuit_;
            }

        private:
            BetaCircuit circuit_;
            BetaLibrary library_;
            BetaWire zero_wire_ = 0;
            std::array<BetaBundle, 32> inputs_{};
            BetaBundle zero_input_;
            std::array<BetaBundle, 8> iv_inputs_{};
            std::array<BetaBundle, 64> round_constants_{};
            std::array<BetaBundle, 8> outputs_{};

            BetaBundle make_input_word()
            {
                BetaBundle out(32);
                circuit_.addInputBundle(out);
                return out;
            }

            BetaBundle make_temp_word()
            {
                BetaBundle out(32);
                circuit_.addTempWireBundle(out);
                return out;
            }

            std::array<BetaBundle, 8> make_temp_state_words()
            {
                std::array<BetaBundle, 8> out{};
                for (auto& word : out)
                {
                    word = make_temp_word();
                }
                return out;
            }

            std::array<BetaBundle, 8> initial_state_words()
            {
                return iv_inputs_;
            }

            BetaBundle xor_word(
                const BetaBundle& lhs,
                const BetaBundle& rhs)
            {
                BetaBundle out = make_temp_word();
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    circuit_.addGate(lhs[bit], rhs[bit], GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle not_word(const BetaBundle& value)
            {
                BetaBundle out = make_temp_word();
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    circuit_.addInvert(value[bit], out[bit]);
                }
                return out;
            }

            BetaBundle rotr_word(
                const BetaBundle& value,
                std::size_t amount)
            {
                BetaBundle out(32);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    out[bit] = value[(bit + amount) % 32];
                }
                return out;
            }

            BetaBundle shr_word(
                const BetaBundle& value,
                std::size_t amount)
            {
                BetaBundle out(32);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    out[bit] = (bit + amount < 32) ? value[bit + amount]
                                                   : zero_wire_;
                }
                return out;
            }

            BetaBundle add_word(
                const BetaBundle& lhs,
                const BetaBundle& rhs)
            {
                BetaBundle out = make_temp_word();
                add_word_into(lhs, rhs, out);
                return out;
            }

            void add_word_into(
                const BetaBundle& lhs,
                const BetaBundle& rhs,
                BetaBundle& out)
            {
                BetaBundle temps;
                library_.add_build(
                    circuit_,
                    lhs,
                    rhs,
                    out,
                    temps,
                    BetaLibrary::IntType::Unsigned,
                    BetaLibrary::Optimized::Depth);
            }

            BetaBundle ch_word(
                const BetaBundle& x,
                const BetaBundle& y,
                const BetaBundle& z)
            {
                BetaBundle out = make_temp_word();
                auto not_x = not_word(x);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    BetaWire xy = 0;
                    BetaWire nz = 0;
                    circuit_.addTempWire(xy);
                    circuit_.addTempWire(nz);
                    circuit_.addGate(x[bit], y[bit], GateType::And, xy);
                    circuit_.addGate(not_x[bit], z[bit], GateType::And, nz);
                    circuit_.addGate(xy, nz, GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle maj_word(
                const BetaBundle& x,
                const BetaBundle& y,
                const BetaBundle& z)
            {
                BetaBundle out = make_temp_word();
                auto x_xor_y = xor_word(x, y);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    BetaWire xy = 0;
                    BetaWire zxory = 0;
                    circuit_.addTempWire(xy);
                    circuit_.addTempWire(zxory);
                    circuit_.addGate(x[bit], y[bit], GateType::And, xy);
                    circuit_.addGate(z[bit], x_xor_y[bit], GateType::And, zxory);
                    circuit_.addGate(xy, zxory, GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle big_sigma0(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 2), rotr_word(value, 13)),
                    rotr_word(value, 22));
            }

            BetaBundle big_sigma1(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 6), rotr_word(value, 11)),
                    rotr_word(value, 25));
            }

            BetaBundle small_sigma0(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 7), rotr_word(value, 18)),
                    shr_word(value, 3));
            }

            BetaBundle small_sigma1(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 17), rotr_word(value, 19)),
                    shr_word(value, 10));
            }

            std::array<BetaBundle, 8> compress_block(
                const std::array<BetaBundle, 8>& initial_state,
                const std::array<BetaBundle, 16>& block_words)
            {
                auto out = make_temp_state_words();
                compress_block_into(initial_state, block_words, out);
                return out;
            }

            void compress_block_into(
                const std::array<BetaBundle, 8>& initial_state,
                const std::array<BetaBundle, 16>& block_words,
                std::array<BetaBundle, 8>& out)
            {
                std::array<BetaBundle, 64> schedule{};
                for (std::size_t i = 0; i < 16; ++i)
                {
                    schedule[i] = block_words[i];
                }
                for (std::size_t i = 16; i < 64; ++i)
                {
                    auto word = add_word(
                        small_sigma1(schedule[i - 2]),
                        schedule[i - 7]);
                    word = add_word(word, small_sigma0(schedule[i - 15]));
                    word = add_word(word, schedule[i - 16]);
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
                    auto t1 = add_word(h, big_sigma1(e));
                    t1 = add_word(t1, ch_word(e, f, g));
                    t1 = add_word(t1, round_constants_[i]);
                    t1 = add_word(t1, schedule[i]);

                    auto t2 = add_word(big_sigma0(a), maj_word(a, b, c));

                    h = g;
                    g = f;
                    f = e;
                    e = add_word(d, t1);
                    d = c;
                    c = b;
                    b = a;
                    a = add_word(t1, t2);
                }

                add_word_into(initial_state[0], a, out[0]);
                add_word_into(initial_state[1], b, out[1]);
                add_word_into(initial_state[2], c, out[2]);
                add_word_into(initial_state[3], d, out[3]);
                add_word_into(initial_state[4], e, out[4]);
                add_word_into(initial_state[5], f, out[5]);
                add_word_into(initial_state[6], g, out[6]);
                add_word_into(initial_state[7], h, out[7]);
            }
    };

    const BetaCircuit& sha256_two_block_circuit()
    {
        static const Sha256CircuitBuilder builder;
        return builder.circuit();
    }

#ifdef SHRINCS_HAVE_EMP_AG2PC
    struct EmpShaMetrics
    {
        std::size_t job_count = 0;
        std::size_t sent_bytes = 0;
        std::size_t received_bytes = 0;
        long long function_independent_ms = 0;
        long long function_dependent_ms = 0;
        long long online_ms = 0;
        long long total_ms = 0;
        int circuit_gates = 0;
        int circuit_wires = 0;
    };

    struct ScopedCapturedStdout
    {
        ScopedCapturedStdout()
            : old_(std::cout.rdbuf(buffer_.rdbuf()))
        {
        }

        ~ScopedCapturedStdout()
        {
            std::cout.rdbuf(old_);
        }

        std::string str() const
        {
            return buffer_.str();
        }

        std::streambuf* old_ = nullptr;
        std::ostringstream buffer_;
    };

    struct EmpTlsForkContext
    {
        EmpTlsForkContext(
            uint32_t party_index,
            cp::Socket root_socket,
            std::string peer_addr,
            int port)
            : party_index(party_index),
              root_socket(std::move(root_socket)),
              peer_addr(std::move(peer_addr)),
              port(port)
        {
        }

        cp::Socket fork_socket()
        {
            std::lock_guard<std::mutex> lock(mutex);
            return root_socket.fork();
        }

        void note_sent(std::size_t bytes)
        {
            std::lock_guard<std::mutex> lock(mutex);
            sent_bytes += bytes;
        }

        void note_received(std::size_t bytes)
        {
            std::lock_guard<std::mutex> lock(mutex);
            received_bytes += bytes;
        }

        std::size_t bytes_sent() const
        {
            return sent_bytes;
        }

        std::size_t bytes_received() const
        {
            return received_bytes;
        }

        uint32_t party_index = 0;
        mutable std::mutex mutex;
        cp::Socket root_socket;
        std::string peer_addr;
        int port = 0;
        std::size_t sent_bytes = 0;
        std::size_t received_bytes = 0;
    };

    EmpTlsForkContext*& current_emp_tls_context()
    {
        static thread_local EmpTlsForkContext* ctx = nullptr;
        return ctx;
    }

    struct ScopedEmpTlsForkContext
    {
        explicit ScopedEmpTlsForkContext(EmpTlsForkContext& ctx)
            : previous_(current_emp_tls_context())
        {
            if (previous_ != nullptr)
            {
                throw std::runtime_error("Nested EMP TLS context is not supported");
            }
            current_emp_tls_context() = &ctx;
        }

        ~ScopedEmpTlsForkContext()
        {
            current_emp_tls_context() = previous_;
        }

        EmpTlsForkContext* previous_ = nullptr;
    };

    class EmpTlsForkIO : public emp::IOChannel<EmpTlsForkIO>
    {
        public:
            bool is_server = false;
            std::string addr;
            int port = 0;

            EmpTlsForkIO(const char* address, int port, bool)
            {
                auto* ctx = current_emp_tls_context();
                if (ctx == nullptr)
                {
                    throw std::runtime_error("EMP TLS context is not active");
                }
                context_ = ctx;
                is_server = (address == nullptr);
                if (address != nullptr)
                {
                    addr = address;
                }
                else
                {
                    addr = ctx->peer_addr;
                }
                this->port = port;
                socket_ = ctx->fork_socket();
            }

            ~EmpTlsForkIO()
            {
                try
                {
                    flush();
                }
                catch (...)
                {
                }
            }

            void set_nodelay()
            {
            }

            void set_delay()
            {
            }

            void sync()
            {
                unsigned char tmp = 0;
                if (is_server)
                {
                    send_data_internal(&tmp, 1);
                    flush();
                    recv_data_internal(&tmp, 1);
                }
                else
                {
                    recv_data_internal(&tmp, 1);
                    send_data_internal(&tmp, 1);
                    flush();
                }
            }

            void flush()
            {
                std::lock_guard<std::mutex> lock(io_mutex_);
                flush_locked();
            }

            void send_data_internal(const void* data, std::size_t len)
            {
                std::lock_guard<std::mutex> lock(io_mutex_);
                const auto* bytes =
                    reinterpret_cast<const unsigned char*>(data);
                send_buffer_.insert(send_buffer_.end(), bytes, bytes + len);
                has_pending_send_ = true;
            }

            void recv_data_internal(void* data, std::size_t len)
            {
                std::lock_guard<std::mutex> lock(io_mutex_);
                if (has_pending_send_)
                {
                    flush_locked();
                }

                auto* out = reinterpret_cast<unsigned char*>(data);
                while (recv_buffer_.size() - recv_offset_ < len)
                {
                    if (recv_offset_ != 0)
                    {
                        recv_buffer_.erase(
                            recv_buffer_.begin(),
                            recv_buffer_.begin() +
                                static_cast<std::ptrdiff_t>(recv_offset_));
                        recv_offset_ = 0;
                    }
                    auto next = recv_resized(socket_);
                    context_->note_received(next.size());
                    recv_buffer_.insert(
                        recv_buffer_.end(),
                        next.begin(),
                        next.end());
                }

                std::memcpy(out, recv_buffer_.data() + recv_offset_, len);
                recv_offset_ += len;
                if (recv_offset_ == recv_buffer_.size())
                {
                    recv_buffer_.clear();
                    recv_offset_ = 0;
                }
            }

        private:
            void flush_locked()
            {
                if (!has_pending_send_)
                {
                    return;
                }

                auto message = std::move(send_buffer_);
                send_buffer_.clear();
                has_pending_send_ = false;
                context_->note_sent(message.size());
                send_exact(socket_, std::move(message));
            }

            EmpTlsForkContext* context_ = nullptr;
            cp::Socket socket_;
            std::vector<unsigned char> send_buffer_;
            std::vector<unsigned char> recv_buffer_;
            std::size_t recv_offset_ = 0;
            bool has_pending_send_ = false;
            std::mutex io_mutex_;
    };

    enum class EmpOutputMode
    {
        Public,
        AliceMasked
    };

    struct EmpCircuitSpec
    {
        std::size_t job_count = 0;
        std::size_t secret_offset_bytes = 0;
        std::size_t output_bytes = 0;
        EmpOutputMode output_mode = EmpOutputMode::Public;
    };

    std::string emp_circuit_mode_name(EmpOutputMode mode)
    {
        switch (mode)
        {
            case EmpOutputMode::Public:
                return "public";
            case EmpOutputMode::AliceMasked:
                return "alice-masked";
        }
        throw std::runtime_error("Unknown EMP output mode");
    }

    class EmpShaBatchCircuitBuilder
    {
        public:
            explicit EmpShaBatchCircuitBuilder(const EmpCircuitSpec& spec)
                : spec_(spec)
            {
                if (spec_.job_count == 0)
                {
                    throw std::runtime_error("EMP SHA batch circuit requires at least one job");
                }
                if (spec_.output_bytes == 0 || spec_.output_bytes > 32)
                {
                    throw std::runtime_error("EMP SHA batch circuit has invalid output size");
                }
                if (spec_.secret_offset_bytes + N > 128)
                {
                    throw std::runtime_error("EMP SHA batch circuit secret offset is out of range");
                }

                bob_input_.resize(spec_.job_count * 128 * 8);
                circuit_.addInputBundle(bob_input_);

                const std::size_t alice_bits_per_job =
                    (N + (spec_.output_mode == EmpOutputMode::AliceMasked
                              ? spec_.output_bytes
                              : 0)) *
                    8;
                alice_input_.resize(spec_.job_count * alice_bits_per_job);
                circuit_.addInputBundle(alice_input_);

                outputs_.resize(spec_.job_count * spec_.output_bytes * 8);
                circuit_.addOutputBundle(outputs_);

                for (std::size_t job = 0; job < spec_.job_count; ++job)
                {
                    build_job(job);
                }
            }

            const BetaCircuit& circuit() const
            {
                return circuit_;
            }

        private:
            BetaCircuit circuit_;
            BetaLibrary library_;
            EmpCircuitSpec spec_;
            BetaBundle bob_input_;
            BetaBundle alice_input_;
            BetaBundle outputs_;
            BetaWire zero_wire_ = 0;

            BetaBundle make_temp_word()
            {
                BetaBundle out(32);
                circuit_.addTempWireBundle(out);
                return out;
            }

            BetaBundle make_const_word(std::uint32_t value)
            {
                BetaBundle out(32);
                circuit_.addTempWireBundle(out);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    circuit_.addConst(
                        out[bit],
                        static_cast<unsigned char>((value >> bit) & 1u));
                }
                return out;
            }

            BetaWire xor_wire(BetaWire lhs, BetaWire rhs)
            {
                BetaWire out = 0;
                circuit_.addTempWire(out);
                circuit_.addGate(lhs, rhs, GateType::Xor, out);
                return out;
            }

            std::array<BetaBundle, 8> make_temp_state_words()
            {
                std::array<BetaBundle, 8> out{};
                for (auto& word : out)
                {
                    word = make_temp_word();
                }
                return out;
            }

            BetaBundle xor_word(const BetaBundle& lhs, const BetaBundle& rhs)
            {
                BetaBundle out = make_temp_word();
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    circuit_.addGate(lhs[bit], rhs[bit], GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle not_word(const BetaBundle& value)
            {
                BetaBundle out = make_temp_word();
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    circuit_.addInvert(value[bit], out[bit]);
                }
                return out;
            }

            BetaBundle rotr_word(const BetaBundle& value, std::size_t amount)
            {
                BetaBundle out(32);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    out[bit] = value[(bit + amount) % 32];
                }
                return out;
            }

            BetaBundle shr_word(const BetaBundle& value, std::size_t amount)
            {
                BetaBundle out(32);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    out[bit] = (bit + amount < 32) ? value[bit + amount]
                                                   : zero_wire_;
                }
                return out;
            }

            BetaBundle add_word(const BetaBundle& lhs, const BetaBundle& rhs)
            {
                BetaBundle out = make_temp_word();
                add_word_into(lhs, rhs, out);
                return out;
            }

            void add_word_into(
                const BetaBundle& lhs,
                const BetaBundle& rhs,
                BetaBundle& out)
            {
                BetaBundle temps;
                library_.add_build(
                    circuit_,
                    lhs,
                    rhs,
                    out,
                    temps,
                    BetaLibrary::IntType::Unsigned,
                    BetaLibrary::Optimized::Depth);
            }

            BetaBundle ch_word(
                const BetaBundle& x,
                const BetaBundle& y,
                const BetaBundle& z)
            {
                BetaBundle out = make_temp_word();
                auto not_x = not_word(x);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    BetaWire xy = 0;
                    BetaWire nz = 0;
                    circuit_.addTempWire(xy);
                    circuit_.addTempWire(nz);
                    circuit_.addGate(x[bit], y[bit], GateType::And, xy);
                    circuit_.addGate(not_x[bit], z[bit], GateType::And, nz);
                    circuit_.addGate(xy, nz, GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle maj_word(
                const BetaBundle& x,
                const BetaBundle& y,
                const BetaBundle& z)
            {
                BetaBundle out = make_temp_word();
                auto x_xor_y = xor_word(x, y);
                for (std::size_t bit = 0; bit < 32; ++bit)
                {
                    BetaWire xy = 0;
                    BetaWire zxory = 0;
                    circuit_.addTempWire(xy);
                    circuit_.addTempWire(zxory);
                    circuit_.addGate(x[bit], y[bit], GateType::And, xy);
                    circuit_.addGate(z[bit], x_xor_y[bit], GateType::And, zxory);
                    circuit_.addGate(xy, zxory, GateType::Xor, out[bit]);
                }
                return out;
            }

            BetaBundle big_sigma0(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 2), rotr_word(value, 13)),
                    rotr_word(value, 22));
            }

            BetaBundle big_sigma1(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 6), rotr_word(value, 11)),
                    rotr_word(value, 25));
            }

            BetaBundle small_sigma0(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 7), rotr_word(value, 18)),
                    shr_word(value, 3));
            }

            BetaBundle small_sigma1(const BetaBundle& value)
            {
                return xor_word(
                    xor_word(rotr_word(value, 17), rotr_word(value, 19)),
                    shr_word(value, 10));
            }

            void compress_block_into(
                const std::array<BetaBundle, 8>& initial_state,
                const std::array<BetaBundle, 16>& block_words,
                std::array<BetaBundle, 8>& out)
            {
                std::array<BetaBundle, 64> schedule{};
                for (std::size_t i = 0; i < 16; ++i)
                {
                    schedule[i] = block_words[i];
                }
                for (std::size_t i = 16; i < 64; ++i)
                {
                    auto word = add_word(
                        small_sigma1(schedule[i - 2]),
                        schedule[i - 7]);
                    word = add_word(word, small_sigma0(schedule[i - 15]));
                    word = add_word(word, schedule[i - 16]);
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

                std::array<BetaBundle, 64> round_constants{};
                for (std::size_t i = 0; i < 64; ++i)
                {
                    round_constants[i] = make_const_word(SHA256_K_WORDS[i]);
                }

                for (std::size_t i = 0; i < 64; ++i)
                {
                    auto t1 = add_word(h, big_sigma1(e));
                    t1 = add_word(t1, ch_word(e, f, g));
                    t1 = add_word(t1, round_constants[i]);
                    t1 = add_word(t1, schedule[i]);

                    auto t2 = add_word(big_sigma0(a), maj_word(a, b, c));

                    h = g;
                    g = f;
                    f = e;
                    e = add_word(d, t1);
                    d = c;
                    c = b;
                    b = a;
                    a = add_word(t1, t2);
                }

                add_word_into(initial_state[0], a, out[0]);
                add_word_into(initial_state[1], b, out[1]);
                add_word_into(initial_state[2], c, out[2]);
                add_word_into(initial_state[3], d, out[3]);
                add_word_into(initial_state[4], e, out[4]);
                add_word_into(initial_state[5], f, out[5]);
                add_word_into(initial_state[6], g, out[6]);
                add_word_into(initial_state[7], h, out[7]);
            }

            std::size_t alice_job_bits() const
            {
                return (N + (spec_.output_mode == EmpOutputMode::AliceMasked
                                 ? spec_.output_bytes
                                 : 0)) *
                    8;
            }

            std::size_t secret_input_bit_index(
                std::size_t secret_offset_bytes,
                std::size_t secret_bit)
            {
                const std::size_t byte_index = secret_offset_bytes + secret_bit / 8;
                const std::size_t word_index = byte_index / 4;
                const std::size_t byte_in_word = byte_index % 4;
                return word_index * 32 + (3 - byte_in_word) * 8 + (secret_bit % 8);
            }

            std::size_t digest_output_bit_index(std::size_t output_bit) const
            {
                const std::size_t byte_index = output_bit / 8;
                const std::size_t bit_in_byte = output_bit % 8;
                const std::size_t word_index = byte_index / 4;
                const std::size_t byte_in_word = byte_index % 4;
                return word_index * 32 + (3 - byte_in_word) * 8 + bit_in_byte;
            }

            void build_job(std::size_t job)
            {
                if (job == 0)
                {
                    circuit_.addTempWire(zero_wire_);
                    circuit_.addConst(zero_wire_, 0);
                }

                const std::size_t bob_base = job * 128 * 8;
                const std::size_t alice_base = job * alice_job_bits();

                std::array<BetaBundle, 32> inputs{};
                for (std::size_t word = 0; word < 32; ++word)
                {
                    inputs[word] = BetaBundle(32);
                    for (std::size_t bit = 0; bit < 32; ++bit)
                    {
                        inputs[word][bit] = bob_input_[bob_base + word * 32 + bit];
                    }
                }

                for (std::size_t bit = 0; bit < N * 8; ++bit)
                {
                    const std::size_t message_bit =
                        secret_input_bit_index(spec_.secret_offset_bytes, bit);
                    const std::size_t word = message_bit / 32;
                    const std::size_t word_bit = message_bit % 32;
                    inputs[word][word_bit] = xor_wire(
                        inputs[word][word_bit],
                        alice_input_[alice_base + bit]);
                }

                std::array<BetaBundle, 8> iv_words{};
                for (std::size_t i = 0; i < 8; ++i)
                {
                    iv_words[i] = make_const_word(SHA256_IV_WORDS[i]);
                }

                std::array<BetaBundle, 16> block0{};
                std::array<BetaBundle, 16> block1{};
                for (std::size_t i = 0; i < 16; ++i)
                {
                    block0[i] = inputs[i];
                    block1[i] = inputs[16 + i];
                }

                auto state = make_temp_state_words();
                compress_block_into(iv_words, block0, state);
                std::array<BetaBundle, 8> digest_words{};
                for (auto& word : digest_words)
                {
                    word = make_temp_word();
                }
                compress_block_into(state, block1, digest_words);

                const std::size_t output_bits = spec_.output_bytes * 8;
                const std::size_t mask_base = alice_base + N * 8;
                for (std::size_t bit = 0; bit < output_bits; ++bit)
                {
                    const std::size_t digest_bit = digest_output_bit_index(bit);
                    const std::size_t word = digest_bit / 32;
                    const std::size_t word_bit = digest_bit % 32;
                    BetaWire out_wire = digest_words[word][word_bit];
                    if (spec_.output_mode == EmpOutputMode::AliceMasked)
                    {
                        out_wire = xor_wire(
                            out_wire,
                            alice_input_[mask_base + bit]);
                    }
                    circuit_.addCopy(
                        out_wire,
                        outputs_[job * output_bits + bit]);
                }
            }
    };

    LocalSha256TwoBlockJob make_full_prf_job(
        const std::array<unsigned char, N>& prf_share,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message)
    {
        const auto layout = MPC::build_stateful_prf_msg_layout(pk_seed, message);
        LocalSha256TwoBlockJob job{};
        job.block0 = layout.block0_template;
        job.block1 = layout.block1;
        std::memcpy(job.block0.data(), prf_share.data(), prf_share.size());
        return job;
    }

    LocalSha256TwoBlockJob make_full_chain_job(
        const MPC::StatefulChainHashLayout& layout,
        const unsigned char* local_secret)
    {
        LocalSha256TwoBlockJob job{};
        job.block0 = layout.block0;
        job.block1 = layout.block1_template;
        std::memcpy(job.block1.data() + 32, local_secret, N);
        return job;
    }

    LocalSha256TwoBlockJob make_full_stateful_only_sl_job(
        const std::array<unsigned char, N>& wots_start_share_seed,
        const std::array<unsigned char, N>& pk_seed)
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl/v1";
        constexpr std::size_t kLabelLen = sizeof(kLabel) - 1;
        constexpr std::size_t kMessageLen = kLabelLen + N + N;

        LocalSha256TwoBlockJob job{};
        std::size_t offset = 0;
        for (std::size_t i = 0; i < kLabelLen; ++i, ++offset)
        {
            set_job_message_byte(
                job,
                offset,
                static_cast<unsigned char>(kLabel[i]));
        }
        for (std::size_t i = 0; i < N; ++i, ++offset)
        {
            set_job_message_byte(job, offset, pk_seed[i]);
        }
        for (std::size_t i = 0; i < N; ++i, ++offset)
        {
            set_job_message_byte(job, offset, wots_start_share_seed[i]);
        }

        set_job_message_byte(job, kMessageLen, 0x80);
        const std::uint64_t bit_len =
            static_cast<std::uint64_t>(kMessageLen) * 8u;
        for (std::size_t i = 0; i < 8; ++i)
        {
            set_job_message_byte(
                job,
                120 + i,
                static_cast<unsigned char>(
                    (bit_len >> (56 - 8 * i)) & 0xffu));
        }
        return job;
    }

    std::vector<unsigned char> flatten_two_block_job_bits(
        const LocalSha256TwoBlockJob& job)
    {
        std::vector<unsigned char> bits;
        bits.reserve(128 * 8);
        for (std::size_t input_bundle_index = 0; input_bundle_index < 32; ++input_bundle_index)
        {
            for (std::size_t bit = 0; bit < 32; ++bit)
            {
                const auto& block = input_bundle_index < 16 ? job.block0 : job.block1;
                const std::size_t word_index = input_bundle_index % 16;
                const std::size_t base = word_index * 4;
                const std::size_t source_byte = base + (3 - (bit / 8));
                const std::size_t source_bit = bit % 8;
                bits.push_back(
                    static_cast<unsigned char>(
                        (block[source_byte] >> source_bit) & 1u));
            }
        }
        return bits;
    }

    void fill_bits_from_bytes(
        bool* dst,
        const unsigned char* src,
        std::size_t byte_count)
    {
        for (std::size_t i = 0; i < byte_count * 8; ++i)
        {
            dst[i] = ((src[i / 8] >> (i % 8)) & 1u) != 0;
        }
    }

    std::vector<unsigned char> output_bits_to_bytes(
        const bool* bits,
        std::size_t byte_count)
    {
        std::vector<unsigned char> out(byte_count, 0);
        for (std::size_t i = 0; i < byte_count * 8; ++i)
        {
            if (bits[i])
            {
                out[i / 8] |= static_cast<unsigned char>(1u << (i % 8));
            }
        }
        return out;
    }

    std::array<unsigned char, N> extract_secret_segment(
        const LocalSha256TwoBlockJob& job,
        std::size_t secret_offset_bytes)
    {
        if (secret_offset_bytes + N > 128)
        {
            throw std::runtime_error("secret segment is out of range");
        }

        std::array<unsigned char, N> out{};
        for (std::size_t i = 0; i < N; ++i)
        {
            const std::size_t offset = secret_offset_bytes + i;
            out[i] =
                (offset < 64) ? job.block0[offset] : job.block1[offset - 64];
        }
        return out;
    }

    int parse_port_from_endpoint(const std::string& endpoint)
    {
        const auto pos = endpoint.rfind(':');
        if (pos == std::string::npos)
        {
            return 0;
        }
        return std::stoi(endpoint.substr(pos + 1));
    }

    std::filesystem::path emp_sha_circuit_path(const EmpCircuitSpec& spec)
    {
        constexpr char kCircuitVersion[] = "v2";
        auto root =
            std::filesystem::temp_directory_path() /
            "shrincs-emp-ag2pc-circuits";
        std::filesystem::create_directories(root);
        std::ostringstream name;
        name
            << "sha2b-" << kCircuitVersion
            << "-j" << spec.job_count
            << "-secret" << spec.secret_offset_bytes
            << "-out" << spec.output_bytes
            << "-" << emp_circuit_mode_name(spec.output_mode)
            << ".bristol";
        return root / name.str();
    }

    std::filesystem::path ensure_emp_sha_circuit(const EmpCircuitSpec& spec)
    {
        static std::mutex mutex;
        static std::vector<std::pair<std::string, std::filesystem::path>> cache;

        std::ostringstream key;
        key
            << spec.job_count << ":"
            << spec.secret_offset_bytes << ":"
            << spec.output_bytes << ":"
            << emp_circuit_mode_name(spec.output_mode);
        const auto key_string = key.str();

        std::lock_guard<std::mutex> lock(mutex);
        for (const auto& entry : cache)
        {
            if (entry.first == key_string)
            {
                return entry.second;
            }
        }

        const auto path = emp_sha_circuit_path(spec);
        if (!std::filesystem::exists(path))
        {
            if (oneshot_debug_enabled())
            {
                std::cerr
                    << "emp_circuit_build_path=" << path.string()
                    << " job_count=" << spec.job_count
                    << " secret_offset_bytes=" << spec.secret_offset_bytes
                    << " output_bytes=" << spec.output_bytes
                    << " mode=" << emp_circuit_mode_name(spec.output_mode)
                    << "\n";
            }
            EmpShaBatchCircuitBuilder builder(spec);
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            if (!out)
            {
                throw std::runtime_error(
                    "Unable to open EMP SHA circuit path: " + path.string());
            }
            builder.circuit().writeBristol(out);
            if (oneshot_debug_enabled())
            {
                std::cerr << "emp_circuit_built_path=" << path.string() << "\n";
            }
        }
        cache.emplace_back(key_string, path);
        return cache.back().second;
    }

    std::vector<std::vector<unsigned char>> emp_public_sha256_two_block_batch(
        uint32_t party_index,
        cp::Socket& session_socket,
        const std::string& peer_addr,
        const std::vector<LocalSha256TwoBlockJob>& jobs,
        std::size_t secret_offset_bytes,
        std::size_t output_bytes,
        EmpShaMetrics* metrics)
    {
        if (jobs.empty())
        {
            if (metrics != nullptr)
            {
                *metrics = EmpShaMetrics{};
            }
            return {};
        }

        const EmpCircuitSpec spec{
            jobs.size(),
            secret_offset_bytes,
            output_bytes,
            EmpOutputMode::AliceMasked};
        const auto circuit_path = ensure_emp_sha_circuit(spec);
        if (oneshot_debug_enabled())
        {
            std::cerr
                << "emp_public_load_path=" << circuit_path.string()
                << " party_index=" << party_index
                << " job_count=" << jobs.size()
                << "\n";
        }
        emp::BristolFormat circuit(circuit_path.c_str());
        if (oneshot_debug_enabled())
        {
            std::cerr
                << "emp_public_loaded_gates=" << circuit.num_gate
                << " wires=" << circuit.num_wire
                << " n1=" << circuit.n1
                << " n2=" << circuit.n2
                << " n3=" << circuit.n3
                << "\n";
        }
        const auto total_start = std::chrono::steady_clock::now();

        EmpTlsForkContext emp_context(
            party_index,
            session_socket.fork(),
            peer_addr,
            parse_port_from_endpoint(peer_addr));
        ScopedEmpTlsForkContext context_scope(emp_context);
        ScopedCapturedStdout captured_stdout;
        EmpTlsForkIO io(
            party_index == 0 ? nullptr : peer_addr.c_str(),
            parse_port_from_endpoint(peer_addr),
            true);
        io.set_nodelay();

        emp::C2PC<EmpTlsForkIO> twopc(
            &io,
            party_index == 0 ? emp::ALICE : emp::BOB,
            &circuit);
        io.flush();
        if (oneshot_debug_enabled())
        {
            std::cerr << "emp_public_c2pc_ready party_index=" << party_index << "\n";
        }

        const auto fi_start = std::chrono::steady_clock::now();
        twopc.function_independent();
        io.flush();
        const auto fi_end = std::chrono::steady_clock::now();
        if (oneshot_debug_enabled())
        {
            std::cerr << "emp_public_fi_done party_index=" << party_index << "\n";
        }

        const auto fd_start = std::chrono::steady_clock::now();
        twopc.function_dependent();
        io.flush();
        const auto fd_end = std::chrono::steady_clock::now();
        if (oneshot_debug_enabled())
        {
            std::cerr << "emp_public_fd_done party_index=" << party_index << "\n";
        }

        std::unique_ptr<bool[]> input(
            new bool[static_cast<std::size_t>(circuit.n1 + circuit.n2)]{});
        std::vector<std::vector<unsigned char>> local_shares(jobs.size());
        if (party_index == 0)
        {
            const std::size_t bits_per_job = N * 8 + output_bytes * 8;
            for (std::size_t job = 0; job < jobs.size(); ++job)
            {
                const auto secret =
                    extract_secret_segment(jobs[job], secret_offset_bytes);
                fill_bits_from_bytes(
                    input.get() + circuit.n1 + job * bits_per_job,
                    secret.data(),
                    N);
                local_shares[job].resize(output_bytes);
                SHRINCS::generate_random_bytes(
                    local_shares[job].data(),
                    local_shares[job].size());
                fill_bits_from_bytes(
                    input.get() + circuit.n1 + job * bits_per_job + N * 8,
                    local_shares[job].data(),
                    output_bytes);
            }
        }
        else
        {
            for (std::size_t job = 0; job < jobs.size(); ++job)
            {
                const auto bits = flatten_two_block_job_bits(jobs[job]);
                for (std::size_t i = 0; i < bits.size(); ++i)
                {
                    input[job * 128 * 8 + i] = bits[i] != 0;
                }
            }
        }

        std::unique_ptr<bool[]> output(
            new bool[static_cast<std::size_t>(circuit.n3)]{});
        const auto online_start = std::chrono::steady_clock::now();
        twopc.online(input.get(), output.get(), false);
        io.flush();
        const auto online_end = std::chrono::steady_clock::now();
        if (oneshot_debug_enabled())
        {
            std::cerr << "emp_public_online_done party_index=" << party_index << "\n";
        }

        if (!captured_stdout.str().empty())
        {
            std::cerr << captured_stdout.str();
        }

        if (metrics != nullptr)
        {
            metrics->job_count = jobs.size();
            metrics->sent_bytes = emp_context.bytes_sent();
            metrics->received_bytes = emp_context.bytes_received();
            metrics->function_independent_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    fi_end - fi_start).count();
            metrics->function_dependent_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    fd_end - fd_start).count();
            metrics->online_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    online_end - online_start).count();
            metrics->total_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    online_end - total_start).count();
            metrics->circuit_gates = circuit.num_gate;
            metrics->circuit_wires = circuit.num_wire;
        }

        if (party_index == 1)
        {
            const std::size_t job_bits = output_bytes * 8;
            for (std::size_t job = 0; job < jobs.size(); ++job)
            {
                local_shares[job] = output_bits_to_bytes(
                    output.get() + job * job_bits,
                    output_bytes);
            }
        }

        std::vector<unsigned char> flat_local_share(
            jobs.size() * output_bytes,
            0);
        for (std::size_t job = 0; job < jobs.size(); ++job)
        {
            std::copy(
                local_shares[job].begin(),
                local_shares[job].end(),
                flat_local_share.begin() + job * output_bytes);
        }
        auto reveal_socket = session_socket.fork();
        const auto flat_remote_share = exchange_bytes(
            reveal_socket,
            party_index,
            flat_local_share);
        if (flat_remote_share.size() != flat_local_share.size())
        {
            throw std::runtime_error("peer returned malformed EMP public share");
        }

        std::vector<std::vector<unsigned char>> outputs(jobs.size());
        for (std::size_t job = 0; job < jobs.size(); ++job)
        {
            outputs[job].resize(output_bytes);
            for (std::size_t i = 0; i < output_bytes; ++i)
            {
                outputs[job][i] =
                    flat_local_share[job * output_bytes + i] ^
                    flat_remote_share[job * output_bytes + i];
            }
        }
        return outputs;
    }

    std::size_t configured_setup_hash_batch_jobs();

    std::vector<unsigned char> compute_local_stateful_chain_cache_share_emp(
        uint32_t party_index,
        cp::Socket& session_socket,
        const std::string& peer_addr,
        const std::array<unsigned char, N>& wots_start_share_seed,
        const std::array<unsigned char, N>& pk_seed,
        uint32_t max_stateful_q,
        EmpShaMetrics* metrics)
    {
        if (max_stateful_q < 1 || max_stateful_q > 16)
        {
            throw std::runtime_error(
                "EMP-ag2pc one-shot setup currently supports max_stateful_q in [1, 16]");
        }
        if (L != 64 || W != 4)
        {
            throw std::runtime_error(
                "EMP-ag2pc one-shot setup currently supports only SHRINCS_L");
        }

        std::vector<unsigned char> cache(
            static_cast<std::size_t>(HSF + 1) * L * W * N,
            0);
        std::vector<unsigned char> current(
            static_cast<std::size_t>(max_stateful_q) * L * N,
            0);
        for (uint32_t q = 1; q <= max_stateful_q; ++q)
        {
            const std::size_t active_offset =
                static_cast<std::size_t>(q - 1) * L * N;
            MPC::derive_wots_start_share_batch(
                wots_start_share_seed.data(),
                pk_seed.data(),
                q,
                true,
                current.data() + active_offset);
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                std::memcpy(
                    cache.data() + MPC::stateful_chain_cache_offset(q, chain, 0),
                    current.data() + active_offset + static_cast<std::size_t>(chain) * N,
                    N);
            }
        }

        EmpShaMetrics total_metrics{};
        const std::size_t jobs_per_step =
            static_cast<std::size_t>(max_stateful_q) * L;
        const std::size_t batch_jobs = configured_setup_hash_batch_jobs();
        for (uint32_t step = 1; step < W; ++step)
        {
            for (std::size_t batch_start = 0;
                 batch_start < jobs_per_step;
                 batch_start += batch_jobs)
            {
                const std::size_t batch_count =
                    std::min(batch_jobs, jobs_per_step - batch_start);
                std::vector<LocalSha256TwoBlockJob> jobs;
                jobs.reserve(batch_count);
                std::vector<std::array<unsigned char, N>> masks(batch_count);
                for (std::size_t batch_index = 0;
                     batch_index < batch_count;
                     ++batch_index)
                {
                    const std::size_t global_index = batch_start + batch_index;
                    const uint32_t q =
                        static_cast<uint32_t>(global_index / L) + 1;
                    const uint32_t chain =
                        static_cast<uint32_t>(global_index % L);
                    const auto layout =
                        MPC::build_stateful_chain_step_layout(
                            pk_seed.data(),
                            q,
                            chain,
                            step - 1);
                    jobs.push_back(
                        make_full_chain_job(
                            layout,
                            current.data() + global_index * N));
                }

                std::vector<std::vector<unsigned char>> remote_outputs;
                {
                    const EmpCircuitSpec spec{
                        jobs.size(),
                        96,
                        N,
                        EmpOutputMode::AliceMasked};
                    const auto circuit_path = ensure_emp_sha_circuit(spec);
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_load_path=" << circuit_path.string()
                            << " party_index=" << party_index
                            << " step=" << step
                            << " batch_start=" << batch_start
                            << " job_count=" << jobs.size()
                            << "\n";
                    }
                    emp::BristolFormat circuit(circuit_path.c_str());
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_loaded_gates=" << circuit.num_gate
                            << " wires=" << circuit.num_wire
                            << " n1=" << circuit.n1
                            << " n2=" << circuit.n2
                            << " n3=" << circuit.n3
                            << "\n";
                    }
                    const auto total_start = std::chrono::steady_clock::now();

                    EmpTlsForkContext emp_context(
                        party_index,
                        session_socket.fork(),
                        peer_addr,
                        parse_port_from_endpoint(peer_addr));
                    ScopedEmpTlsForkContext context_scope(emp_context);
                    ScopedCapturedStdout captured_stdout;
                    EmpTlsForkIO io(
                        party_index == 0 ? nullptr : peer_addr.c_str(),
                        parse_port_from_endpoint(peer_addr),
                        true);
                    io.set_nodelay();

                    emp::C2PC<EmpTlsForkIO> twopc(
                        &io,
                        party_index == 0 ? emp::ALICE : emp::BOB,
                        &circuit);
                    io.flush();
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_c2pc_ready party_index=" << party_index
                            << " step=" << step
                            << " batch_start=" << batch_start
                            << "\n";
                    }

                    const auto fi_start = std::chrono::steady_clock::now();
                    twopc.function_independent();
                    io.flush();
                    const auto fi_end = std::chrono::steady_clock::now();
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_fi_done party_index=" << party_index
                            << " step=" << step
                            << " batch_start=" << batch_start
                            << "\n";
                    }

                    const auto fd_start = std::chrono::steady_clock::now();
                    twopc.function_dependent();
                    io.flush();
                    const auto fd_end = std::chrono::steady_clock::now();
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_fd_done party_index=" << party_index
                            << " step=" << step
                            << " batch_start=" << batch_start
                            << "\n";
                    }

                    std::unique_ptr<bool[]> input(
                        new bool[static_cast<std::size_t>(circuit.n1 + circuit.n2)]{});
                    if (party_index == 0)
                    {
                        const std::size_t bits_per_job = N * 8 + N * 8;
                        for (std::size_t job = 0; job < jobs.size(); ++job)
                        {
                            fill_bits_from_bytes(
                                input.get() + circuit.n1 + job * bits_per_job,
                                jobs[job].block1.data() + 32,
                                N);
                            SHRINCS::generate_random_bytes(masks[job].data(), N);
                            fill_bits_from_bytes(
                                input.get() + circuit.n1 + job * bits_per_job + N * 8,
                                masks[job].data(),
                                N);
                        }
                    }
                    else
                    {
                        for (std::size_t job = 0; job < jobs.size(); ++job)
                        {
                            const auto bits = flatten_two_block_job_bits(jobs[job]);
                            for (std::size_t i = 0; i < bits.size(); ++i)
                            {
                                input[job * 128 * 8 + i] = bits[i] != 0;
                            }
                        }
                    }

                    std::unique_ptr<bool[]> output(
                        new bool[static_cast<std::size_t>(circuit.n3)]{});
                    const auto online_start = std::chrono::steady_clock::now();
                    twopc.online(input.get(), output.get(), false);
                    io.flush();
                    const auto online_end = std::chrono::steady_clock::now();
                    if (oneshot_debug_enabled())
                    {
                        std::cerr
                            << "emp_masked_online_done party_index=" << party_index
                            << " step=" << step
                            << " batch_start=" << batch_start
                            << "\n";
                    }

                    if (!captured_stdout.str().empty())
                    {
                        std::cerr << captured_stdout.str();
                    }

                    EmpShaMetrics batch_metrics{};
                    batch_metrics.job_count = jobs.size();
                    batch_metrics.sent_bytes = emp_context.bytes_sent();
                    batch_metrics.received_bytes = emp_context.bytes_received();
                    batch_metrics.function_independent_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            fi_end - fi_start).count();
                    batch_metrics.function_dependent_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            fd_end - fd_start).count();
                    batch_metrics.online_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            online_end - online_start).count();
                    batch_metrics.total_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            online_end - total_start).count();
                    batch_metrics.circuit_gates = circuit.num_gate;
                    batch_metrics.circuit_wires = circuit.num_wire;
                    total_metrics.job_count += batch_metrics.job_count;
                    total_metrics.sent_bytes += batch_metrics.sent_bytes;
                    total_metrics.received_bytes += batch_metrics.received_bytes;
                    total_metrics.function_independent_ms +=
                        batch_metrics.function_independent_ms;
                    total_metrics.function_dependent_ms +=
                        batch_metrics.function_dependent_ms;
                    total_metrics.online_ms += batch_metrics.online_ms;
                    total_metrics.total_ms += batch_metrics.total_ms;
                    total_metrics.circuit_gates = batch_metrics.circuit_gates;
                    total_metrics.circuit_wires = batch_metrics.circuit_wires;

                    remote_outputs.resize(jobs.size());
                    if (party_index == 1)
                    {
                        const std::size_t job_bits = N * 8;
                        for (std::size_t job = 0; job < jobs.size(); ++job)
                        {
                            remote_outputs[job] = output_bits_to_bytes(
                                output.get() + job * job_bits,
                                N);
                        }
                    }
                }

                for (std::size_t batch_index = 0;
                     batch_index < batch_count;
                     ++batch_index)
                {
                    const std::size_t global_index = batch_start + batch_index;
                    const uint32_t q =
                        static_cast<uint32_t>(global_index / L) + 1;
                    const uint32_t chain =
                        static_cast<uint32_t>(global_index % L);
                    const std::size_t current_offset = global_index * N;
                    if (party_index == 0)
                    {
                        std::memcpy(
                            current.data() + current_offset,
                            masks[batch_index].data(),
                            N);
                    }
                    else
                    {
                        std::memcpy(
                            current.data() + current_offset,
                            remote_outputs[batch_index].data(),
                            N);
                    }

                    std::memcpy(
                        cache.data() +
                            MPC::stateful_chain_cache_offset(q, chain, step),
                        current.data() + current_offset,
                        N);
                }
            }
        }

        if (metrics != nullptr)
        {
            *metrics = total_metrics;
        }
        return cache;
    }
#endif

    std::vector<unsigned char> pack_bits(
        const std::vector<unsigned char>& bits)
    {
        std::vector<unsigned char> out((bits.size() + 7) / 8, 0);
        for (std::size_t i = 0; i < bits.size(); ++i)
        {
            if (bits[i] != 0)
            {
                out[i / 8] |= static_cast<unsigned char>(1u << (i % 8));
            }
        }
        return out;
    }

    std::vector<unsigned char> unpack_bits(
        const std::vector<unsigned char>& packed,
        std::size_t bit_count)
    {
        std::vector<unsigned char> out(bit_count, 0);
        for (std::size_t i = 0; i < bit_count; ++i)
        {
            out[i] = static_cast<unsigned char>(
                (packed[i / 8] >> (i % 8)) & 1u);
        }
        return out;
    }

    unsigned char local_gate_share(
        uint32_t party_index,
        GateType type,
        unsigned char lhs_share,
        unsigned char rhs_share)
    {
        const auto anf = gate_anf(type);
        unsigned char out =
            static_cast<unsigned char>(
                ((anf.a1 != 0) ? lhs_share : 0) ^
                ((anf.a2 != 0) ? rhs_share : 0));
        if (party_index == 0 && anf.a0 != 0)
        {
            out ^= 1u;
        }
        return out;
    }

    std::vector<std::array<unsigned char, 32>>
    distributed_sha256_two_block_batch(
        SessionTripleCache& triple_cache,
        const std::vector<LocalSha256TwoBlockJob>& jobs,
        DistributedSha256Metrics* metrics)
    {
        if (jobs.empty())
        {
            if (metrics != nullptr)
            {
                *metrics = DistributedSha256Metrics{};
            }
            return {};
        }

        const auto total_start = std::chrono::steady_clock::now();
        const auto& circuit = sha256_two_block_circuit();
        const std::size_t job_count = jobs.size();
        const uint32_t party_index = triple_cache.party_index();

        std::vector<unsigned char> wires(
            static_cast<std::size_t>(circuit.mWireCount) * job_count,
            0);
        auto wire_at = [&](std::size_t job, BetaWire wire) -> unsigned char& {
            return wires[job * circuit.mWireCount + wire];
        };

        for (std::size_t job = 0; job < job_count; ++job)
        {
            std::size_t input_bundle_index = 0;
            for (const auto& bundle : circuit.mInputs)
            {
                std::uint32_t constant_word = 0;
                for (std::size_t bit = 0; bit < bundle.size(); ++bit)
                {
                    unsigned char bit_value = 0;
                    if (input_bundle_index < 32)
                    {
                        const auto& block = input_bundle_index < 16
                            ? jobs[job].block0
                            : jobs[job].block1;
                        const std::size_t word_index = input_bundle_index % 16;
                        const std::size_t base = word_index * 4;
                        const std::size_t source_byte = base + (3 - (bit / 8));
                        const std::size_t source_bit = bit % 8;
                        bit_value = static_cast<unsigned char>(
                            (block[source_byte] >> source_bit) & 1u);
                    }
                    else if (input_bundle_index == 32)
                    {
                        bit_value = 0;
                    }
                    else if (input_bundle_index < 41)
                    {
                        constant_word = SHA256_IV_WORDS[input_bundle_index - 33];
                        bit_value = static_cast<unsigned char>(
                            (constant_word >> bit) & 1u);
                    }
                    else
                    {
                        constant_word = SHA256_K_WORDS[input_bundle_index - 41];
                        bit_value = static_cast<unsigned char>(
                            (constant_word >> bit) & 1u);
                    }
                    wire_at(job, bundle[bit]) = bit_value;
                }
                ++input_bundle_index;
            }
        }

        std::size_t nonlinear_gate_count = 0;
        for (const auto& gate : circuit.mGates)
        {
            if (gate_anf(gate.mType).a3 != 0)
            {
                ++nonlinear_gate_count;
            }
        }

        auto triples = triple_cache.generate(
            nonlinear_gate_count * job_count);
        auto& root_socket = triple_cache.root_socket();
        auto openings_socket = root_socket.fork();
        if (oneshot_debug_enabled())
        {
            std::cerr
                << "[sha256] party=" << party_index
                << " root=" << root_socket.mId
                << " openings=" << openings_socket.mId
                << " jobs=" << job_count
                << " levels=" << circuit.mLevelCounts.size()
                << " nonlinear_gates=" << nonlinear_gate_count << "\n";
        }
        std::size_t triple_index = 0;

        const auto circuit_start = std::chrono::steady_clock::now();
        std::size_t gate_offset = 0;
        for (std::size_t level = 0; level < circuit.mLevelCounts.size(); ++level)
        {
            const std::size_t level_count = circuit.mLevelCounts[level];
            std::vector<const BetaGate*> nonlinear_gates;
            nonlinear_gates.reserve(level_count);

            for (std::size_t i = 0; i < level_count; ++i)
            {
                const auto& gate = circuit.mGates[gate_offset + i];
                const auto anf = gate_anf(gate.mType);
                if (anf.a3 == 0)
                {
                    for (std::size_t job = 0; job < job_count; ++job)
                    {
                        wire_at(job, gate.mOutput) = local_gate_share(
                            party_index,
                            gate.mType,
                            wire_at(job, gate.mInput[0]),
                            wire_at(job, gate.mInput[1]));
                    }
                }
                else
                {
                    nonlinear_gates.push_back(&gate);
                }
            }

            if (!nonlinear_gates.empty())
            {
                if (oneshot_debug_enabled())
                {
                    std::cerr
                        << "[sha256] party=" << party_index
                        << " level=" << level
                        << " nonlinear_batch=" << nonlinear_gates.size()
                        << " triple_index=" << triple_index << "\n";
                }
                std::vector<unsigned char> local_d(
                    nonlinear_gates.size() * job_count,
                    0);
                std::vector<unsigned char> local_e(
                    nonlinear_gates.size() * job_count,
                    0);
                for (std::size_t gate_idx = 0; gate_idx < nonlinear_gates.size(); ++gate_idx)
                {
                    const auto& gate = *nonlinear_gates[gate_idx];
                    for (std::size_t job = 0; job < job_count; ++job)
                    {
                        const std::size_t idx = gate_idx * job_count + job;
                        local_d[idx] = static_cast<unsigned char>(
                            wire_at(job, gate.mInput[0]) ^ triples.a[triple_index + idx]);
                        local_e[idx] = static_cast<unsigned char>(
                            wire_at(job, gate.mInput[1]) ^ triples.b[triple_index + idx]);
                    }
                }

                std::vector<unsigned char> local_openings;
                const auto packed_d = pack_bits(local_d);
                const auto packed_e = pack_bits(local_e);
                append_blob(local_openings, packed_d.data(), packed_d.size());
                append_blob(local_openings, packed_e.data(), packed_e.size());
                if (oneshot_debug_enabled())
                {
                    std::cerr
                        << "[sha256] party=" << party_index
                        << " level=" << level
                        << " openings_send_bytes=" << local_openings.size()
                        << " socket=" << openings_socket.mId << "\n";
                }
                const auto remote_openings = exchange_bytes(
                    openings_socket,
                    party_index,
                    local_openings);
                if (oneshot_debug_enabled())
                {
                    std::cerr
                        << "[sha256] party=" << party_index
                        << " level=" << level
                        << " openings_recv_bytes=" << remote_openings.size()
                        << " socket=" << openings_socket.mId << "\n";
                }

                std::size_t offset = 0;
                const auto remote_d_packed = read_blob(remote_openings, &offset);
                const auto remote_e_packed = read_blob(remote_openings, &offset);
                if (offset != remote_openings.size())
                {
                    throw std::runtime_error("Malformed opening response");
                }
                const auto remote_d = unpack_bits(
                    remote_d_packed,
                    local_d.size());
                const auto remote_e = unpack_bits(
                    remote_e_packed,
                    local_e.size());

                for (std::size_t gate_idx = 0; gate_idx < nonlinear_gates.size(); ++gate_idx)
                {
                    const auto& gate = *nonlinear_gates[gate_idx];
                    const auto anf = gate_anf(gate.mType);
                    for (std::size_t job = 0; job < job_count; ++job)
                    {
                        const std::size_t idx = gate_idx * job_count + job;
                        const unsigned char x_share =
                            wire_at(job, gate.mInput[0]);
                        const unsigned char y_share =
                            wire_at(job, gate.mInput[1]);
                        const unsigned char d =
                            static_cast<unsigned char>(local_d[idx] ^ remote_d[idx]);
                        const unsigned char e =
                            static_cast<unsigned char>(local_e[idx] ^ remote_e[idx]);
                        unsigned char and_share = static_cast<unsigned char>(
                            triples.c[triple_index + idx] ^
                            (e & triples.a[triple_index + idx]) ^
                            (d & triples.b[triple_index + idx]));
                        if (party_index == 0)
                        {
                            and_share ^= static_cast<unsigned char>(d & e);
                        }

                        unsigned char out_share = static_cast<unsigned char>(
                            local_gate_share(
                                party_index,
                                gate.mType,
                                x_share,
                                y_share) ^
                            and_share);
                        if (anf.a3 == 0)
                        {
                            out_share = local_gate_share(
                                party_index,
                                gate.mType,
                                x_share,
                                y_share);
                        }
                        wire_at(job, gate.mOutput) = out_share;
                    }
                }

                triple_index += nonlinear_gates.size() * job_count;
            }

            gate_offset += level_count;
        }

        std::vector<std::array<unsigned char, 32>> outputs(job_count);
        for (std::size_t job = 0; job < job_count; ++job)
        {
            std::size_t output_word = 0;
            for (const auto& bundle : circuit.mOutputs)
            {
                std::uint32_t local_word = 0;
                for (std::size_t bit = 0; bit < bundle.size(); ++bit)
                {
                    if (wire_at(job, bundle[bit]) != 0)
                    {
                        local_word |= (1u << bit);
                    }
                }
                outputs[job][output_word * 4] =
                    static_cast<unsigned char>((local_word >> 24) & 0xffu);
                outputs[job][output_word * 4 + 1] =
                    static_cast<unsigned char>((local_word >> 16) & 0xffu);
                outputs[job][output_word * 4 + 2] =
                    static_cast<unsigned char>((local_word >> 8) & 0xffu);
                outputs[job][output_word * 4 + 3] =
                    static_cast<unsigned char>(local_word & 0xffu);
                ++output_word;
            }
        }

        const auto circuit_end = std::chrono::steady_clock::now();
        if (metrics != nullptr)
        {
            metrics->job_count = jobs.size();
            metrics->triples_used = triple_index;
            metrics->base_ot_network_bytes = triples.base_ot_network_bytes;
            metrics->triple_ot_network_bytes = triples.triple_ot_network_bytes;
            metrics->total_network_bytes =
                triples.base_ot_network_bytes + triples.triple_ot_network_bytes;
            metrics->base_ot_ms = triples.base_ot_ms;
            metrics->triple_ot_expand_ms = triples.triple_ot_expand_ms;
            metrics->circuit_eval_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    circuit_end - circuit_start).count();
            metrics->total_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - total_start).count();
        }
        return outputs;
    }

    LocalSha256TwoBlockJob make_local_prf_job(
        uint32_t party_index,
        const std::array<unsigned char, N>& prf_share,
        const unsigned char* pk_seed,
        const std::vector<unsigned char>& message)
    {
        const auto layout = MPC::build_stateful_prf_msg_layout(pk_seed, message);

        LocalSha256TwoBlockJob job{};
        if (party_index == 0)
        {
            job.block0 = layout.block0_template;
            job.block1 = layout.block1;
        }
        std::memcpy(job.block0.data(), prf_share.data(), prf_share.size());
        return job;
    }

    void set_job_message_byte(
        LocalSha256TwoBlockJob& job,
        std::size_t offset,
        unsigned char value)
    {
        if (offset < 64)
        {
            job.block0[offset] = value;
            return;
        }
        if (offset < 128)
        {
            job.block1[offset - 64] = value;
            return;
        }

        throw std::runtime_error("message byte offset is out of range");
    }

    LocalSha256TwoBlockJob make_local_chain_job(
        uint32_t party_index,
        const MPC::StatefulChainHashLayout& layout,
        const unsigned char* local_secret)
    {
        LocalSha256TwoBlockJob job{};
        if (party_index == 0)
        {
            job.block0 = layout.block0;
            job.block1 = layout.block1_template;
        }
        std::memcpy(job.block1.data() + 32, local_secret, N);
        return job;
    }

    LocalSha256TwoBlockJob make_local_stateful_only_sl_job(
        uint32_t party_index,
        const std::array<unsigned char, N>& wots_start_share_seed,
        const std::array<unsigned char, N>& pk_seed)
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl/v1";
        constexpr std::size_t kLabelLen = sizeof(kLabel) - 1;
        constexpr std::size_t kMessageLen = kLabelLen + N + N;

        LocalSha256TwoBlockJob job{};
        if (party_index == 0)
        {
            std::size_t offset = 0;
            for (std::size_t i = 0; i < kLabelLen; ++i, ++offset)
            {
                set_job_message_byte(
                    job,
                    offset,
                    static_cast<unsigned char>(kLabel[i]));
            }
            for (std::size_t i = 0; i < N; ++i, ++offset)
            {
                set_job_message_byte(job, offset, pk_seed[i]);
            }

            set_job_message_byte(job, kMessageLen, 0x80);
            const std::uint64_t bit_len =
                static_cast<std::uint64_t>(kMessageLen) * 8u;
            for (std::size_t i = 0; i < 8; ++i)
            {
                set_job_message_byte(
                    job,
                    120 + i,
                    static_cast<unsigned char>(
                        (bit_len >> (56 - 8 * i)) & 0xffu));
            }
        }

        const std::size_t secret_offset = kLabelLen + N;
        for (std::size_t i = 0; i < N; ++i)
        {
            set_job_message_byte(
                job,
                secret_offset + i,
                wots_start_share_seed[i]);
        }

        return job;
    }

    std::size_t stateful_only_sl_secret_offset_bytes()
    {
        constexpr char kLabel[] = "shrincs-stateful-only-sl/v1";
        constexpr std::size_t kLabelLen = sizeof(kLabel) - 1;
        return kLabelLen + N;
    }

    std::size_t configured_setup_hash_batch_jobs()
    {
        constexpr std::size_t kDefault = 128;
        const char* raw = std::getenv("SHRINCS_ONESHOT_HASH_BATCH_JOBS");
        if (raw == nullptr || *raw == '\0')
        {
            return kDefault;
        }

        char* end = nullptr;
        const unsigned long parsed = std::strtoul(raw, &end, 10);
        if (end == raw || *end != '\0' || parsed == 0)
        {
            throw std::runtime_error(
                "SHRINCS_ONESHOT_HASH_BATCH_JOBS must be a positive integer");
        }
        return static_cast<std::size_t>(parsed);
    }

    void accumulate_sha256_metrics(
        DistributedSha256Metrics& total,
        const DistributedSha256Metrics& batch)
    {
        total.job_count += batch.job_count;
        total.triples_used += batch.triples_used;
        total.base_ot_network_bytes += batch.base_ot_network_bytes;
        total.triple_ot_network_bytes += batch.triple_ot_network_bytes;
        total.total_network_bytes += batch.total_network_bytes;
        total.base_ot_ms += batch.base_ot_ms;
        total.triple_ot_expand_ms += batch.triple_ot_expand_ms;
        total.circuit_eval_ms += batch.circuit_eval_ms;
        total.total_ms += batch.total_ms;
    }

    std::vector<unsigned char> compute_local_stateful_chain_cache_share(
        SessionTripleCache& triple_cache,
        const std::array<unsigned char, N>& wots_start_share_seed,
        const std::array<unsigned char, N>& pk_seed,
        uint32_t max_stateful_q,
        DistributedSha256Metrics* metrics)
    {
        if (max_stateful_q < 1 || max_stateful_q > HSF + 1)
        {
            throw std::runtime_error("invalid max_stateful_q for one-shot setup");
        }
        const uint32_t party_index = triple_cache.party_index();

        std::vector<unsigned char> cache(
            static_cast<std::size_t>(HSF + 1) * L * W * N,
            0);
        std::vector<unsigned char> current(
            static_cast<std::size_t>(max_stateful_q) * L * N,
            0);
        for (uint32_t q = 1; q <= max_stateful_q; ++q)
        {
            const std::size_t active_offset =
                static_cast<std::size_t>(q - 1) * L * N;
            MPC::derive_wots_start_share_batch(
                wots_start_share_seed.data(),
                pk_seed.data(),
                q,
                true,
                current.data() + active_offset);
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                std::memcpy(
                    cache.data() + MPC::stateful_chain_cache_offset(q, chain, 0),
                    current.data() + active_offset + static_cast<std::size_t>(chain) * N,
                    N);
            }
        }

        DistributedSha256Metrics total_metrics{};
        const std::size_t jobs_per_step =
            static_cast<std::size_t>(max_stateful_q) * L;
        const std::size_t batch_jobs = configured_setup_hash_batch_jobs();
        for (uint32_t step = 1; step < W; ++step)
        {
            for (std::size_t batch_start = 0;
                 batch_start < jobs_per_step;
                 batch_start += batch_jobs)
            {
                const std::size_t batch_count =
                    std::min(batch_jobs, jobs_per_step - batch_start);
                std::vector<LocalSha256TwoBlockJob> jobs;
                jobs.reserve(batch_count);
                for (std::size_t batch_index = 0;
                     batch_index < batch_count;
                     ++batch_index)
                {
                    const std::size_t global_index = batch_start + batch_index;
                    const uint32_t q =
                        static_cast<uint32_t>(global_index / L) + 1;
                    const uint32_t chain =
                        static_cast<uint32_t>(global_index % L);
                    const auto layout =
                        MPC::build_stateful_chain_step_layout(
                            pk_seed.data(),
                            q,
                            chain,
                            step - 1);
                    const std::size_t current_offset = global_index * N;
                    jobs.push_back(
                        make_local_chain_job(
                            party_index,
                            layout,
                            current.data() + current_offset));
                }

                DistributedSha256Metrics batch_metrics{};
                const auto outputs = distributed_sha256_two_block_batch(
                    triple_cache,
                    jobs,
                    &batch_metrics);
                if (outputs.size() != batch_count)
                {
                    throw std::runtime_error(
                        "unexpected distributed setup batch output size");
                }

                for (std::size_t batch_index = 0;
                     batch_index < batch_count;
                     ++batch_index)
                {
                    const std::size_t global_index = batch_start + batch_index;
                    const uint32_t q =
                        static_cast<uint32_t>(global_index / L) + 1;
                    const uint32_t chain =
                        static_cast<uint32_t>(global_index % L);
                    const std::size_t current_offset = global_index * N;
                    std::memcpy(
                        current.data() + current_offset,
                        outputs[batch_index].data(),
                        N);
                    std::memcpy(
                        cache.data() +
                            MPC::stateful_chain_cache_offset(q, chain, step),
                        outputs[batch_index].data(),
                        N);
                }
                accumulate_sha256_metrics(total_metrics, batch_metrics);
            }
        }

        if (metrics != nullptr)
        {
            *metrics = total_metrics;
        }
        return cache;
    }

    std::vector<unsigned char> compute_local_stateful_endpoint_share(
        const std::vector<unsigned char>& local_cache_share,
        uint32_t max_stateful_q)
    {
        std::vector<unsigned char> endpoints(
            static_cast<std::size_t>(HSF + 1) * L * N,
            0);
        for (uint32_t q = 1; q <= max_stateful_q; ++q)
        {
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                const std::size_t cache_offset =
                    MPC::stateful_chain_cache_offset(q, chain, W - 1);
                const std::size_t endpoint_offset =
                    MPC::stateful_endpoint_offset(q, chain);
                std::memcpy(
                    endpoints.data() + endpoint_offset,
                    local_cache_share.data() + cache_offset,
                    N);
            }
        }
        return endpoints;
    }

    void repair_local_stateful_cache_start_shares(
        std::vector<unsigned char>& cache,
        const std::array<unsigned char, N>& wots_start_share_seed,
        const std::array<unsigned char, N>& pk_seed,
        uint32_t max_stateful_q)
    {
        std::vector<unsigned char> starts(
            static_cast<std::size_t>(max_stateful_q) * L * N,
            0);
        for (uint32_t q = 1; q <= max_stateful_q; ++q)
        {
            const std::size_t start_offset =
                static_cast<std::size_t>(q - 1) * L * N;
            MPC::derive_wots_start_share_batch(
                wots_start_share_seed.data(),
                pk_seed.data(),
                q,
                true,
                starts.data() + start_offset);
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                std::memcpy(
                    cache.data() + MPC::stateful_chain_cache_offset(q, chain, 0),
                    starts.data() + start_offset + static_cast<std::size_t>(chain) * N,
                    N);
            }
        }
    }

    std::vector<unsigned char> compute_local_stateful_commitment_half(
        const std::vector<unsigned char>& local_cache_share,
        uint32_t max_stateful_q)
    {
        std::vector<unsigned char> commitments(
            static_cast<std::size_t>(HSF + 1) * L * W *
                MPC::TRANSCRIPT_HASH_LEN,
            0);
        for (uint32_t q = 1; q <= max_stateful_q; ++q)
        {
            for (uint32_t chain = 0; chain < L; ++chain)
            {
                for (uint32_t step = 0; step < W; ++step)
                {
                    const std::size_t cache_offset =
                        MPC::stateful_chain_cache_offset(q, chain, step);
                    const std::size_t commitment_offset =
                        MPC::stateful_chain_commitment_offset(
                            q,
                            chain,
                            step);
                    const auto digest = MPC::sha3_256_digest(
                        local_cache_share.data() + cache_offset,
                        N);
                    std::memcpy(
                        commitments.data() + commitment_offset,
                        digest.data(),
                        digest.size());
                }
            }
        }
        return commitments;
    }

    struct SetupArgs
    {
        uint32_t party_index = 0;
        ShaBackend backend = ShaBackend::GMW;
        std::string public_dir;
        std::string private_dir;
        std::string bind_addr;
        std::string peer_addr;
        std::string cert_path;
        std::string key_path;
        std::string peer_cert_path;
        uint32_t max_stateful_q = HSF + 1;
    };

    struct SignArgs
    {
        uint32_t party_index = 0;
        ShaBackend backend = ShaBackend::GMW;
        std::string public_dir;
        std::string private_dir;
        std::string bind_addr;
        std::string peer_addr;
        std::string cert_path;
        std::string key_path;
        std::string peer_cert_path;
        std::vector<unsigned char> message;
        uint32_t q = 0;
    };

    struct RebuildPublicLocalArgs
    {
        std::string party0_public_dir;
        std::string party0_private_dir;
        std::string party1_public_dir;
        std::string party1_private_dir;
    };

    std::string vector_bytes_to_hex(const std::vector<unsigned char>& data)
    {
        return MPC::bytes_to_hex(data.data(), data.size());
    }

    SetupArgs parse_setup_args(int argc, char** argv)
    {
        SetupArgs args;
        for (int i = 2; i < argc; ++i)
        {
            const std::string key = argv[i];
            if (i + 1 >= argc)
            {
                throw std::runtime_error("Missing value for " + key);
            }
            const std::string value = argv[++i];
            if (key == "--party-index")
            {
                args.party_index = static_cast<uint32_t>(std::stoul(value));
            }
            else if (key == "--backend")
            {
                args.backend = parse_sha_backend(value);
            }
            else if (key == "--public-dir")
            {
                args.public_dir = value;
            }
            else if (key == "--private-dir")
            {
                args.private_dir = value;
            }
            else if (key == "--bind")
            {
                args.bind_addr = value;
            }
            else if (key == "--peer")
            {
                args.peer_addr = value;
            }
            else if (key == "--cert")
            {
                args.cert_path = value;
            }
            else if (key == "--key")
            {
                args.key_path = value;
            }
            else if (key == "--peer-cert")
            {
                args.peer_cert_path = value;
            }
            else if (key == "--max-stateful-q")
            {
                args.max_stateful_q = static_cast<uint32_t>(std::stoul(value));
            }
            else
            {
                throw std::runtime_error("Unknown option: " + key);
            }
        }

        if (args.party_index > 1)
        {
            throw std::runtime_error("--party-index must be 0 or 1");
        }
        if (args.public_dir.empty() || args.private_dir.empty() ||
            args.bind_addr.empty() || args.peer_addr.empty() ||
            args.cert_path.empty() || args.key_path.empty() ||
            args.peer_cert_path.empty())
        {
            throw std::runtime_error("Missing required setup arguments");
        }
        if (args.max_stateful_q < 1 || args.max_stateful_q > HSF + 1)
        {
            throw std::runtime_error(
                "--max-stateful-q must be in [1, HSF + 1]");
        }
        return args;
    }

    SignArgs parse_sign_args(int argc, char** argv)
    {
        SignArgs args;
        for (int i = 2; i < argc; ++i)
        {
            const std::string key = argv[i];
            if (i + 1 >= argc)
            {
                throw std::runtime_error("Missing value for " + key);
            }
            const std::string value = argv[++i];
            if (key == "--party-index")
            {
                args.party_index = static_cast<uint32_t>(std::stoul(value));
            }
            else if (key == "--backend")
            {
                args.backend = parse_sha_backend(value);
            }
            else if (key == "--public-dir")
            {
                args.public_dir = value;
            }
            else if (key == "--private-dir")
            {
                args.private_dir = value;
            }
            else if (key == "--bind")
            {
                args.bind_addr = value;
            }
            else if (key == "--peer")
            {
                args.peer_addr = value;
            }
            else if (key == "--cert")
            {
                args.cert_path = value;
            }
            else if (key == "--key")
            {
                args.key_path = value;
            }
            else if (key == "--peer-cert")
            {
                args.peer_cert_path = value;
            }
            else if (key == "--message-hex")
            {
                args.message = MPC::hex_to_bytes(value);
            }
            else if (key == "--q")
            {
                args.q = static_cast<uint32_t>(std::stoul(value));
            }
            else
            {
                throw std::runtime_error("Unknown option: " + key);
            }
        }

        if (args.party_index > 1)
        {
            throw std::runtime_error("--party-index must be 0 or 1");
        }
        if (args.public_dir.empty() || args.private_dir.empty() ||
            args.bind_addr.empty() || args.peer_addr.empty() ||
            args.cert_path.empty() || args.key_path.empty() ||
            args.peer_cert_path.empty() || args.q == 0)
        {
            throw std::runtime_error("Missing required sign arguments");
        }
        if (args.message.size() != 32)
        {
            throw std::runtime_error("stateful sign expects a 32-byte message");
        }
        return args;
    }

    RebuildPublicLocalArgs parse_rebuild_public_local_args(int argc, char** argv)
    {
        RebuildPublicLocalArgs args;
        for (int i = 2; i < argc; ++i)
        {
            const std::string key = argv[i];
            if (i + 1 >= argc)
            {
                throw std::runtime_error("Missing value for " + key);
            }
            const std::string value = argv[++i];
            if (key == "--party0-public-dir")
            {
                args.party0_public_dir = value;
            }
            else if (key == "--party0-private-dir")
            {
                args.party0_private_dir = value;
            }
            else if (key == "--party1-public-dir")
            {
                args.party1_public_dir = value;
            }
            else if (key == "--party1-private-dir")
            {
                args.party1_private_dir = value;
            }
            else
            {
                throw std::runtime_error("Unknown option: " + key);
            }
        }

        if (args.party0_public_dir.empty() || args.party0_private_dir.empty() ||
            args.party1_public_dir.empty() || args.party1_private_dir.empty())
        {
            throw std::runtime_error(
                "Missing required rebuild-public-local arguments");
        }
        return args;
    }

    int run_rebuild_public_local(const RebuildPublicLocalArgs& args)
    {
        DirectoryLock party0_public_lock(args.party0_public_dir);
        DirectoryLock party0_private_lock(args.party0_private_dir);
        DirectoryLock party1_public_lock(args.party1_public_dir);
        DirectoryLock party1_private_lock(args.party1_private_dir);

        const auto party0_shared = MPC::load_shared_public_setup(
            args.party0_public_dir);
        const auto party1_shared = MPC::load_shared_public_setup(
            args.party1_public_dir);
        auto party0_local = MPC::load_local_signer_private_state(
            args.party0_private_dir);
        auto party1_local = MPC::load_local_signer_private_state(
            args.party1_private_dir);

        if (party0_shared.mode != MPC::LocalSimulatorMode::STATEFUL_ONLY ||
            party1_shared.mode != MPC::LocalSimulatorMode::STATEFUL_ONLY)
        {
            throw std::runtime_error(
                "rebuild-public-local currently supports only stateful_only");
        }
        if (party0_shared.max_stateful_q != party1_shared.max_stateful_q)
        {
            throw std::runtime_error("party max_stateful_q mismatch");
        }
        if (party0_local.party_index != 0 || party1_local.party_index != 1)
        {
            throw std::runtime_error(
                "rebuild-public-local expects party indices 0 and 1");
        }

        std::array<unsigned char, N> combined_pk_seed{};
        for (std::size_t i = 0; i < combined_pk_seed.size(); ++i)
        {
            combined_pk_seed[i] =
                party0_local.secret_shares.pk_seed_share[i] ^
                party1_local.secret_shares.pk_seed_share[i];
        }

        repair_local_stateful_cache_start_shares(
            party0_local.stateful_chain_cache_share,
            party0_local.secret_shares.wots_start_share_seed,
            combined_pk_seed,
            party0_shared.max_stateful_q);
        repair_local_stateful_cache_start_shares(
            party1_local.stateful_chain_cache_share,
            party1_local.secret_shares.wots_start_share_seed,
            combined_pk_seed,
            party1_shared.max_stateful_q);

        MPC::StatefulSetupPublicMaterial public_material;
        const auto party0_endpoints = compute_local_stateful_endpoint_share(
            party0_local.stateful_chain_cache_share,
            party0_shared.max_stateful_q);
        const auto party1_endpoints = compute_local_stateful_endpoint_share(
            party1_local.stateful_chain_cache_share,
            party1_shared.max_stateful_q);
        for (std::size_t i = 0; i < public_material.stateful_endpoints.size(); ++i)
        {
            public_material.stateful_endpoints[i] =
                party0_endpoints[i] ^ party1_endpoints[i];
        }

        const auto party0_commitments = compute_local_stateful_commitment_half(
            party0_local.stateful_chain_cache_share,
            party0_shared.max_stateful_q);
        const auto party1_commitments = compute_local_stateful_commitment_half(
            party1_local.stateful_chain_cache_share,
            party1_shared.max_stateful_q);
        std::copy(
            party0_commitments.begin(),
            party0_commitments.end(),
            public_material.stateful_chain_commitments.begin());
        std::copy(
            party1_commitments.begin(),
            party1_commitments.end(),
            public_material.stateful_chain_commitments.begin() +
                party0_commitments.size());

        const auto sl = MPC::derive_stateful_only_sl_from_share_seeds(
            party0_local.secret_shares.wots_start_share_seed.data(),
            party1_local.secret_shares.wots_start_share_seed.data(),
            combined_pk_seed.data());
        const auto artifacts = MPC::assemble_stateful_setup_artifacts(
            public_material,
            sl.data(),
            combined_pk_seed.data(),
            party0_shared.max_stateful_q);

        MPC::SharedPublicSetup shared;
        shared.mode = MPC::LocalSimulatorMode::STATEFUL_ONLY;
        shared.max_stateful_q = party0_shared.max_stateful_q;
        shared.public_artifacts = artifacts;
        shared.key_id = MPC::public_key_id_hex(
            artifacts.pk.seed.data(),
            artifacts.pk.root.data());

        party0_local.key_id = shared.key_id;
        party1_local.key_id = shared.key_id;

        const auto clear_dir_preserve_lock = [](const std::string& directory) {
            for (const auto& entry : std::filesystem::directory_iterator(directory))
            {
                if (entry.path().filename() == ".lock")
                {
                    continue;
                }
                std::filesystem::remove_all(entry.path());
            }
        };
        clear_dir_preserve_lock(args.party0_public_dir);
        clear_dir_preserve_lock(args.party1_public_dir);
        clear_dir_preserve_lock(args.party0_private_dir);
        clear_dir_preserve_lock(args.party1_private_dir);
        MPC::save_shared_public_setup(args.party0_public_dir, shared);
        MPC::save_shared_public_setup(args.party1_public_dir, shared);
        MPC::save_local_signer_private_state(
            args.party0_private_dir,
            party0_local);
        MPC::save_local_signer_private_state(
            args.party1_private_dir,
            party1_local);

        const std::string public_key_hex =
            MPC::bytes_to_hex(
                artifacts.pk.seed.data(),
                artifacts.pk.seed.size()) +
            MPC::bytes_to_hex(
                artifacts.pk.root.data(),
                artifacts.pk.root.size());
        std::cout << "mode=stateful_only\n";
        std::cout << "max_stateful_q=" << shared.max_stateful_q << "\n";
        std::cout << "key_id=" << shared.key_id << "\n";
        std::cout << "public_key=" << public_key_hex << "\n";
        return 0;
    }

    int run_sign(const SignArgs& args)
    {
        DirectoryLock lock(args.private_dir);
        auto setup = MPC::load_local_signer_setup(args.public_dir, args.private_dir);
        if (setup.shared.mode != MPC::LocalSimulatorMode::STATEFUL_ONLY)
        {
            throw std::runtime_error("one-shot signer currently supports only stateful_only");
        }

        MPC::WatermarkSigningStore store(setup.local.state_store_path);
        store.initialize_key(setup.local.key_id);

        if (args.q <= store.watermark_q())
        {
            throw std::runtime_error("requested q is already below or at the local watermark");
        }
        if (args.q > setup.shared.max_stateful_q)
        {
            throw std::runtime_error("requested q exceeds max_stateful_q");
        }

        SignHello local_hello{};
        local_hello.party_index = args.party_index;
        local_hello.q = args.q;
        local_hello.key_id = setup.shared.key_id;
        local_hello.message_hash = MPC::hash_message_hex(args.message);
        SHRINCS::generate_random_bytes(
            local_hello.nonce.data(),
            local_hello.nonce.size());

        auto session = open_oneshot_session(
            args.party_index,
            args.bind_addr,
            args.peer_addr,
            args.cert_path,
            args.key_path,
            args.peer_cert_path);
        const auto remote_hello_raw = exchange_bytes(
            session.socket,
            args.party_index,
            serialize_sign_hello(local_hello));
        const auto remote_hello = parse_sign_hello(remote_hello_raw);

        if (remote_hello.version != local_hello.version)
        {
            throw std::runtime_error("peer version mismatch");
        }
        if (remote_hello.party_index > 1 ||
            remote_hello.party_index == local_hello.party_index)
        {
            throw std::runtime_error("peer party index mismatch");
        }
        if (remote_hello.q != local_hello.q)
        {
            throw std::runtime_error("peer requested a different q");
        }
        if (remote_hello.key_id != local_hello.key_id)
        {
            throw std::runtime_error("peer key id mismatch");
        }
        if (remote_hello.message_hash != local_hello.message_hash)
        {
            throw std::runtime_error("peer message hash mismatch");
        }

        const auto sid = derive_sid(
            setup.shared.key_id,
            args.q,
            args.message,
            args.party_index == 0 ? local_hello.nonce : remote_hello.nonce,
            args.party_index == 0 ? remote_hello.nonce : local_hello.nonce);

        store.reserve(sid, args.q, local_hello.message_hash);
        try
        {
            const auto sign_start = std::chrono::steady_clock::now();
            std::vector<unsigned char> local_r_share(R_LEN);
            std::array<unsigned char, R_LEN> r{};
            DistributedSha256Metrics prf_metrics{};
#ifdef SHRINCS_HAVE_EMP_AG2PC
            EmpShaMetrics prf_emp_metrics{};
#endif
            if (args.backend == ShaBackend::GMW)
            {
                SessionTripleCache triple_cache(args.party_index, session.socket);
                const auto local_digests = distributed_sha256_two_block_batch(
                    triple_cache,
                    {make_local_prf_job(
                        args.party_index,
                        setup.local.secret_shares.prf_share,
                        setup.shared.public_artifacts.pk.seed.data(),
                        args.message)},
                    &prf_metrics);
                if (local_digests.size() != 1)
                {
                    throw std::runtime_error("unexpected distributed prf_msg output size");
                }

                std::memcpy(local_r_share.data(), local_digests[0].data(), R_LEN);
                const auto remote_r_share = exchange_bytes(
                    session.socket,
                    args.party_index,
                    local_r_share);
                if (remote_r_share.size() != R_LEN)
                {
                    throw std::runtime_error("peer returned malformed r share");
                }
                for (std::size_t i = 0; i < r.size(); ++i)
                {
                    r[i] = local_r_share[i] ^ remote_r_share[i];
                }
            }
            else if (args.backend == ShaBackend::EMP_AG2PC)
            {
#ifdef SHRINCS_HAVE_EMP_AG2PC
                const auto outputs = emp_public_sha256_two_block_batch(
                    args.party_index,
                    session.socket,
                    args.peer_addr,
                    {make_full_prf_job(
                        setup.local.secret_shares.prf_share,
                        setup.shared.public_artifacts.pk.seed.data(),
                        args.message)},
                    0,
                    R_LEN,
                    &prf_emp_metrics);
                if (outputs.size() != 1 || outputs[0].size() != R_LEN)
                {
                    throw std::runtime_error("unexpected EMP prf_msg output size");
                }
                std::copy(outputs[0].begin(), outputs[0].end(), r.begin());
#else
                throw std::runtime_error("EMP-ag2pc backend is not available in this build");
#endif
            }
            else
            {
                throw std::runtime_error("Unknown backend");
            }

            std::array<unsigned char, 32> adrs{};
            SHA256_CTX hash_ctx;
            SHA256_Init(&hash_ctx);
            hash_ctx = HASH::sha256_add_to_ctx(
                hash_ctx,
                setup.shared.public_artifacts.pk.seed.data(),
                N);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 32);
            hash_ctx = HASH::sha256_add_to_ctx(hash_ctx, adrs.data(), 16);

            std::array<unsigned char, N> digest{};
            uint32_t ctr = 0;
            std::array<unsigned char, L> msg_digits{};
            setLayerAddress(adrs.data(), 0);
            setTreeAddress(adrs.data(), 0, 0);
            WOTS_C::wots_prepare_signature_inputs(
                args.message.data(),
                args.message.size(),
                r.data(),
                setup.shared.public_artifacts.pk.seed.data(),
                setup.shared.public_artifacts.pk.root.data(),
                adrs.data(),
                args.q,
                true,
                false,
                digest.data(),
                &ctr,
                msg_digits.data());

            MPC::SigningTranscript transcript{};
            transcript.sid = sid;
            transcript.q = args.q;
            transcript.message = args.message;
            transcript.r = r;
            transcript.digest = digest;
            transcript.ctr = ctr;
            transcript.msg_digits = msg_digits;
            const auto transcript_hash =
                MPC::signing_transcript_hash_hex(transcript);
            const auto remote_transcript_hash = exchange_bytes(
                session.socket,
                args.party_index,
                std::vector<unsigned char>(
                    transcript_hash.begin(),
                    transcript_hash.end()));
            const std::string peer_transcript_hash(
                remote_transcript_hash.begin(),
                remote_transcript_hash.end());
            if (peer_transcript_hash != transcript_hash)
            {
                throw std::runtime_error("peer transcript hash mismatch");
            }
            store.bind_transcript(sid, transcript_hash);

            std::vector<unsigned char> local_chain_values(L * N);
            MPC::copy_stateful_signature_chain_values(
                setup.local.stateful_chain_cache_share,
                args.q,
                msg_digits.data(),
                local_chain_values.data());
            const auto remote_chain_values = exchange_bytes(
                session.socket,
                args.party_index,
                local_chain_values);
            if (remote_chain_values.size() != local_chain_values.size())
            {
                throw std::runtime_error("peer returned malformed chain-value share");
            }

            std::vector<unsigned char> chain_values(L * N);
            for (std::size_t i = 0; i < chain_values.size(); ++i)
            {
                chain_values[i] = local_chain_values[i] ^ remote_chain_values[i];
            }
            const unsigned char* party0_chain_values =
                args.party_index == 0 ? local_chain_values.data()
                                      : remote_chain_values.data();
            const unsigned char* party1_chain_values =
                args.party_index == 0 ? remote_chain_values.data()
                                      : local_chain_values.data();
            MPC::verify_stateful_signature_chain_value_shares(
                setup.shared.public_artifacts,
                args.q,
                msg_digits.data(),
                party0_chain_values,
                party1_chain_values);

            unsigned char* sig = SHRINCS::shrincs_sign_stateful_from_precomputed(
                args.message,
                setup.shared.public_artifacts.pk,
                setup.shared.public_artifacts.sl.data(),
                args.q,
                r.data(),
                chain_values.data(),
                setup.shared.public_artifacts.stateful_auth_cache.data() +
                    MPC::stateful_auth_cache_offset(args.q));
            const std::size_t sig_len =
                N + WOTS_SIGN_LEN + MPC::stateful_auth_length(args.q) * N;
            std::vector<unsigned char> signature(sig, sig + sig_len);
            delete[] sig;

            if (!SHRINCS::shrincs_verify(
                    args.message,
                    signature.data(),
                    signature.size(),
                    setup.shared.public_artifacts.pk))
            {
                throw std::runtime_error("generated signature failed local verification");
            }

            const auto local_sig_hex = vector_bytes_to_hex(signature);
            const auto remote_sig_hex_raw = exchange_bytes(
                session.socket,
                args.party_index,
                std::vector<unsigned char>(
                    local_sig_hex.begin(),
                    local_sig_hex.end()));
            const std::string remote_sig_hex(
                remote_sig_hex_raw.begin(),
                remote_sig_hex_raw.end());
            if (remote_sig_hex != local_sig_hex)
            {
                throw std::runtime_error("peer signature mismatch");
            }

            store.consume(sid);
            std::cout << local_sig_hex << "\n";
            const auto sign_total_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - sign_start).count();
            std::cerr << "sign_total_ms=" << sign_total_ms << "\n";
            if (args.backend == ShaBackend::GMW)
            {
                std::cerr
                    << "prf_msg_backend=DistributedGMW_TLSPinned\n"
                    << "prf_msg_total_ms=" << prf_metrics.total_ms << "\n"
                    << "prf_msg_base_ot_ms=" << prf_metrics.base_ot_ms << "\n"
                    << "prf_msg_triple_ot_expand_ms=" <<
                           prf_metrics.triple_ot_expand_ms << "\n"
                    << "prf_msg_circuit_eval_ms=" <<
                           prf_metrics.circuit_eval_ms << "\n"
                    << "prf_msg_total_network_bytes=" <<
                           prf_metrics.total_network_bytes << "\n";
            }
#ifdef SHRINCS_HAVE_EMP_AG2PC
            else
            {
                std::cerr
                    << "prf_msg_backend=EMPAg2pc_TLSPinned\n"
                    << "prf_msg_total_ms=" << prf_emp_metrics.total_ms << "\n"
                    << "prf_msg_function_independent_ms=" <<
                           prf_emp_metrics.function_independent_ms << "\n"
                    << "prf_msg_function_dependent_ms=" <<
                           prf_emp_metrics.function_dependent_ms << "\n"
                    << "prf_msg_online_ms=" <<
                           prf_emp_metrics.online_ms << "\n"
                    << "prf_msg_sent_bytes=" <<
                           prf_emp_metrics.sent_bytes << "\n"
                    << "prf_msg_received_bytes=" <<
                           prf_emp_metrics.received_bytes << "\n"
                    << "prf_msg_circuit_gates=" <<
                           prf_emp_metrics.circuit_gates << "\n"
                    << "prf_msg_circuit_wires=" <<
                           prf_emp_metrics.circuit_wires << "\n";
            }
#endif
            return 0;
        }
        catch (...)
        {
            store.burn_pending();
            throw;
        }
    }

    int run_setup(const SetupArgs& args)
    {
        DirectoryLock public_lock(args.public_dir);
        DirectoryLock private_lock(args.private_dir);

        const auto total_start = std::chrono::steady_clock::now();
        const auto local_secret_shares = MPC::sample_dealerless_secret_shares();
        const auto local_commitment =
            MPC::commit_dealerless_secret_shares(local_secret_shares);

        SetupHello local_hello{};
        local_hello.party_index = args.party_index;
        local_hello.max_stateful_q = args.max_stateful_q;
        local_hello.secret_commitment = local_commitment.digest;
        local_hello.pk_seed_share = local_secret_shares.pk_seed_share;
        SHRINCS::generate_random_bytes(
            local_hello.nonce.data(),
            local_hello.nonce.size());

        auto session = open_oneshot_session(
            args.party_index,
            args.bind_addr,
            args.peer_addr,
            args.cert_path,
            args.key_path,
            args.peer_cert_path);
        const auto remote_hello_raw = exchange_bytes(
            session.socket,
            args.party_index,
            serialize_setup_hello(local_hello));
        const auto remote_hello = parse_setup_hello(remote_hello_raw);

        if (remote_hello.version != local_hello.version)
        {
            throw std::runtime_error("peer version mismatch");
        }
        if (remote_hello.party_index > 1 ||
            remote_hello.party_index == local_hello.party_index)
        {
            throw std::runtime_error("peer party index mismatch");
        }
        if (remote_hello.max_stateful_q != local_hello.max_stateful_q)
        {
            throw std::runtime_error("peer requested a different max_stateful_q");
        }

        std::array<unsigned char, N> combined_pk_seed{};
        for (std::size_t i = 0; i < combined_pk_seed.size(); ++i)
        {
            combined_pk_seed[i] =
                local_hello.pk_seed_share[i] ^ remote_hello.pk_seed_share[i];
        }

        const auto sid = derive_setup_sid(
            args.max_stateful_q,
            args.party_index == 0 ? local_hello.secret_commitment
                                  : remote_hello.secret_commitment,
            args.party_index == 0 ? remote_hello.secret_commitment
                                  : local_hello.secret_commitment,
            args.party_index == 0 ? local_hello.nonce : remote_hello.nonce,
            args.party_index == 0 ? remote_hello.nonce : local_hello.nonce);
        (void)sid;

        const auto stateful_start = std::chrono::steady_clock::now();
        DistributedSha256Metrics stateful_metrics{};
#ifdef SHRINCS_HAVE_EMP_AG2PC
        EmpShaMetrics stateful_emp_metrics{};
#endif
        std::vector<unsigned char> local_cache_share;
        if (args.backend == ShaBackend::GMW)
        {
            SessionTripleCache triple_cache(args.party_index, session.socket);
            local_cache_share = compute_local_stateful_chain_cache_share(
                triple_cache,
                local_secret_shares.wots_start_share_seed,
                combined_pk_seed,
                args.max_stateful_q,
                &stateful_metrics);
        }
        else if (args.backend == ShaBackend::EMP_AG2PC)
        {
#ifdef SHRINCS_HAVE_EMP_AG2PC
            local_cache_share = compute_local_stateful_chain_cache_share_emp(
                args.party_index,
                session.socket,
                args.peer_addr,
                local_secret_shares.wots_start_share_seed,
                combined_pk_seed,
                args.max_stateful_q,
                &stateful_emp_metrics);
#else
            throw std::runtime_error("EMP-ag2pc backend is not available in this build");
#endif
        }
        else
        {
            throw std::runtime_error("Unknown backend");
        }
        const auto stateful_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stateful_start).count();

        const auto local_endpoint_share = compute_local_stateful_endpoint_share(
            local_cache_share,
            args.max_stateful_q);
        const auto remote_endpoint_share = exchange_bytes(
            session.socket,
            args.party_index,
            local_endpoint_share);
        if (remote_endpoint_share.size() != local_endpoint_share.size())
        {
            throw std::runtime_error("peer returned malformed endpoint share");
        }

        std::vector<unsigned char> endpoints(local_endpoint_share.size(), 0);
        for (std::size_t i = 0; i < endpoints.size(); ++i)
        {
            endpoints[i] =
                local_endpoint_share[i] ^ remote_endpoint_share[i];
        }

        const auto local_commitment_half =
            compute_local_stateful_commitment_half(
                local_cache_share,
                args.max_stateful_q);
        const auto remote_commitment_half = exchange_bytes(
            session.socket,
            args.party_index,
            local_commitment_half);
        if (remote_commitment_half.size() != local_commitment_half.size())
        {
            throw std::runtime_error(
                "peer returned malformed chain commitment half");
        }

        const auto sl_start = std::chrono::steady_clock::now();
        DistributedSha256Metrics sl_metrics{};
        std::array<unsigned char, N> sl{};
#ifdef SHRINCS_HAVE_EMP_AG2PC
        EmpShaMetrics sl_emp_metrics{};
#endif
        bool public_sl_used_emp = false;
        if (args.backend == ShaBackend::GMW)
        {
            SessionTripleCache triple_cache(args.party_index, session.socket);
            const auto sl_outputs = distributed_sha256_two_block_batch(
                triple_cache,
                {make_local_stateful_only_sl_job(
                    args.party_index,
                    local_secret_shares.wots_start_share_seed,
                    combined_pk_seed)},
                &sl_metrics);
            if (sl_outputs.size() != 1)
            {
                throw std::runtime_error("unexpected distributed sl output size");
            }
            std::vector<unsigned char> local_sl_share(N);
            std::memcpy(local_sl_share.data(), sl_outputs[0].data(), N);
            const auto remote_sl_share = exchange_bytes(
                session.socket,
                args.party_index,
                local_sl_share);
            if (remote_sl_share.size() != N)
            {
                throw std::runtime_error("peer returned malformed sl share");
            }
            for (std::size_t i = 0; i < sl.size(); ++i)
            {
                sl[i] = local_sl_share[i] ^ remote_sl_share[i];
            }
        }
        else
        {
#ifdef SHRINCS_HAVE_EMP_AG2PC
            const auto sl_outputs = emp_public_sha256_two_block_batch(
                args.party_index,
                session.socket,
                args.peer_addr,
                {make_full_stateful_only_sl_job(
                    local_secret_shares.wots_start_share_seed,
                    combined_pk_seed)},
                stateful_only_sl_secret_offset_bytes(),
                N,
                &sl_emp_metrics);
            if (sl_outputs.size() != 1 || sl_outputs[0].size() != N)
            {
                throw std::runtime_error("unexpected EMP sl output size");
            }
            std::copy(sl_outputs[0].begin(), sl_outputs[0].end(), sl.begin());
            public_sl_used_emp = true;
#else
            throw std::runtime_error("EMP-ag2pc backend is not available in this build");
#endif
        }
        sl[0] ^= 0x01;
        const auto sl_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - sl_start).count();

        MPC::StatefulSetupPublicMaterial public_material;
        public_material.stateful_endpoints = std::move(endpoints);
        if (args.party_index == 0)
        {
            std::copy(
                local_commitment_half.begin(),
                local_commitment_half.end(),
                public_material.stateful_chain_commitments.begin());
            std::copy(
                remote_commitment_half.begin(),
                remote_commitment_half.end(),
                public_material.stateful_chain_commitments.begin() +
                    local_commitment_half.size());
        }
        else
        {
            std::copy(
                remote_commitment_half.begin(),
                remote_commitment_half.end(),
                public_material.stateful_chain_commitments.begin());
            std::copy(
                local_commitment_half.begin(),
                local_commitment_half.end(),
                public_material.stateful_chain_commitments.begin() +
                    local_commitment_half.size());
        }

        auto artifacts = MPC::assemble_stateful_setup_artifacts(
            public_material,
            sl.data(),
            combined_pk_seed.data(),
            args.max_stateful_q);

        MPC::SharedPublicSetup shared;
        shared.mode = MPC::LocalSimulatorMode::STATEFUL_ONLY;
        shared.max_stateful_q = args.max_stateful_q;
        shared.public_artifacts = artifacts;
        shared.key_id = MPC::public_key_id_hex(
            artifacts.pk.seed.data(),
            artifacts.pk.root.data());

        MPC::LocalSignerPrivateState local_state;
        local_state.party_index = args.party_index;
        local_state.key_id = shared.key_id;
        local_state.secret_shares = local_secret_shares;
        local_state.stateful_chain_cache_share = std::move(local_cache_share);

        const std::string local_public_key_hex =
            MPC::bytes_to_hex(
                artifacts.pk.seed.data(),
                artifacts.pk.seed.size()) +
            MPC::bytes_to_hex(
                artifacts.pk.root.data(),
                artifacts.pk.root.size());
        const auto remote_public_key_raw = exchange_bytes(
            session.socket,
            args.party_index,
            std::vector<unsigned char>(
                local_public_key_hex.begin(),
                local_public_key_hex.end()));
        const std::string remote_public_key_hex(
            remote_public_key_raw.begin(),
            remote_public_key_raw.end());
        if (remote_public_key_hex != local_public_key_hex)
        {
            throw std::runtime_error("peer public key mismatch");
        }

        MPC::save_shared_public_setup(args.public_dir, shared);
        MPC::save_local_signer_private_state(args.private_dir, local_state);

        const auto total_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - total_start).count();

        std::cout
            << "backend="
            << (args.backend == ShaBackend::GMW
                    ? "DistributedGMW_TLSPinned"
                    : "EMPAg2pc_TLSPinned")
            << "\n";
        std::cout << "mode=stateful_only\n";
        std::cout << "max_stateful_q=" << args.max_stateful_q << "\n";
        std::cout << "key_id=" << shared.key_id << "\n";
        std::cout << "public_key=" << local_public_key_hex << "\n";
        std::cout << "pk_seed="
                  << MPC::bytes_to_hex(
                         artifacts.pk.seed.data(),
                         artifacts.pk.seed.size())
                  << "\n";
        std::cout << "pk_root="
                  << MPC::bytes_to_hex(
                         artifacts.pk.root.data(),
                         artifacts.pk.root.size())
                  << "\n";
        std::cout << "stateful_wots_ms=" << stateful_ms << "\n";
        if (args.backend == ShaBackend::GMW)
        {
            std::cout << "stateful_wots_job_count=" << stateful_metrics.job_count
                      << "\n";
            std::cout << "stateful_wots_triples=" << stateful_metrics.triples_used
                      << "\n";
            std::cout << "stateful_wots_base_ot_ms=" << stateful_metrics.base_ot_ms
                      << "\n";
            std::cout << "stateful_wots_triple_ot_expand_ms="
                      << stateful_metrics.triple_ot_expand_ms << "\n";
            std::cout << "stateful_wots_circuit_eval_ms="
                      << stateful_metrics.circuit_eval_ms << "\n";
            std::cout << "stateful_wots_total_network_bytes="
                      << stateful_metrics.total_network_bytes << "\n";
        }
#ifdef SHRINCS_HAVE_EMP_AG2PC
        else
        {
            std::cout << "stateful_wots_job_count=" << stateful_emp_metrics.job_count
                      << "\n";
            std::cout << "stateful_wots_function_independent_ms="
                      << stateful_emp_metrics.function_independent_ms << "\n";
            std::cout << "stateful_wots_function_dependent_ms="
                      << stateful_emp_metrics.function_dependent_ms << "\n";
            std::cout << "stateful_wots_online_ms="
                      << stateful_emp_metrics.online_ms << "\n";
            std::cout << "stateful_wots_sent_bytes="
                      << stateful_emp_metrics.sent_bytes << "\n";
            std::cout << "stateful_wots_received_bytes="
                      << stateful_emp_metrics.received_bytes << "\n";
            std::cout << "stateful_wots_circuit_gates="
                      << stateful_emp_metrics.circuit_gates << "\n";
            std::cout << "stateful_wots_circuit_wires="
                      << stateful_emp_metrics.circuit_wires << "\n";
        }
#endif
        std::cout << "public_sl_ms=" << sl_ms << "\n";
        std::cout << "public_sl_backend="
                  << (public_sl_used_emp ? "EMPAg2pc_TLSPinned"
                                         : "DistributedGMW_TLSPinned")
                  << "\n";
        if (!public_sl_used_emp)
        {
            std::cout << "public_sl_base_ot_ms=" << sl_metrics.base_ot_ms << "\n";
            std::cout << "public_sl_triple_ot_expand_ms="
                      << sl_metrics.triple_ot_expand_ms << "\n";
            std::cout << "public_sl_circuit_eval_ms="
                      << sl_metrics.circuit_eval_ms << "\n";
            std::cout << "public_sl_total_network_bytes="
                      << sl_metrics.total_network_bytes << "\n";
        }
#ifdef SHRINCS_HAVE_EMP_AG2PC
        else
        {
            std::cout << "public_sl_function_independent_ms="
                      << sl_emp_metrics.function_independent_ms << "\n";
            std::cout << "public_sl_function_dependent_ms="
                      << sl_emp_metrics.function_dependent_ms << "\n";
            std::cout << "public_sl_online_ms="
                      << sl_emp_metrics.online_ms << "\n";
            std::cout << "public_sl_sent_bytes="
                      << sl_emp_metrics.sent_bytes << "\n";
            std::cout << "public_sl_received_bytes="
                      << sl_emp_metrics.received_bytes << "\n";
            std::cout << "public_sl_circuit_gates="
                      << sl_emp_metrics.circuit_gates << "\n";
            std::cout << "public_sl_circuit_wires="
                      << sl_emp_metrics.circuit_wires << "\n";
        }
#endif
        std::cout << "setup_total_ms=" << total_ms << "\n";
        return 0;
    }

    void usage()
    {
        std::cerr << "Usage:\n";
        std::cerr
            << "  mpc_stateful_oneshot setup"
            << " --party-index <0|1>"
            << " [--backend gmw|emp-ag2pc]"
            << " --public-dir <dir>"
            << " --private-dir <dir>"
            << " --bind <host:port>"
            << " --peer <host:port>"
            << " --cert <path>"
            << " --key <path>"
            << " --peer-cert <path>"
            << " --max-stateful-q <n>\n";
        std::cerr
            << "  mpc_stateful_oneshot sign"
            << " --party-index <0|1>"
            << " [--backend gmw|emp-ag2pc]"
            << " --public-dir <dir>"
            << " --private-dir <dir>"
            << " --bind <host:port>"
            << " --peer <host:port>"
            << " --cert <path>"
            << " --key <path>"
            << " --peer-cert <path>"
            << " --message-hex <hex>"
            << " --q <n>\n";
        std::cerr
            << "  mpc_stateful_oneshot rebuild-public-local"
            << " --party0-public-dir <dir>"
            << " --party0-private-dir <dir>"
            << " --party1-public-dir <dir>"
            << " --party1-private-dir <dir>\n";
    }
}

int main(int argc, char** argv)
{
    try
    {
        if (argc < 2)
        {
            usage();
            return 1;
        }

        const std::string command = argv[1];
        if (command == "setup")
        {
            return run_setup(parse_setup_args(argc, argv));
        }
        if (command == "sign")
        {
            return run_sign(parse_sign_args(argc, argv));
        }
        if (command == "rebuild-public-local")
        {
            return run_rebuild_public_local(
                parse_rebuild_public_local_args(argc, argv));
        }

        usage();
        return 1;
    }
    catch (const std::exception& ex)
    {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
}
