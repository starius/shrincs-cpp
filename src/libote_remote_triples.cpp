#include "mpc/libote_remote_triples.h"

#ifdef MPC_ENABLE_LIBOTE_SECURE_KERNELS

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "shrincs.h"

#ifndef COPROTO_ENABLE_OPENSSL
#error "Remote libOTe triple transport requires coproto OpenSSL support"
#endif

namespace
{
    using namespace osuCrypto;
    namespace cp = coproto;

    enum class TripleWorkerCommand : unsigned char
    {
        GENERATE = 1,
    };

    class TlsIoRuntime
    {
        public:
            explicit TlsIoRuntime(std::size_t thread_count)
                : m_guard(boost::asio::make_work_guard(m_io_context))
            {
                if (thread_count == 0)
                {
                    thread_count = std::thread::hardware_concurrency();
                }
                if (thread_count == 0)
                {
                    thread_count = 1;
                }

                m_threads.reserve(thread_count);
                for (std::size_t i = 0; i < thread_count; ++i)
                {
                    m_threads.emplace_back([this]() {
                        m_io_context.run();
                    });
                }
            }

            ~TlsIoRuntime()
            {
                m_guard.reset();
                m_io_context.stop();
                for (auto& thread : m_threads)
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
            }

            boost::asio::io_context& io_context()
            {
                return m_io_context;
            }

        private:
            boost::asio::io_context m_io_context;
            boost::asio::executor_work_guard<
                boost::asio::io_context::executor_type> m_guard;
            std::vector<std::thread> m_threads;
    };

    std::size_t tls_io_thread_count()
    {
        const char* raw = std::getenv("SHRINCS_LIBOTE_TLS_IO_THREADS");
        if (raw == nullptr || raw[0] == '\0')
        {
            const unsigned int hardware = std::thread::hardware_concurrency();
            return hardware == 0 ? 1u : static_cast<std::size_t>(hardware);
        }

        const unsigned long parsed = std::strtoul(raw, nullptr, 10);
        if (parsed == 0)
        {
            throw std::runtime_error(
                "SHRINCS_LIBOTE_TLS_IO_THREADS must be greater than zero");
        }
        return static_cast<std::size_t>(parsed);
    }

    boost::asio::io_context& tls_io_context()
    {
        static TlsIoRuntime runtime(tls_io_thread_count());
        return runtime.io_context();
    }

    block random_prng_seed()
    {
        std::array<unsigned char, sizeof(block)> seed_bytes{};
        SHRINCS::generate_random_bytes(seed_bytes.data(), seed_bytes.size());

        block seed{};
        std::memcpy(&seed, seed_bytes.data(), seed_bytes.size());
        return seed;
    }

    std::uint64_t read_u64_be(const unsigned char* data)
    {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(value); ++i)
        {
            value = (value << 8) | static_cast<std::uint64_t>(data[i]);
        }
        return value;
    }

    void append_u64_be(std::vector<unsigned char>& out, std::uint64_t value)
    {
        for (int shift = 56; shift >= 0; shift -= 8)
        {
            out.push_back(static_cast<unsigned char>((value >> shift) & 0xffu));
        }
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

    std::vector<unsigned char> serialize_generate_request(std::size_t triple_count)
    {
        std::vector<unsigned char> request;
        request.reserve(1 + sizeof(std::uint64_t));
        request.push_back(static_cast<unsigned char>(TripleWorkerCommand::GENERATE));
        append_u64_be(request, static_cast<std::uint64_t>(triple_count));
        return request;
    }

    std::size_t parse_generate_request(const std::vector<unsigned char>& request)
    {
        if (request.size() != 1 + sizeof(std::uint64_t) ||
            request[0] != static_cast<unsigned char>(TripleWorkerCommand::GENERATE))
        {
            throw std::runtime_error("Invalid triple-worker request");
        }

        return static_cast<std::size_t>(read_u64_be(request.data() + 1));
    }

    std::vector<unsigned char> serialize_generate_response(
        const std::vector<block>& a_blocks,
        const std::vector<block>& b_blocks,
        const std::vector<block>& c_blocks,
        std::size_t base_ot_network_bytes,
        std::size_t triple_ot_network_bytes)
    {
        if (a_blocks.size() != b_blocks.size() || a_blocks.size() != c_blocks.size())
        {
            throw std::runtime_error("Triple-worker block vectors have mismatched sizes");
        }

        const std::size_t block_bytes = a_blocks.size() * sizeof(block);
        std::vector<unsigned char> out;
        out.reserve(
            3 * sizeof(std::uint64_t) +
            3 * block_bytes);
        append_u64_be(out, static_cast<std::uint64_t>(a_blocks.size()));
        append_u64_be(out, static_cast<std::uint64_t>(base_ot_network_bytes));
        append_u64_be(out, static_cast<std::uint64_t>(triple_ot_network_bytes));

        const auto* a_ptr = reinterpret_cast<const unsigned char*>(a_blocks.data());
        const auto* b_ptr = reinterpret_cast<const unsigned char*>(b_blocks.data());
        const auto* c_ptr = reinterpret_cast<const unsigned char*>(c_blocks.data());
        out.insert(out.end(), a_ptr, a_ptr + block_bytes);
        out.insert(out.end(), b_ptr, b_ptr + block_bytes);
        out.insert(out.end(), c_ptr, c_ptr + block_bytes);
        return out;
    }

    MPC::LibOteRemoteTripleBlocks parse_generate_response(
        const std::vector<unsigned char>& response)
    {
        if (response.size() < 3 * sizeof(std::uint64_t))
        {
            throw std::runtime_error("Triple-worker response is too short");
        }

        const std::uint64_t block_count = read_u64_be(response.data());
        const std::uint64_t base_ot_network_bytes =
            read_u64_be(response.data() + sizeof(std::uint64_t));
        const std::uint64_t triple_ot_network_bytes =
            read_u64_be(response.data() + 2 * sizeof(std::uint64_t));
        const std::size_t header_size = 3 * sizeof(std::uint64_t);
        const std::size_t block_bytes =
            static_cast<std::size_t>(block_count) * sizeof(block);
        const std::size_t expected_size = header_size + 3 * block_bytes;
        if (response.size() != expected_size)
        {
            throw std::runtime_error("Triple-worker response has an unexpected size");
        }

        MPC::LibOteRemoteTripleBlocks out;
        out.a_blocks.resize(static_cast<std::size_t>(block_count));
        out.b_blocks.resize(static_cast<std::size_t>(block_count));
        out.c_blocks.resize(static_cast<std::size_t>(block_count));
        out.remote_base_ot_network_bytes =
            static_cast<std::size_t>(base_ot_network_bytes);
        out.remote_triple_ot_network_bytes =
            static_cast<std::size_t>(triple_ot_network_bytes);

        std::size_t offset = header_size;
        std::memcpy(out.a_blocks.data(), response.data() + offset, block_bytes);
        offset += block_bytes;
        std::memcpy(out.b_blocks.data(), response.data() + offset, block_bytes);
        offset += block_bytes;
        std::memcpy(out.c_blocks.data(), response.data() + offset, block_bytes);
        return out;
    }

    class RoleOneSilentTripleGenerator
    {
        public:
            explicit RoleOneSilentTripleGenerator(std::size_t triple_count)
                : m_triple_count(triple_count),
                  m_prng(random_prng_seed())
            {
                m_triple.init(
                    1,
                    triple_count,
                    SilentSecType::Malicious,
                    SilentOtTriple::Type::Triple);
            }

            std::size_t triple_count() const
            {
                return m_triple_count;
            }

            MPC::LibOteRemoteTripleBlocks generate(cp::Socket& root_socket)
            {
                const std::size_t blocks = (m_triple_count + 127) / 128;
                std::vector<block> a(blocks), b(blocks), c(blocks);

                auto base_socket = root_socket.fork();
                macoro::sync_wait(
                    m_triple.genBaseOts(
                        m_prng,
                        base_socket,
                        SilentBaseType::BaseExtend));
                const std::size_t base_ot_network_bytes = base_socket.bytesSent();

                auto expand_socket = root_socket.fork();
                macoro::sync_wait(
                    m_triple.expand(a, b, c, m_prng, expand_socket));
                const std::size_t triple_ot_network_bytes = expand_socket.bytesSent();

                MPC::LibOteRemoteTripleBlocks out;
                out.a_blocks = std::move(a);
                out.b_blocks = std::move(b);
                out.c_blocks = std::move(c);
                out.remote_base_ot_network_bytes = base_ot_network_bytes;
                out.remote_triple_ot_network_bytes = triple_ot_network_bytes;
                return out;
            }

        private:
            std::size_t m_triple_count;
            SilentOtTriple m_triple;
            PRNG m_prng;
    };

    RoleOneSilentTripleGenerator& role_one_generator(std::size_t triple_count)
    {
        thread_local std::vector<std::unique_ptr<RoleOneSilentTripleGenerator>> generators;
        for (const auto& generator : generators)
        {
            if (generator->triple_count() == triple_count)
            {
                return *generator;
            }
        }

        generators.push_back(
            std::make_unique<RoleOneSilentTripleGenerator>(triple_count));
        return *generators.back();
    }

    class RemoteTripleWorkerClient
    {
        public:
            explicit RemoteTripleWorkerClient(
                const MPC::LibOteRemoteTripleWorkerConfig& config)
                : m_config(config),
                  m_context(make_tls_context(
                      false,
                      config.cert_path,
                      config.key_path,
                      config.peer_cert_path))
            {
            }

            MPC::LibOteRemoteTripleBlocks generate(
                std::size_t triple_count,
                SilentOtTriple& local_party,
                PRNG& local_prng,
                std::vector<block>& local_a_blocks,
                std::vector<block>& local_b_blocks,
                std::vector<block>& local_c_blocks,
                long long* base_ot_ms,
                long long* triple_ot_expand_ms)
            {
                auto& root_socket = ensure_connected();

                send_exact(root_socket, serialize_generate_request(triple_count));

                const auto base_ot_start = std::chrono::steady_clock::now();
                auto base_socket = root_socket.fork();
                macoro::sync_wait(
                    local_party.genBaseOts(
                        local_prng,
                        base_socket,
                        SilentBaseType::BaseExtend));
                const auto base_ot_end = std::chrono::steady_clock::now();

                const std::size_t blocks = (triple_count + 127) / 128;
                local_a_blocks.resize(blocks);
                local_b_blocks.resize(blocks);
                local_c_blocks.resize(blocks);

                const auto triple_expand_start = std::chrono::steady_clock::now();
                auto expand_socket = root_socket.fork();
                macoro::sync_wait(local_party.expand(
                    local_a_blocks,
                    local_b_blocks,
                    local_c_blocks,
                    local_prng,
                    expand_socket));
                const auto triple_expand_end = std::chrono::steady_clock::now();

                auto response = recv_resized(root_socket);
                auto remote = parse_generate_response(response);
                remote.remote_base_ot_network_bytes += base_socket.bytesSent();
                remote.remote_triple_ot_network_bytes += expand_socket.bytesSent();

                if (base_ot_ms != nullptr)
                {
                    *base_ot_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        base_ot_end - base_ot_start).count();
                }
                if (triple_ot_expand_ms != nullptr)
                {
                    *triple_ot_expand_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            triple_expand_end - triple_expand_start).count();
                }

                return remote;
            }

        private:
            cp::Socket& ensure_connected()
            {
                if (!m_socket.has_value())
                {
                    auto& io_context = tls_io_context();
                    auto socket = macoro::sync_wait(
                        cp::AsioTlsConnect(m_config.address, io_context, m_context));
                    ensure_tls_pin_match(socket, m_config.peer_cert_path);
                    m_socket.emplace(std::move(socket));
                }

                return static_cast<cp::Socket&>(*m_socket);
            }

            MPC::LibOteRemoteTripleWorkerConfig m_config;
            boost::asio::ssl::context m_context;
            std::optional<cp::AsioTlsSocket> m_socket;
    };

    void handle_worker_client(cp::Socket root_socket)
    {
        try
        {
            while (true)
            {
                auto request = recv_resized(root_socket);
                const std::size_t triple_count = parse_generate_request(request);
                auto& generator = role_one_generator(triple_count);
                auto response = generator.generate(root_socket);
                send_exact(
                    root_socket,
                    serialize_generate_response(
                        response.a_blocks,
                        response.b_blocks,
                        response.c_blocks,
                        response.remote_base_ot_network_bytes,
                        response.remote_triple_ot_network_bytes));
            }
        }
        catch (const std::exception&)
        {
        }
    }

    std::string trim_copy(const std::string& raw)
    {
        const auto first = raw.find_first_not_of(" \t\r\n");
        if (first == std::string::npos)
        {
            return {};
        }

        const auto last = raw.find_last_not_of(" \t\r\n");
        return raw.substr(first, last - first + 1);
    }

    std::vector<std::string> parse_remote_addresses(const std::string& raw)
    {
        std::vector<std::string> addresses;
        std::stringstream stream(raw);
        std::string item;
        while (std::getline(stream, item, ','))
        {
            item = trim_copy(item);
            if (!item.empty())
            {
                addresses.push_back(std::move(item));
            }
        }

        if (addresses.empty())
        {
            throw std::runtime_error(
                "SHRINCS_LIBOTE_REMOTE_ADDR must contain at least one address");
        }

        return addresses;
    }

    std::string select_remote_address(const std::string& raw)
    {
        const auto addresses = parse_remote_addresses(raw);
        if (addresses.size() == 1)
        {
            return addresses.front();
        }

        static std::atomic<std::size_t> next_index{0};
        thread_local std::unordered_map<std::string, std::string> selected_by_list;

        const auto found = selected_by_list.find(raw);
        if (found != selected_by_list.end())
        {
            return found->second;
        }

        const std::size_t index =
            next_index.fetch_add(1, std::memory_order_relaxed) % addresses.size();
        const std::string selected = addresses[index];
        selected_by_list.emplace(raw, selected);
        return selected;
    }
}

namespace MPC
{
    bool libote_remote_triple_worker_configured()
    {
        return std::getenv("SHRINCS_LIBOTE_REMOTE_ADDR") != nullptr;
    }

    LibOteRemoteTripleWorkerConfig libote_remote_triple_worker_config_from_env()
    {
        auto require = [](const char* name) {
            const char* value = std::getenv(name);
            if (value == nullptr || value[0] == '\0')
            {
                throw std::runtime_error(
                    std::string("Missing required environment variable: ") + name);
            }
            return std::string(value);
        };

        return LibOteRemoteTripleWorkerConfig{
            select_remote_address(require("SHRINCS_LIBOTE_REMOTE_ADDR")),
            require("SHRINCS_LIBOTE_TLS_CERT"),
            require("SHRINCS_LIBOTE_TLS_KEY"),
            require("SHRINCS_LIBOTE_TLS_PEER_CERT"),
        };
    }

    LibOteRemoteTripleBlocks libote_remote_generate_triple_blocks(
        const LibOteRemoteTripleWorkerConfig& config,
        std::size_t triple_count,
        SilentOtTriple& local_party,
        PRNG& local_prng,
        std::vector<block>& local_a_blocks,
        std::vector<block>& local_b_blocks,
        std::vector<block>& local_c_blocks,
        long long* base_ot_ms,
        long long* triple_ot_expand_ms)
    {
        thread_local std::unordered_map<
            std::string,
            std::unique_ptr<RemoteTripleWorkerClient>> clients;

        const std::string key =
            config.address + "\n" +
            config.cert_path + "\n" +
            config.key_path + "\n" +
            config.peer_cert_path;
        auto& client_slot = clients[key];
        if (!client_slot)
        {
            client_slot =
                std::make_unique<RemoteTripleWorkerClient>(config);
        }

        return client_slot->generate(
            triple_count,
            local_party,
            local_prng,
            local_a_blocks,
            local_b_blocks,
            local_c_blocks,
            base_ot_ms,
            triple_ot_expand_ms);
    }

    void run_libote_remote_triple_worker(
        const std::string& address,
        const std::string& cert_path,
        const std::string& key_path,
        const std::string& peer_cert_path)
    {
        auto& io_context = tls_io_context();
        auto context = make_tls_context(
            true,
            cert_path,
            key_path,
            peer_cert_path);
        cp::AsioTlsAcceptor acceptor(address, io_context, context);

        while (true)
        {
            try
            {
                auto socket = macoro::sync_wait(acceptor.accept());
                ensure_tls_pin_match(socket, peer_cert_path);
                std::thread(
                    [root_socket = cp::Socket(std::move(socket))]() mutable {
                        handle_worker_client(std::move(root_socket));
                    }).detach();
            }
            catch (const std::exception&)
            {
            }
        }
    }
}

#endif
