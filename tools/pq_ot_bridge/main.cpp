#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/verify_context.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include "coproto/Socket/AsioSocket.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "libOTe/Base/BaseOT.h"
#include "libOTe/TwoChooseOne/Kos/KosOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Kos/KosOtExtSender.h"
#include "macoro/sync_wait.h"

namespace cp = coproto;

namespace
{
    struct Options
    {
        bool sender = false;
        std::string bind_addr;
        std::string peer_addr;
        std::string cert_path;
        std::string key_path;
        std::string peer_cert_path;
    };

    struct Metrics
    {
        long long connect_ms = 0;
        long long base_ot_ms = 0;
        long long transfer_ms = 0;
        long long total_ms = 0;
        std::uint64_t sent_bytes = 0;
        std::uint64_t received_bytes = 0;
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

    [[noreturn]] void usage_error()
    {
        throw std::runtime_error(
            "Usage:\n"
            "  pq_ot_bridge sender --peer <addr> --cert <crt> --key <key> --peer-cert <crt>\n"
            "  pq_ot_bridge receiver --bind <addr> --cert <crt> --key <key> --peer-cert <crt>");
    }

    Options parse_args(int argc, char** argv)
    {
        if (argc < 2)
        {
            usage_error();
        }

        Options out;
        const std::string role = argv[1];
        if (role == "sender")
        {
            out.sender = true;
        }
        else if (role == "receiver")
        {
            out.sender = false;
        }
        else
        {
            usage_error();
        }

        for (int i = 2; i < argc; i += 2)
        {
            if (i + 1 >= argc)
            {
                usage_error();
            }
            const std::string flag = argv[i];
            const std::string value = argv[i + 1];
            if (flag == "--bind")
            {
                out.bind_addr = value;
            }
            else if (flag == "--peer")
            {
                out.peer_addr = value;
            }
            else if (flag == "--cert")
            {
                out.cert_path = value;
            }
            else if (flag == "--key")
            {
                out.key_path = value;
            }
            else if (flag == "--peer-cert")
            {
                out.peer_cert_path = value;
            }
            else
            {
                usage_error();
            }
        }

        if (out.cert_path.empty() || out.key_path.empty() || out.peer_cert_path.empty())
        {
            usage_error();
        }
        if (out.sender && out.peer_addr.empty())
        {
            usage_error();
        }
        if (!out.sender && out.bind_addr.empty())
        {
            usage_error();
        }

        return out;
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
        std::ifstream in(cert_path, std::ios::binary);
        if (!in)
        {
            throw std::runtime_error("Unable to open pinned certificate " + cert_path);
        }

        std::string pem(
            (std::istreambuf_iterator<char>(in)),
            std::istreambuf_iterator<char>());
        BIO* mem = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (mem == nullptr)
        {
            throw std::runtime_error("Unable to allocate BIO for pinned certificate");
        }

        X509* cert = PEM_read_bio_X509(mem, nullptr, nullptr, nullptr);
        BIO_free(mem);
        if (cert == nullptr)
        {
            throw std::runtime_error("Unable to parse pinned certificate " + cert_path);
        }

        auto digest = x509_sha256_digest(cert);
        X509_free(cert);
        return digest;
    }

    bool verify_leaf_cert_pin(
        const std::array<unsigned char, 32>& expected_digest,
        boost::asio::ssl::verify_context& verify_ctx)
    {
        X509_STORE_CTX* store = verify_ctx.native_handle();
        if (store == nullptr)
        {
            return false;
        }

        const int depth = X509_STORE_CTX_get_error_depth(store);
        if (depth != 0)
        {
            return true;
        }

        X509* cert = X509_STORE_CTX_get_current_cert(store);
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

    cp::Socket open_tls_socket(const Options& options)
    {
        auto& io_context = tls_io_context();
        if (options.sender)
        {
            auto context = make_tls_context(
                false,
                options.cert_path,
                options.key_path,
                options.peer_cert_path);
            auto socket = macoro::sync_wait(
                cp::AsioTlsConnect(options.peer_addr, io_context, context));
            ensure_tls_pin_match(socket, options.peer_cert_path);
            return cp::Socket(std::move(socket));
        }

        auto context = make_tls_context(
            true,
            options.cert_path,
            options.key_path,
            options.peer_cert_path);
        cp::AsioTlsAcceptor acceptor(options.bind_addr, io_context, context);
        auto socket = macoro::sync_wait(acceptor.accept());
        ensure_tls_pin_match(socket, options.peer_cert_path);
        return cp::Socket(std::move(socket));
    }

    osuCrypto::block random_prng_seed()
    {
        std::array<unsigned char, sizeof(osuCrypto::block)> seed_bytes{};
        if (RAND_bytes(seed_bytes.data(), static_cast<int>(seed_bytes.size())) != 1)
        {
            throw std::runtime_error("RAND_bytes failed");
        }

        osuCrypto::block seed{};
        std::memcpy(&seed, seed_bytes.data(), seed_bytes.size());
        return seed;
    }

    std::uint32_t read_u32_be(const unsigned char* ptr)
    {
        return
            (static_cast<std::uint32_t>(ptr[0]) << 24) |
            (static_cast<std::uint32_t>(ptr[1]) << 16) |
            (static_cast<std::uint32_t>(ptr[2]) << 8) |
            static_cast<std::uint32_t>(ptr[3]);
    }

    std::vector<unsigned char> read_stdin_all()
    {
        return std::vector<unsigned char>(
            std::istreambuf_iterator<char>(std::cin),
            std::istreambuf_iterator<char>());
    }

    std::vector<std::array<osuCrypto::block, 2>> parse_sender_input(
        const std::vector<unsigned char>& input)
    {
        if (input.size() < 4)
        {
            throw std::runtime_error("sender stdin is too short");
        }

        const std::uint32_t count = read_u32_be(input.data());
        const std::size_t expected = 4 + static_cast<std::size_t>(count) * 32;
        if (input.size() != expected)
        {
            throw std::runtime_error("sender stdin has an unexpected size");
        }

        std::vector<std::array<osuCrypto::block, 2>> out(count);
        const unsigned char* ptr = input.data() + 4;
        for (std::uint32_t i = 0; i < count; ++i)
        {
            std::memcpy(&out[i][0], ptr, sizeof(osuCrypto::block));
            ptr += sizeof(osuCrypto::block);
            std::memcpy(&out[i][1], ptr, sizeof(osuCrypto::block));
            ptr += sizeof(osuCrypto::block);
        }
        return out;
    }

    osuCrypto::BitVector parse_receiver_choices(
        const std::vector<unsigned char>& input)
    {
        if (input.size() < 4)
        {
            throw std::runtime_error("receiver stdin is too short");
        }

        const std::uint32_t count = read_u32_be(input.data());
        const std::size_t expected = 4 + static_cast<std::size_t>(count);
        if (input.size() != expected)
        {
            throw std::runtime_error("receiver stdin has an unexpected size");
        }

        osuCrypto::BitVector choices(count);
        for (std::uint32_t i = 0; i < count; ++i)
        {
            const auto val = input[4 + i];
            if (val > 1)
            {
                throw std::runtime_error("receiver choice bytes must be 0 or 1");
            }
            choices[i] = static_cast<bool>(val);
        }
        return choices;
    }

    void write_receiver_output(const std::vector<osuCrypto::block>& labels)
    {
        static_assert(sizeof(osuCrypto::block) == 16, "Unexpected block size");
        std::vector<unsigned char> out(labels.size() * sizeof(osuCrypto::block));
        unsigned char* ptr = out.data();
        for (const auto& label : labels)
        {
            std::memcpy(ptr, &label, sizeof(osuCrypto::block));
            ptr += sizeof(osuCrypto::block);
        }
        std::cout.write(
            reinterpret_cast<const char*>(out.data()),
            static_cast<std::streamsize>(out.size()));
        if (!std::cout)
        {
            throw std::runtime_error("failed to write receiver labels");
        }
    }

    Metrics run_sender(const Options& options)
    {
        using namespace osuCrypto;

        const auto total_start = std::chrono::steady_clock::now();
        auto send_messages = parse_sender_input(read_stdin_all());

        const auto connect_start = std::chrono::steady_clock::now();
        auto socket = open_tls_socket(options);
        const auto connect_done = std::chrono::steady_clock::now();

        PRNG prng(random_prng_seed());
        KosOtExtSender sender;

        const auto base_ot_start = std::chrono::steady_clock::now();
        macoro::sync_wait(sender.genBaseOts(prng, socket));
        const auto base_ot_done = std::chrono::steady_clock::now();

        const auto transfer_start = std::chrono::steady_clock::now();
        macoro::sync_wait(sender.sendChosen(send_messages, prng, socket));
        macoro::sync_wait(socket.flush());
        const auto transfer_done = std::chrono::steady_clock::now();

        Metrics out;
        out.connect_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                connect_done - connect_start)
                .count();
        out.base_ot_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                base_ot_done - base_ot_start)
                .count();
        out.transfer_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                transfer_done - transfer_start)
                .count();
        out.total_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                transfer_done - total_start)
                .count();
        out.sent_bytes = static_cast<std::uint64_t>(socket.bytesSent());
        out.received_bytes = static_cast<std::uint64_t>(socket.bytesReceived());
        return out;
    }

    Metrics run_receiver(const Options& options)
    {
        using namespace osuCrypto;

        const auto total_start = std::chrono::steady_clock::now();
        const auto choices = parse_receiver_choices(read_stdin_all());

        const auto connect_start = std::chrono::steady_clock::now();
        auto socket = open_tls_socket(options);
        const auto connect_done = std::chrono::steady_clock::now();

        PRNG prng(random_prng_seed());
        KosOtExtReceiver receiver;

        const auto base_ot_start = std::chrono::steady_clock::now();
        macoro::sync_wait(receiver.genBaseOts(prng, socket));
        const auto base_ot_done = std::chrono::steady_clock::now();

        std::vector<block> received(choices.size());
        const auto transfer_start = std::chrono::steady_clock::now();
        macoro::sync_wait(receiver.receiveChosen(choices, received, prng, socket));
        macoro::sync_wait(socket.flush());
        const auto transfer_done = std::chrono::steady_clock::now();

        write_receiver_output(received);

        Metrics out;
        out.connect_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                connect_done - connect_start)
                .count();
        out.base_ot_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                base_ot_done - base_ot_start)
                .count();
        out.transfer_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                transfer_done - transfer_start)
                .count();
        out.total_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                transfer_done - total_start)
                .count();
        out.sent_bytes = static_cast<std::uint64_t>(socket.bytesSent());
        out.received_bytes = static_cast<std::uint64_t>(socket.bytesReceived());
        return out;
    }
}

int main(int argc, char** argv)
{
    try
    {
        const auto options = parse_args(argc, argv);
        Metrics metrics;
        if (options.sender)
        {
            metrics = run_sender(options);
        }
        else
        {
            metrics = run_receiver(options);
        }

        std::cerr << "backend=libote_kos_mr_kyber\n";
        std::cerr << "base_ot=MR_KYBER_default\n";
        std::cerr << "extension=KOS\n";
        std::cerr << "connect_ms=" << metrics.connect_ms << '\n';
        std::cerr << "base_ot_ms=" << metrics.base_ot_ms << '\n';
        std::cerr << "transfer_ms=" << metrics.transfer_ms << '\n';
        std::cerr << "total_ms=" << metrics.total_ms << '\n';
        std::cerr << "sent_bytes=" << metrics.sent_bytes << '\n';
        std::cerr << "received_bytes=" << metrics.received_bytes << '\n';
        return 0;
    }
    catch (const std::exception& ex)
    {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
