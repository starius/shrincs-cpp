#include "mpc/persistence.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "mpc/state_store.h"

namespace MPC
{
    namespace
    {
        inline constexpr size_t CHAIN_CACHE_SHARE_SIZE = static_cast<size_t>(HSF + 1) * L * W * N;
        inline constexpr size_t CHAIN_COMMITMENTS_SIZE = static_cast<size_t>(HSF + 1) * L * W * TRANSCRIPT_HASH_LEN;
        inline constexpr size_t STATEFUL_LEAVES_SIZE = static_cast<size_t>(HSF + 1) * N;
        inline constexpr size_t STATEFUL_AUTH_CACHE_SIZE = static_cast<size_t>(HSF + 1) * HSF * N;
        inline constexpr size_t TOP_STATELESS_LEAVES_SIZE = static_cast<size_t>(1u << H_PRIME) * N;
        inline constexpr size_t PARTY_FILE_SIZE = 4 * N + CHAIN_CACHE_SHARE_SIZE;
        inline constexpr size_t PUBLIC_FILE_SIZE =
            2 * N +   // pk.seed, pk.root
            2 * N +   // sf, sl
            CHAIN_COMMITMENTS_SIZE +
            STATEFUL_LEAVES_SIZE +
            STATEFUL_AUTH_CACHE_SIZE +
            TOP_STATELESS_LEAVES_SIZE;

        void write_exact_file(const std::filesystem::path& path, const unsigned char* data, size_t len)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error("Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path, std::ios::binary);
            if (!out.is_open())
            {
                throw std::runtime_error("Unable to open file for writing: " + path.string());
            }

            out.write(reinterpret_cast<const char*>(data), len);
            out.flush();
            if (!out.good())
            {
                throw std::runtime_error("Unable to write file: " + path.string());
            }
        }

        std::vector<unsigned char> read_exact_file(const std::filesystem::path& path, size_t expected_len)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in.is_open())
            {
                throw std::runtime_error("Unable to open file for reading: " + path.string());
            }

            std::vector<unsigned char> data(expected_len);
            in.read(reinterpret_cast<char*>(data.data()), expected_len);
            if (in.gcount() != static_cast<std::streamsize>(expected_len) || in.peek() != EOF)
            {
                throw std::runtime_error("Unexpected file size: " + path.string());
            }

            return data;
        }

        void touch_empty_file(const std::filesystem::path& path)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error("Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path, std::ios::binary);
            if (!out.is_open())
            {
                throw std::runtime_error("Unable to create file: " + path.string());
            }
        }

        void write_text_file(const std::filesystem::path& path, const std::string& contents)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error("Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path);
            if (!out.is_open())
            {
                throw std::runtime_error("Unable to open file for writing: " + path.string());
            }

            out << contents;
            out.flush();
            if (!out.good())
            {
                throw std::runtime_error("Unable to write file: " + path.string());
            }
        }

        std::string read_text_file(const std::filesystem::path& path)
        {
            std::ifstream in(path);
            if (!in.is_open())
            {
                throw std::runtime_error("Unable to open file for reading: " + path.string());
            }

            std::ostringstream contents;
            contents << in.rdbuf();
            if (!in.good() && !in.eof())
            {
                throw std::runtime_error("Unable to read file: " + path.string());
            }
            return contents.str();
        }
    }

    void save_local_simulator_setup(const std::string& directory, const LocalSimulatorSetup& setup)
    {
        const std::filesystem::path dir(directory);
        std::filesystem::create_directories(dir);

        std::vector<unsigned char> party0(PARTY_FILE_SIZE);
        std::vector<unsigned char> party1(PARTY_FILE_SIZE);
        std::vector<unsigned char> public_data(PUBLIC_FILE_SIZE);

        if (setup.party0.stateful_chain_cache_share.size() != CHAIN_CACHE_SHARE_SIZE ||
            setup.party1.stateful_chain_cache_share.size() != CHAIN_CACHE_SHARE_SIZE)
        {
            throw std::runtime_error("Unexpected party chain-cache share size");
        }
        if (setup.public_artifacts.stateful_chain_commitments.size() != CHAIN_COMMITMENTS_SIZE ||
            setup.public_artifacts.stateful_leaves.size() != STATEFUL_LEAVES_SIZE ||
            setup.public_artifacts.stateful_auth_cache.size() != STATEFUL_AUTH_CACHE_SIZE ||
            setup.public_artifacts.top_stateless_leaves.size() != TOP_STATELESS_LEAVES_SIZE)
        {
            throw std::runtime_error("Unexpected public-artifact size");
        }

        size_t offset = 0;
        memcpy(
            party0.data() + offset,
            setup.party0.secret_shares.wots_start_share_seed.data(),
            N);
        offset += N;
        memcpy(
            party0.data() + offset,
            setup.party0.secret_shares.stateless_seed_share.data(),
            N);
        offset += N;
        memcpy(party0.data() + offset, setup.party0.secret_shares.prf_share.data(), N);
        offset += N;
        memcpy(
            party0.data() + offset,
            setup.party0.secret_shares.pk_seed_share.data(),
            N);
        offset += N;
        memcpy(party0.data() + offset, setup.party0.stateful_chain_cache_share.data(), CHAIN_CACHE_SHARE_SIZE);

        offset = 0;
        memcpy(
            party1.data() + offset,
            setup.party1.secret_shares.wots_start_share_seed.data(),
            N);
        offset += N;
        memcpy(
            party1.data() + offset,
            setup.party1.secret_shares.stateless_seed_share.data(),
            N);
        offset += N;
        memcpy(party1.data() + offset, setup.party1.secret_shares.prf_share.data(), N);
        offset += N;
        memcpy(
            party1.data() + offset,
            setup.party1.secret_shares.pk_seed_share.data(),
            N);
        offset += N;
        memcpy(party1.data() + offset, setup.party1.stateful_chain_cache_share.data(), CHAIN_CACHE_SHARE_SIZE);

        offset = 0;
        memcpy(public_data.data() + offset, setup.public_artifacts.pk.seed.data(), N);
        offset += N;
        memcpy(public_data.data() + offset, setup.public_artifacts.pk.root.data(), N);
        offset += N;
        memcpy(public_data.data() + offset, setup.public_artifacts.sf.data(), N);
        offset += N;
        memcpy(public_data.data() + offset, setup.public_artifacts.sl.data(), N);
        offset += N;
        memcpy(public_data.data() + offset, setup.public_artifacts.stateful_chain_commitments.data(), CHAIN_COMMITMENTS_SIZE);
        offset += CHAIN_COMMITMENTS_SIZE;
        memcpy(public_data.data() + offset, setup.public_artifacts.stateful_leaves.data(), STATEFUL_LEAVES_SIZE);
        offset += STATEFUL_LEAVES_SIZE;
        memcpy(public_data.data() + offset, setup.public_artifacts.stateful_auth_cache.data(), STATEFUL_AUTH_CACHE_SIZE);
        offset += STATEFUL_AUTH_CACHE_SIZE;
        memcpy(public_data.data() + offset, setup.public_artifacts.top_stateless_leaves.data(), TOP_STATELESS_LEAVES_SIZE);

        write_exact_file(dir / "party0.bin", party0.data(), party0.size());
        write_exact_file(dir / "party1.bin", party1.data(), party1.size());
        write_exact_file(dir / "public.bin", public_data.data(), public_data.size());
        write_text_file(dir / "mode.txt", local_simulator_mode_name(setup.mode) + "\n");
        write_text_file(dir / "max_stateful_q.txt", std::to_string(setup.max_stateful_q) + "\n");
        touch_empty_file(dir / "party0.log");
        touch_empty_file(dir / "party1.log");
        touch_empty_file(dir / "party0.stateless.log");
        touch_empty_file(dir / "party1.stateless.log");

        StatefulSigningStore store0((dir / "party0.log").string());
        StatefulSigningStore store1((dir / "party1.log").string());
        StatefulSigningStore stateless_store0((dir / "party0.stateless.log").string());
        StatefulSigningStore stateless_store1((dir / "party1.stateless.log").string());
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        stateless_store0.initialize_key(setup.key_id);
        stateless_store1.initialize_key(setup.key_id);
    }

    LocalSimulatorSetup load_local_simulator_setup(const std::string& directory)
    {
        const std::filesystem::path dir(directory);
        auto party0 = read_exact_file(dir / "party0.bin", PARTY_FILE_SIZE);
        auto party1 = read_exact_file(dir / "party1.bin", PARTY_FILE_SIZE);
        auto public_data = read_exact_file(dir / "public.bin", PUBLIC_FILE_SIZE);
        auto mode = parse_local_simulator_mode(read_text_file(dir / "mode.txt"));
        const auto max_stateful_q_path = dir / "max_stateful_q.txt";

        LocalSimulatorSetup setup;
        setup.mode = mode;
        if (std::filesystem::exists(max_stateful_q_path))
        {
            const auto raw = read_text_file(max_stateful_q_path);
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(raw.c_str(), &end, 10);
            while (end != nullptr && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t'))
            {
                ++end;
            }
            if (end == raw.c_str() || (end != nullptr && *end != '\0') || parsed < 1 ||
                parsed > static_cast<unsigned long>(HSF + 1))
            {
                throw std::runtime_error("Invalid max_stateful_q.txt");
            }
            setup.max_stateful_q = static_cast<uint32_t>(parsed);
        }
        setup.party0.state_log_path = (dir / "party0.log").string();
        setup.party0.stateless_log_path = (dir / "party0.stateless.log").string();
        setup.party1.state_log_path = (dir / "party1.log").string();
        setup.party1.stateless_log_path = (dir / "party1.stateless.log").string();

        size_t offset = 0;
        memcpy(
            setup.party0.secret_shares.wots_start_share_seed.data(),
            party0.data() + offset,
            N);
        offset += N;
        memcpy(
            setup.party0.secret_shares.stateless_seed_share.data(),
            party0.data() + offset,
            N);
        offset += N;
        memcpy(setup.party0.secret_shares.prf_share.data(), party0.data() + offset, N);
        offset += N;
        memcpy(
            setup.party0.secret_shares.pk_seed_share.data(),
            party0.data() + offset,
            N);
        offset += N;
        setup.party0.stateful_chain_cache_share.assign(party0.data() + offset, party0.data() + offset + CHAIN_CACHE_SHARE_SIZE);

        offset = 0;
        memcpy(
            setup.party1.secret_shares.wots_start_share_seed.data(),
            party1.data() + offset,
            N);
        offset += N;
        memcpy(
            setup.party1.secret_shares.stateless_seed_share.data(),
            party1.data() + offset,
            N);
        offset += N;
        memcpy(setup.party1.secret_shares.prf_share.data(), party1.data() + offset, N);
        offset += N;
        memcpy(
            setup.party1.secret_shares.pk_seed_share.data(),
            party1.data() + offset,
            N);
        offset += N;
        setup.party1.stateful_chain_cache_share.assign(party1.data() + offset, party1.data() + offset + CHAIN_CACHE_SHARE_SIZE);

        offset = 0;
        memcpy(setup.public_artifacts.pk.seed.data(), public_data.data() + offset, N);
        offset += N;
        memcpy(setup.public_artifacts.pk.root.data(), public_data.data() + offset, N);
        offset += N;
        memcpy(setup.public_artifacts.sf.data(), public_data.data() + offset, N);
        offset += N;
        memcpy(setup.public_artifacts.sl.data(), public_data.data() + offset, N);
        offset += N;
        memcpy(setup.public_artifacts.stateful_chain_commitments.data(), public_data.data() + offset, CHAIN_COMMITMENTS_SIZE);
        offset += CHAIN_COMMITMENTS_SIZE;
        memcpy(setup.public_artifacts.stateful_leaves.data(), public_data.data() + offset, STATEFUL_LEAVES_SIZE);
        offset += STATEFUL_LEAVES_SIZE;
        memcpy(setup.public_artifacts.stateful_auth_cache.data(), public_data.data() + offset, STATEFUL_AUTH_CACHE_SIZE);
        offset += STATEFUL_AUTH_CACHE_SIZE;
        memcpy(setup.public_artifacts.top_stateless_leaves.data(), public_data.data() + offset, TOP_STATELESS_LEAVES_SIZE);
        setup.key_id = public_key_id_hex(setup.public_artifacts.pk.seed.data(), setup.public_artifacts.pk.root.data());

        StatefulSigningStore store0(setup.party0.state_log_path);
        StatefulSigningStore store1(setup.party1.state_log_path);
        StatefulSigningStore stateless_store0(setup.party0.stateless_log_path);
        StatefulSigningStore stateless_store1(setup.party1.stateless_log_path);
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        stateless_store0.initialize_key(setup.key_id);
        stateless_store1.initialize_key(setup.key_id);

        return setup;
    }

    std::string local_simulator_inspect(const std::string& directory)
    {
        auto setup = load_local_simulator_setup(directory);
        StatefulSigningStore store0(setup.party0.state_log_path);
        StatefulSigningStore store1(setup.party1.state_log_path);
        StatefulSigningStore stateless_store0(setup.party0.stateless_log_path);
        StatefulSigningStore stateless_store1(setup.party1.stateless_log_path);

        std::ostringstream out;
        out << "directory=" << directory << "\n";
        out << "mode=" << local_simulator_mode_name(setup.mode) << "\n";
        out << "max_stateful_q=" << setup.max_stateful_q << "\n";
        out << "key_id=" << setup.key_id << "\n";
        out << "pk_seed=" << bytes_to_hex(setup.public_artifacts.pk.seed.data(), setup.public_artifacts.pk.seed.size()) << "\n";
        out << "pk_root=" << bytes_to_hex(setup.public_artifacts.pk.root.data(), setup.public_artifacts.pk.root.size()) << "\n";
        out << "next_q_party0=" << store0.next_q() << "\n";
        out << "next_q_party1=" << store1.next_q() << "\n";
        out << "sessions_party0=" << store0.sessions().size() << "\n";
        out << "sessions_party1=" << store1.sessions().size() << "\n";
        out << "stateless_sessions_party0=" << stateless_store0.sessions().size() << "\n";
        out << "stateless_sessions_party1=" << stateless_store1.sessions().size() << "\n";
        if (store0.active_session().has_value())
        {
            out << "active_sid_party0=" << store0.active_session()->sid << "\n";
        }
        if (store1.active_session().has_value())
        {
            out << "active_sid_party1=" << store1.active_session()->sid << "\n";
        }
        if (stateless_store0.active_session().has_value())
        {
            out << "active_stateless_sid_party0=" << stateless_store0.active_session()->sid << "\n";
        }
        if (stateless_store1.active_session().has_value())
        {
            out << "active_stateless_sid_party1=" << stateless_store1.active_session()->sid << "\n";
        }

        return out.str();
    }
}
