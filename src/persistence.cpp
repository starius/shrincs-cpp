#include "mpc/persistence.h"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "mpc/state_store.h"
#include "mpc/watermark_store.h"

namespace MPC
{
    namespace
    {
        inline constexpr size_t CHAIN_CACHE_SHARE_SIZE =
            static_cast<size_t>(HSF + 1) * L * W * N;
        inline constexpr size_t CHAIN_COMMITMENTS_SIZE =
            2 * static_cast<size_t>(HSF + 1) * L * W * TRANSCRIPT_HASH_LEN;
        inline constexpr size_t STATEFUL_LEAVES_SIZE =
            static_cast<size_t>(HSF + 1) * N;
        inline constexpr size_t STATEFUL_AUTH_CACHE_SIZE =
            static_cast<size_t>(HSF + 1) * HSF * N;
        inline constexpr size_t TOP_STATELESS_LEAVES_SIZE =
            static_cast<size_t>(1u << H_PRIME) * N;
        inline constexpr size_t PARTY_FILE_SIZE = 4 * N + CHAIN_CACHE_SHARE_SIZE;
        inline constexpr size_t PUBLIC_FILE_SIZE =
            2 * N +   // pk.seed, pk.root
            2 * N +   // sf, sl
            CHAIN_COMMITMENTS_SIZE +
            STATEFUL_LEAVES_SIZE +
            STATEFUL_AUTH_CACHE_SIZE +
            TOP_STATELESS_LEAVES_SIZE;

        void validate_party_index(uint32_t party_index)
        {
            if (party_index > 1)
            {
                throw std::runtime_error("party_index must be 0 or 1");
            }
        }

        void write_exact_file(
            const std::filesystem::path& path,
            const unsigned char* data,
            size_t len)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error(
                    "Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path, std::ios::binary);
            if (!out.is_open())
            {
                throw std::runtime_error(
                    "Unable to open file for writing: " + path.string());
            }

            out.write(reinterpret_cast<const char*>(data), len);
            out.flush();
            if (!out.good())
            {
                throw std::runtime_error(
                    "Unable to write file: " + path.string());
            }
        }

        std::vector<unsigned char> read_exact_file(
            const std::filesystem::path& path,
            size_t expected_len)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in.is_open())
            {
                throw std::runtime_error(
                    "Unable to open file for reading: " + path.string());
            }

            std::vector<unsigned char> data(expected_len);
            in.read(reinterpret_cast<char*>(data.data()), expected_len);
            if (in.gcount() != static_cast<std::streamsize>(expected_len) ||
                in.peek() != EOF)
            {
                throw std::runtime_error(
                    "Unexpected file size: " + path.string());
            }

            return data;
        }

        void touch_empty_file(const std::filesystem::path& path)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error(
                    "Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path, std::ios::binary);
            if (!out.is_open())
            {
                throw std::runtime_error(
                    "Unable to create file: " + path.string());
            }
        }

        void write_text_file(
            const std::filesystem::path& path,
            const std::string& contents)
        {
            if (std::filesystem::exists(path))
            {
                throw std::runtime_error(
                    "Refusing to overwrite existing file: " + path.string());
            }

            std::ofstream out(path);
            if (!out.is_open())
            {
                throw std::runtime_error(
                    "Unable to open file for writing: " + path.string());
            }

            out << contents;
            out.flush();
            if (!out.good())
            {
                throw std::runtime_error(
                    "Unable to write file: " + path.string());
            }
        }

        std::string read_text_file(const std::filesystem::path& path)
        {
            std::ifstream in(path);
            if (!in.is_open())
            {
                throw std::runtime_error(
                    "Unable to open file for reading: " + path.string());
            }

            std::ostringstream contents;
            contents << in.rdbuf();
            if (!in.good() && !in.eof())
            {
                throw std::runtime_error(
                    "Unable to read file: " + path.string());
            }

            return contents.str();
        }

        std::string trim_ascii(const std::string& raw)
        {
            size_t start = 0;
            while (start < raw.size() &&
                   std::isspace(static_cast<unsigned char>(raw[start])) != 0)
            {
                ++start;
            }

            size_t end = raw.size();
            while (end > start &&
                   std::isspace(static_cast<unsigned char>(raw[end - 1])) != 0)
            {
                --end;
            }

            return raw.substr(start, end - start);
        }

        uint32_t parse_bounded_uint(
            const std::string& raw,
            uint32_t min_value,
            uint32_t max_value,
            const char* field_name)
        {
            const std::string trimmed = trim_ascii(raw);
            char* end = nullptr;
            const unsigned long parsed =
                std::strtoul(trimmed.c_str(), &end, 10);
            if (end == trimmed.c_str() || *end != '\0' ||
                parsed < static_cast<unsigned long>(min_value) ||
                parsed > static_cast<unsigned long>(max_value))
            {
                throw std::runtime_error(
                    std::string("Invalid ") + field_name);
            }

            return static_cast<uint32_t>(parsed);
        }

        std::vector<unsigned char> serialize_party_private_state(
            const LocalSignerPrivateState& state)
        {
            if (state.stateful_chain_cache_share.size() !=
                CHAIN_CACHE_SHARE_SIZE)
            {
                throw std::runtime_error(
                    "Unexpected party chain-cache share size");
            }

            std::vector<unsigned char> party(PARTY_FILE_SIZE);
            size_t offset = 0;
            memcpy(
                party.data() + offset,
                state.secret_shares.wots_start_share_seed.data(),
                N);
            offset += N;
            memcpy(
                party.data() + offset,
                state.secret_shares.stateless_seed_share.data(),
                N);
            offset += N;
            memcpy(
                party.data() + offset,
                state.secret_shares.prf_share.data(),
                N);
            offset += N;
            memcpy(
                party.data() + offset,
                state.secret_shares.pk_seed_share.data(),
                N);
            offset += N;
            memcpy(
                party.data() + offset,
                state.stateful_chain_cache_share.data(),
                CHAIN_CACHE_SHARE_SIZE);
            return party;
        }

        LocalSignerPrivateState deserialize_party_private_state(
            const std::vector<unsigned char>& party,
            uint32_t party_index,
            const std::string& key_id,
            const std::filesystem::path& directory)
        {
            validate_party_index(party_index);
            if (party.size() != PARTY_FILE_SIZE)
            {
                throw std::runtime_error("Unexpected private state file size");
            }

            LocalSignerPrivateState state;
            state.party_index = party_index;
            state.key_id = key_id;
            state.state_store_path = (directory / "stateful.state").string();
            state.stateless_store_path = (directory / "stateless.state").string();

            size_t offset = 0;
            memcpy(
                state.secret_shares.wots_start_share_seed.data(),
                party.data() + offset,
                N);
            offset += N;
            memcpy(
                state.secret_shares.stateless_seed_share.data(),
                party.data() + offset,
                N);
            offset += N;
            memcpy(
                state.secret_shares.prf_share.data(),
                party.data() + offset,
                N);
            offset += N;
            memcpy(
                state.secret_shares.pk_seed_share.data(),
                party.data() + offset,
                N);
            offset += N;
            state.stateful_chain_cache_share.assign(
                party.data() + offset,
                party.data() + offset + CHAIN_CACHE_SHARE_SIZE);
            return state;
        }

        std::vector<unsigned char> serialize_shared_public_setup(
            const SharedPublicSetup& setup)
        {
            if (setup.public_artifacts.stateful_chain_commitments.size() !=
                    CHAIN_COMMITMENTS_SIZE ||
                setup.public_artifacts.stateful_leaves.size() !=
                    STATEFUL_LEAVES_SIZE ||
                setup.public_artifacts.stateful_auth_cache.size() !=
                    STATEFUL_AUTH_CACHE_SIZE ||
                setup.public_artifacts.top_stateless_leaves.size() !=
                    TOP_STATELESS_LEAVES_SIZE)
            {
                throw std::runtime_error("Unexpected public-artifact size");
            }

            std::vector<unsigned char> public_data(PUBLIC_FILE_SIZE);
            size_t offset = 0;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.pk.seed.data(),
                N);
            offset += N;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.pk.root.data(),
                N);
            offset += N;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.sf.data(),
                N);
            offset += N;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.sl.data(),
                N);
            offset += N;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.stateful_chain_commitments.data(),
                CHAIN_COMMITMENTS_SIZE);
            offset += CHAIN_COMMITMENTS_SIZE;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.stateful_leaves.data(),
                STATEFUL_LEAVES_SIZE);
            offset += STATEFUL_LEAVES_SIZE;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.stateful_auth_cache.data(),
                STATEFUL_AUTH_CACHE_SIZE);
            offset += STATEFUL_AUTH_CACHE_SIZE;
            memcpy(
                public_data.data() + offset,
                setup.public_artifacts.top_stateless_leaves.data(),
                TOP_STATELESS_LEAVES_SIZE);
            return public_data;
        }

        SharedPublicSetup deserialize_shared_public_setup(
            const std::vector<unsigned char>& public_data,
            LocalSimulatorMode mode,
            uint32_t max_stateful_q,
            const std::string& declared_key_id)
        {
            if (public_data.size() != PUBLIC_FILE_SIZE)
            {
                throw std::runtime_error("Unexpected public state file size");
            }

            SharedPublicSetup setup;
            setup.mode = mode;
            setup.max_stateful_q = max_stateful_q;

            size_t offset = 0;
            memcpy(
                setup.public_artifacts.pk.seed.data(),
                public_data.data() + offset,
                N);
            offset += N;
            memcpy(
                setup.public_artifacts.pk.root.data(),
                public_data.data() + offset,
                N);
            offset += N;
            memcpy(
                setup.public_artifacts.sf.data(),
                public_data.data() + offset,
                N);
            offset += N;
            memcpy(
                setup.public_artifacts.sl.data(),
                public_data.data() + offset,
                N);
            offset += N;
            memcpy(
                setup.public_artifacts.stateful_chain_commitments.data(),
                public_data.data() + offset,
                CHAIN_COMMITMENTS_SIZE);
            offset += CHAIN_COMMITMENTS_SIZE;
            memcpy(
                setup.public_artifacts.stateful_leaves.data(),
                public_data.data() + offset,
                STATEFUL_LEAVES_SIZE);
            offset += STATEFUL_LEAVES_SIZE;
            memcpy(
                setup.public_artifacts.stateful_auth_cache.data(),
                public_data.data() + offset,
                STATEFUL_AUTH_CACHE_SIZE);
            offset += STATEFUL_AUTH_CACHE_SIZE;
            memcpy(
                setup.public_artifacts.top_stateless_leaves.data(),
                public_data.data() + offset,
                TOP_STATELESS_LEAVES_SIZE);

            setup.key_id = public_key_id_hex(
                setup.public_artifacts.pk.seed.data(),
                setup.public_artifacts.pk.root.data());
            if (!declared_key_id.empty() && declared_key_id != setup.key_id)
            {
                throw std::runtime_error(
                    "Public setup key id does not match pk_seed/pk_root");
            }
            return setup;
        }
    }

    SharedPublicSetup extract_shared_public_setup(
        const LocalSimulatorSetup& setup)
    {
        SharedPublicSetup shared;
        shared.key_id = setup.key_id;
        shared.mode = setup.mode;
        shared.max_stateful_q = setup.max_stateful_q;
        shared.public_artifacts = setup.public_artifacts;
        return shared;
    }

    LocalSignerPrivateState extract_local_signer_private_state(
        const LocalSimulatorSetup& setup,
        uint32_t party_index)
    {
        validate_party_index(party_index);

        LocalSignerPrivateState state;
        state.party_index = party_index;
        state.key_id = setup.key_id;
        const auto& source = (party_index == 0) ? setup.party0 : setup.party1;
        state.secret_shares = source.secret_shares;
        state.stateful_chain_cache_share = source.stateful_chain_cache_share;
        return state;
    }

    void save_local_simulator_setup(
        const std::string& directory,
        const LocalSimulatorSetup& setup)
    {
        const std::filesystem::path dir(directory);
        std::filesystem::create_directories(dir);

        const auto party0 =
            serialize_party_private_state(
                extract_local_signer_private_state(setup, 0));
        const auto party1 =
            serialize_party_private_state(
                extract_local_signer_private_state(setup, 1));
        const auto public_data =
            serialize_shared_public_setup(extract_shared_public_setup(setup));

        write_exact_file(dir / "party0.bin", party0.data(), party0.size());
        write_exact_file(dir / "party1.bin", party1.data(), party1.size());
        write_exact_file(
            dir / "public.bin",
            public_data.data(),
            public_data.size());
        write_text_file(
            dir / "mode.txt",
            local_simulator_mode_name(setup.mode) + "\n");
        write_text_file(
            dir / "max_stateful_q.txt",
            std::to_string(setup.max_stateful_q) + "\n");
        touch_empty_file(dir / "party0.log");
        touch_empty_file(dir / "party1.log");
        touch_empty_file(dir / "party0.stateless.log");
        touch_empty_file(dir / "party1.stateless.log");

        StatefulSigningStore store0((dir / "party0.log").string());
        StatefulSigningStore store1((dir / "party1.log").string());
        StatefulSigningStore stateless_store0(
            (dir / "party0.stateless.log").string());
        StatefulSigningStore stateless_store1(
            (dir / "party1.stateless.log").string());
        store0.initialize_key(setup.key_id);
        store1.initialize_key(setup.key_id);
        stateless_store0.initialize_key(setup.key_id);
        stateless_store1.initialize_key(setup.key_id);
    }

    LocalSimulatorSetup load_local_simulator_setup(const std::string& directory)
    {
        const std::filesystem::path dir(directory);
        const auto public_data = read_exact_file(dir / "public.bin", PUBLIC_FILE_SIZE);
        const auto mode =
            parse_local_simulator_mode(read_text_file(dir / "mode.txt"));
        const auto max_stateful_q = parse_bounded_uint(
            read_text_file(dir / "max_stateful_q.txt"),
            1,
            HSF + 1,
            "max_stateful_q.txt");

        const auto shared = deserialize_shared_public_setup(
            public_data,
            mode,
            max_stateful_q,
            std::string());
        const auto party0 = deserialize_party_private_state(
            read_exact_file(dir / "party0.bin", PARTY_FILE_SIZE),
            0,
            shared.key_id,
            dir);
        const auto party1 = deserialize_party_private_state(
            read_exact_file(dir / "party1.bin", PARTY_FILE_SIZE),
            1,
            shared.key_id,
            dir);

        LocalSimulatorSetup setup;
        setup.key_id = shared.key_id;
        setup.mode = shared.mode;
        setup.max_stateful_q = shared.max_stateful_q;
        setup.public_artifacts = shared.public_artifacts;
        setup.party0.secret_shares = party0.secret_shares;
        setup.party0.stateful_chain_cache_share =
            party0.stateful_chain_cache_share;
        setup.party0.state_log_path = (dir / "party0.log").string();
        setup.party0.stateless_log_path =
            (dir / "party0.stateless.log").string();
        setup.party1.secret_shares = party1.secret_shares;
        setup.party1.stateful_chain_cache_share =
            party1.stateful_chain_cache_share;
        setup.party1.state_log_path = (dir / "party1.log").string();
        setup.party1.stateless_log_path =
            (dir / "party1.stateless.log").string();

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
        out << "pk_seed="
            << bytes_to_hex(
                   setup.public_artifacts.pk.seed.data(),
                   setup.public_artifacts.pk.seed.size())
            << "\n";
        out << "pk_root="
            << bytes_to_hex(
                   setup.public_artifacts.pk.root.data(),
                   setup.public_artifacts.pk.root.size())
            << "\n";
        out << "next_q_party0=" << store0.next_q() << "\n";
        out << "next_q_party1=" << store1.next_q() << "\n";
        out << "sessions_party0=" << store0.sessions().size() << "\n";
        out << "sessions_party1=" << store1.sessions().size() << "\n";
        out << "stateless_sessions_party0="
            << stateless_store0.sessions().size() << "\n";
        out << "stateless_sessions_party1="
            << stateless_store1.sessions().size() << "\n";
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
            out << "active_stateless_sid_party0="
                << stateless_store0.active_session()->sid << "\n";
        }
        if (stateless_store1.active_session().has_value())
        {
            out << "active_stateless_sid_party1="
                << stateless_store1.active_session()->sid << "\n";
        }

        return out.str();
    }

    void save_shared_public_setup(
        const std::string& directory,
        const SharedPublicSetup& setup)
    {
        const std::filesystem::path dir(directory);
        std::filesystem::create_directories(dir);

        const auto public_data = serialize_shared_public_setup(setup);
        write_exact_file(
            dir / "public.bin",
            public_data.data(),
            public_data.size());
        write_text_file(
            dir / "mode.txt",
            local_simulator_mode_name(setup.mode) + "\n");
        write_text_file(
            dir / "max_stateful_q.txt",
            std::to_string(setup.max_stateful_q) + "\n");
        write_text_file(dir / "key_id.txt", setup.key_id + "\n");
    }

    void save_shared_public_setup(
        const std::string& directory,
        const LocalSimulatorSetup& setup)
    {
        save_shared_public_setup(directory, extract_shared_public_setup(setup));
    }

    SharedPublicSetup load_shared_public_setup(const std::string& directory)
    {
        const std::filesystem::path dir(directory);
        const auto declared_key_id = trim_ascii(read_text_file(dir / "key_id.txt"));
        return deserialize_shared_public_setup(
            read_exact_file(dir / "public.bin", PUBLIC_FILE_SIZE),
            parse_local_simulator_mode(read_text_file(dir / "mode.txt")),
            parse_bounded_uint(
                read_text_file(dir / "max_stateful_q.txt"),
                1,
                HSF + 1,
                "max_stateful_q.txt"),
            declared_key_id);
    }

    std::string shared_public_setup_inspect(const std::string& directory)
    {
        const auto shared = load_shared_public_setup(directory);
        std::ostringstream out;
        out << "directory=" << directory << "\n";
        out << "mode=" << local_simulator_mode_name(shared.mode) << "\n";
        out << "max_stateful_q=" << shared.max_stateful_q << "\n";
        out << "key_id=" << shared.key_id << "\n";
        out << "pk_seed="
            << bytes_to_hex(
                   shared.public_artifacts.pk.seed.data(),
                   shared.public_artifacts.pk.seed.size())
            << "\n";
        out << "pk_root="
            << bytes_to_hex(
                   shared.public_artifacts.pk.root.data(),
                   shared.public_artifacts.pk.root.size())
            << "\n";
        return out.str();
    }

    void save_local_signer_private_state(
        const std::string& directory,
        const LocalSignerPrivateState& state)
    {
        validate_party_index(state.party_index);
        const std::filesystem::path dir(directory);
        std::filesystem::create_directories(dir);

        const auto party = serialize_party_private_state(state);
        write_exact_file(dir / "private.bin", party.data(), party.size());
        write_text_file(
            dir / "party_index.txt",
            std::to_string(state.party_index) + "\n");
        write_text_file(dir / "key_id.txt", state.key_id + "\n");
        WatermarkSigningStore stateful_store((dir / "stateful.state").string());
        WatermarkSigningStore stateless_store((dir / "stateless.state").string());
        stateful_store.initialize_key(state.key_id);
        stateless_store.initialize_key(state.key_id);
    }

    void save_local_signer_private_state(
        const std::string& directory,
        const LocalSimulatorSetup& setup,
        uint32_t party_index)
    {
        save_local_signer_private_state(
            directory,
            extract_local_signer_private_state(setup, party_index));
    }

    LocalSignerPrivateState load_local_signer_private_state(
        const std::string& directory)
    {
        const std::filesystem::path dir(directory);
        const auto party_index = parse_bounded_uint(
            read_text_file(dir / "party_index.txt"),
            0,
            1,
            "party_index.txt");
        const auto key_id = trim_ascii(read_text_file(dir / "key_id.txt"));
        auto state = deserialize_party_private_state(
            read_exact_file(dir / "private.bin", PARTY_FILE_SIZE),
            party_index,
            key_id,
            dir);

        WatermarkSigningStore stateful_store(state.state_store_path);
        WatermarkSigningStore stateless_store(state.stateless_store_path);
        stateful_store.initialize_key(state.key_id);
        stateless_store.initialize_key(state.key_id);
        return state;
    }

    std::string local_signer_private_state_inspect(const std::string& directory)
    {
        const auto state = load_local_signer_private_state(directory);
        WatermarkSigningStore stateful_store(state.state_store_path);
        WatermarkSigningStore stateless_store(state.stateless_store_path);

        std::ostringstream out;
        out << "directory=" << directory << "\n";
        out << "party_index=" << state.party_index << "\n";
        out << "key_id=" << state.key_id << "\n";
        out << "watermark_q=" << stateful_store.watermark_q() << "\n";
        out << "next_q=" << stateful_store.next_q() << "\n";
        out << "stateless_watermark_q=" << stateless_store.watermark_q()
            << "\n";
        out << "stateless_next_q=" << stateless_store.next_q() << "\n";
        if (stateful_store.pending_session().has_value())
        {
            out << "pending_sid="
                << stateful_store.pending_session()->sid << "\n";
        }
        if (stateless_store.pending_session().has_value())
        {
            out << "pending_stateless_sid="
                << stateless_store.pending_session()->sid << "\n";
        }
        return out.str();
    }

    void save_split_local_simulator_setup(
        const std::string& public_directory,
        const std::string& party0_directory,
        const std::string& party1_directory,
        const LocalSimulatorSetup& setup)
    {
        save_shared_public_setup(public_directory, setup);
        save_local_signer_private_state(party0_directory, setup, 0);
        save_local_signer_private_state(party1_directory, setup, 1);
    }

    LocalSignerSetup load_local_signer_setup(
        const std::string& public_directory,
        const std::string& private_directory)
    {
        LocalSignerSetup setup;
        setup.shared = load_shared_public_setup(public_directory);
        setup.local = load_local_signer_private_state(private_directory);
        if (setup.local.key_id != setup.shared.key_id)
        {
            throw std::runtime_error(
                "Private signer state key id does not match public setup");
        }
        return setup;
    }

    std::string local_signer_setup_inspect(
        const std::string& public_directory,
        const std::string& private_directory)
    {
        const auto setup = load_local_signer_setup(
            public_directory,
            private_directory);
        WatermarkSigningStore stateful_store(setup.local.state_store_path);
        WatermarkSigningStore stateless_store(setup.local.stateless_store_path);

        std::ostringstream out;
        out << "public_directory=" << public_directory << "\n";
        out << "private_directory=" << private_directory << "\n";
        out << "party_index=" << setup.local.party_index << "\n";
        out << "mode=" << local_simulator_mode_name(setup.shared.mode) << "\n";
        out << "max_stateful_q=" << setup.shared.max_stateful_q << "\n";
        out << "key_id=" << setup.shared.key_id << "\n";
        out << "pk_seed="
            << bytes_to_hex(
                   setup.shared.public_artifacts.pk.seed.data(),
                   setup.shared.public_artifacts.pk.seed.size())
            << "\n";
        out << "pk_root="
            << bytes_to_hex(
                   setup.shared.public_artifacts.pk.root.data(),
                   setup.shared.public_artifacts.pk.root.size())
            << "\n";
        out << "watermark_q=" << stateful_store.watermark_q() << "\n";
        out << "next_q=" << stateful_store.next_q() << "\n";
        out << "stateless_watermark_q=" << stateless_store.watermark_q()
            << "\n";
        out << "stateless_next_q=" << stateless_store.next_q() << "\n";
        if (stateful_store.pending_session().has_value())
        {
            out << "pending_sid="
                << stateful_store.pending_session()->sid << "\n";
        }
        if (stateless_store.pending_session().has_value())
        {
            out << "pending_stateless_sid="
                << stateless_store.pending_session()->sid << "\n";
        }
        return out.str();
    }
}
