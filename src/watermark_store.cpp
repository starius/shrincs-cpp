#include "mpc/watermark_store.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

#include "constants.h"

namespace MPC
{
    using namespace Parameters;

    namespace
    {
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

        uint32_t parse_u32(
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
                    std::string("Malformed ") + field_name +
                    " line in watermark state");
            }

            return static_cast<uint32_t>(parsed);
        }
    }

    WatermarkSigningStore::WatermarkSigningStore(const std::string& path)
        : path_(path)
    {
        load();
    }

    void WatermarkSigningStore::initialize_key(const std::string& key_id)
    {
        if (key_id.empty())
        {
            throw std::runtime_error("Key id must not be empty");
        }

        if (key_id_.has_value())
        {
            if (*key_id_ != key_id)
            {
                throw std::runtime_error("Watermark state key id mismatch");
            }
            return;
        }

        key_id_ = key_id;
        store();
    }

    void WatermarkSigningStore::reserve(
        const std::string& sid,
        uint32_t q,
        const std::string& message_hash)
    {
        if (sid.empty())
        {
            throw std::runtime_error("Session id must not be empty");
        }
        if (message_hash.empty())
        {
            throw std::runtime_error("Message hash must not be empty");
        }
        if (pending_session_.has_value())
        {
            throw std::runtime_error("Another session is already pending");
        }
        if (q <= watermark_q_)
        {
            throw std::runtime_error("Reservation q must be above watermark_q");
        }

        pending_session_ = PendingSessionRecord{
            sid,
            q,
            message_hash,
            std::nullopt,
        };
        store();
    }

    void WatermarkSigningStore::bind_transcript(
        const std::string& sid,
        const std::string& transcript_hash)
    {
        if (!pending_session_.has_value() || pending_session_->sid != sid)
        {
            throw std::runtime_error("Unknown pending session id");
        }
        if (transcript_hash.empty())
        {
            throw std::runtime_error("Transcript hash must not be empty");
        }
        if (pending_session_->transcript_hash.has_value())
        {
            throw std::runtime_error("Transcript hash already bound");
        }

        pending_session_->transcript_hash = transcript_hash;
        store();
    }

    void WatermarkSigningStore::consume(const std::string& sid)
    {
        if (!pending_session_.has_value() || pending_session_->sid != sid)
        {
            throw std::runtime_error("Unknown pending session id");
        }

        watermark_q_ = std::max(watermark_q_, pending_session_->q);
        pending_session_ = std::nullopt;
        store();
    }

    void WatermarkSigningStore::burn(const std::string& sid)
    {
        if (!pending_session_.has_value() || pending_session_->sid != sid)
        {
            throw std::runtime_error("Unknown pending session id");
        }

        watermark_q_ = std::max(watermark_q_, pending_session_->q);
        pending_session_ = std::nullopt;
        store();
    }

    void WatermarkSigningStore::burn_pending()
    {
        if (!pending_session_.has_value())
        {
            return;
        }

        watermark_q_ = std::max(watermark_q_, pending_session_->q);
        pending_session_ = std::nullopt;
        store();
    }

    const std::optional<std::string>& WatermarkSigningStore::key_id() const
    {
        return key_id_;
    }

    uint32_t WatermarkSigningStore::watermark_q() const
    {
        return watermark_q_;
    }

    uint32_t WatermarkSigningStore::next_q() const
    {
        return watermark_q_ + 1;
    }

    const std::optional<PendingSessionRecord>&
    WatermarkSigningStore::pending_session() const
    {
        return pending_session_;
    }

    void WatermarkSigningStore::load()
    {
        key_id_ = std::nullopt;
        watermark_q_ = 0;
        pending_session_ = std::nullopt;

        if (!std::filesystem::exists(path_))
        {
            return;
        }

        std::ifstream in(path_);
        if (!in.is_open())
        {
            throw std::runtime_error("Unable to open watermark state");
        }

        std::string line;
        while (std::getline(in, line))
        {
            if (line.empty())
            {
                continue;
            }

            std::istringstream parser(line);
            std::string op;
            parser >> op;

            if (op == "key")
            {
                std::string key_id;
                parser >> key_id;
                if (key_id.empty() || parser.fail())
                {
                    throw std::runtime_error(
                        "Malformed key line in watermark state");
                }
                if (key_id_.has_value())
                {
                    throw std::runtime_error(
                        "Watermark state repeats key metadata");
                }
                key_id_ = key_id;
                continue;
            }

            if (op == "watermark")
            {
                std::string raw_q;
                parser >> raw_q;
                if (raw_q.empty() || parser.fail())
                {
                    throw std::runtime_error(
                        "Malformed watermark line in watermark state");
                }
                if (watermark_q_ != 0)
                {
                    throw std::runtime_error(
                        "Watermark state repeats watermark metadata");
                }
                watermark_q_ = parse_u32(
                    raw_q,
                    0,
                    HSF + 1,
                    "watermark");
                continue;
            }

            if (op == "pending")
            {
                PendingSessionRecord pending;
                parser >> pending.sid >> pending.q >> pending.message_hash;
                std::string transcript_hash;
                parser >> transcript_hash;
                if (pending.sid.empty() || pending.message_hash.empty() ||
                    parser.fail())
                {
                    throw std::runtime_error(
                        "Malformed pending line in watermark state");
                }
                if (pending_session_.has_value())
                {
                    throw std::runtime_error(
                        "Watermark state repeats pending session");
                }
                if (pending.q <= watermark_q_)
                {
                    throw std::runtime_error(
                        "Watermark state pending q must be above watermark");
                }
                if (!transcript_hash.empty())
                {
                    pending.transcript_hash = transcript_hash;
                }
                pending_session_ = pending;
                continue;
            }

            throw std::runtime_error("Unknown watermark state line");
        }
    }

    void WatermarkSigningStore::store() const
    {
        std::filesystem::path path(path_);
        if (!path.parent_path().empty())
        {
            std::filesystem::create_directories(path.parent_path());
        }

        const auto tmp_path = path.string() + ".tmp";
        {
            std::ofstream out(tmp_path, std::ios::trunc);
            if (!out.is_open())
            {
                throw std::runtime_error(
                    "Unable to open watermark state for writing");
            }

            if (key_id_.has_value())
            {
                out << "key " << *key_id_ << "\n";
            }
            out << "watermark " << watermark_q_ << "\n";
            if (pending_session_.has_value())
            {
                out << "pending " << pending_session_->sid << " "
                    << pending_session_->q << " "
                    << pending_session_->message_hash;
                if (pending_session_->transcript_hash.has_value())
                {
                    out << " " << *pending_session_->transcript_hash;
                }
                out << "\n";
            }
            out.flush();
            if (!out.good())
            {
                throw std::runtime_error("Failed to flush watermark state");
            }
        }

        std::filesystem::rename(tmp_path, path);
    }
}
