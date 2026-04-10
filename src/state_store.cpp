#include "mpc/state_store.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace MPC
{
    namespace
    {
        std::string status_to_string(SessionStatus status)
        {
            switch (status)
            {
                case SessionStatus::RESERVED:
                    return "reserved";
                case SessionStatus::CONSUMED:
                    return "consumed";
                case SessionStatus::BURNED:
                    return "burned";
            }

            throw std::runtime_error("Unknown session status");
        }

        SessionStatus status_from_string(const std::string& value)
        {
            if (value == "reserved")
            {
                return SessionStatus::RESERVED;
            }
            if (value == "consumed")
            {
                return SessionStatus::CONSUMED;
            }
            if (value == "burned")
            {
                return SessionStatus::BURNED;
            }

            throw std::runtime_error("Unknown session status");
        }

        bool is_terminal(SessionStatus status)
        {
            return status == SessionStatus::CONSUMED || status == SessionStatus::BURNED;
        }

        SessionRecord& require_reserved_session(std::vector<SessionRecord>& sessions, const std::optional<size_t>& index)
        {
            if (!index.has_value())
            {
                throw std::runtime_error("Unknown session id");
            }
            if (sessions[*index].status != SessionStatus::RESERVED)
            {
                throw std::runtime_error("Only reserved sessions can be updated");
            }

            return sessions[*index];
        }
    }

    StatefulSigningStore::StatefulSigningStore(const std::string& log_path) : log_path_(log_path)
    {
        load();
    }

    void StatefulSigningStore::initialize_key(const std::string& key_id)
    {
        if (key_id.empty())
        {
            throw std::runtime_error("Key id must not be empty");
        }

        if (key_id_.has_value())
        {
            if (*key_id_ != key_id)
            {
                throw std::runtime_error("State log key id mismatch");
            }
            return;
        }

        append_line("key " + key_id);
        key_id_ = key_id;
    }

    void StatefulSigningStore::reserve(const std::string& sid, uint32_t q, const std::string& message_hash)
    {
        if (sid.empty())
        {
            throw std::runtime_error("Session id must not be empty");
        }
        if (message_hash.empty())
        {
            throw std::runtime_error("Message hash must not be empty");
        }
        if (find_session_index(sid).has_value())
        {
            throw std::runtime_error("Session id already exists");
        }

        auto active = active_session();
        if (active.has_value())
        {
            throw std::runtime_error("Another session is already reserved");
        }

        if (q != next_q())
        {
            throw std::runtime_error("Reservation must use the next available q");
        }

        SessionRecord record{sid, q, message_hash, std::nullopt, SessionStatus::RESERVED};
        append_line(status_to_string(record.status) + " " + sid + " " + std::to_string(q) + " " + message_hash);
        sessions_.push_back(record);
    }

    void StatefulSigningStore::bind_transcript(const std::string& sid, const std::string& transcript_hash)
    {
        if (transcript_hash.empty())
        {
            throw std::runtime_error("Transcript hash must not be empty");
        }

        auto index = find_session_index(sid);
        auto& session = require_reserved_session(sessions_, index);
        if (session.transcript_hash.has_value())
        {
            throw std::runtime_error("Transcript hash already bound");
        }

        append_line("transcript " + sid + " " + transcript_hash);
        session.transcript_hash = transcript_hash;
    }

    void StatefulSigningStore::consume(const std::string& sid)
    {
        auto index = find_session_index(sid);
        auto& session = require_reserved_session(sessions_, index);

        append_line(status_to_string(SessionStatus::CONSUMED) + " " + sid);
        session.status = SessionStatus::CONSUMED;
    }

    void StatefulSigningStore::burn(const std::string& sid)
    {
        auto index = find_session_index(sid);
        auto& session = require_reserved_session(sessions_, index);

        append_line(status_to_string(SessionStatus::BURNED) + " " + sid);
        session.status = SessionStatus::BURNED;
    }

    const std::optional<std::string>& StatefulSigningStore::key_id() const
    {
        return key_id_;
    }

    uint32_t StatefulSigningStore::next_q() const
    {
        uint32_t max_q = 0;
        for (const auto& session : sessions_)
        {
            if (session.q > max_q)
            {
                max_q = session.q;
            }
        }

        return max_q + 1;
    }

    std::optional<SessionRecord> StatefulSigningStore::active_session() const
    {
        for (const auto& session : sessions_)
        {
            if (session.status == SessionStatus::RESERVED)
            {
                return session;
            }
        }

        return std::nullopt;
    }

    const std::vector<SessionRecord>& StatefulSigningStore::sessions() const
    {
        return sessions_;
    }

    void StatefulSigningStore::load()
    {
        sessions_.clear();
        key_id_ = std::nullopt;

        if (!std::filesystem::exists(log_path_))
        {
            return;
        }

        std::ifstream in(log_path_);
        if (!in.is_open())
        {
            throw std::runtime_error("Unable to open state log");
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
                    throw std::runtime_error("Malformed key line in state log");
                }
                if (key_id_.has_value())
                {
                    throw std::runtime_error("State log repeats key metadata");
                }
                if (!sessions_.empty())
                {
                    throw std::runtime_error("State log key metadata must appear before sessions");
                }

                key_id_ = key_id;
                continue;
            }
            if (op == "reserved")
            {
                SessionRecord record;
                parser >> record.sid >> record.q >> record.message_hash;
                record.transcript_hash = std::nullopt;
                record.status = SessionStatus::RESERVED;

                if (record.sid.empty() || record.message_hash.empty() || parser.fail())
                {
                    throw std::runtime_error("Malformed reservation line in state log");
                }
                if (find_session_index(record.sid).has_value())
                {
                    throw std::runtime_error("Duplicate session id in state log");
                }
                if (active_session().has_value())
                {
                    throw std::runtime_error("State log contains multiple active sessions");
                }
                if (record.q != next_q())
                {
                    throw std::runtime_error("State log contains a non-sequential q reservation");
                }

                sessions_.push_back(record);
                continue;
            }
            if (op == "transcript")
            {
                std::string sid;
                std::string transcript_hash;
                parser >> sid >> transcript_hash;
                if (sid.empty() || transcript_hash.empty() || parser.fail())
                {
                    throw std::runtime_error("Malformed transcript line in state log");
                }

                auto index = find_session_index(sid);
                auto& session = require_reserved_session(sessions_, index);
                if (session.transcript_hash.has_value())
                {
                    throw std::runtime_error("State log repeats a transcript binding");
                }

                session.transcript_hash = transcript_hash;
                continue;
            }

            SessionStatus status = status_from_string(op);

            std::string sid;
            parser >> sid;
            if (sid.empty() || parser.fail())
            {
                throw std::runtime_error("Malformed terminal line in state log");
            }

            auto index = find_session_index(sid);
            if (!index.has_value())
            {
                throw std::runtime_error("State log references an unknown session");
            }
            if (is_terminal(sessions_[*index].status))
            {
                throw std::runtime_error("State log repeats a terminal transition");
            }

            sessions_[*index].status = status;
        }
    }

    void StatefulSigningStore::append_line(const std::string& line)
    {
        std::filesystem::path path(log_path_);
        if (!path.parent_path().empty())
        {
            std::filesystem::create_directories(path.parent_path());
        }

        std::ofstream out(log_path_, std::ios::app);
        if (!out.is_open())
        {
            throw std::runtime_error("Unable to append to state log");
        }

        out << line << "\n";
        out.flush();

        if (!out.good())
        {
            throw std::runtime_error("Failed to flush state log");
        }
    }

    std::optional<size_t> StatefulSigningStore::find_session_index(const std::string& sid) const
    {
        for (size_t i = 0; i < sessions_.size(); i++)
        {
            if (sessions_[i].sid == sid)
            {
                return i;
            }
        }

        return std::nullopt;
    }
}
