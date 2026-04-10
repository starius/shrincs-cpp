#ifndef MPC_STATE_STORE_H
#define MPC_STATE_STORE_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace MPC
{
    enum class SessionStatus
    {
        RESERVED,
        CONSUMED,
        BURNED
    };

    struct SessionRecord
    {
        std::string sid;
        uint32_t q;
        std::string message_hash;
        std::optional<std::string> transcript_hash;
        SessionStatus status;
    };

    class StatefulSigningStore
    {
        public:
            explicit StatefulSigningStore(const std::string& log_path);

            void initialize_key(const std::string& key_id);
            void reserve(const std::string& sid, uint32_t q, const std::string& message_hash);
            void bind_transcript(const std::string& sid, const std::string& transcript_hash);
            void consume(const std::string& sid);
            void burn(const std::string& sid);

            const std::optional<std::string>& key_id() const;
            uint32_t next_q() const;
            std::optional<SessionRecord> active_session() const;
            const std::vector<SessionRecord>& sessions() const;

        private:
            std::string log_path_;
            std::optional<std::string> key_id_;
            std::vector<SessionRecord> sessions_;

            void load();
            void append_line(const std::string& line);
            std::optional<size_t> find_session_index(const std::string& sid) const;
    };
}

#endif
