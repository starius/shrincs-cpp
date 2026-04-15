#ifndef MPC_WATERMARK_STORE_H
#define MPC_WATERMARK_STORE_H

#include <cstdint>
#include <optional>
#include <string>

namespace MPC
{
    struct PendingSessionRecord
    {
        std::string sid;
        uint32_t q = 0;
        std::string message_hash;
        std::optional<std::string> transcript_hash;
    };

    class WatermarkSigningStore
    {
        public:
            explicit WatermarkSigningStore(const std::string& path);

            void initialize_key(const std::string& key_id);
            void reserve(
                const std::string& sid,
                uint32_t q,
                const std::string& message_hash);
            void bind_transcript(
                const std::string& sid,
                const std::string& transcript_hash);
            void consume(const std::string& sid);
            void burn(const std::string& sid);
            void burn_pending();

            const std::optional<std::string>& key_id() const;
            uint32_t watermark_q() const;
            uint32_t next_q() const;
            const std::optional<PendingSessionRecord>& pending_session() const;

        private:
            std::string path_;
            std::optional<std::string> key_id_;
            uint32_t watermark_q_ = 0;
            std::optional<PendingSessionRecord> pending_session_;

            void load();
            void store() const;
    };
}

#endif
