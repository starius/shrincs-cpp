#ifndef MPC_PROGRESS_H
#define MPC_PROGRESS_H

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>

namespace MPC
{
    bool setup_progress_enabled();
    std::chrono::seconds setup_progress_interval();
    void log_setup_stage_start(const std::string& stage, const std::string& detail = "");
    void log_setup_stage_finish(
        const std::string& stage,
        long long elapsed_ms,
        const std::string& detail = "");

    class ThrottledStageProgress
    {
        public:
            ThrottledStageProgress(
                std::string stage,
                uint64_t total,
                std::string unit);

            void increment(uint64_t delta = 1);
            void finish();

        private:
            void maybe_emit(uint64_t completed, bool force);

            std::string m_stage;
            uint64_t m_total;
            std::string m_unit;
            std::chrono::steady_clock::time_point m_start;
            std::atomic<uint64_t> m_completed;
            std::chrono::steady_clock::time_point m_last_emit;
            uint64_t m_last_emitted_completed;
            std::mutex m_mutex;
    };
}

#endif
