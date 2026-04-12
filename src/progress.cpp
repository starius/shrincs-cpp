#include "mpc/progress.h"

#include <cstdlib>
#include <iostream>
#include <utility>

namespace MPC
{
    namespace
    {
        std::mutex& progress_log_mutex()
        {
            static std::mutex mutex;
            return mutex;
        }

        void log_line(const std::string& line)
        {
            std::lock_guard<std::mutex> lock(progress_log_mutex());
            std::cerr << line << '\n';
        }

        std::string maybe_with_detail(
            const std::string& prefix,
            const std::string& detail)
        {
            if (detail.empty())
            {
                return prefix;
            }

            return prefix + " " + detail;
        }
    }

    bool setup_progress_enabled()
    {
        const char* raw = std::getenv("SHRINCS_SETUP_PROGRESS");
        if (raw == nullptr || *raw == '\0')
        {
            return true;
        }

        return std::string(raw) != "0";
    }

    std::chrono::seconds setup_progress_interval()
    {
        constexpr int kDefaultSeconds = 30;

        const char* raw = std::getenv("SHRINCS_SETUP_PROGRESS_INTERVAL_SEC");
        if (raw == nullptr || *raw == '\0')
        {
            return std::chrono::seconds(kDefaultSeconds);
        }

        char* end = nullptr;
        const long parsed = std::strtol(raw, &end, 10);
        if (end == raw || *end != '\0' || parsed <= 0)
        {
            return std::chrono::seconds(kDefaultSeconds);
        }

        return std::chrono::seconds(parsed);
    }

    void log_setup_stage_start(const std::string& stage, const std::string& detail)
    {
        if (!setup_progress_enabled())
        {
            return;
        }

        log_line(maybe_with_detail("[setup] stage=" + stage + " status=start", detail));
    }

    void log_setup_stage_finish(
        const std::string& stage,
        long long elapsed_ms,
        const std::string& detail)
    {
        if (!setup_progress_enabled())
        {
            return;
        }

        log_line(maybe_with_detail(
            "[setup] stage=" + stage + " status=done elapsed_ms=" +
                std::to_string(elapsed_ms),
            detail));
    }

    ThrottledStageProgress::ThrottledStageProgress(
        std::string stage,
        uint64_t total,
        std::string unit)
        : m_stage(std::move(stage)),
          m_total(total),
          m_unit(std::move(unit)),
          m_start(std::chrono::steady_clock::now()),
          m_completed(0),
          m_last_emit(m_start),
          m_last_emitted_completed(0)
    {
        if (setup_progress_enabled())
        {
            log_line(
                "[setup] stage=" + m_stage + " status=progress-start total=" +
                std::to_string(m_total) + " unit=" + m_unit);
        }
    }

    void ThrottledStageProgress::increment(uint64_t delta)
    {
        const uint64_t completed =
            m_completed.fetch_add(delta, std::memory_order_relaxed) + delta;
        maybe_emit(completed, completed >= m_total);
    }

    void ThrottledStageProgress::finish()
    {
        maybe_emit(m_completed.load(std::memory_order_relaxed), true);
    }

    void ThrottledStageProgress::maybe_emit(uint64_t completed, bool force)
    {
        if (!setup_progress_enabled())
        {
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto interval = setup_progress_interval();
        std::lock_guard<std::mutex> lock(m_mutex);

        if (completed == m_last_emitted_completed)
        {
            return;
        }
        if (!force &&
            now - m_last_emit < interval)
        {
            return;
        }

        m_last_emit = now;
        m_last_emitted_completed = completed;

        const long long elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - m_start).count();
        const uint64_t safe_total = m_total == 0 ? 1 : m_total;
        const uint64_t percent = (100 * completed) / safe_total;

        log_line(
            "[setup] stage=" + m_stage +
            " status=progress completed=" + std::to_string(completed) +
            "/" + std::to_string(m_total) +
            " unit=" + m_unit +
            " percent=" + std::to_string(percent) +
            " elapsed_ms=" + std::to_string(elapsed_ms));
    }
}
