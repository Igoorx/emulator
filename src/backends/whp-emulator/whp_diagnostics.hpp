#pragma once

#include <WinHvPlatform.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <thread>

#include <cpu_diagnostics.hpp>

namespace sogen::whp
{
    class whp_diagnostics
    {
      public:
        using cancel_callback = std::function<void()>;

        struct run
        {
            std::chrono::steady_clock::time_point start{};
            bool watchdog_cancel{};
        };

        void start(cancel_callback cancel);
        void stop();
        void set_long_run_sample_callback(long_run_sample_callback callback);
        run begin_run();
        bool finish_run(run& state, const WHV_RUN_VP_EXIT_CONTEXT& exit_context);
        void report_long_run_sample(uint64_t rip, std::chrono::milliseconds elapsed, uint64_t rcx, uint64_t rsi, uint64_t rdi,
                                    uint64_t rsp);

      private:
        std::atomic_bool stop_watchdog_ = false;
        std::atomic_bool run_active_ = false;
        std::atomic_bool cancel_requested_ = false;
        std::atomic<int64_t> run_start_ticks_ = 0;
        std::thread watchdog_{};
        cancel_callback cancel_{};
        long_run_sample_callback sample_callback_{};

        void watchdog_loop();
    };
}
