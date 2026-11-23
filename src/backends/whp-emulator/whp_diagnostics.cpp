#include "platform/platform.hpp"
#include "whp_diagnostics.hpp"

#include <utility>

namespace sogen::whp
{
    namespace
    {
        constexpr auto long_whp_run_threshold = std::chrono::milliseconds{25};
        constexpr auto long_whp_run_poll_interval = std::chrono::milliseconds{1};
    }

    void whp_diagnostics::start(cancel_callback cancel)
    {
        this->cancel_ = std::move(cancel);
        this->stop_watchdog_ = false;
        this->watchdog_ = std::thread([this] { this->watchdog_loop(); });
    }

    void whp_diagnostics::stop()
    {
        this->stop_watchdog_ = true;
        if (this->watchdog_.joinable())
        {
            this->watchdog_.join();
        }
    }

    void whp_diagnostics::set_long_run_sample_callback(long_run_sample_callback callback)
    {
        this->sample_callback_ = std::move(callback);
    }

    whp_diagnostics::run whp_diagnostics::begin_run()
    {
        run state{.start = std::chrono::steady_clock::now()};
        this->cancel_requested_ = false;
        this->run_start_ticks_ = state.start.time_since_epoch().count();
        this->run_active_ = true;
        return state;
    }

    bool whp_diagnostics::finish_run(run& state, const WHV_RUN_VP_EXIT_CONTEXT& exit_context)
    {
        this->run_active_ = false;
        this->run_start_ticks_ = 0;
        state.watchdog_cancel = this->cancel_requested_.exchange(false);
        (void)exit_context;
        return state.watchdog_cancel;
    }

    void whp_diagnostics::report_long_run_sample(const uint64_t rip, const std::chrono::milliseconds elapsed, const uint64_t rcx,
                                                 const uint64_t rsi, const uint64_t rdi, const uint64_t rsp)
    {
        if (this->sample_callback_)
        {
            this->sample_callback_(long_run_sample{
                .instruction_pointer = rip,
                .elapsed = elapsed,
                .rcx = rcx,
                .rsi = rsi,
                .rdi = rdi,
                .rsp = rsp,
            });
        }
    }

    void whp_diagnostics::watchdog_loop()
    {
        while (!this->stop_watchdog_)
        {
            std::this_thread::sleep_for(long_whp_run_poll_interval);

            if (!this->run_active_)
            {
                continue;
            }

            const auto start_ticks = this->run_start_ticks_.load();
            if (start_ticks == 0)
            {
                continue;
            }

            const auto started = std::chrono::steady_clock::time_point{std::chrono::steady_clock::duration{start_ticks}};
            if ((std::chrono::steady_clock::now() - started) < long_whp_run_threshold)
            {
                continue;
            }

            if (!this->cancel_requested_.exchange(true) && this->cancel_)
            {
                this->cancel_();
            }
        }
    }
}
