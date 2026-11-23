#pragma once
#define SOGEN_BENCHMARK
#ifdef SOGEN_BENCHMARK
#include "std_include.hpp"

#include <arch_emulator.hpp>
#include <optional>

namespace sogen
{
    class logger;
    class memory_manager;
    class module_manager;
    class ui_backend;
}

namespace sogen::benchmark
{
    using clock = std::chrono::steady_clock;

    enum class phase : uint8_t
    {
        startup,
        after_first_frame,
    };

    void add_duration(std::string_view name, clock::duration duration);
    void add_syscall(std::string_view name, clock::duration duration);
    void mark_output(std::string_view value);
    void mark_first_frame_presented();
    void guest_thread_became_ready(uint64_t thread_id);
    void guest_thread_became_unready(uint64_t thread_id);
    void install_long_run_sample_logger(x86_64_emulator& emu, module_manager& modules, memory_manager& memory, logger& log);
    std::unique_ptr<ui_backend> wrap_ui_backend(std::unique_ptr<ui_backend> inner);

    class guest_thread_scope
    {
      public:
        explicit guest_thread_scope(uint64_t thread_id);
        ~guest_thread_scope();

        guest_thread_scope(guest_thread_scope&&) = delete;
        guest_thread_scope(const guest_thread_scope&) = delete;
        guest_thread_scope& operator=(guest_thread_scope&&) = delete;
        guest_thread_scope& operator=(const guest_thread_scope&) = delete;

      private:
        std::optional<uint64_t> previous_thread_id_{};
        uint64_t thread_id_{};
    };

    class scoped_timer
    {
      public:
        explicit scoped_timer(std::string_view name);
        ~scoped_timer();

        scoped_timer(scoped_timer&&) = delete;
        scoped_timer(const scoped_timer&) = delete;
        scoped_timer& operator=(scoped_timer&&) = delete;
        scoped_timer& operator=(const scoped_timer&) = delete;

      private:
        std::string_view name_;
        clock::time_point start_;
        phase phase_{};
        uint64_t timeline_event_id_{};
    };

    class syscall_timer
    {
      public:
        explicit syscall_timer(std::string_view name);
        ~syscall_timer();

        syscall_timer(syscall_timer&&) = delete;
        syscall_timer(const syscall_timer&) = delete;
        syscall_timer& operator=(syscall_timer&&) = delete;
        syscall_timer& operator=(const syscall_timer&) = delete;

      private:
        std::string_view name_;
        clock::time_point start_;
        phase phase_{};
        uint64_t timeline_event_id_{};
    };
}
#endif
