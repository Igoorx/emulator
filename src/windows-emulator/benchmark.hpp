#pragma once
#define SOGEN_BENCHMARK
#ifdef SOGEN_BENCHMARK
#include "std_include.hpp"

#include <arch_emulator.hpp>
#include <optional>
#include <compare>
#include <span>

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

    struct waitable_object_id
    {
        uint64_t type{};
        uint64_t index{};
        uint64_t pseudo{};

        friend auto operator<=>(const waitable_object_id&, const waitable_object_id&) = default;
    };

    enum class waitable_signal_mode : uint8_t
    {
        sticky,
        consumable,
        counter,
    };

    void add_duration(std::string_view name, clock::duration duration);
    void add_syscall(std::string_view name, clock::duration duration);
    void mark_output(std::string_view value);
    void mark_first_frame_presented();
    void guest_thread_became_ready(uint64_t thread_id);
    void guest_thread_became_unready(uint64_t thread_id);
    std::optional<uint64_t> current_guest_thread_id();
    void guest_thread_kernel_lock_wait_started(uint64_t thread_id, clock::time_point start);
    void guest_thread_kernel_lock_wait_completed(uint64_t thread_id, clock::time_point end);
    void kernel_lock_hold_recorded(std::optional<uint64_t> guest_thread_id, clock::time_point start, clock::time_point end);
    void waitable_object_created(waitable_object_id object, waitable_signal_mode mode, uint64_t initial_signal_count = 0);
    void waitable_object_signaled(waitable_object_id object, std::optional<uint64_t> thread_id, bool was_signaled = false,
                                  uint64_t signal_count = 1, clock::time_point signaled_at = clock::now());
    void waitable_object_reset(waitable_object_id object);
    void guest_thread_wait_started(uint64_t thread_id);
    void guest_thread_wait_completed(uint64_t thread_id, std::span<const waitable_object_id> objects, std::optional<size_t> satisfied_index,
                                     bool all_objects_satisfied, bool dependency_eligible = true);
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

    class guest_thread_identity_scope
    {
      public:
        explicit guest_thread_identity_scope(uint64_t thread_id);
        ~guest_thread_identity_scope();

        guest_thread_identity_scope(guest_thread_identity_scope&&) = delete;
        guest_thread_identity_scope(const guest_thread_identity_scope&) = delete;
        guest_thread_identity_scope& operator=(guest_thread_identity_scope&&) = delete;
        guest_thread_identity_scope& operator=(const guest_thread_identity_scope&) = delete;

      private:
        std::optional<uint64_t> previous_thread_id_{};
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
