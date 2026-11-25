#pragma once

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <optional>
#include "adaptive_mutex.hpp"
#include <thread>

namespace sogen
{
    namespace benchmark
    {
        std::optional<uint64_t> current_guest_thread_id();
        void guest_thread_kernel_lock_wait_started(uint64_t thread_id, std::chrono::steady_clock::time_point start);
        void guest_thread_kernel_lock_wait_completed(uint64_t thread_id, std::chrono::steady_clock::time_point end);
        void kernel_lock_hold_recorded(std::optional<uint64_t> guest_thread_id, std::chrono::steady_clock::time_point start,
                                       std::chrono::steady_clock::time_point end);
    }

    // The emulator kernel lock (docs/multi-vcpu-design.md, sections 2 and 7).
    // Serializes all emulator code that touches shared kernel state: acquired at
    // every entry point (VM-exit hook callbacks, UI event delivery, scheduler
    // iterations) and released while guest code executes. Interior code asserts
    // ownership instead of re-acquiring; the lock is deliberately not recursive,
    // so nested acquisition is caught immediately in debug builds.
    class kernel_lock
    {
      public:
        struct profile_stats
        {
            uint64_t acquisitions; // total successful lock() calls
            uint64_t contended;    // acquisitions that had to block because another thread held it
            uint64_t wait_nanos;   // cumulative time spent blocked on contended acquisitions
            uint64_t held_nanos;   // cumulative time the lock was held (BEL "busy" time)
        };

        // Lock statistics are env-gated; guest-thread acquisitions also probe for contention so the timeline can mark lock waits.
        static bool profiling_enabled()
        {
            static const bool enabled = std::getenv("SOGEN_LOCK_PROFILE") != nullptr;
            return enabled;
        }

        void lock()
        {
            assert(!this->is_held_by_current_thread() && "The kernel lock is not recursive");
            const auto guest_thread_id = benchmark::current_guest_thread_id();
            std::chrono::steady_clock::time_point acquired_at{};

            if (profiling_enabled())
            {
                acquired_at = this->lock_profiled(guest_thread_id);
            }
            else if (guest_thread_id)
            {
                acquired_at = this->lock_guest_thread(*guest_thread_id);
            }
            else
            {
                this->mutex_.lock();
                acquired_at = clock::now();
            }

            this->owner_.store(std::this_thread::get_id(), std::memory_order_relaxed);
            this->held_guest_thread_id_ = guest_thread_id;
            this->held_since_ = acquired_at;
        }

        // Acquire only if the lock is free. Lets a host-owned thread touch kernel state without ever stalling
        // behind a long-running emulator operation; the caller is expected to retry later or skip the work.
        bool try_lock()
        {
            assert(!this->is_held_by_current_thread() && "The kernel lock is not recursive");

            if (!this->mutex_.try_lock())
            {
                return false;
            }

            const auto acquired_at = clock::now();
            if (profiling_enabled())
            {
                this->acquisitions_.fetch_add(1, std::memory_order_relaxed);
            }

            this->owner_.store(std::this_thread::get_id(), std::memory_order_relaxed);
            this->held_guest_thread_id_ = benchmark::current_guest_thread_id();
            this->held_since_ = acquired_at;
            return true;
        }

        void unlock()
        {
            this->owner_.store({}, std::memory_order_relaxed);
            const auto held_until = clock::now();

            if (profiling_enabled())
            {
                this->held_nanos_.fetch_add(nanos_between(this->held_since_, held_until), std::memory_order_relaxed);
            }

            const auto contended = this->waiting_threads_.load(std::memory_order_relaxed) != 0;
            const auto held_guest_thread_id = this->held_guest_thread_id_;
            const auto held_since = this->held_since_;
            this->mutex_.unlock();
            if (contended)
            {
                benchmark::kernel_lock_hold_recorded(held_guest_thread_id, held_since, held_until);
            }
        }

        bool is_held_by_current_thread() const
        {
            return this->owner_.load(std::memory_order_relaxed) == std::this_thread::get_id();
        }

        void assert_held() const
        {
            // Evaluated outside assert() so the member access survives in NDEBUG builds (where assert
            // expands to nothing); the relaxed load is otherwise dead and elided by the optimizer.
            [[maybe_unused]] const bool held = this->is_held_by_current_thread();
            assert(held && "The kernel lock must be held");
        }

        profile_stats profile() const
        {
            return {
                .acquisitions = this->acquisitions_.load(std::memory_order_relaxed),
                .contended = this->contended_.load(std::memory_order_relaxed),
                .wait_nanos = this->wait_nanos_.load(std::memory_order_relaxed),
                .held_nanos = this->held_nanos_.load(std::memory_order_relaxed),
            };
        }

      private:
        using clock = std::chrono::steady_clock;

        static uint64_t nanos_between(const clock::time_point start, const clock::time_point end)
        {
            return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());
        }

        clock::time_point lock_guest_thread(const uint64_t thread_id)
        {
            if (this->mutex_.try_lock())
            {
                return clock::now();
            }

            this->waiting_threads_.fetch_add(1, std::memory_order_relaxed);
            const auto wait_start = clock::now();
            benchmark::guest_thread_kernel_lock_wait_started(thread_id, wait_start);
            this->mutex_.lock();
            const auto acquired_at = clock::now();
            benchmark::guest_thread_kernel_lock_wait_completed(thread_id, acquired_at);
            this->waiting_threads_.fetch_sub(1, std::memory_order_relaxed);
            return acquired_at;
        }

        clock::time_point lock_profiled(const std::optional<uint64_t> guest_thread_id)
        {
            clock::time_point acquired_at{};
            if (this->mutex_.try_lock())
            {
                acquired_at = clock::now();
            }
            else
            {
                this->waiting_threads_.fetch_add(1, std::memory_order_relaxed);
                const auto wait_start = clock::now();
                if (guest_thread_id)
                {
                    benchmark::guest_thread_kernel_lock_wait_started(*guest_thread_id, wait_start);
                }
                this->mutex_.lock();
                acquired_at = clock::now();
                if (guest_thread_id)
                {
                    benchmark::guest_thread_kernel_lock_wait_completed(*guest_thread_id, acquired_at);
                }
                this->waiting_threads_.fetch_sub(1, std::memory_order_relaxed);
                this->wait_nanos_.fetch_add(nanos_between(wait_start, acquired_at), std::memory_order_relaxed);
                this->contended_.fetch_add(1, std::memory_order_relaxed);
            }

            this->acquisitions_.fetch_add(1, std::memory_order_relaxed);
            return acquired_at;
        }

        adaptive_mutex mutex_{};
        std::atomic<std::thread::id> owner_{};

        std::optional<uint64_t> held_guest_thread_id_{};
        clock::time_point held_since_{};
        std::atomic<uint32_t> waiting_threads_{};

        std::atomic<uint64_t> acquisitions_{};
        std::atomic<uint64_t> contended_{};
        std::atomic<uint64_t> wait_nanos_{};
        std::atomic<uint64_t> held_nanos_{};
    };

} // namespace sogen
