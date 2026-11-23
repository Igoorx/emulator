#define SOGEN_BENCHMARK
#ifdef SOGEN_BENCHMARK
#include "std_include.hpp"
#include "benchmark.hpp"

#include "logger.hpp"
#include "memory_manager.hpp"
#include "module/module_manager.hpp"

#include <platform/ui_backend.hpp>

#include <algorithm>
#include <iomanip>
#include <sstream>

namespace sogen::benchmark
{
    namespace
    {
        const char* region_kind_name(const memory_region_kind kind)
        {
            switch (kind)
            {
            case memory_region_kind::free:
                return "free";
            case memory_region_kind::private_allocation:
                return "private";
            case memory_region_kind::file_section_view:
                return "file_section";
            case memory_region_kind::pagefile_section_view:
                return "pagefile_section";
            case memory_region_kind::section_image:
                return "image";
            case memory_region_kind::mmio:
                return "mmio";
            default:
                return "unknown";
            }
        }

        struct entry
        {
            uint64_t count{};
            clock::duration total{};
            clock::duration max{};
        };

        class benchmarking_ui_backend final : public ui_backend
        {
          public:
            explicit benchmarking_ui_backend(std::unique_ptr<ui_backend> inner)
                : inner_(std::move(inner))
            {
            }

            void set_event_sink(event_sink sink) override
            {
                this->inner_->set_event_sink(std::move(sink));
            }

            void set_snapshot_request_sink(const std::function<void()>& sink) override
            {
                this->inner_->set_snapshot_request_sink(sink);
            }

            void pump_events() override
            {
                scoped_timer timer{"ui.pump_events"};
                this->inner_->pump_events();
            }

            void reset() override
            {
                this->inner_->reset();
            }

            void create_window(const ui_window_desc& desc) override
            {
                this->inner_->create_window(desc);
            }

            void destroy_window(const hwnd window) override
            {
                this->inner_->destroy_window(window);
            }

            void set_window_relationship(const hwnd window, const hwnd parent, const hwnd owner, const bool top_level) override
            {
                this->inner_->set_window_relationship(window, parent, owner, top_level);
            }

            void set_window_rect(const hwnd window, const RECT& rect) override
            {
                this->inner_->set_window_rect(window, rect);
            }

            void set_window_visible(const hwnd window, const bool visible, const bool activate) override
            {
                this->inner_->set_window_visible(window, visible, activate);
            }

            void set_window_enabled(const hwnd window, const bool enabled) override
            {
                this->inner_->set_window_enabled(window, enabled);
            }

            void set_window_title(const hwnd window, std::u16string_view title) override
            {
                this->inner_->set_window_title(window, title);
            }

            void invalidate(const hwnd window, const std::optional<RECT>& rect) override
            {
                this->inner_->invalidate(window, rect);
            }

            void present_surface(const hwnd window, const ui_surface_desc& surface) override
            {
                scoped_timer timer{"ui.present_surface"};
                this->inner_->present_surface(window, surface);
                mark_first_frame_presented();
            }

            std::vector<std::string> vulkan_instance_extensions() override
            {
                return this->inner_->vulkan_instance_extensions();
            }

            uint64_t create_vulkan_surface(const hwnd window, const uint64_t instance) override
            {
                return this->inner_->create_vulkan_surface(window, instance);
            }

            std::optional<ui_extent> vulkan_surface_extent(const hwnd window) override
            {
                return this->inner_->vulkan_surface_extent(window);
            }

            void* vulkan_get_instance_proc_addr() override
            {
                return this->inner_->vulkan_get_instance_proc_addr();
            }

            void set_cursor_position(const hwnd window, const int32_t screen_x, const int32_t screen_y) override
            {
                this->inner_->set_cursor_position(window, screen_x, screen_y);
            }

            void set_cursor_visibility(const bool visible) override
            {
                this->inner_->set_cursor_visibility(visible);
            }

            void set_system_cursor(const uint32_t idc) override
            {
                this->inner_->set_system_cursor(idc);
            }

            void set_cursor_clip(const hwnd window, const std::optional<ui_rect>& screen_rect, const bool relative) override
            {
                this->inner_->set_cursor_clip(window, screen_rect, relative);
            }

          private:
            std::unique_ptr<ui_backend> inner_;
        };

        struct state
        {
            clock::time_point start{clock::now()};
            std::mutex mutex{};
            phase current_phase{phase::startup};
            bool first_frame_presented{};
            clock::time_point first_frame_time{};
            std::unordered_map<std::string, entry> timers{};
            std::unordered_map<std::string, entry> syscalls{};
            std::array<std::unordered_map<std::string, entry>, 2> phase_timers{};
            std::array<std::unordered_map<std::string, entry>, 2> phase_syscalls{};
        };

        state& benchmark_state()
        {
            static auto* instance = new state();
            return *instance;
        }

        size_t phase_index(const phase value)
        {
            return value == phase::startup ? 0 : 1;
        }

        const char* phase_title(const phase value)
        {
            return value == phase::startup ? "startup" : "after_first_frame";
        }

        phase current_phase()
        {
            auto& s = benchmark_state();
            std::lock_guard lock{s.mutex};
            return s.current_phase;
        }

        double to_ms(const clock::duration duration)
        {
            return static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(duration).count()) / 1000.0;
        }

        void add_entry(std::unordered_map<std::string, entry>& entries, const std::string_view name, const clock::duration duration)
        {
            auto& value = entries[std::string(name)];
            ++value.count;
            value.total += duration;
            value.max = std::max(value.max, duration);
        }

        std::vector<std::pair<std::string, entry>> sorted_entries(const std::unordered_map<std::string, entry>& source)
        {
            std::vector<std::pair<std::string, entry>> entries(source.begin(), source.end());
            std::ranges::sort(entries, [](const auto& a, const auto& b) {
                if (a.second.total == b.second.total)
                {
                    return a.second.count > b.second.count;
                }

                return a.second.total > b.second.total;
            });
            return entries;
        }

        void write_timer_table(std::ofstream& file, const char* title, const std::vector<std::pair<std::string, entry>>& entries,
                               const size_t limit)
        {
            file << "\n[" << title << "]\n";
            file << "total_ms,count,avg_us,max_ms,name\n";

            const auto count = std::min(limit, entries.size());
            for (size_t i = 0; i < count; ++i)
            {
                const auto& [name, value] = entries[i];
                const auto avg_us = value.count == 0 ? 0.0 : (to_ms(value.total) * 1000.0) / static_cast<double>(value.count);
                file << std::fixed << std::setprecision(3) << to_ms(value.total) << ',' << value.count << ',' << avg_us << ','
                     << to_ms(value.max) << ',' << name << '\n';
            }
        }

        struct reporter
        {
            reporter()
            {
                (void)benchmark_state();
            }

            ~reporter()
            {
                auto& s = benchmark_state();
                std::vector<std::pair<std::string, entry>> timers;
                std::vector<std::pair<std::string, entry>> syscalls;
                std::array<std::vector<std::pair<std::string, entry>>, 2> phase_timers;
                std::array<std::vector<std::pair<std::string, entry>>, 2> phase_syscalls;
                bool first_frame_presented = false;
                clock::time_point first_frame_time{};

                {
                    std::lock_guard lock{s.mutex};
                    if (s.timers.empty() && s.syscalls.empty())
                    {
                        return;
                    }

                    timers = sorted_entries(s.timers);
                    syscalls = sorted_entries(s.syscalls);
                    for (size_t i = 0; i < phase_timers.size(); ++i)
                    {
                        phase_timers[i] = sorted_entries(s.phase_timers[i]);
                        phase_syscalls[i] = sorted_entries(s.phase_syscalls[i]);
                    }
                    first_frame_presented = s.first_frame_presented;
                    first_frame_time = s.first_frame_time;
                }

                std::ofstream file("sogen-benchmark.log", std::ios::out | std::ios::trunc);
                if (!file)
                {
                    return;
                }

                file << "Sogen benchmark summary\n";
                file << "wall_ms," << std::fixed << std::setprecision(3) << to_ms(clock::now() - s.start) << '\n';
                if (first_frame_presented)
                {
                    file << "first_frame_ms," << std::fixed << std::setprecision(3) << to_ms(first_frame_time - s.start) << '\n';
                    file << "phase_boundary,first_successful_present_surface\n";
                }
                file << "note,timer buckets may overlap when a broad path contains a narrower path\n";

                write_timer_table(file, "timers", timers, timers.size());
                write_timer_table(file, "top_syscalls", syscalls, 40);

                constexpr std::array phases{phase::startup, phase::after_first_frame};
                for (const auto phase : phases)
                {
                    const auto index = phase_index(phase);
                    const auto title = std::string(phase_title(phase));
                    write_timer_table(file, ("timers_" + title).c_str(), phase_timers[index], phase_timers[index].size());
                    write_timer_table(file, ("top_syscalls_" + title).c_str(), phase_syscalls[index], 40);
                }
            }
        };

        reporter global_reporter{};
    }

    void add_duration(const std::string_view name, const clock::duration duration)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        add_entry(s.timers, name, duration);
        add_entry(s.phase_timers[phase_index(s.current_phase)], name, duration);
    }

    void add_syscall(const std::string_view name, const clock::duration duration)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};

        const auto index = phase_index(s.current_phase);

        add_entry(s.timers, "syscall.dispatch.total", duration);
        add_entry(s.phase_timers[index], "syscall.dispatch.total", duration);
        add_entry(s.syscalls, name, duration);
        add_entry(s.phase_syscalls[index], name, duration);
    }

    void install_long_run_sample_logger(x86_64_emulator& emu, module_manager& modules, memory_manager& memory, logger& log)
    {
        emu.set_long_run_sample_callback([&](const long_run_sample& sample) {
            const auto describe_address = [&](const uint64_t address) {
                std::ostringstream stream;
                stream << "0x" << std::hex << address;

                if (const auto* address_mod = modules.find_by_address(address))
                {
                    stream << " (" << address_mod->name << "+0x" << (address - address_mod->image_base) << ")";
                    return stream.str();
                }

                stream << " (" << region_kind_name(memory.get_region_kind(address)) << ")";
                return stream.str();
            };

            const auto ecx = sample.rcx & 0xffffffffu;
            const auto esi = describe_address(sample.rsi & 0xffffffffu);
            const auto edi = describe_address(sample.rdi & 0xffffffffu);
            const auto esp = describe_address(sample.rsp & 0xffffffffu);
            const auto* mod = modules.find_by_address(sample.instruction_pointer);
            if (mod != nullptr)
            {
                log.warn("[whp] long WHvRunVirtualProcessor sample: elapsed=%lldms rip=0x%llx (%s+0x%llx) ecx=0x%llx (%llu) "
                         "esi=%s edi=%s esp=%s\n",
                         static_cast<long long>(sample.elapsed.count()), static_cast<unsigned long long>(sample.instruction_pointer),
                         mod->name.c_str(), static_cast<unsigned long long>(sample.instruction_pointer - mod->image_base),
                         static_cast<unsigned long long>(ecx), static_cast<unsigned long long>(ecx), esi.c_str(), edi.c_str(), esp.c_str());
                return;
            }

            log.warn("[whp] long WHvRunVirtualProcessor sample: elapsed=%lldms rip=0x%llx (<unmapped>) ecx=0x%llx (%llu) "
                     "esi=%s edi=%s esp=%s\n",
                     static_cast<long long>(sample.elapsed.count()), static_cast<unsigned long long>(sample.instruction_pointer),
                     static_cast<unsigned long long>(ecx), static_cast<unsigned long long>(ecx), esi.c_str(), edi.c_str(), esp.c_str());
        });
    }

    std::unique_ptr<ui_backend> wrap_ui_backend(std::unique_ptr<ui_backend> inner)
    {
        return std::make_unique<benchmarking_ui_backend>(std::move(inner));
    }

    void mark_first_frame_presented()
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        if (s.first_frame_presented)
        {
            return;
        }

        s.first_frame_presented = true;
        s.first_frame_time = clock::now();
        s.current_phase = phase::after_first_frame;
    }

    scoped_timer::scoped_timer(const std::string_view name)
        : name_(name),
          start_(clock::now()),
          phase_(current_phase())
    {
    }

    scoped_timer::~scoped_timer()
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        const auto duration = clock::now() - this->start_;
        add_entry(s.timers, this->name_, duration);
        add_entry(s.phase_timers[phase_index(this->phase_)], this->name_, duration);
    }

    syscall_timer::syscall_timer(const std::string_view name)
        : name_(name),
          start_(clock::now()),
          phase_(current_phase())
    {
    }

    syscall_timer::~syscall_timer()
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        const auto duration = clock::now() - this->start_;
        const auto index = phase_index(this->phase_);
        add_entry(s.timers, "syscall.dispatch.total", duration);
        add_entry(s.phase_timers[index], "syscall.dispatch.total", duration);
        add_entry(s.syscalls, this->name_, duration);
        add_entry(s.phase_syscalls[index], this->name_, duration);
    }
}
#endif
