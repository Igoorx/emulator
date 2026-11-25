#define SOGEN_BENCHMARK
#ifdef SOGEN_BENCHMARK
#include "std_include.hpp"
#include "benchmark.hpp"

#include "logger.hpp"
#include "memory_manager.hpp"
#include "module/module_manager.hpp"

#include <platform/ui_backend.hpp>

#include <algorithm>
#include <deque>
#include <iomanip>
#include <map>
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

        struct timeline_track
        {
            uint64_t id{};
            std::optional<uint64_t> guest_thread_id{};
            std::string name{};
        };

        enum class timeline_event_kind : uint8_t
        {
            scope,
            output,
            ready_wait,
            blocked_wait,
            kernel_lock_wait,
            kernel_lock_hold,
        };

        struct timeline_event
        {
            uint64_t id{};
            uint64_t track_id{};
            std::optional<uint64_t> parent_event_id{};
            size_t name_index{};
            phase event_phase{};
            clock::duration start{};
            clock::duration duration{};
            bool completed{};
            timeline_event_kind kind{timeline_event_kind::scope};
            std::optional<uint64_t> dependency_thread_id{};
            std::optional<waitable_object_id> satisfied_object{};
        };

        struct waitable_signal
        {
            clock::time_point time{};
            uint64_t sequence{};
            std::optional<uint64_t> thread_id{};
            uint64_t count{};
            bool known{true};
        };

        struct waitable_state
        {
            waitable_signal_mode mode{waitable_signal_mode::sticky};
            std::deque<waitable_signal> signals{};
        };

        struct timeline_thread_context
        {
            uint64_t host_track_id{};
            std::optional<uint64_t> guest_thread_id{};
            std::vector<uint64_t> active_event_ids{};
        };

        struct timeline_scope
        {
            uint64_t event_id{};
            phase event_phase{};
        };

        thread_local timeline_thread_context current_timeline_thread{};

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
            std::vector<timeline_track> timeline_tracks{};
            std::unordered_map<uint64_t, uint64_t> guest_thread_track_ids{};
            std::unordered_map<uint64_t, uint64_t> ready_wait_event_ids{};
            std::unordered_map<uint64_t, uint64_t> blocked_wait_event_ids{};
            std::unordered_map<uint64_t, uint64_t> kernel_lock_wait_event_ids{};
            std::unordered_map<uint64_t, uint32_t> running_guest_thread_counts{};
            std::map<waitable_object_id, waitable_state> waitable_objects{};
            uint64_t waitable_signal_sequence{};
            std::map<std::string, size_t, std::less<>> timeline_name_indices{};
            std::vector<std::string> timeline_names{};
            std::vector<timeline_event> timeline_events{};
        };

        state& benchmark_state()
        {
            static auto* instance = new state();
            return *instance;
        }

        size_t intern_timeline_name(state& s, const std::string_view name)
        {
            if (const auto it = s.timeline_name_indices.find(name); it != s.timeline_name_indices.end())
            {
                return it->second;
            }

            const auto index = s.timeline_names.size();
            s.timeline_names.emplace_back(name);
            s.timeline_name_indices.emplace(s.timeline_names.back(), index);
            return index;
        }

        uint64_t guest_thread_track_id(state& s, const uint64_t thread_id)
        {
            if (const auto it = s.guest_thread_track_ids.find(thread_id); it != s.guest_thread_track_ids.end())
            {
                return it->second;
            }

            const auto track_id = s.timeline_tracks.size() + 1;
            s.timeline_tracks.push_back(
                {.id = track_id, .guest_thread_id = thread_id, .name = "Guest thread " + std::to_string(thread_id)});
            s.guest_thread_track_ids.emplace(thread_id, track_id);
            return track_id;
        }

        uint64_t current_timeline_track_id(state& s, timeline_thread_context& thread)
        {
            if (thread.guest_thread_id)
            {
                return guest_thread_track_id(s, *thread.guest_thread_id);
            }

            if (thread.host_track_id == 0)
            {
                thread.host_track_id = s.timeline_tracks.size() + 1;
                s.timeline_tracks.push_back({.id = thread.host_track_id,
                                             .guest_thread_id = std::nullopt,
                                             .name = "Host thread " + std::to_string(thread.host_track_id)});
            }

            return thread.host_track_id;
        }

        void finish_ready_wait(state& s, const uint64_t thread_id, const clock::time_point end, const bool completed)
        {
            const auto it = s.ready_wait_event_ids.find(thread_id);
            if (it == s.ready_wait_event_ids.end())
            {
                return;
            }

            auto& event = s.timeline_events[it->second - 1];
            event.duration = end - s.start - event.start;
            event.completed = completed;
            s.ready_wait_event_ids.erase(it);
        }

        void begin_ready_wait(state& s, const uint64_t thread_id, const clock::time_point start)
        {
            const auto event_id = s.timeline_events.size() + 1;
            s.timeline_events.push_back({.id = event_id,
                                         .track_id = guest_thread_track_id(s, thread_id),
                                         .name_index = intern_timeline_name(s, "Ready to run"),
                                         .event_phase = s.current_phase,
                                         .start = start - s.start,
                                         .kind = timeline_event_kind::ready_wait});
            s.ready_wait_event_ids.emplace(thread_id, event_id);
        }

        void begin_blocked_wait(state& s, const uint64_t thread_id, const clock::time_point start)
        {
            if (s.blocked_wait_event_ids.contains(thread_id))
            {
                return;
            }

            const auto event_id = s.timeline_events.size() + 1;
            s.timeline_events.push_back({.id = event_id,
                                         .track_id = guest_thread_track_id(s, thread_id),
                                         .name_index = intern_timeline_name(s, "Blocked on wait"),
                                         .event_phase = s.current_phase,
                                         .start = start - s.start,
                                         .kind = timeline_event_kind::blocked_wait});
            s.blocked_wait_event_ids.emplace(thread_id, event_id);
        }

        void finish_blocked_wait(state& s, const uint64_t thread_id, const clock::time_point end, const bool completed,
                                 const std::optional<waitable_signal>& signal, const std::optional<waitable_object_id>& object)
        {
            const auto it = s.blocked_wait_event_ids.find(thread_id);
            if (it == s.blocked_wait_event_ids.end())
            {
                return;
            }

            auto& event = s.timeline_events[it->second - 1];
            event.duration = end - s.start - event.start;
            event.completed = completed;
            if (completed)
            {
                event.satisfied_object = object;
                if (signal)
                {
                    event.dependency_thread_id = signal->thread_id;
                }
            }
            s.blocked_wait_event_ids.erase(it);
        }

        void begin_kernel_lock_wait(state& s, const uint64_t thread_id, const clock::time_point start)
        {
            if (s.kernel_lock_wait_event_ids.contains(thread_id))
            {
                return;
            }

            const auto event_id = s.timeline_events.size() + 1;
            s.timeline_events.push_back({.id = event_id,
                                         .track_id = guest_thread_track_id(s, thread_id),
                                         .name_index = intern_timeline_name(s, "Waiting for kernel lock"),
                                         .event_phase = s.current_phase,
                                         .start = start - s.start,
                                         .kind = timeline_event_kind::kernel_lock_wait});
            s.kernel_lock_wait_event_ids.emplace(thread_id, event_id);
        }

        void finish_kernel_lock_wait(state& s, const uint64_t thread_id, const clock::time_point end)
        {
            const auto it = s.kernel_lock_wait_event_ids.find(thread_id);
            if (it == s.kernel_lock_wait_event_ids.end())
            {
                return;
            }

            auto& event = s.timeline_events[it->second - 1];
            event.duration = end - s.start - event.start;
            event.completed = true;
            s.kernel_lock_wait_event_ids.erase(it);
        }

        void record_kernel_lock_hold(state& s, const std::optional<uint64_t> guest_thread_id, const clock::time_point start,
                                     const clock::time_point end)
        {
            auto& thread = current_timeline_thread;
            const auto track_id = guest_thread_id ? guest_thread_track_id(s, *guest_thread_id) : current_timeline_track_id(s, thread);
            const auto event_id = s.timeline_events.size() + 1;
            const auto event_phase = s.first_frame_presented && start >= s.first_frame_time ? phase::after_first_frame : phase::startup;
            s.timeline_events.push_back({.id = event_id,
                                         .track_id = track_id,
                                         .name_index = intern_timeline_name(s, "Contended kernel lock hold"),
                                         .event_phase = event_phase,
                                         .start = start - s.start,
                                         .duration = end - start,
                                         .completed = true,
                                         .kind = timeline_event_kind::kernel_lock_hold});
        }

        timeline_scope begin_timeline_event(const std::string_view name, const clock::time_point start)
        {
            auto& s = benchmark_state();
            auto& thread = current_timeline_thread;
            std::lock_guard lock{s.mutex};
            const auto event_phase = s.current_phase;

            const auto track_id = current_timeline_track_id(s, thread);
            const auto event_id = s.timeline_events.size() + 1;
            auto parent_event_id = thread.active_event_ids.empty() ? std::nullopt : std::optional{thread.active_event_ids.back()};
            if (parent_event_id && s.timeline_events[*parent_event_id - 1].track_id != track_id)
            {
                parent_event_id.reset();
            }
            s.timeline_events.push_back({
                .id = event_id,
                .track_id = track_id,
                .parent_event_id = parent_event_id,
                .name_index = intern_timeline_name(s, name),
                .event_phase = event_phase,
                .start = start - s.start,
            });
            thread.active_event_ids.push_back(event_id);
            return {.event_id = event_id, .event_phase = event_phase};
        }

        void finish_timeline_event(state& s, const uint64_t event_id, const clock::time_point end)
        {
            auto& thread = current_timeline_thread;
            if (!thread.active_event_ids.empty() && thread.active_event_ids.back() == event_id)
            {
                thread.active_event_ids.pop_back();
            }

            if (event_id == 0 || event_id > s.timeline_events.size())
            {
                return;
            }

            auto& event = s.timeline_events[event_id - 1];
            event.duration = end - s.start - event.start;
            event.completed = true;
        }

        size_t phase_index(const phase value)
        {
            return value == phase::startup ? 0 : 1;
        }

        const char* phase_title(const phase value)
        {
            return value == phase::startup ? "startup" : "after_first_frame";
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

        void write_csv_field(std::ofstream& file, const std::string_view value)
        {
            if (value.find_first_of(",\"\r\n") == std::string_view::npos)
            {
                file << value;
                return;
            }

            file << '"';
            for (const auto character : value)
            {
                if (character == '"')
                {
                    file << "\"\"";
                }
                else
                {
                    file << character;
                }
            }
            file << '"';
        }

        size_t utf8_character_count(const std::string_view value)
        {
            size_t count{};
            for (size_t i = 0; i < value.size(); ++count)
            {
                const auto lead = static_cast<unsigned char>(value[i]);
                const auto width = lead <= 0x7F                   ? 1u
                                   : lead >= 0xC2 && lead <= 0xDF ? 2u
                                   : lead >= 0xE0 && lead <= 0xEF ? 3u
                                   : lead >= 0xF0 && lead <= 0xF4 ? 4u
                                                                  : 0u;
                if (width == 0 || i + width > value.size())
                {
                    return value.size();
                }

                for (size_t offset = 1; offset < width; ++offset)
                {
                    if ((static_cast<unsigned char>(value[i + offset]) & 0xC0) != 0x80)
                    {
                        return value.size();
                    }
                }
                i += width;
            }
            return count;
        }

        std::string escape_timeline_output(const std::string_view value)
        {
            std::string escaped;
            escaped.reserve(value.size());
            for (const auto character : value)
            {
                switch (character)
                {
                case '\r':
                    escaped += "\\r";
                    break;
                case '\n':
                    escaped += "\\n";
                    break;
                case '\t':
                    escaped += "\\t";
                    break;
                case '\0':
                    escaped += "\\0";
                    break;
                default:
                    if (static_cast<unsigned char>(character) < 0x20 || static_cast<unsigned char>(character) == 0x7F)
                    {
                        constexpr char hex[] = "0123456789abcdef";
                        const auto byte = static_cast<unsigned char>(character);
                        escaped += "\\x";
                        escaped += hex[byte >> 4];
                        escaped += hex[byte & 0xF];
                    }
                    else
                    {
                        escaped += character;
                    }
                    break;
                }
            }
            return escaped;
        }

        void write_timeline(std::ofstream& file, const std::vector<timeline_track>& tracks, const std::vector<std::string>& names,
                            const std::vector<timeline_event>& events)
        {
            file << "\n[timeline_tracks]\n";
            file << "track_id,guest_thread_id,name\n";
            for (const auto& track : tracks)
            {
                file << track.id << ',';
                if (track.guest_thread_id)
                {
                    file << *track.guest_thread_id;
                }
                file << ',';
                write_csv_field(file, track.name);
                file << '\n';
            }

            file << "\n[timeline_events]\n";
            file << "event_id,track_id,parent_event_id,phase,start_ns,duration_ns,complete,kind,name,dependency_thread_id,wait_object_type,"
                    "wait_object_id\n";
            for (const auto& event : events)
            {
                file << event.id << ',' << event.track_id << ',';
                if (event.parent_event_id)
                {
                    file << *event.parent_event_id;
                }
                file << ',' << phase_title(event.event_phase) << ','
                     << std::chrono::duration_cast<std::chrono::nanoseconds>(event.start).count() << ','
                     << std::chrono::duration_cast<std::chrono::nanoseconds>(event.duration).count() << ',' << event.completed << ','
                     << (event.kind == timeline_event_kind::kernel_lock_wait   ? "kernel_lock_wait"
                         : event.kind == timeline_event_kind::kernel_lock_hold ? "kernel_lock_hold"
                         : event.kind == timeline_event_kind::output           ? "output"
                         : event.kind == timeline_event_kind::ready_wait       ? "ready_wait"
                         : event.kind == timeline_event_kind::blocked_wait     ? "blocked_wait"
                                                                               : "scope")
                     << ',';
                write_csv_field(file, names[event.name_index]);
                file << ',';
                if (event.dependency_thread_id)
                {
                    file << *event.dependency_thread_id;
                }
                file << ',';
                if (event.satisfied_object)
                {
                    file << event.satisfied_object->type << ',' << event.satisfied_object->index;
                }
                else
                {
                    file << ',';
                }
                file << '\n';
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
                std::vector<timeline_track> timeline_tracks;
                std::vector<std::string> timeline_names;
                std::vector<timeline_event> timeline_events;
                bool first_frame_presented = false;
                clock::time_point first_frame_time{};

                {
                    std::lock_guard lock{s.mutex};
                    if (s.timers.empty() && s.syscalls.empty() && s.timeline_events.empty())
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
                    const auto capture_end = clock::now();
                    for (const auto& [thread_id, event_id] : s.ready_wait_event_ids)
                    {
                        (void)thread_id;
                        auto& event = s.timeline_events[event_id - 1];
                        event.duration = capture_end - s.start - event.start;
                    }
                    for (const auto& [thread_id, event_id] : s.blocked_wait_event_ids)
                    {
                        (void)thread_id;
                        auto& event = s.timeline_events[event_id - 1];
                        event.duration = capture_end - s.start - event.start;
                    }
                    for (const auto& [thread_id, event_id] : s.kernel_lock_wait_event_ids)
                    {
                        (void)thread_id;
                        auto& event = s.timeline_events[event_id - 1];
                        event.duration = capture_end - s.start - event.start;
                    }
                    timeline_tracks = s.timeline_tracks;
                    timeline_names = s.timeline_names;
                    timeline_events = s.timeline_events;
                }

                std::ranges::sort(timeline_events, [](const auto& a, const auto& b) {
                    if (a.track_id != b.track_id)
                    {
                        return a.track_id < b.track_id;
                    }
                    if (a.start != b.start)
                    {
                        return a.start < b.start;
                    }
                    return a.id < b.id;
                });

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

                write_timeline(file, timeline_tracks, timeline_names, timeline_events);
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

    void mark_output(const std::string_view value)
    {
        if (utf8_character_count(value) <= 2)
        {
            return;
        }

        const auto output = escape_timeline_output(value);
        const auto now = clock::now();
        auto& s = benchmark_state();
        auto& thread = current_timeline_thread;
        std::lock_guard lock{s.mutex};

        const auto track_id = current_timeline_track_id(s, thread);
        const auto event_id = s.timeline_events.size() + 1;
        auto parent_event_id = thread.active_event_ids.empty() ? std::nullopt : std::optional{thread.active_event_ids.back()};
        if (parent_event_id && s.timeline_events[*parent_event_id - 1].track_id != track_id)
        {
            parent_event_id.reset();
        }
        s.timeline_events.push_back({.id = event_id,
                                     .track_id = track_id,
                                     .parent_event_id = parent_event_id,
                                     .name_index = intern_timeline_name(s, output),
                                     .event_phase = s.current_phase,
                                     .start = now - s.start,
                                     .completed = true,
                                     .kind = timeline_event_kind::output});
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

    void guest_thread_became_ready(const uint64_t thread_id)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        if (s.running_guest_thread_counts.contains(thread_id) || s.ready_wait_event_ids.contains(thread_id))
        {
            return;
        }

        begin_ready_wait(s, thread_id, clock::now());
    }

    void guest_thread_became_unready(const uint64_t thread_id)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        finish_ready_wait(s, thread_id, clock::now(), true);
    }

    std::optional<uint64_t> current_guest_thread_id()
    {
        return current_timeline_thread.guest_thread_id;
    }

    void guest_thread_kernel_lock_wait_started(const uint64_t thread_id, const clock::time_point start)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        begin_kernel_lock_wait(s, thread_id, start);
    }

    void guest_thread_kernel_lock_wait_completed(const uint64_t thread_id, const clock::time_point end)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        finish_kernel_lock_wait(s, thread_id, end);
    }

    void kernel_lock_hold_recorded(const std::optional<uint64_t> guest_thread_id, const clock::time_point start,
                                   const clock::time_point end)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        record_kernel_lock_hold(s, guest_thread_id, start, end);
    }

    void waitable_object_created(const waitable_object_id object, const waitable_signal_mode mode, const uint64_t initial_signal_count)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        auto& tracked = s.waitable_objects[object];
        tracked.mode = mode;
        tracked.signals.clear();
        if (initial_signal_count != 0)
        {
            tracked.signals.push_back({.time = clock::now(), .sequence = ++s.waitable_signal_sequence, .count = initial_signal_count});
        }
    }

    void waitable_object_signaled(const waitable_object_id object, const std::optional<uint64_t> thread_id, const bool was_signaled,
                                  const uint64_t signal_count, const clock::time_point signaled_at)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        auto& tracked = s.waitable_objects[object];
        if (tracked.mode == waitable_signal_mode::counter)
        {
            if (signal_count != 0)
            {
                tracked.signals.push_back(
                    {.time = signaled_at, .sequence = ++s.waitable_signal_sequence, .thread_id = thread_id, .count = signal_count});
            }
            return;
        }

        if (was_signaled)
        {
            if (tracked.signals.empty())
            {
                tracked.signals.push_back({.time = clock::time_point::min(), .count = 1, .known = false});
            }
            return;
        }

        tracked.signals.clear();
        tracked.signals.push_back({.time = signaled_at, .sequence = ++s.waitable_signal_sequence, .thread_id = thread_id, .count = 1});
    }

    void waitable_object_reset(const waitable_object_id object)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        s.waitable_objects[object].signals.clear();
    }

    void guest_thread_wait_started(const uint64_t thread_id)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        begin_blocked_wait(s, thread_id, clock::now());
    }

    void guest_thread_wait_completed(const uint64_t thread_id, const std::span<const waitable_object_id> objects,
                                     const std::optional<size_t> satisfied_index, const bool all_objects_satisfied,
                                     const bool dependency_eligible)
    {
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};

        std::optional<waitable_signal> dependency_signal;
        std::optional<waitable_object_id> satisfied_object;
        std::vector<waitable_object_id> consumed_objects;
        if (satisfied_index && *satisfied_index < objects.size())
        {
            satisfied_object = objects[*satisfied_index];
            if (const auto it = s.waitable_objects.find(*satisfied_object); it != s.waitable_objects.end() && !it->second.signals.empty())
            {
                dependency_signal = it->second.signals.front();
                consumed_objects.push_back(*satisfied_object);
            }
        }
        else if (all_objects_satisfied && !objects.empty())
        {
            bool every_object_tracked = true;
            for (const auto& object : objects)
            {
                const auto it = s.waitable_objects.find(object);
                if (it == s.waitable_objects.end() || it->second.signals.empty())
                {
                    every_object_tracked = false;
                    continue;
                }

                const auto& signal = it->second.signals.front();
                if (!signal.known)
                {
                    every_object_tracked = false;
                    consumed_objects.push_back(object);
                    continue;
                }
                if (!dependency_signal || signal.time > dependency_signal->time ||
                    (signal.time == dependency_signal->time && signal.sequence > dependency_signal->sequence))
                {
                    dependency_signal = signal;
                    satisfied_object = object;
                }
                consumed_objects.push_back(object);
            }
            if (!every_object_tracked)
            {
                dependency_signal.reset();
                satisfied_object.reset();
            }
        }

        if (!dependency_eligible)
        {
            dependency_signal.reset();
            satisfied_object.reset();
        }
        finish_blocked_wait(s, thread_id, clock::now(), true, dependency_signal, satisfied_object);
        for (const auto& object : consumed_objects)
        {
            auto it = s.waitable_objects.find(object);
            if (it == s.waitable_objects.end() || it->second.mode == waitable_signal_mode::sticky || it->second.signals.empty())
            {
                continue;
            }

            auto& first = it->second.signals.front();
            if (--first.count == 0)
            {
                it->second.signals.pop_front();
            }
        }
    }

    guest_thread_scope::guest_thread_scope(const uint64_t thread_id)
        : previous_thread_id_(current_timeline_thread.guest_thread_id),
          thread_id_(thread_id)
    {
        auto& s = benchmark_state();
        {
            std::lock_guard lock{s.mutex};
            finish_ready_wait(s, thread_id, clock::now(), true);
            ++s.running_guest_thread_counts[thread_id];
        }
        current_timeline_thread.guest_thread_id = thread_id;
    }

    guest_thread_scope::~guest_thread_scope()
    {
        auto& s = benchmark_state();
        {
            std::lock_guard lock{s.mutex};
            const auto it = s.running_guest_thread_counts.find(this->thread_id_);
            if (it != s.running_guest_thread_counts.end() && --it->second == 0)
            {
                s.running_guest_thread_counts.erase(it);
            }
        }
        current_timeline_thread.guest_thread_id = this->previous_thread_id_;
    }

    guest_thread_identity_scope::guest_thread_identity_scope(const uint64_t thread_id)
        : previous_thread_id_(current_timeline_thread.guest_thread_id)
    {
        current_timeline_thread.guest_thread_id = thread_id;
    }

    guest_thread_identity_scope::~guest_thread_identity_scope()
    {
        current_timeline_thread.guest_thread_id = this->previous_thread_id_;
    }

    scoped_timer::scoped_timer(const std::string_view name)
        : name_(name),
          start_(clock::now())
    {
        const auto scope = begin_timeline_event(this->name_, this->start_);
        this->phase_ = scope.event_phase;
        this->timeline_event_id_ = scope.event_id;
    }

    scoped_timer::~scoped_timer()
    {
        const auto end = clock::now();
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        finish_timeline_event(s, this->timeline_event_id_, end);
        const auto duration = end - this->start_;
        add_entry(s.timers, this->name_, duration);
        add_entry(s.phase_timers[phase_index(this->phase_)], this->name_, duration);
    }

    syscall_timer::syscall_timer(const std::string_view name)
        : name_(name),
          start_(clock::now())
    {
        const auto scope = begin_timeline_event(this->name_, this->start_);
        this->phase_ = scope.event_phase;
        this->timeline_event_id_ = scope.event_id;
    }

    syscall_timer::~syscall_timer()
    {
        const auto end = clock::now();
        auto& s = benchmark_state();
        std::lock_guard lock{s.mutex};
        finish_timeline_event(s, this->timeline_event_id_, end);
        const auto duration = end - this->start_;
        const auto index = phase_index(this->phase_);
        add_entry(s.timers, "syscall.dispatch.total", duration);
        add_entry(s.phase_timers[index], "syscall.dispatch.total", duration);
        add_entry(s.syscalls, this->name_, duration);
        add_entry(s.phase_syscalls[index], this->name_, duration);
    }
}
#endif
