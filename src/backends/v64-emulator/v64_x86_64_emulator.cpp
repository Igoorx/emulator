#include "v64_x86_64_emulator.hpp"
#include "v64_bridge.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <unordered_map>
#include <variant>

namespace sogen::v64
{
    namespace
    {
        using register_id = x86_register;
        constexpr uint32_t run_budget = 32'768;
        constexpr uint32_t max_exits_between_yields = 16;
        constexpr size_t transfer_chunk = 1 << 20;

        struct gpr_alias
        {
            uint32_t index;
            uint32_t width;
            uint32_t shift = 0;
        };

        std::optional<gpr_alias> get_gpr_alias(const register_id id)
        {
            constexpr std::array banks{
                std::array{register_id::rax, register_id::rcx, register_id::rdx, register_id::rbx, register_id::rsp, register_id::rbp,
                           register_id::rsi, register_id::rdi, register_id::r8, register_id::r9, register_id::r10, register_id::r11,
                           register_id::r12, register_id::r13, register_id::r14, register_id::r15},
                std::array{register_id::eax, register_id::ecx, register_id::edx, register_id::ebx, register_id::esp, register_id::ebp,
                           register_id::esi, register_id::edi, register_id::r8d, register_id::r9d, register_id::r10d, register_id::r11d,
                           register_id::r12d, register_id::r13d, register_id::r14d, register_id::r15d},
                std::array{register_id::ax, register_id::cx, register_id::dx, register_id::bx, register_id::sp, register_id::bp,
                           register_id::si, register_id::di, register_id::r8w, register_id::r9w, register_id::r10w, register_id::r11w,
                           register_id::r12w, register_id::r13w, register_id::r14w, register_id::r15w},
                std::array{register_id::al, register_id::cl, register_id::dl, register_id::bl, register_id::spl, register_id::bpl,
                           register_id::sil, register_id::dil, register_id::r8b, register_id::r9b, register_id::r10b, register_id::r11b,
                           register_id::r12b, register_id::r13b, register_id::r14b, register_id::r15b},
            };
            for (uint32_t bank = 0; bank < banks.size(); ++bank)
            {
                const auto found = std::ranges::find(banks[bank], id);
                if (found != banks[bank].end())
                {
                    return gpr_alias{static_cast<uint32_t>(found - banks[bank].begin()), 8u >> bank};
                }
            }
            constexpr std::array high{register_id::ah, register_id::ch, register_id::dh, register_id::bh};
            const auto found = std::ranges::find(high, id);
            if (found != high.end())
            {
                return gpr_alias{static_cast<uint32_t>(found - high.begin()), 1, 8};
            }
            return std::nullopt;
        }

        struct control_alias
        {
            v64_control id;
            size_t width;
        };

        std::optional<control_alias> get_control(const register_id id)
        {
            using control = v64_control;
            switch (id)
            {
            case register_id::rip:
                return control_alias{control::rip, 8};
            case register_id::eip:
                return control_alias{control::rip, 4};
            case register_id::ip:
                return control_alias{control::rip, 2};
            case register_id::rflags:
                return control_alias{control::flags, 8};
            case register_id::eflags:
                return control_alias{control::flags, 4};
            case register_id::flags:
                return control_alias{control::flags, 2};
            case register_id::es:
                return control_alias{control::es, 2};
            case register_id::cs:
                return control_alias{control::cs, 2};
            case register_id::ss:
                return control_alias{control::ss, 2};
            case register_id::ds:
                return control_alias{control::ds, 2};
            case register_id::fs:
                return control_alias{control::fs, 2};
            case register_id::gs:
                return control_alias{control::gs, 2};
            case register_id::fs_base:
                return control_alias{control::fs_base, 8};
            case register_id::gs_base:
                return control_alias{control::gs_base, 8};
            case register_id::dr0:
                return control_alias{control::dr0, 8};
            case register_id::dr1:
                return control_alias{control::dr1, 8};
            case register_id::dr2:
                return control_alias{control::dr2, 8};
            case register_id::dr3:
                return control_alias{control::dr3, 8};
            case register_id::dr6:
                return control_alias{control::dr6, 8};
            case register_id::dr7:
                return control_alias{control::dr7, 8};
            case register_id::mxcsr:
                return control_alias{control::mxcsr, 4};
            case register_id::cr2:
                return control_alias{control::cr2, 8};
            case register_id::xcr0:
                return control_alias{control::xcr0, 8};
            default:
                return std::nullopt;
            }
        }

        void require(const bool success, const char* description)
        {
            if (!success)
            {
                throw std::runtime_error(description);
            }
        }

        template <typename Byte, typename Copy>
        void transfer(const uint64_t address, std::span<Byte> buffer, Copy copy)
        {
            if (buffer.empty())
            {
                return;
            }
            require(buffer.size() - 1 <= UINT64_MAX - address, "v64 virtual address range overflows");
            size_t offset = 0;
            while (!buffer.empty())
            {
                const size_t length = std::min(buffer.size(), transfer_chunk);
                copy(address + offset, buffer.first(length));
                buffer = buffer.subspan(length);
                offset += length;
            }
        }

        struct instruction_hook
        {
            int type;
            instruction_hook_callback callback;
        };

        using hook = std::variant<instruction_hook, interrupt_hook_callback, memory_violation_hook_callback>;

        class machine final : public x86_64_emulator
        {
          public:
            std::string get_name() const override
            {
                return "v64";
            }

            bool supports_multiple_vcpus() const override
            {
                return false;
            }

            bool supports_instruction_counting() const override
            {
                return false;
            }

            std::optional<uint64_t> retired_instruction_count() const override
            {
                return this->cpu_.retired_instruction_count();
            }

            bool is_stop_thread_safe() const override
            {
                return false;
            }

            bool try_set_cooperative_yield_callback(cooperative_yield_callback callback) override
            {
                cooperative_yield_ = std::move(callback);
                return true;
            }

            bool supports_global_memory_execution_hooks() const override
            {
                return false;
            }

            bool supports_restartable_faults() const override
            {
                return false;
            }

            bool supports_x87_registers() const override
            {
                return false;
            }

            bool supports_native_timestamp_counter() const override
            {
                return true;
            }

            bool supports_timestamp_counter_interception() const override
            {
                return false;
            }

            std::optional<uint64_t> read_native_timestamp_counter() override
            {
                return cpu_.read_control(v64_control::tsc);
            }

            uint64_t guest_address_end() const override
            {
                return 1ull << 47;
            }

            bool has_violation() const override
            {
                return violation_;
            }

            void notify_process_bitness(const bool wow64) override
            {
                require(!wow64, "v64 supports only x64 Windows guests");
            }

            void stop() override
            {
                stopped_ = true;
            }

            void start(const size_t count) override
            {
                if (count > 1)
                {
                    throw std::invalid_argument("v64 supports free execution and single-step");
                }
                stopped_ = false;
                violation_ = false;
                uint32_t exits_since_yield = 0;
                do
                {
                    const auto event = cpu_.run(run_budget, count == 1);
                    if (!dispatch(event) || stopped_ || count == 1)
                    {
                        break;
                    }
                    if (event.reason == v64_exit_reason::quantum || ++exits_since_yield == max_exits_between_yields)
                    {
                        exits_since_yield = 0;
                        cpu_.service_quantum();
                        if (!stopped_ && cooperative_yield_)
                        {
                            cooperative_yield_(*this);
                        }
                    }
                } while (!stopped_);
            }

            size_t read_raw_register(const int id, void* destination, const size_t size) override
            {
                const auto name = static_cast<register_id>(id);
                if (const auto alias = get_gpr_alias(name))
                {
                    return copy_scalar(destination, size, cpu_.read_gpr(alias->index) >> alias->shift, alias->width);
                }
                if (const auto control = get_control(name))
                {
                    return copy_scalar(destination, size, cpu_.read_control(control->id), control->width);
                }
                if (name >= register_id::xmm0 && name <= register_id::xmm15 && size >= 16)
                {
                    cpu_.read_xmm(static_cast<uint32_t>(id - static_cast<int>(register_id::xmm0)),
                                  std::span<std::byte, 16>{static_cast<std::byte*>(destination), 16});
                    return 16;
                }
                return 0;
            }

            size_t write_raw_register(const int id, const void* source, const size_t size) override
            {
                const auto name = static_cast<register_id>(id);
                if (const auto alias = get_gpr_alias(name); alias && size >= alias->width)
                {
                    uint64_t value{};
                    std::memcpy(&value, source, alias->width);
                    if (alias->width < 4)
                    {
                        const uint64_t mask = ((1ull << (alias->width * 8)) - 1) << alias->shift;
                        value = (cpu_.read_gpr(alias->index) & ~mask) | (value << alias->shift);
                    }
                    cpu_.write_gpr(alias->index, value);
                    return alias->width;
                }
                if (const auto control = get_control(name); control && size >= control->width)
                {
                    uint64_t value{};
                    std::memcpy(&value, source, control->width);
                    require(cpu_.write_control(control->id, value), "Unsupported v64 control register value");
                    return control->width;
                }
                if (name >= register_id::xmm0 && name <= register_id::xmm15 && size >= 16)
                {
                    cpu_.write_xmm(static_cast<uint32_t>(id - static_cast<int>(register_id::xmm0)),
                                   std::span<const std::byte, 16>{static_cast<const std::byte*>(source), 16});
                    return 16;
                }
                return 0;
            }

            std::vector<std::byte> save_registers() const override
            {
                return cpu_.save_context();
            }

            void restore_registers(const std::vector<std::byte>& data) override
            {
                require(cpu_.restore_context(data), "Invalid v64 thread context");
            }

            void set_segment_base(const register_id name, const uint64_t address) override
            {
                require(cpu_.write_control(segment_base(name), address), "Invalid v64 segment base");
            }

            uint64_t get_segment_base(const register_id name) override
            {
                return cpu_.read_control(segment_base(name));
            }

            void load_gdt(const uint64_t address, const uint32_t limit) override
            {
                require(limit <= UINT16_MAX && cpu_.write_control(v64_control::gdtr_base, address), "Invalid v64 GDT");
                require(cpu_.write_control(v64_control::gdtr_limit, limit), "Invalid v64 GDT limit");
            }

            bool read_descriptor_table(const int id, descriptor_table_register& table) override
            {
                if (id != static_cast<int>(register_id::gdtr))
                {
                    return false;
                }
                table = {cpu_.read_control(v64_control::gdtr_base), static_cast<uint32_t>(cpu_.read_control(v64_control::gdtr_limit))};
                return true;
            }

            void serialize_state(utils::buffer_serializer& buffer, bool) const override
            {
                buffer.write(cpu_.read_control(v64_control::gdtr_base));
                buffer.write(static_cast<uint32_t>(cpu_.read_control(v64_control::gdtr_limit)));
                buffer.write_vector(save_registers());
            }

            void deserialize_state(utils::buffer_deserializer& buffer, bool) override
            {
                const auto base = buffer.read<uint64_t>();
                const auto limit = buffer.read<uint32_t>();
                restore_registers(buffer.read_vector<std::byte>());
                load_gdt(base, limit);
            }

            void read_memory(const uint64_t address, void* data, const size_t size) const override
            {
                transfer(address, std::span{static_cast<std::byte*>(data), size},
                         [this](const auto va, const auto bytes) { cpu_.read_virtual(va, bytes); });
            }

            void write_memory(const uint64_t address, const void* data, const size_t size) override
            {
                transfer(address, std::span{static_cast<const std::byte*>(data), size},
                         [this](const auto va, const auto bytes) { cpu_.write_virtual(va, bytes); });
            }

            bool try_read_memory(const uint64_t address, void* data, const size_t size) const override
            {
                try
                {
                    read_memory(address, data, size);
                    return true;
                }
                catch (const std::runtime_error&)
                {
                    return false;
                }
            }

            bool try_write_memory(const uint64_t address, const void* data, const size_t size) override
            {
                try
                {
                    write_memory(address, data, size);
                    return true;
                }
                catch (const std::runtime_error&)
                {
                    return false;
                }
            }

            emulator_hook* hook_instruction(const int type, instruction_hook_callback callback) override
            {
                const auto instruction = static_cast<x86_hookable_instructions>(type);
                require(instruction == x86_hookable_instructions::syscall || instruction == x86_hookable_instructions::invalid,
                        "v64 instruction interception is unavailable for this instruction");
                return add_hook(instruction_hook{type, std::move(callback)});
            }

            emulator_hook* hook_interrupt(interrupt_hook_callback callback) override
            {
                return add_hook(std::move(callback));
            }

            emulator_hook* hook_memory_violation(memory_violation_hook_callback callback) override
            {
                return add_hook(std::move(callback));
            }

            void delete_hook(emulator_hook* id) override
            {
                hooks_.erase(id);
            }

            emulator_hook* hook_memory_execution(memory_execution_hook_callback) override
            {
                return unsupported_trace();
            }

            emulator_hook* hook_memory_execution(uint64_t, memory_execution_hook_callback) override
            {
                return unsupported_trace();
            }

            emulator_hook* hook_memory_range_execution(uint64_t, uint64_t, memory_execution_hook_callback) override
            {
                return unsupported_trace();
            }

            emulator_hook* hook_memory_read(uint64_t, uint64_t, memory_access_hook_callback) override
            {
                return unsupported_trace();
            }

            emulator_hook* hook_memory_write(uint64_t, uint64_t, memory_access_hook_callback) override
            {
                return unsupported_trace();
            }

            emulator_hook* hook_basic_block(basic_block_hook_callback) override
            {
                return unsupported_trace();
            }

          private:
            v64_cpu_bridge cpu_{0x7ffff000u};
            std::unordered_map<emulator_hook*, std::shared_ptr<hook>> hooks_;
            cooperative_yield_callback cooperative_yield_;
            bool stopped_{};
            bool violation_{};

            static size_t copy_scalar(void* destination, const size_t available, const uint64_t value, const size_t width)
            {
                const auto count = std::min(available, width);
                if (count != 0)
                {
                    std::memcpy(destination, &value, count);
                }
                return count;
            }

            static v64_control segment_base(const register_id name)
            {
                switch (name)
                {
                case register_id::fs:
                case register_id::fs_base:
                    return v64_control::fs_base;
                case register_id::gs:
                case register_id::gs_base:
                    return v64_control::gs_base;
                default:
                    throw std::invalid_argument("v64 supports FS and GS segment bases");
                }
            }

            class section_backing final : public guest_section_backing
            {
              public:
                section_backing(v64_cpu_bridge& cpu, const size_t size)
                    : cpu_(cpu),
                      backing_(cpu.create_backing(size))
                {
                    if (this->backing_ == 0)
                    {
                        throw std::bad_alloc{};
                    }
                }

                ~section_backing() override
                {
                    this->cpu_.release_backing(this->backing_);
                }

                bool map(const uint64_t offset, const uint64_t address, const size_t size, const memory_permission permissions) override
                {
                    return this->cpu_.map_backing(this->backing_, offset, address, size, static_cast<v64_memory_protection>(permissions));
                }

                void read(const uint64_t offset, const std::span<uint8_t> bytes) const override
                {
                    this->cpu_.copy_backing(this->backing_, offset, bytes.data(), bytes.size(), false);
                }

                void write(const uint64_t offset, const std::span<uint8_t> bytes) override
                {
                    this->cpu_.copy_backing(this->backing_, offset, bytes.data(), bytes.size(), true);
                }

              private:
                v64_cpu_bridge& cpu_;
                uint32_t backing_;
            };

            std::unique_ptr<guest_section_backing> create_guest_section_backing(const size_t size) override
            {
                return std::make_unique<section_backing>(this->cpu_, size);
            }

            void map_memory(const uint64_t address, const size_t size, const memory_permission permissions) override
            {
                require(cpu_.map(address, size, static_cast<v64_memory_protection>(permissions)), "v64 guest mapping failed");
            }

            void unmap_memory(const uint64_t address, const size_t size) override
            {
                require(cpu_.unmap(address, size), "v64 guest unmap failed");
            }

            void apply_memory_protection(const uint64_t address, const size_t size, const memory_permission permissions) override
            {
                require(cpu_.protect(address, size, static_cast<v64_memory_protection>(permissions)), "v64 guest protection change failed");
            }

            void map_mmio(const uint64_t address, const size_t size, mmio_read_callback read, mmio_write_callback write) override
            {
                require(cpu_.map_mmio(address, size, std::move(read), std::move(write)), "v64 MMIO mapping failed");
            }

            static emulator_hook* unsupported_trace()
            {
                throw std::runtime_error("v64 execution and memory trace hooks are unavailable");
            }

            emulator_hook* add_hook(hook callback)
            {
                auto entry = std::make_shared<hook>(std::move(callback));
                auto* id = reinterpret_cast<emulator_hook*>(entry.get());
                hooks_.emplace(id, std::move(entry));
                return id;
            }

            template <typename Callback>
            std::vector<std::shared_ptr<hook>> collect_hooks() const
            {
                std::vector<std::shared_ptr<hook>> result;
                for (const auto& [id, entry] : hooks_)
                {
                    if (std::holds_alternative<Callback>(*entry))
                    {
                        result.push_back(entry);
                    }
                }
                return result;
            }

            std::shared_ptr<hook> find_instruction(const x86_hookable_instructions type) const
            {
                for (const auto& entry : collect_hooks<instruction_hook>())
                {
                    if (std::get<instruction_hook>(*entry).type == static_cast<int>(type))
                    {
                        return entry;
                    }
                }
                return {};
            }

            bool dispatch(const v64_exit& event)
            {
                switch (event.reason)
                {
                case v64_exit_reason::quantum:
                    return true;
                case v64_exit_reason::step:
                    return false;
                case v64_exit_reason::mmio_failure:
                    throw std::runtime_error("v64 MMIO callback failed");
                case v64_exit_reason::syscall:
                    if (const auto entry = find_instruction(x86_hookable_instructions::syscall))
                    {
                        const auto continuation = std::get<instruction_hook>(*entry).callback(*this, 0);
                        require(continuation != instruction_hook_continuation::run_instruction,
                                "v64 requires the host to implement SYSCALL");
                        if (continuation == instruction_hook_continuation::skip_instruction)
                        {
                            cpu_.set_rip(cpu_.read_control(v64_control::rip) + (event.next_rip - event.rip));
                        }
                        return true;
                    }
                    throw std::runtime_error("Unhandled v64 SYSCALL");
                case v64_exit_reason::fault:
                    violation_ = true;
                    if (event.vector == 14)
                    {
                        const auto operation = event.error & 16  ? memory_operation::exec
                                               : event.error & 2 ? memory_operation::write
                                                                 : memory_operation::read;
                        const auto type = event.error & 1 ? memory_violation_type::protection : memory_violation_type::unmapped;
                        for (const auto& entry : collect_hooks<memory_violation_hook_callback>())
                        {
                            // The x86 page fault record identifies the first faulting address.
                            const auto continuation =
                                std::get<memory_violation_hook_callback>(*entry)(*this, event.address, 1, operation, type);
                            return continuation != memory_violation_continuation::stop;
                        }
                        return false;
                    }
                    if (event.vector == 6)
                    {
                        if (const auto entry = find_instruction(x86_hookable_instructions::invalid))
                        {
                            std::get<instruction_hook>(*entry).callback(*this, 0);
                            return cpu_.read_control(v64_control::rip) != event.rip;
                        }
                    }
                    [[fallthrough]];
                case v64_exit_reason::trap:
                    for (const auto& entry : collect_hooks<interrupt_hook_callback>())
                    {
                        if (hooks_.contains(reinterpret_cast<emulator_hook*>(entry.get())))
                        {
                            std::get<interrupt_hook_callback> (*entry)(*this, static_cast<int>(event.vector));
                        }
                    }
                    return cpu_.read_control(v64_control::rip) != event.rip;
                }
                throw std::runtime_error("Unknown v64 execution exit");
            }
        };
    }

    std::unique_ptr<x86_64_emulator> create_x86_64_emulator()
    {
        return std::make_unique<machine>();
    }
}
