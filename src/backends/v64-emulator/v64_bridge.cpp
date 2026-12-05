#include "v64_bridge.hpp"

#include <algorithm>
#include <emscripten.h>
#include <stdexcept>

namespace sogen
{
    extern "C" EMSCRIPTEN_KEEPALIVE int sogen_v64_access_mmio(v64_cpu_bridge* cpu, uint64_t address, uint32_t length, int write)
    {
        return cpu->access_mmio(address, length, write != 0);
    }

    namespace
    {
        constexpr size_t max_transfer_length = 1 << 20;
        static_assert(sizeof(v64_exit) == 40);
        static_assert(offsetof(v64_exit, rip) == 8);
        static_assert(offsetof(v64_exit, next_rip) == 16);
        static_assert(offsetof(v64_exit, address) == 24);
        static_assert(offsetof(v64_exit, has_error) == 36);

        // clang-format off
        EM_JS(int, sogen_v64_create, (uint32_t ram_size, int jit, v64_cpu_bridge* bridge, void* buffer), {
            try {
                return sogenV64.create(ram_size, jit, bridge, buffer);
            }
            catch (error) {
                console.error("v64 bridge:", error);
                return 0;
            }
        });

        EM_JS(void, sogen_v64_destroy, (int handle), {
            sogenV64.call(handle, cpu => cpu.destroy());
            sogenV64.instances.delete(handle);
        });

        EM_JS(int, sogen_v64_map, (int handle, uint64_t address, uint64_t length, uint32_t protection), {
            let mapped;
            return sogenV64.call(handle, cpu => mapped = cpu.map(address, length, protection)) && Number(mapped);
        });

        EM_JS(uint32_t, sogen_v64_create_backing, (int handle, uint64_t length), {
            let backing;
            return sogenV64.call(handle, cpu => backing = cpu.createBacking(length)) ? backing : 0;
        });

        EM_JS(void, sogen_v64_release_backing, (int handle, uint32_t backing), {
            sogenV64.call(handle, cpu => cpu.releaseBacking(backing));
        });

        EM_JS(int, sogen_v64_map_backing,
              (int handle, uint32_t backing, uint64_t offset, uint64_t address, uint64_t length, uint32_t protection), {
            let mapped;
            return sogenV64.call(handle, cpu => mapped = cpu.mapBacking(backing, offset, address, length, protection)) && Number(mapped);
        });

        EM_JS(int, sogen_v64_copy_backing, (int handle, uint32_t backing, uint64_t offset, void* bytes, uint32_t length, int write), {
            return sogenV64.call(handle, cpu => cpu.copyBacking(backing, offset, sogenV64.bytes(bytes, length), Boolean(write)));
        });

        EM_JS(int, sogen_v64_map_mmio, (int handle, uint64_t address, uint64_t length), {
            let mapped;
            return sogenV64.call(handle, cpu => mapped = cpu.mapMmio(address, length)) && Number(mapped);
        });

        EM_JS(int, sogen_v64_protect, (int handle, uint64_t address, uint64_t length, uint32_t protection), {
            let changed;
            return sogenV64.call(handle, cpu => changed = cpu.protect(address, length, protection)) && Number(changed);
        });

        EM_JS(int, sogen_v64_unmap, (int handle, uint64_t address, uint64_t length), {
            let unmapped;
            return sogenV64.call(handle, cpu => unmapped = cpu.unmap(address, length)) && Number(unmapped);
        });

        EM_JS(int, sogen_v64_read_virtual, (int handle, uint64_t address, void* destination, uint32_t length), {
            return sogenV64.call(handle, cpu => {
                const bytes = cpu.readVirtual(BigInt.asUintN(64, address), length);
                sogenV64.bytes(destination, length).set(bytes);
            });
        });

        EM_JS(int, sogen_v64_write_virtual, (int handle, uint64_t address, const void* source, uint32_t length), {
            return sogenV64.call(handle, cpu => {
                cpu.writeVirtual(BigInt.asUintN(64, address), sogenV64.bytes(source, length));
            });
        });

        EM_JS(int, sogen_v64_read_gpr, (int handle, uint32_t index, uint64_t* result), {
            return sogenV64.call(handle, cpu => {
                const bytes = sogenV64.bytes(result, 8);
                new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).setBigUint64(0, cpu.readGpr(index), true);
            });
        });

        EM_JS(int, sogen_v64_write_gpr, (int handle, uint32_t index, uint64_t value), {
            return sogenV64.call(handle, cpu => cpu.writeGpr(index, value));
        });

        EM_JS(int, sogen_v64_read_control, (int handle, uint32_t reg, uint64_t* result), {
            return sogenV64.call(handle, cpu => {
                const bytes = sogenV64.bytes(result, 8);
                new DataView(bytes.buffer, bytes.byteOffset, 8).setBigUint64(0, cpu.readControl(reg), true);
            });
        });

        EM_JS(int, sogen_v64_retired_instruction_count, (int handle, double* result), {
            return sogenV64.call(handle, cpu => {
                const bytes = sogenV64.bytes(result, 8);
                new DataView(bytes.buffer, bytes.byteOffset, 8).setFloat64(0, cpu.retiredInstructions, true);
            });
        });

        EM_JS(int, sogen_v64_write_control, (int handle, uint32_t reg, uint64_t value), {
            let written;
            return sogenV64.call(handle, cpu => written = cpu.writeControl(reg, value)) && Number(written);
        });

        EM_JS(int, sogen_v64_transfer_xmm, (int handle, uint32_t index, const void* buffer, int write), {
            return sogenV64.call(handle, cpu => cpu.transferXmm(index, sogenV64.bytes(buffer, 16), Boolean(write)));
        });

        EM_JS(int, sogen_v64_set_rip, (int handle, uint64_t rip), {
            return sogenV64.call(handle, cpu => cpu.setRip(rip));
        });

        EM_JS(uint32_t, sogen_v64_context_size, (int handle), {
            return sogenV64.instances.get(handle).contextSize;
        });

        EM_JS(int, sogen_v64_save_context, (int handle, void* destination, uint32_t length), {
            return sogenV64.call(handle, cpu => sogenV64.bytes(destination, length).set(cpu.saveContext()));
        });

        EM_JS(int, sogen_v64_restore_context, (int handle, const void* source, uint32_t length), {
            let restored;
            return sogenV64.call(handle, cpu => restored = cpu.restoreContext(sogenV64.bytes(source, length))) && Number(restored);
        });

        EM_JS(int, sogen_v64_run, (int handle, uint32_t budget, int step, v64_exit* result), {
            return sogenV64.call(handle, cpu => {
                const event = cpu.run(budget >>> 0, Boolean(step));
                const bytes = sogenV64.bytes(result, 40);
                const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
                view.setUint32(0, event.reason, true);
                view.setUint32(4, event.vector, true);
                view.setBigUint64(8, event.rip, true);
                view.setBigUint64(16, event.nextRip, true);
                view.setBigUint64(24, event.address, true);
                view.setUint32(32, event.error ?? 0, true);
                view.setUint32(36, Number(event.error !== undefined), true);
            });
        });

        EM_JS(double, sogen_v64_compiled_instructions, (int handle), {
            return sogenV64.instances.get(handle).compiledInstructions;
        });

        EM_ASYNC_JS(int, sogen_v64_service_quantum, (int handle), {
            try {
                await sogenV64.yieldToHost();
                sogenV64.instances.get(handle).checkPublicationError();
                return 1;
            }
            catch (error) {
                console.error("v64 bridge:", error);
                return 0;
            }
        });

        EM_ASYNC_JS(int, sogen_v64_drain, (int handle), {
            try {
                await sogenV64.instances.get(handle).drainPublications();
                return 1;
            }
            catch (error) {
                console.error("v64 bridge:", error);
                return 0;
            }
        });
        // clang-format on

        void check_status(const int status, const char* message)
        {
            if (!status)
            {
                throw std::runtime_error(message);
            }
        }

        uint32_t transfer_length(const size_t length)
        {
            if (length > max_transfer_length)
            {
                throw std::length_error("v64 virtual memory transfer exceeds the ABI buffer limit");
            }
            return static_cast<uint32_t>(length);
        }
    }

    v64_cpu_bridge::v64_cpu_bridge(const uint32_t ram_size, const bool jit)
        : handle_(sogen_v64_create(ram_size, jit, this, mmio_buffer_.data()))
    {
        check_status(this->handle_, "Failed to initialize the v64 CPU");
    }

    v64_cpu_bridge::~v64_cpu_bridge()
    {
        sogen_v64_destroy(this->handle_);
    }

    bool v64_cpu_bridge::map(const uint64_t address, const uint64_t length, const v64_memory_protection protection)
    {
        return sogen_v64_map(this->handle_, address, length, static_cast<uint32_t>(protection)) != 0;
    }

    uint32_t v64_cpu_bridge::create_backing(const uint64_t length)
    {
        return sogen_v64_create_backing(this->handle_, length);
    }

    void v64_cpu_bridge::release_backing(const uint32_t backing) noexcept
    {
        sogen_v64_release_backing(this->handle_, backing);
    }

    bool v64_cpu_bridge::map_backing(const uint32_t backing, const uint64_t offset, const uint64_t address, const uint64_t length,
                                     const v64_memory_protection protection)
    {
        return sogen_v64_map_backing(this->handle_, backing, offset, address, length, static_cast<uint32_t>(protection)) != 0;
    }

    void v64_cpu_bridge::copy_backing(const uint32_t backing, const uint64_t offset, void* bytes, const size_t length,
                                      const bool write) const
    {
        check_status(sogen_v64_copy_backing(this->handle_, backing, offset, bytes, transfer_length(length), write),
                     "v64 section backing transfer failed");
    }

    bool v64_cpu_bridge::map_mmio(const uint64_t address, const uint64_t length, mmio_read_callback read, mmio_write_callback write)
    {
        if (length == 0 || (address | length) % page_size != 0 || length - 1 > UINT64_MAX - address || !read || !write)
        {
            return false;
        }

        const auto region = std::make_shared<mmio_region>(mmio_region{address, std::move(read), std::move(write)});
        decltype(mmio_pages_) pages;
        for (uint64_t offset = 0; offset < length; offset += page_size)
        {
            pages.emplace(address + offset, region);
        }
        if (!sogen_v64_map_mmio(this->handle_, address, length))
        {
            return false;
        }
        mmio_pages_.merge(pages);
        return true;
    }

    bool v64_cpu_bridge::access_mmio(const uint64_t address, const uint32_t length, const bool write) noexcept
    {
        const auto page = address & ~(page_size - 1);
        const auto entry = mmio_pages_.find(page);
        if (entry == mmio_pages_.end() || length == 0 || length > page_size - (address - page))
        {
            return false;
        }
        const auto& region = *entry->second;
        try
        {
            if (write)
            {
                region.write(address - region.base, mmio_buffer_.data(), length);
            }
            else
            {
                std::fill_n(mmio_buffer_.data(), length, std::byte{});
                region.read(address - region.base, mmio_buffer_.data(), length);
            }
            return true;
        }
        catch (...)
        {
            return false;
        }
    }

    bool v64_cpu_bridge::protect(const uint64_t address, const uint64_t length, const v64_memory_protection protection)
    {
        return sogen_v64_protect(this->handle_, address, length, static_cast<uint32_t>(protection)) != 0;
    }

    bool v64_cpu_bridge::unmap(const uint64_t address, const uint64_t length)
    {
        if (!sogen_v64_unmap(this->handle_, address, length))
        {
            return false;
        }
        auto first = mmio_pages_.lower_bound(address);
        auto last = first;
        while (last != mmio_pages_.end() && last->first - address < length)
        {
            ++last;
        }
        mmio_pages_.erase(first, last);
        return true;
    }

    void v64_cpu_bridge::read_virtual(const uint64_t address, const std::span<std::byte> destination) const
    {
        if (!destination.empty())
        {
            check_status(sogen_v64_read_virtual(this->handle_, address, destination.data(), transfer_length(destination.size())),
                         "v64 virtual read failed");
        }
    }

    void v64_cpu_bridge::write_virtual(const uint64_t address, const std::span<const std::byte> source)
    {
        if (!source.empty())
        {
            check_status(sogen_v64_write_virtual(this->handle_, address, source.data(), transfer_length(source.size())),
                         "v64 virtual write failed");
        }
    }

    uint64_t v64_cpu_bridge::read_gpr(const uint32_t index) const
    {
        uint64_t result{};
        check_status(sogen_v64_read_gpr(this->handle_, index, &result), "v64 register read failed");
        return result;
    }

    void v64_cpu_bridge::write_gpr(const uint32_t index, const uint64_t value)
    {
        check_status(sogen_v64_write_gpr(this->handle_, index, value), "v64 register write failed");
    }

    void v64_cpu_bridge::set_rip(const uint64_t rip)
    {
        check_status(sogen_v64_set_rip(this->handle_, rip), "v64 RIP write failed");
    }

    uint64_t v64_cpu_bridge::read_control(const v64_control reg) const
    {
        uint64_t result{};
        check_status(sogen_v64_read_control(this->handle_, static_cast<uint32_t>(reg), &result), "v64 control read failed");
        return result;
    }

    uint64_t v64_cpu_bridge::retired_instruction_count() const
    {
        double result{};
        check_status(sogen_v64_retired_instruction_count(this->handle_, &result), "v64 instruction count read failed");
        return static_cast<uint64_t>(result);
    }

    bool v64_cpu_bridge::write_control(const v64_control reg, const uint64_t value)
    {
        return sogen_v64_write_control(this->handle_, static_cast<uint32_t>(reg), value) != 0;
    }

    void v64_cpu_bridge::read_xmm(const uint32_t index, const std::span<std::byte, 16> bytes) const
    {
        check_status(sogen_v64_transfer_xmm(this->handle_, index, bytes.data(), 0), "v64 XMM read failed");
    }

    void v64_cpu_bridge::write_xmm(const uint32_t index, const std::span<const std::byte, 16> bytes)
    {
        check_status(sogen_v64_transfer_xmm(this->handle_, index, bytes.data(), 1), "v64 XMM write failed");
    }

    std::vector<std::byte> v64_cpu_bridge::save_context() const
    {
        const auto length = sogen_v64_context_size(this->handle_);
        std::vector<std::byte> context(length);
        check_status(sogen_v64_save_context(this->handle_, context.data(), length), "v64 context capture failed");
        return context;
    }

    bool v64_cpu_bridge::restore_context(const std::span<const std::byte> context)
    {
        if (context.size() != sogen_v64_context_size(this->handle_))
        {
            return false;
        }
        return sogen_v64_restore_context(this->handle_, context.data(), static_cast<uint32_t>(context.size())) != 0;
    }

    v64_exit v64_cpu_bridge::run(const uint32_t budget, const bool step)
    {
        v64_exit result{};
        check_status(sogen_v64_run(this->handle_, budget, step, &result), "v64 execution failed");
        return result;
    }

    void v64_cpu_bridge::service_quantum()
    {
        check_status(sogen_v64_service_quantum(this->handle_), "v64 host service failed");
    }

    void v64_cpu_bridge::drain_publications()
    {
        check_status(sogen_v64_drain(this->handle_), "v64 JIT publication failed");
    }

    double v64_cpu_bridge::compiled_instructions() const
    {
        return sogen_v64_compiled_instructions(this->handle_);
    }
}
