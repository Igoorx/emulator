#pragma once

#include <memory_interface.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <vector>

namespace sogen
{
    enum class v64_memory_protection : uint32_t
    {
        none = 0,
        read = 1,
        read_write = 3,
        read_exec = 5,
        all = 7,
    };

    enum class v64_control : uint32_t
    {
        rip = 0,
        flags,
        es,
        cs,
        ss,
        ds,
        fs,
        gs,
        fs_base,
        gs_base,
        dr0,
        dr1,
        dr2,
        dr3,
        dr6 = 16,
        dr7,
        mxcsr,
        gdtr_base,
        gdtr_limit,
        tsc,
        cr2,
        xcr0,
    };

    enum class v64_exit_reason : uint32_t
    {
        quantum = 1,
        syscall,
        fault,
        step,
        trap,
        mmio_failure,
    };

    struct v64_exit
    {
        v64_exit_reason reason;
        uint32_t vector;
        uint64_t rip;
        uint64_t next_rip;
        uint64_t address;
        uint32_t error;
        uint32_t has_error;
    };

    class v64_cpu_bridge
    {
      public:
        explicit v64_cpu_bridge(uint32_t ram_size = 4 << 20, bool jit = true);
        ~v64_cpu_bridge();

        v64_cpu_bridge(const v64_cpu_bridge&) = delete;
        v64_cpu_bridge& operator=(const v64_cpu_bridge&) = delete;

        bool map(uint64_t address, uint64_t length, v64_memory_protection protection);
        uint32_t create_backing(uint64_t length);
        void release_backing(uint32_t backing) noexcept;
        bool map_backing(uint32_t backing, uint64_t offset, uint64_t address, uint64_t length, v64_memory_protection protection);
        void copy_backing(uint32_t backing, uint64_t offset, void* bytes, size_t length, bool write) const;
        bool map_mmio(uint64_t address, uint64_t length, mmio_read_callback read, mmio_write_callback write);
        bool protect(uint64_t address, uint64_t length, v64_memory_protection protection);
        bool unmap(uint64_t address, uint64_t length);

        void read_virtual(uint64_t address, std::span<std::byte> destination) const;
        void write_virtual(uint64_t address, std::span<const std::byte> source);
        uint64_t read_gpr(uint32_t index) const;
        void write_gpr(uint32_t index, uint64_t value);
        void set_rip(uint64_t rip);
        uint64_t read_control(v64_control reg) const;
        uint64_t retired_instruction_count() const;
        bool write_control(v64_control reg, uint64_t value);
        void read_xmm(uint32_t index, std::span<std::byte, 16> bytes) const;
        void write_xmm(uint32_t index, std::span<const std::byte, 16> bytes);
        std::vector<std::byte> save_context() const;
        bool restore_context(std::span<const std::byte> context);
        v64_exit run(uint32_t budget, bool step = false);
        void service_quantum();
        void drain_publications();
        double compiled_instructions() const;
        bool access_mmio(uint64_t address, uint32_t length, bool write) noexcept;

      private:
        struct mmio_region
        {
            uint64_t base;
            mmio_read_callback read;
            mmio_write_callback write;
        };

        static constexpr uint64_t page_size = 4096;
        std::array<std::byte, page_size> mmio_buffer_{};
        std::map<uint64_t, std::shared_ptr<mmio_region>> mmio_pages_;
        int handle_;
    };
}
