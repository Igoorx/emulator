#pragma once

#include <cstddef>
#include <cstdint>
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

    enum class v64_exit_reason : uint32_t
    {
        quantum = 1,
        syscall,
        fault,
        step,
        trap,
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
        bool protect(uint64_t address, uint64_t length, v64_memory_protection protection);
        bool unmap(uint64_t address, uint64_t length);

        void read_virtual(uint64_t address, std::span<std::byte> destination) const;
        void write_virtual(uint64_t address, std::span<const std::byte> source);
        uint64_t read_gpr(uint32_t index) const;
        void write_gpr(uint32_t index, uint64_t value);
        void set_rip(uint64_t rip);
        std::vector<std::byte> save_context() const;
        bool restore_context(std::span<const std::byte> context);
        v64_exit run(uint32_t budget, bool step = false);
        void drain_publications();
        double compiled_instructions() const;

      private:
        int handle_;
    };
}
