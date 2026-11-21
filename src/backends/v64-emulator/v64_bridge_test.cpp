#include "v64_bridge.hpp"

#include <array>
#include <cstring>
#include <stdexcept>

namespace
{
    void expect(const bool condition, const char* message)
    {
        if (!condition)
        {
            throw std::runtime_error(message);
        }
    }

    void test_mmio()
    {
        constexpr uint64_t kusd = 0x7ffe0000;
        constexpr uint64_t code = 0x100000;
        constexpr uint64_t field_offset = 0x260;
        constexpr uint32_t value = 0x11223344;
        constexpr std::array<uint8_t, 9> program{0xa1, 0x60, 0x02, 0xfe, 0x7f, 0, 0, 0, 0};
        sogen::v64_cpu_bridge cpu;
        size_t reads{};
        size_t writes{};
        bool fail_read{};
        expect(cpu.map_mmio(
                   kusd, 4096,
                   [&](uint64_t offset, void* destination, size_t size) {
                       expect(offset == field_offset && size == sizeof(value), "MMIO read offset or width changed");
                       if (fail_read)
                       {
                           throw std::runtime_error("device read failed");
                       }
                       ++reads;
                       std::memcpy(destination, &value, sizeof(value));
                   },
                   [&](uint64_t offset, const void* source, size_t size) {
                       expect(offset == field_offset && size == sizeof(value), "MMIO write offset or width changed");
                       expect(std::memcmp(source, &value, sizeof(value)) == 0, "MMIO write bytes changed");
                       ++writes;
                   }),
               "could not map MMIO page");
        expect(cpu.map(code, 4096, sogen::v64_memory_protection::read_exec), "could not map code for MMIO test");
        cpu.write_virtual(code, std::as_bytes(std::span(program)));
        cpu.set_rip(code);
        expect(cpu.run(1, true).reason == sogen::v64_exit_reason::step, "MMIO load did not retire");
        expect(cpu.read_gpr(0) == value && reads == 1, "MMIO read did not complete in the guest instruction");

        uint32_t observed{};
        cpu.read_virtual(kusd + field_offset, std::as_writable_bytes(std::span(&observed, 1)));
        cpu.write_virtual(kusd + field_offset, std::as_bytes(std::span(&observed, 1)));
        expect(observed == value && reads == 2 && writes == 1, "host copies bypassed MMIO callbacks");

        fail_read = true;
        cpu.set_rip(code);
        expect(cpu.run(1, true).reason == sogen::v64_exit_reason::mmio_failure, "callback exception was not a backend failure");
        expect(cpu.unmap(kusd, 4096), "could not unmap MMIO");
        expect(cpu.map(kusd, 4096, sogen::v64_memory_protection::read_write), "could not replace MMIO with RAM");
        cpu.set_rip(code);
        expect(cpu.run(1, true).reason == sogen::v64_exit_reason::step, "RAM remap retained MMIO dispatch");
        expect(cpu.read_gpr(0) == 0 && reads == 2 && writes == 1, "RAM read visited the old MMIO callbacks");
    }
}

int main()
{
    test_mmio();
    constexpr uint64_t program = 0x700000000000;
    constexpr uint64_t data = 0x700000001000;
    constexpr uint64_t page = 4096;
    constexpr uint64_t iterations = 100000;
    constexpr uint64_t register_pattern = 0xfedcba9876543210;
    // dec rcx; jnz loop; syscall; inc rax; syscall
    constexpr std::array<uint8_t, 12> loop{0x48, 0xff, 0xc9, 0x75, 0xfb, 0x0f, 0x05, 0x48, 0xff, 0xc0, 0x0f, 0x05};

    sogen::v64_cpu_bridge cpu;
    sogen::v64_cpu_bridge other(4 << 20, false);
    using protection = sogen::v64_memory_protection;
    expect(cpu.map(program, page, protection::read_exec), "could not map code");
    expect(cpu.map(data, page, protection::read_write), "could not map sparse data");
    expect(other.map(data, page, protection::read_write), "could not map second CPU data");
    cpu.write_virtual(program, std::as_bytes(std::span(loop)));
    cpu.write_virtual(data, std::array{std::byte{0x42}});
    cpu.write_gpr(0, register_pattern);
    cpu.write_gpr(1, iterations);
    cpu.set_rip(program);
    const auto initial_context = cpu.save_context();

    std::array<std::byte, 1> observed{};
    cpu.read_virtual(data, observed);
    expect(observed[0] == std::byte{0x42}, "virtual data was not copied between memories");
    other.read_virtual(data, observed);
    expect(observed[0] == std::byte{}, "virtual data leaked into a second CPU");
    expect(other.read_gpr(0) == 0, "register state leaked into a second CPU");

    for (int slice = 0; slice < 128; ++slice)
    {
        const auto event = cpu.run(4096);
        cpu.drain_publications();
        if (event.reason == sogen::v64_exit_reason::quantum)
        {
            continue;
        }
        expect(event.reason == sogen::v64_exit_reason::syscall, "expected SYSCALL");
        expect(event.rip == program + 5 && event.next_rip == program + 7, "incorrect SYSCALL exit RIP");
        expect(cpu.compiled_instructions() > 0, "the page JIT did not execute");
        expect(cpu.read_gpr(0) == register_pattern && cpu.read_gpr(1) == 0, "incorrect full-width register state");
        cpu.set_rip(event.next_rip);
        const auto stopped_context = cpu.save_context();
        expect(cpu.restore_context(initial_context), "initial thread context rejected");
        expect(cpu.read_gpr(1) == iterations, "initial context did not restore RCX");
        const auto compiled_before = cpu.compiled_instructions();
        expect(cpu.run(4096).reason == sogen::v64_exit_reason::quantum, "restored thread missed its run quantum");
        expect(cpu.compiled_instructions() > compiled_before, "thread restore discarded live compiled code");
        expect(cpu.restore_context(stopped_context), "stopped thread context rejected");
        expect(cpu.read_gpr(1) == 0, "wrong thread state after switching back");
        expect(cpu.run(1, true).reason == sogen::v64_exit_reason::step, "single step did not exit");
        expect(cpu.read_gpr(0) == register_pattern + 1, "resume did not execute the following instruction");

        expect(cpu.protect(program, page, protection::read), "could not remove execute access");
        cpu.set_rip(program);
        const auto fetch_fault = cpu.run(16);
        expect(fetch_fault.reason == sogen::v64_exit_reason::fault && fetch_fault.address == program && fetch_fault.error == 21,
               "a cached translation bypassed execute protection");
        expect(cpu.unmap(program, page), "could not unmap compiled code");
        cpu.set_rip(program);
        const auto unmapped_fetch = cpu.run(16);
        expect(unmapped_fetch.reason == sogen::v64_exit_reason::fault && unmapped_fetch.address == program && unmapped_fetch.error == 20,
               "a cached translation remained executable after unmap");
        expect(cpu.map(program, page, protection::read_exec), "could not remap code");

        // mov rax, [0x100000000]
        constexpr std::array<uint8_t, 10> load{0x48, 0xa1, 0, 0, 0, 0, 1, 0, 0, 0};
        cpu.write_virtual(program, std::as_bytes(std::span(load)));
        cpu.set_rip(program);
        const auto fault = cpu.run(16);
        expect(fault.reason == sogen::v64_exit_reason::fault && fault.vector == 14, "expected a page fault");
        expect(fault.rip == program && fault.address == 0x100000000 && fault.has_error && fault.error == 4,
               "page fault fields were lost in the bridge");
        expect(cpu.protect(data, page, protection::none), "could not change data protection");
        expect(cpu.unmap(data, page), "could not unmap sparse data");
        expect(cpu.map(data, page, protection::read_write), "could not remap sparse data");
        cpu.read_virtual(data, observed);
        expect(observed[0] == std::byte{}, "remapped backing was not cleared");
        return 0;
    }
    throw std::runtime_error("v64 execution never reached SYSCALL");
}
