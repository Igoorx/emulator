#pragma once

#include <chrono>
#include <cstdint>
#include <functional>

namespace sogen
{
    struct long_run_sample
    {
        uint64_t instruction_pointer{};
        std::chrono::milliseconds elapsed{};
        uint64_t rcx{};
        uint64_t rsi{};
        uint64_t rdi{};
        uint64_t rsp{};
    };

    using long_run_sample_callback = std::function<void(const long_run_sample&)>;
}
