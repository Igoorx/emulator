#pragma once

#include <arch_emulator.hpp>
#include <memory>

namespace sogen::v64
{
    std::unique_ptr<x86_64_emulator> create_x86_64_emulator();
}
