#pragma once

#include "../port.hpp"

namespace sogen
{
    inline constexpr std::u16string_view game_config_store_endpoint = u"umpo";
    inline constexpr std::array<uint8_t, 16> game_config_store_interface{0xc3, 0xcb, 0xab, 0x88, 0xea, 0x34, 0xae, 0x76,
                                                                         0x82, 0x15, 0x76, 0x75, 0x20, 0x65, 0x5a, 0x23};

    NTSTATUS handle_game_config_store_call(windows_emulator& win_emu, uint32_t procedure, const lpc_request_context& context,
                                           utils::aligned_binary_writer& writer);
}
