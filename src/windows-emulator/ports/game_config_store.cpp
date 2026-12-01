#include "../std_include.hpp"
#include "game_config_store.hpp"
#include "../registry/registry_utils.hpp"
#include "../windows_emulator.hpp"
#include <binary_writer.hpp>

namespace sogen
{
    namespace
    {
        struct game_profile
        {
            uint32_t revision{};
            uint32_t flags{};
        };

        uint32_t query_dword(registry_manager& registry, const registry_key& key, const std::string_view name)
        {
            const auto value = registry.get_value(key, name);
            return value ? value->as_dword().value_or(0) : 0;
        }

        std::optional<game_profile> find_game_profile(registry_manager& registry, const windows_path& executable)
        {
            const auto children_path = std::filesystem::path{u"\\Registry\\User"} / registry_utils::get_user_sid_string(registry) /
                                       u"System" / u"GameConfigStore" / u"Children";
            const auto children = registry.get_key(children_path);
            if (!children)
            {
                return std::nullopt;
            }

            for (size_t index = 0; const auto name = registry.get_sub_key_name(*children, index); ++index)
            {
                const auto child = registry.get_key(children_path / *name);
                if (!child)
                {
                    continue;
                }
                const auto path = registry_utils::read_registry_string(registry, *child, "MatchedExeFullPath");
                if (path && windows_path{*path} == executable)
                {
                    return game_profile{query_dword(registry, *child, "Revision"), query_dword(registry, *child, "Flags")};
                }
            }

            return std::nullopt;
        }

        void write_game_profile(utils::aligned_binary_writer& writer, const game_profile& profile, const std::u16string& filename,
                                const std::optional<uint32_t> capacity)
        {
            // DXGI reads the flags at byte 32 and expects the filename offset to be relative to this record.
            struct profile_header
            {
                uint32_t revision;
                std::array<uint32_t, 4> reserved;
                uint32_t match_count;
                uint32_t filename_offset;
                uint32_t reserved2;
                uint32_t flags;
                uint32_t reserved3;
            };

            const profile_header header{profile.revision, {}, 1, sizeof(profile_header), 0, profile.flags, 0};
            const auto size = static_cast<uint32_t>((sizeof(header) + (filename.size() + 1) * sizeof(char16_t) + 3) & ~size_t{3});
            writer.write<uint32_t>(size);
            if (!capacity || *capacity < size)
            {
                if (capacity)
                {
                    writer.write_pointer_sized(0);
                }
                writer.write<uint32_t>(0x800700ea); // HRESULT_FROM_WIN32(ERROR_MORE_DATA)
                return;
            }

            writer.write_pointer_sized(size);
            writer.write(header);
            writer.write(filename.c_str(), (filename.size() + 1) * sizeof(char16_t), 1);
            writer.align_to(sizeof(uint32_t));
            writer.write<uint32_t>(0);
        }
    }

    NTSTATUS handle_game_config_store_call(windows_emulator& win_emu, const uint32_t procedure, const lpc_request_context& context,
                                           utils::aligned_binary_writer& writer)
    {
        constexpr uint32_t query_current_game_size = 2;
        constexpr uint32_t query_current_game = 3;
        constexpr uint32_t query_feature = 16;
        if (procedure == query_feature)
        {
            const auto request = emulator_object<std::array<uint32_t, 4>>{win_emu.memory, context.send_buffer}.try_read();
            if (!request || context.send_buffer_length < sizeof(*request))
            {
                return STATUS_INVALID_PARAMETER;
            }
            const auto feature = (*request)[0];
            constexpr uint32_t fullscreen_optimizations_override = 7;
            if (feature != fullscreen_optimizations_override || (*request)[1] != sizeof(uint32_t) || (*request)[2] != sizeof(uint32_t))
            {
                return STATUS_NOT_SUPPORTED;
            }
            writer.write<uint32_t>(sizeof(uint32_t));
            writer.write_pointer_sized(sizeof(uint32_t));
            writer.write<uint32_t>(0);
            writer.write<uint32_t>(0);
            return STATUS_SUCCESS;
        }
        if (procedure != query_current_game_size && procedure != query_current_game)
        {
            return STATUS_NOT_SUPPORTED;
        }

        std::optional<uint32_t> capacity;
        if (procedure == query_current_game)
        {
            if (context.send_buffer_length < sizeof(uint32_t))
            {
                return STATUS_INVALID_PARAMETER;
            }
            capacity = emulator_object<uint32_t>{win_emu.memory, context.send_buffer}.try_read();
            if (!capacity)
            {
                return STATUS_ACCESS_VIOLATION;
            }
        }

        if (!win_emu.mod_manager.executable)
        {
            return STATUS_INVALID_PARAMETER;
        }
        const auto& executable = win_emu.mod_manager.executable->module_path;
        const auto profile = find_game_profile(win_emu.registry, executable);
        if (!profile)
        {
            writer.write<uint32_t>(0);
            if (procedure == query_current_game)
            {
                writer.write_pointer_sized(0);
            }
            writer.write<uint32_t>(0x80070490); // HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
            return STATUS_SUCCESS;
        }

        write_game_profile(writer, *profile, executable.leaf(), capacity);
        return STATUS_SUCCESS;
    }
}
