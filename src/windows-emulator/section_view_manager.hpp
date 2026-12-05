#pragma once

#include "memory_permission_ext.hpp"

#include <memory_region.hpp>
#include <memory_interface.hpp>

#include <map>
#include <vector>
#include <cstdint>

#include <utils/serialization.hpp>
#include <utils/shared_host_buffer.hpp>

namespace sogen
{
    class memory_manager;

    // Pagefile-backed section memory whose views each occupy only their own guest range, as on Windows. Every view
    // aliases the section's backing, so views stay coherent while address space is only spent on what is mapped.
    // 32-bit callers rely on that: DXVK's D3D9 allocator keeps its texture memory in sections and maps small views on
    // demand to stay within 4 GiB.
    class section_view_manager
    {
      public:
        // The new storage holds one reference, owned by the section object. Shareable storage can be opened by another
        // process through its memory's name.
        uint64_t create_storage(size_t size, bool shareable = false);
        uint64_t create_guest_storage(memory_manager& memory, size_t size);
        uint64_t adopt_storage(utils::shared_host_buffer memory);
        void add_reference(uint64_t storage_id);
        void release_storage(uint64_t storage_id);
        size_t storage_size(uint64_t storage_id) const;
        bool uses_guest_backing(uint64_t storage_id) const;
        const utils::shared_host_buffer* storage_memory(uint64_t storage_id) const;

        // Maps the view at address, or in place of a placeholder there, when it is nonzero.
        uint64_t map_view(memory_manager& memory, uint64_t storage_id, uint64_t offset, size_t size, nt_memory_permission permissions,
                          uint64_t highest_address, uint64_t address = 0);
        bool unmap_view(memory_manager& memory, uint64_t address, bool preserve_placeholder = false);
        bool contains(uint64_t address, uint64_t size) const;

        void serialize(utils::buffer_serializer& buffer, const memory_manager& memory) const;
        void deserialize(utils::buffer_deserializer& buffer, memory_manager& memory);
        void restore_views(memory_manager& memory);

      private:
        struct storage
        {
            utils::shared_host_buffer memory{};
            std::unique_ptr<guest_section_backing> guest{};
            size_t size{};
            uint32_t references{};
        };

        struct view
        {
            uint64_t storage_id{};
            uint64_t offset{};
            uint64_t size{};
            nt_memory_permission permissions{};
        };

        uint64_t next_storage_id_{1};
        std::map<uint64_t, storage> storages_{};
        std::map<uint64_t, view> views_{};
        std::map<uint64_t, std::vector<basic_memory_region<nt_memory_permission>>> restored_protections_{};

        std::map<uint64_t, view>::const_iterator find_view(uint64_t address) const;

        void drop_reference(std::map<uint64_t, storage>::iterator entry);
    };
}
