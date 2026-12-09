/**
 * @file fat_backend_plugin.cpp
 *
 * fat-backend.dll 插件 — FatBackend 的插件封装（MIT，FA14.02）。
 */

#include "fat/fat_backend.h"
#include "common/partition_container.h"
#include "vfsbridge/vfsbridge.h"
#include <cstring>
#include <memory>

static std::unique_ptr<Backend> create_fat_backend(const std::wstring &path) {
    auto b = std::make_unique<FatBackend>(path, false);
    if (!b->is_loaded())
        return nullptr;
    return b;
}

static bool probe_fat32_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 512)
        return false;
    uint8_t sec[512] = {};
    if (!port->pread(sec, sizeof(sec), 0))
        return false;
    return sec[510] == 0x55 && sec[511] == 0xAA &&
           std::memcmp(sec + 82, "FAT32   ", 8) == 0;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "fat";
    desc.plugin_dll = L"fat-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE |
                        BACKEND_CAP_BLOCK_CONTAINER;
    desc.creator = create_fat_backend;
    desc.probe_path = probe_fat32_image;
    desc.extensions = {".fat", ".vfat", ".fat32"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 140;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
