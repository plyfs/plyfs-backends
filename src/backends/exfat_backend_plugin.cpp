/**
 * @file exfat_backend_plugin.cpp
 *
 * exfat-backend.dll 插件 — 基于 PosixBackendAdapter + BlockImagePort + ExfatFs（MIT）。
 */

#include "exfat/exfat_fs.h"
#include "common/block_image_port.h"
#include "common/partition_container.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <cstring>
#include <memory>

static std::unique_ptr<Backend> create_exfat_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, false);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<exfat_backend::ExfatFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

static bool probe_exfat_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 512)
        return false;
    uint8_t sec[512] = {};
    if (!port->pread(sec, sizeof(sec), 0))
        return false;
    return sec[510] == 0x55 && sec[511] == 0xAA &&
           std::memcmp(sec + 3, "EXFAT   ", 8) == 0;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "exfat";
    desc.plugin_dll = L"exfat-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE |
                        BACKEND_CAP_BLOCK_CONTAINER;
    desc.creator = create_exfat_backend;
    desc.probe_path = probe_exfat_image;
    desc.extensions = {".exfat"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 140;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
