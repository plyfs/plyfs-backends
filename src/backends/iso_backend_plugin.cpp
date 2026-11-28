/**
 * @file iso_backend_plugin.cpp
 *
 * iso-backend.dll 插件 — ISO 9660 / Joliet / Rock Ridge 只读后端（MIT，FA14.07）。
 */

#include "iso/iso9660_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <cstring>
#include <memory>

static std::unique_ptr<Backend> create_iso_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<iso_backend::Iso9660Fs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_iso_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 17u * 2048u)
        return false;
    uint8_t sig[6] = {};
    if (!port->pread(sig, sizeof(sig), 16u * 2048u))
        return false;
    return std::memcmp(sig + 1, "CD001", 5) == 0;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "iso";
    desc.plugin_dll = L"iso-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_iso_backend;
    desc.probe_path = probe_iso_image;
    desc.extensions = {".iso"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 160;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
