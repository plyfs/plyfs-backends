/**
 * @file apfs_backend_plugin.cpp
 * @brief apfs-backend.dll 插件 — 纯 MIT macOS APFS 只读引擎（FA15.10）。
 */

#include "apfs/apfs_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <memory>

static std::unique_ptr<Backend> create_apfs_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<apfs_backend::ApfsFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_apfs_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return false;
    return apfs_backend::ApfsFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "apfs";
    desc.plugin_dll = L"apfs-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_apfs_backend;
    desc.probe_path = probe_apfs_image;
    desc.extensions = {".apfs"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 175;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
        {"passphrase", BackendOptionType::Secret, false, true, "", {}, 0, 0, false,
         "Encrypted container passphrase (LUKS2/VeraCrypt/APFS)"},
        {"recovery_key", BackendOptionType::Secret, false, true, "", {}, 0, 0, false,
         "Recovery key / BitLocker key"},
    };
    vfsbridge_register_backend_desc(desc);
}
