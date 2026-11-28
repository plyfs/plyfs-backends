/**
 * @file f2fs_backend_plugin.cpp
 *
 * f2fs-backend.dll 插件 — 纯 MIT F2FS 只读引擎（基于 PosixBackendAdapter + BlockImagePort，FA14.13）。
 */

#include "f2fs/f2fs_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <memory>

static std::unique_ptr<Backend> create_f2fs_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<f2fs_backend::F2fsFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_f2fs_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return false;
    return f2fs_backend::F2fsFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "f2fs";
    desc.plugin_dll = L"f2fs-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_f2fs_backend;
    desc.probe_path = probe_f2fs_image;
    desc.extensions = {".f2fs"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 165;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
        {"slot", BackendOptionType::Integer, false, false, "0", {}, 0, 7, true,
         "Android super.img metadata slot"},
    };
    vfsbridge_register_backend_desc(desc);
}
