/**
 * @file erofs_backend_plugin.cpp
 *
 * erofs-backend.dll 插件 — Linux EROFS 只读后端（MIT，FA14.07）。
 */

#include "erofs/erofs_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <memory>

static std::unique_ptr<Backend> create_erofs_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<erofs_backend::ErofsFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_erofs_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 2048)
        return false;
    uint8_t magic[4] = {};
    if (!port->pread(magic, sizeof(magic), 1024))
        return false;
    const uint32_t m = static_cast<uint32_t>(magic[0]) |
                       (static_cast<uint32_t>(magic[1]) << 8) |
                       (static_cast<uint32_t>(magic[2]) << 16) |
                       (static_cast<uint32_t>(magic[3]) << 24);
    return m == 0xE0F5E1E2u;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "erofs";
    desc.plugin_dll = L"erofs-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_erofs_backend;
    desc.probe_path = probe_erofs_image;
    desc.extensions = {".erofs"};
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
