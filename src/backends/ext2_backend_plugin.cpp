/**
 * @file ext2_backend_plugin.cpp
 *
 * ext2-backend.dll 插件 — 基于 PosixBackendAdapter + BlockImagePort + Ext2Fs（MIT，FA14.04）。
 */

#include "ext2/ext2_fs.h"
#include "common/block_image_port.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <cstring>
#include <memory>

static std::unique_ptr<Backend> create_ext2_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, false);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<ext2_backend::Ext2Fs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

static std::unique_ptr<Backend> create_ext4_readonly_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<ext2_backend::Ext2Fs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_ext2_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 2048)
        return false;
    uint8_t sb[1024] = {};
    if (!port->pread(sb, sizeof(sb), 1024))
        return false;
    const uint16_t magic = static_cast<uint16_t>(sb[56]) |
                           (static_cast<uint16_t>(sb[57]) << 8);
    return magic == 0xEF53u;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "ext2";
    desc.plugin_dll = L"ext2-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE |
                        BACKEND_CAP_BLOCK_CONTAINER | BACKEND_CAP_REMOTE_HTTP |
                        BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_ext2_backend;
    desc.probe_path = probe_ext2_image;
    desc.extensions = {".ext2"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 155;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);

    BackendDescriptor ext4_desc;
    ext4_desc.name = "ext4";
    ext4_desc.plugin_dll = L"ext2-backend.dll";
    ext4_desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                             BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    ext4_desc.creator = create_ext4_readonly_backend;
    ext4_desc.probe_path = probe_ext2_image;
    ext4_desc.extensions = {".ext4", ".ext3"};
    ext4_desc.probe_tier = ProbeTier::FileSystem;
    ext4_desc.probe_priority = 165;
    ext4_desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
        {"slot", BackendOptionType::Integer, false, false, "0", {}, 0, 7, true,
         "Android super.img metadata slot"},
    };
    vfsbridge_register_backend_desc(ext4_desc);
}
