/**
 * @file btrfs_backend_plugin.cpp
 *
 * btrfs-backend.dll 插件 — 纯 MIT 64-bit 安全 Btrfs 只读引擎（基于 PosixBackendAdapter + BlockImagePort）。
 */

#include "btrfs/btrfs_fs.h"
#include "common/block_image_port.h"
#include "common/partition_container.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <cstring>
#include <memory>

namespace {

constexpr uint64_t kBtrfsSuperOffset = 0x10000ULL;

std::unique_ptr<Backend> create_btrfs_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<btrfs_backend::BtrfsFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_btrfs_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < kBtrfsSuperOffset + 0x48)
        return false;
    uint8_t magic[8] = {};
    if (!port->pread(magic, sizeof(magic), kBtrfsSuperOffset + 0x40))
        return false;
    return std::memcmp(magic, "_BHRfS_M", 8) == 0;
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "btrfs";
    desc.plugin_dll = L"btrfs-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_btrfs_backend;
    desc.probe_path = probe_btrfs_image;
    desc.extensions = {".btrfs"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 160;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
