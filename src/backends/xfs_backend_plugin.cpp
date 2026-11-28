/**
 * @file xfs_backend_plugin.cpp
 *
 * xfs-backend.dll 插件 — 纯 MIT 64-bit 安全 XFS 只读引擎（基于 PosixBackendAdapter + BlockImagePort）。
 */

#include "xfs/xfs_fs.h"
#include "common/block_image_port.h"
#include "common/partition_container.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <cstring>
#include <memory>

namespace {

std::unique_ptr<Backend> create_xfs_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<xfs_backend::XfsFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_xfs_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open() || port->size() < 512)
        return false;
    uint8_t magic[4] = {};
    if (!port->pread(magic, sizeof(magic), 0))
        return false;
    return std::memcmp(magic, "XFSB", 4) == 0;
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "xfs";
    desc.plugin_dll = L"xfs-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_xfs_backend;
    desc.probe_path = probe_xfs_image;
    desc.extensions = {".xfs"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 160;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
