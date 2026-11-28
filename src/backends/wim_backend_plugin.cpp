/**
 * @file wim_backend_plugin.cpp
 *
 * wim-backend.dll 插件 — 纯 MIT Windows WIM 只读后端（支持 #img=N 与远程 HTTP Range，FA14.14）。
 */

#include "wim/wim_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <memory>

static std::unique_ptr<Backend> create_wim_backend(const std::wstring &path) {
    std::wstring base_path;
    uint32_t img_idx = 1u;
    wim_backend::WimFs::strip_image_suffix(path, &base_path, &img_idx);

    auto port = unionfs_backends::open_block_container(base_path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<wim_backend::WimFs>(std::move(port), img_idx);
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_wim_image(const std::wstring &path) {
    std::wstring base_path;
    uint32_t img_idx = 1u;
    wim_backend::WimFs::strip_image_suffix(path, &base_path, &img_idx);

    auto port = unionfs_backends::open_block_container(base_path, true);
    if (!port || !port->is_open())
        return false;
    return wim_backend::WimFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "wim";
    desc.plugin_dll = L"wim-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_wim_backend;
    desc.probe_path = probe_wim_image;
    desc.extensions = {".wim", ".esd", ".swm"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 185;
    desc.options = {
        {"img", BackendOptionType::Integer, false, false, "1", {}, 1, 1024, true,
         "1-based WIM/ESD image index"},
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
