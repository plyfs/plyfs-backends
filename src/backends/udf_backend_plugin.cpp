/**
 * @file udf_backend_plugin.cpp
 *
 * udf-backend.dll 插件 — UDF 1.02～2.60 只读后端（MIT，FA14.11）。
 */

#include "udf/udf_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <memory>

static std::unique_ptr<Backend> create_udf_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<udf_backend::UdfFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
}

static bool probe_udf_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return false;
    return udf_backend::UdfFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "udf";
    desc.plugin_dll = L"udf-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_BLOCK_CONTAINER |
                        BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_udf_backend;
    desc.probe_path = probe_udf_image;
    desc.extensions = {".udf", ".iso"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 180;
    desc.options = {
        {"part", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Container partition index or name"},
    };
    vfsbridge_register_backend_desc(desc);
}
