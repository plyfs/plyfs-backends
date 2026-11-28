/**
 * @file asar_backend_plugin.cpp
 *
 * asar-backend.dll 插件 — Electron .asar 只读后端（MIT，FA14.11）。
 */

#include "asar/asar_fs.h"
#include "common/partition_container.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"
#include <memory>

static std::unique_ptr<Backend> create_asar_backend(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return nullptr;
    auto fs = std::make_unique<asar_backend::AsarFs>(std::move(port));
    if (!fs->is_loaded())
        return nullptr;
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

static bool probe_asar_image(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, true);
    if (!port || !port->is_open())
        return false;
    return asar_backend::AsarFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "asar";
    desc.plugin_dll = L"asar-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_REMOTE_HTTP |
                        BACKEND_CAP_SHELL_VISIBLE;
    desc.creator = create_asar_backend;
    desc.probe_path = probe_asar_image;
    desc.extensions = {".asar"};
    desc.probe_tier = ProbeTier::FileSystem;
    desc.probe_priority = 175;
    vfsbridge_register_backend_desc(desc);
}
