/**
 * @file archive_basic_plugin.cpp
 *
 * 纯 MIT archive-basic 插件导出入口（编译为 plugins/archive-backend.dll）。
 */

#include "vfsbridge/vfsbridge.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "archive_basic_backend.h"
#include "../common/block_image_port.h"
#include "../common/http_range_port.h"
#include "../common/network_url_auth.h"
#include "../common/partition_container.h"
#include "../zip/zip_fs.h"

#include <cstdio>
#include <memory>
#include <string>

static std::unique_ptr<Backend> create_archive_basic_backend(const std::wstring &path) {
    const bool is_http = unionfs_backends::is_remote_network_url(path);
    std::string port_err;
    auto port = unionfs_backends::open_block_container(path, /*readonly=*/true, &port_err);
    if (port && port->is_open() && unionfs_backends::zip_backend::ZipFs::probe_port(*port)) {
        auto zfs = std::make_unique<unionfs_backends::zip_backend::ZipFs>(std::move(port));
        if (zfs->is_loaded() && (!zfs->has_unsupported_methods() || is_http)) {
            auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(zfs));
            return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
        }
        if (is_http) {
            std::fprintf(stderr, "[ArchiveBasic] failed to open remote ZIP: %s\n",
                         zfs->last_error().empty() ? "unsupported or malformed ZIP" : zfs->last_error().c_str());
            return nullptr;
        }
    } else if (is_http) {
        std::fprintf(stderr, "[ArchiveBasic] failed to open remote HTTP archive: %s\n",
                     port_err.empty() ? "unreachable or Range unsupported" : port_err.c_str());
        return nullptr;
    }

    auto b = std::make_unique<archive_basic::ArchiveBasicBackend>(path);
    if (!b->is_loaded()) {
        if (!b->last_error().empty()) {
            std::fprintf(stderr, "[ArchiveBasic] failed to open archive: %s\n", b->last_error().c_str());
        }
        return nullptr;
    }
    return b;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register_backend(BackendType::Archive, create_archive_basic_backend);
    std::fprintf(stderr, "[ArchiveBasic] plugin registered (pure MIT ZIP/TAR/.tar.{gz,zst,xz,bz2} streaming + optional runtime libarchive)\n");
}
