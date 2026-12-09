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

static std::unique_ptr<Backend> create_writable_zip_backend(const std::wstring &path) {
    const bool is_http = unionfs_backends::is_remote_network_url(path);
    std::string port_err;
    auto port = unionfs_backends::open_block_container(path, /*readonly=*/is_http, &port_err);
    if ((!port || !port->is_open()) && !is_http) {
        port = unionfs_backends::open_block_container(path, /*readonly=*/true, &port_err);
    }
    if (!port || !port->is_open() || !unionfs_backends::zip_backend::ZipFs::probe_port(*port)) {
        return nullptr;
    }
    auto zfs = std::make_unique<unionfs_backends::zip_backend::ZipFs>(std::move(port));
    if (!zfs->is_loaded()) {
        std::fprintf(stderr, "[ZipRW] failed to load ZIP: %s\n", zfs->last_error().c_str());
        return nullptr;
    }
    if (zfs->is_readonly()) {
        auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(zfs));
        return std::make_unique<plyfs::PosixBackendAdapter>(std::move(cached));
    }
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(zfs));
}

static bool probe_zip_file(const std::wstring &path) {
    auto port = unionfs_backends::open_block_container(path, /*readonly=*/true);
    return port && port->is_open() && unionfs_backends::zip_backend::ZipFs::probe_port(*port);
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register_backend(BackendType::Archive, create_archive_basic_backend);

    BackendDescriptor zip_desc;
    zip_desc.name = "zip";
    zip_desc.plugin_dll = L"archive-backend.dll";
    zip_desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE |
                            BACKEND_CAP_REMOTE_HTTP | BACKEND_CAP_SHELL_VISIBLE;
    zip_desc.creator = create_writable_zip_backend;
    zip_desc.probe_path = probe_zip_file;
    zip_desc.extensions = {".zip"};
    zip_desc.probe_tier = ProbeTier::FileSystem;
    zip_desc.probe_priority = 145;
    vfsbridge_register_backend_desc(zip_desc);

    std::fprintf(stderr, "[ArchiveBasic] plugin registered (pure MIT RW ZIP + RO TAR/.tar.{gz,zst,xz,bz2} streaming)\n");
}
