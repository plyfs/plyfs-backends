/**
 * @file archive_basic_plugin.cpp
 *
 * 纯 MIT archive-basic 插件导出入口（UNIONFS_ENABLE_ARCFMT=OFF 时编译为 plugins/archive-backend.dll）。
 */

#include "vfsbridge/vfsbridge.h"
#include "archive_basic_backend.h"

#include <cstdio>
#include <memory>

static std::unique_ptr<Backend> create_archive_basic_backend(const std::wstring &path) {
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
