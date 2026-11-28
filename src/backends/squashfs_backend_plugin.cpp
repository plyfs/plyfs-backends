/**
 * @file squashfs_backend_plugin.cpp
 *
 * SquashFSBackend 插件注册（MIT 纯净）。
 *
 * libsquash 源码当前静态编入本插件；后端工厂仍会在镜像结构校验
 * 失败时返回 nullptr，不能把“插件已加载”当成“镜像有效”。
 */

#include "vfsbridge/vfsbridge.h"
#include "squashfs_backend.h"
#include <memory>
#include <cstdio>

static std::unique_ptr<Backend> create_squashfs_backend(const std::wstring &path) {
    auto b = std::make_unique<SquashFSBackend>(path);
    if (!b->is_loaded())
        return nullptr;
    return b;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register_backend(BackendType::SquashFS, create_squashfs_backend);
    fprintf(stderr, "[SquashFS] plugin registered\n");
}
