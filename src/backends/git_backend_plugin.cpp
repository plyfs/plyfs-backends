/**
 * @file git_backend_plugin.cpp
 *
 * GitBackend 插件注册（MIT 纯净，无第三方依赖——zlib 运行时动态加载）。
 *
 * 本 DLL 是独立插件，由宿主程序（dwarfs-union.exe）通过
 * LoadLibrary + GetProcAddress("vfsbridge_plugin_init") 加载。
 */

#include "vfsbridge/vfsbridge.h"
#include "git_backend.h"
#include <memory>
#include <cstdio>

static std::unique_ptr<Backend> create_git_backend(const std::wstring &path) {
    auto b = std::make_unique<GitBackend>(path);
    if (!b->is_loaded())
        return nullptr;
    return b;
}

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    vfsbridge_register_backend(BackendType::GitFs, create_git_backend);
    BackendDescriptor checkout;
    checkout.name = "gitfs-detached";
    checkout.capabilities |= BACKEND_CAP_DYNAMIC_METADATA;
    checkout.creator = [](const std::wstring &path) -> std::unique_ptr<Backend> {
        auto backend = std::make_unique<GitBackend>(path, true);
        if (!backend->is_loaded()) return nullptr;
        return backend;
    };
    vfsbridge_register_backend_desc(checkout);
    fprintf(stderr, "[Git] plugin registered (git repository backend)\n");
}
