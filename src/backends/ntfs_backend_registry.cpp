/**
 * @file ntfs_backend_registry.cpp
 *
 * NtfsBackend 注册（内置，MIT）— 编译进 unionfs-win.dll。
 *
 * NtfsBackend 是纯 Win32 API 实现（MIT），作为内置后端注册到 vfsbridge。
 * 与 DwarfsBackend（GPL 插件）形成对比：核心 DLL 只含 MIT 后端。
 */

#include "ntfs_backend.h"
#include "vfsbridge/vfsbridge.h"
#include <memory>

static std::unique_ptr<Backend> create_ntfs_backend(const std::wstring &path) {
    return std::make_unique<NtfsBackend>(path);
}

// 静态初始化：DLL 加载时注册 NtfsBackend（MIT，可安全内置）
namespace {
struct NtfsBackendRegistrar {
    NtfsBackendRegistrar() {
        vfsbridge_register_backend(BackendType::Ntfs, create_ntfs_backend);
    }
} g_ntfs_registrar;
}
