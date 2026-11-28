/**
 * @file zlib_dynamic.h
 *
 * zlib1.dll 运行时动态加载（可选降级，MIT）。
 *
 * git_object_store（loose/pack 解压）与 git_pack（M3-1 pack 对象读取）
 * 共用；函数指针类型来自 zlib.h，GetProcAddress 运行时解析。zlib1.dll
 * 不可用 → loaded=false → 对象库整体不可用（ENOTSUP），不崩溃。
 *
 * 与 deflate_checkpoint.cpp 同风格（archive 侧），只是这里不链接
 * import library，全靠动态加载（git-backend 零第三方静态依赖）。
 */

#pragma once
#include <windows.h>
#include <zlib.h>
#include <mutex>

namespace gitfs {

struct ZlibApi {
    typedef int (__cdecl *Pfn_inflate)(z_streamp, int);
    typedef int (__cdecl *Pfn_inflateInit2_)(z_streamp, int, const char *, int);
    typedef int (__cdecl *Pfn_inflateEnd)(z_streamp);

    HMODULE dll = nullptr;
    Pfn_inflate inflate = nullptr;
    Pfn_inflateInit2_ inflateInit2_ = nullptr;
    Pfn_inflateEnd inflateEnd = nullptr;
    bool loaded = false;

    /// 单例（GetProcAddress 一次；实现见 git_object_store.cpp）
    static ZlibApi &get();
};

} // namespace gitfs
