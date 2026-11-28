#pragma once

/**
 * @file posix_image_factory.h
 * @brief FA15.11 纯 MIT 跨平台块容器与文件系统工厂（供 Linux plyfs-fuse 与跨平台工具调用）。
 */

#include <memory>
#include <string>

namespace plyfs {
class PosixFsOps;
}

namespace unionfs_backends {

/**
 * 自动探测或按显式格式提示打开块容器链（File / HTTP Range / Sparse / VHD / VHDX /
 * QCOW2 / UDIF DMG / super.img / MBR / GPT）及纯 MIT 文件系统引擎
 * （ISO 9660 / UDF / ASAR / WIM / Ext2 / Ext4 / exFAT / EROFS / F2FS / APFS）。
 */
std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs(
    const std::string &spec_utf8,
    const std::string &format_hint = "",
    bool readonly = true,
    std::string *detected_format_out = nullptr,
    std::string *error_out = nullptr);

/// 判断探测或格式名是否为 FA14/FA15 支持的纯 MIT 镜像/容器格式。
bool is_supported_posix_image_format(const std::string &hint_lower) noexcept;

} // namespace unionfs_backends
