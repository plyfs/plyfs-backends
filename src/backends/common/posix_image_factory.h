#pragma once

/**
 * @file posix_image_factory.h
 * @brief FA15.11 纯 MIT 跨平台块容器与文件系统工厂（供 Linux plyfs-fuse 与跨平台工具调用）。
 */

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace plyfs {
class PosixFsOps;
}

namespace unionfs_backends {

struct HttpRangeOptions;
class BlockImagePort;

struct PosixImagePartitionSummary {
    uint32_t index = 0;       // 1-based partition index
    std::string name;         // GPT or Android super partition name
    std::string table_kind;   // "gpt", "mbr", or "android-super"
    uint64_t byte_offset = 0;
    uint64_t byte_length = 0;
    std::string detected_fs;  // e.g. "iso", "ext4", "apfs", "btrfs", "xfs", ""
};

struct PosixImageInspectResult {
    bool ok = false;
    std::string error;
    std::string spec;
    uint64_t container_bytes = 0;
    std::vector<std::string> container_chain;
    std::string detected_fs;
    std::string selected_partition; // e.g. "#part=1" when auto-selected
    std::vector<PosixImagePartitionSummary> partitions;
    std::vector<std::string> root_entries;
};

/**
 * 自动探测或按显式格式提示打开块容器链（File / HTTP Range / Sparse / VHD / VHDX /
 * QCOW2 / UDIF DMG / super.img / MBR / GPT）及纯 MIT 文件系统引擎
 * （ISO 9660 / UDF / ASAR / WIM / Ext2 / Ext4 / exFAT / EROFS / F2FS / APFS / Btrfs / XFS）。
 * 若未指定 #part= 且容器偏移 0 为分区表（GPT/MBR/Android super），将自动选择首个可识别文件系统分区。
 */
std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs(
    const std::string &spec_utf8,
    const std::string &format_hint = "",
    bool readonly = true,
    std::string *detected_format_out = nullptr,
    std::string *error_out = nullptr,
    const HttpRangeOptions *http_opts = nullptr);

/**
 * 从自定义 BlockImagePort（如 Python BlockSource / 内存块源 / 自定义远程或加密分片源）
 * 自动剥离外层容器链（Sparse / Seekable Zstd / QCOW2 / VHD / VHDX / DMG / 分区表）并打开纯 MIT 文件系统引擎。
 */
std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs_from_port(
    std::unique_ptr<BlockImagePort> raw_port,
    const std::string &format_hint = "",
    bool readonly = true,
    uint32_t part_index_1based = 0,
    uint32_t wim_img_idx = 1,
    std::string *detected_format_out = nullptr,
    std::string *error_out = nullptr);

/// 探查镜像容器链、分区表、文件系统格式及根目录项（供跨平台 plyfs inspect CLI 调用）。
PosixImageInspectResult inspect_posix_image_utf8(const std::string &spec_utf8);

/// 判断探测或格式名是否为 FA14/FA15 支持的纯 MIT 镜像/容器格式。
bool is_supported_posix_image_format(const std::string &hint_lower) noexcept;

} // namespace unionfs_backends
