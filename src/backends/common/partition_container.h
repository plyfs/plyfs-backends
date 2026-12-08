#pragma once

#include "block_image_port.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace unionfs_backends {

struct PartitionInfo {
    uint32_t index = 0;       // 1-based non-empty partition index
    uint64_t byte_offset = 0;
    uint64_t byte_length = 0;
    bool is_gpt = false;
    uint8_t mbr_type = 0;     // MBR partition type byte (0 when GPT)
    std::string name;         // GPT UTF-16LE partition name decoded to UTF-8
};

/**
 * 块设备/镜像分区偏移切片适配器（FA14.06）。
 * 将底层 BlockImagePort 的 [byte_offset, byte_offset + byte_length) 窗口暴露为独立端口，
 * 严格拦截越界 pread/pwrite，确保不触及分区外扇区或分区表。
 */
class PartitionSliceBlockImagePort final : public BlockImagePort {
public:
    PartitionSliceBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                                 uint64_t byte_offset,
                                 uint64_t byte_length);
    ~PartitionSliceBlockImagePort() override = default;

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return !inner_ || inner_->is_readonly(); }
    uint64_t size() const noexcept override { return byte_length_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override { return inner_ ? inner_->flush() : false; }

    /// 解析 MBR 或 GPT 分区表，返回所有非空分区（512B 扇区单位）。
    static bool list_partitions(BlockImagePort *disk,
                                std::vector<PartitionInfo> *out,
                                std::string *error_out = nullptr);

    /// 按 1-based 分区索引切出 PartitionSliceBlockImagePort。
    static std::unique_ptr<BlockImagePort> open_partition(
        std::unique_ptr<BlockImagePort> disk,
        uint32_t partition_index_1based,
        std::string *error_out = nullptr);

private:
    std::unique_ptr<BlockImagePort> inner_;
    uint64_t byte_offset_ = 0;
    uint64_t byte_length_ = 0;
    bool valid_ = false;
};

/**
 * Fixed VHD 虚拟磁盘容器适配器（FA14.06）。
 * 校验文件末尾 512B VHD Footer（"conectix" + DiskType==2 + Checksum），
 * 暴露 [0, CurrentSize) 虚拟磁盘扇区视图，防止写入覆盖 Footer。
 */
class FixedVhdBlockImagePort final : public BlockImagePort {
public:
    explicit FixedVhdBlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~FixedVhdBlockImagePort() override = default;

    static bool is_fixed_vhd(BlockImagePort *inner);
    static uint32_t compute_footer_checksum(const uint8_t footer512[512]) noexcept;

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return !inner_ || inner_->is_readonly(); }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override { return inner_ ? inner_->flush() : false; }

private:
    std::unique_ptr<BlockImagePort> inner_;
    uint64_t virtual_size_ = 0;
    bool valid_ = false;
};

struct HttpRangeOptions;

/// 对已有 BlockImagePort 自动剥离外层容器链（Android Sparse / Seekable Zstd /
/// VHDX / QCOW2 / Dynamic VHD / Fixed VHD / UDIF DMG）并按需切出指定分区。
std::unique_ptr<BlockImagePort> unwrap_block_container_port(
    std::unique_ptr<BlockImagePort> port,
    bool readonly = true,
    uint32_t part_index_1based = 0,
    const std::string &part_name = "",
    int slot_override = -1,
    std::string *error_out = nullptr);

/// 解析路径末尾可选的 `#part=N`（1-based）后打开底层容器：
/// 自动识别 Fixed VHD 并按需切出 MBR/GPT 分区。
std::unique_ptr<BlockImagePort> open_block_container(
    const std::wstring &spec,
    bool readonly = false,
    std::string *error_out = nullptr,
    const HttpRangeOptions *http_opts = nullptr);

/// UTF-8 跨平台便捷入口（供 Linux/POSIX 宿主的 std::string 路径直接打开容器链）。
std::unique_ptr<BlockImagePort> open_block_container_utf8(
    const std::string &spec_utf8,
    bool readonly = false,
    std::string *error_out = nullptr,
    const HttpRangeOptions *http_opts = nullptr);

} // namespace unionfs_backends
