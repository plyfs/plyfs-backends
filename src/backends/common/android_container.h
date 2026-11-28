#pragma once

#include "block_image_port.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace unionfs_backends {

/**
 * Android Sparse 镜像只读适配器（FA14.13，纯 MIT）。
 *
 * 识别魔数 0xED26FF3A，解析 RAW / FILL / DONT_CARE / CRC32 chunk 表，
 * 将稀疏镜像展开为线性逻辑块设备视图（兼容 HttpRangeBlockImagePort）。
 */
class SparseBlockImagePort final : public BlockImagePort {
public:
    explicit SparseBlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~SparseBlockImagePort() override = default;

    static bool is_sparse_image(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    enum class ChunkKind : uint8_t {
        Raw = 0,
        Fill = 1,
        DontCare = 2,
    };

    struct SparseChunk {
        uint64_t out_offset = 0;
        uint64_t out_length = 0;
        ChunkKind kind = ChunkKind::DontCare;
        uint64_t raw_offset = 0;
        uint8_t fill_bytes[4] = {};
    };

    bool parse_chunks();

    std::unique_ptr<BlockImagePort> inner_;
    uint64_t virtual_size_ = 0;
    std::vector<SparseChunk> chunks_;
    bool valid_ = false;
};

struct SuperPartitionInfo {
    uint32_t index = 0; // 1-based
    std::string name;
    uint32_t attributes = 0;
    uint64_t byte_length = 0;
    uint32_t metadata_slot = 0;
};

struct SuperExtent {
    uint64_t out_offset = 0;
    uint64_t byte_length = 0;
    uint64_t physical_offset = 0;
    bool is_zero = false;
};

/**
 * Android super.img 动态分区（liblp metadata v10+）只读适配器（FA14.13，纯 MIT）。
 *
 * 支持按 1-based 分区号或逻辑分区名称（如 "system_a" / "vendor"）切出多段
 * LINEAR/ZERO extent 拼接而成的完整逻辑块设备视图。
 */
class AndroidSuperBlockImagePort final : public BlockImagePort {
public:
    AndroidSuperBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                               std::string part_name,
                               std::vector<SuperExtent> extents,
                               uint64_t byte_length);
    ~AndroidSuperBlockImagePort() override = default;

    static bool is_super_image(BlockImagePort *inner);
    static bool list_super_partitions(BlockImagePort *inner,
                                      std::vector<SuperPartitionInfo> *out,
                                      std::string *error_out = nullptr,
                                      int slot_override = -1);
    static std::unique_ptr<BlockImagePort> open_super_partition_by_index(
        std::unique_ptr<BlockImagePort> inner,
        uint32_t index_1based,
        std::string *error_out = nullptr,
        int slot_override = -1);
    static std::unique_ptr<BlockImagePort> open_super_partition_by_name(
        std::unique_ptr<BlockImagePort> inner,
        const std::string &name,
        std::string *error_out = nullptr,
        int slot_override = -1);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return byte_length_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    const std::string &partition_name() const noexcept { return part_name_; }

private:
    std::unique_ptr<BlockImagePort> inner_;
    std::string part_name_;
    std::vector<SuperExtent> extents_;
    uint64_t byte_length_ = 0;
    bool valid_ = false;
};

} // namespace unionfs_backends
