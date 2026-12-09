#pragma once

#include "block_image_port.h"
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace unionfs_backends {

/**
 * Dynamic VHD 虚拟磁盘容器适配器（FA14.10，纯 MIT）。
 *
 * 支持 DiskType == 3（Dynamic Hard Disk），解析 Footer（"conectix"）与
 * Dynamic Disk Header（"cxsparse"）及 BAT / Sector Bitmap。
 * 同时支持只读与按需块分配写入（写入时在 Footer 前追加新块并回写 Footer）。
 */
class DynamicVhdBlockImagePort final : public BlockImagePort {
public:
    explicit DynamicVhdBlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~DynamicVhdBlockImagePort() override = default;

    static bool is_dynamic_vhd(BlockImagePort *inner);
    static uint32_t compute_checksum(const uint8_t *buf, size_t len,
                                     size_t skip_offset, size_t skip_len) noexcept;

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return !inner_ || inner_->is_readonly(); }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override { return inner_ ? inner_->flush() : false; }

    uint32_t block_size() const noexcept { return block_size_; }

private:
    static constexpr size_t kMaxCachedBitmaps = 128;
    struct BitmapCacheEntry {
        uint32_t block_idx = 0;
        std::vector<uint8_t> data;
    };

    bool allocate_block_locked(uint32_t block_idx);
    std::vector<uint8_t> *get_bitmap_locked(uint32_t block_idx, uint64_t blk_file_off);

    std::unique_ptr<BlockImagePort> inner_;
    uint64_t backing_size_ = 0;
    uint64_t virtual_size_ = 0;
    uint64_t table_offset_ = 0;
    uint32_t max_table_entries_ = 0;
    uint32_t block_size_ = 0;
    uint32_t bitmap_size_ = 0;
    uint32_t sectors_per_block_ = 0;
    uint8_t footer_cache_[512] = {};
    std::vector<uint32_t> bat_;
    std::list<BitmapCacheEntry> bitmap_lru_;
    std::unordered_map<uint32_t, std::list<BitmapCacheEntry>::iterator> bitmap_map_;
    std::mutex mu_;
    bool valid_ = false;
};

/**
 * VHDX 虚拟磁盘容器适配器（FA14.10，纯 MIT，Fixed/Dynamic 读写）。
 *
 * 支持 Microsoft VHDX 1.0（Fixed 与 Dynamic VHDX，不含 Differencing），
 * 校验 Header 1/2 与 Region Table 1/2 CRC-32C，解析 Metadata Table 与
 * 交错式 BAT（含 Sector Bitmap 步进）。当 LogGuid 全零且底层端口可写时，
 * 支持 Fixed 块原地覆盖与 Dynamic 按需 1 MiB 对齐块分配及 Header 序列号更新。
 */
class VhdxBlockImagePort final : public BlockImagePort {
public:
    explicit VhdxBlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~VhdxBlockImagePort() override;

    static bool is_vhdx(BlockImagePort *inner);
    static uint32_t crc32c(const void *data, size_t len,
                           size_t zero_offset = SIZE_MAX, size_t zero_len = 0) noexcept;

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return !inner_ || inner_->is_readonly() || log_dirty_; }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override;

    uint32_t block_size() const noexcept { return block_size_; }
    uint32_t logical_sector_size() const noexcept { return logical_sector_size_; }

private:
    bool parse_headers();
    bool parse_regions();
    bool parse_metadata();
    bool allocate_block_locked(uint64_t bat_idx, uint64_t *file_off_out);
    bool commit_header_locked();

    std::unique_ptr<BlockImagePort> inner_;
    uint64_t virtual_size_ = 0;
    uint64_t backing_size_ = 0;
    uint64_t bat_offset_ = 0;
    uint32_t bat_length_ = 0;
    uint64_t meta_offset_ = 0;
    uint32_t meta_length_ = 0;
    uint32_t block_size_ = 0;
    uint32_t logical_sector_size_ = 512;
    uint64_t chunk_ratio_ = 0;
    uint64_t active_hdr_offset_ = 0x10000ull;
    uint64_t active_hdr_seq_ = 0;
    std::vector<uint8_t> active_hdr_bytes_;
    bool log_dirty_ = false;
    bool header_dirty_ = false;
    std::vector<uint64_t> bat_;
    std::mutex mu_;
    bool valid_ = false;
};

/**
 * QCOW2 虚拟磁盘容器适配器（FA14.10，纯 MIT，只读）。
 *
 * 支持 QCOW2 v2 / v3（独立镜像，不支持外部 backing file 或加密），
 * 解析 L1/L2 表，支持未分配/全零簇、标准未压缩簇及 zlib / zstd 压缩簇，
 * 并内置轻量解压簇 LRU 缓存。
 */
class Qcow2BlockImagePort final : public BlockImagePort {
public:
    explicit Qcow2BlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~Qcow2BlockImagePort() override = default;

    static bool is_qcow2(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override { return true; }

    uint32_t cluster_size() const noexcept { return cluster_size_; }
    uint32_t version() const noexcept { return version_; }

private:
    bool read_cluster_locked(uint64_t cluster_idx, const std::vector<uint8_t> **out_cluster);
    bool load_l2_table_locked(uint64_t l2_offset, std::vector<uint64_t> *out_l2);

    std::unique_ptr<BlockImagePort> inner_;
    uint32_t version_ = 0;
    uint32_t cluster_bits_ = 0;
    uint32_t cluster_size_ = 0;
    uint32_t l2_entries_ = 0;
    uint64_t virtual_size_ = 0;
    uint64_t l1_table_offset_ = 0;
    uint32_t l1_size_ = 0;
    uint8_t compression_type_ = 0; // 0 = zlib, 1 = zstd
    std::vector<uint64_t> l1_table_;

    // 轻量 L2 与解压簇 LRU 缓存
    static constexpr size_t kMaxL2Cache = 16;
    static constexpr size_t kMaxClusterCache = 32;
    std::unordered_map<uint64_t, std::vector<uint64_t>> l2_cache_;
    std::list<uint64_t> l2_lru_;
    std::unordered_map<uint64_t, std::vector<uint8_t>> cluster_cache_;
    std::list<uint64_t> cluster_lru_;
    std::mutex mu_;
    bool valid_ = false;
};

/**
 * Zstd Seekable Format 随机读块容器适配器（Wave-2，纯 MIT，只读）。
 *
 * 解析文件末尾的标准 Zstd Seekable Skippable Frame（Magic 0x184D2A5E + Footer Magic 0x8F92EAB1），
 * 通过 O(log N) 二分查找帧偏移 + 64 MiB 有界 LRU 解压帧缓存，为任意 `.ext4.zst` / `.iso.zst` /
 * `.img.zst` 镜像提供透明零落盘随机块读能力。
 */
class SeekableZstdBlockImagePort final : public BlockImagePort {
public:
    explicit SeekableZstdBlockImagePort(std::unique_ptr<BlockImagePort> inner);
    ~SeekableZstdBlockImagePort() override = default;

    static bool is_seekable_zstd(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    uint32_t frame_count() const noexcept { return static_cast<uint32_t>(frames_.size()); }

private:
    struct SeekFrame {
        uint64_t comp_offset = 0;
        uint32_t comp_size = 0;
        uint64_t decomp_offset = 0;
        uint32_t decomp_size = 0;
    };

    struct CachedFrame {
        uint32_t frame_idx = 0;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };

    std::shared_ptr<const std::vector<uint8_t>> read_frame(uint32_t frame_idx);

    static constexpr uint32_t kSkippableSeekMagic = 0x184D2A5Eu;
    static constexpr uint32_t kSeekTableFooterMagic = 0x8F92EAB1u;
    static constexpr uint32_t kMaxFrames = 1000000u;
    static constexpr uint32_t kMaxDecompFrameBytes = 64u * 1024u * 1024u;
    static constexpr size_t kMaxFrameCacheBytes = 64u * 1024u * 1024u;

    std::unique_ptr<BlockImagePort> inner_;
    std::vector<SeekFrame> frames_;
    uint64_t virtual_size_ = 0;
    bool valid_ = false;

    mutable std::mutex cache_mu_;
    mutable std::list<CachedFrame> frame_lru_;
    mutable std::unordered_map<uint32_t, std::list<CachedFrame>::iterator> frame_map_;
    mutable size_t frame_cache_bytes_ = 0;
};

} // namespace unionfs_backends
