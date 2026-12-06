#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace btrfs_backend {

/**
 * 纯 MIT 64-bit 安全 Btrfs 只读解析引擎（基于 BlockImagePort）。
 *
 * 支持：
 *   - Superblock (0x10000) + sys_chunk_array + Chunk Tree 逻辑地址映射
 *     （SINGLE / DUP / RAID1 / RAID1C3 / RAID1C4 / RAID0 / RAID10）
 *   - 任意层级 B-Tree 遍历（Root Tree / Chunk Tree / FS Tree / 子卷穿越）与安全上限保护
 *   - Superblock 与树节点 CRC32C 校验及镜像条带自动损坏回退
 *   - 目录查找（DIR_INDEX / DIR_ITEM）、INODE_ITEM 元数据与符号链接
 *   - Inline / Regular / Prealloc(Sparse) Extent 读取、Zlib/Zstd 扇区零填充流式解压及 16 MiB LRU 缓存
 */
class BtrfsFs final : public plyfs::PosixFsOps {
public:
    explicit BtrfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~BtrfsFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    size_t chunk_count() const noexcept { return chunks_.size(); }

    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int readlink(const char *path, std::string *target_out) override;
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return root_utf8_; }

private:
    struct DiskKey {
        uint64_t objectid = 0;
        uint8_t type = 0;
        uint64_t offset = 0;
    };

    struct Stripe {
        uint64_t devid = 0;
        uint64_t offset = 0;
    };

    struct ChunkMapping {
        uint64_t logical = 0;
        uint64_t length = 0;
        uint64_t type = 0;
        uint64_t stripe_len = 65536;
        uint16_t sub_stripes = 1;
        std::vector<Stripe> stripes;
    };

    struct CachedExtentItem {
        uint64_t file_offset = 0;
        std::vector<uint8_t> raw;
    };

    struct OpenFile {
        uint64_t root_bytenr = 0;
        uint8_t root_level = 0;
        uint64_t inode = 0;
        uint64_t size = 0;
        bool extents_loaded = false;
        std::vector<CachedExtentItem> extents;
    };

    struct InodeData {
        uint64_t size = 0;
        uint32_t nlink = 1;
        uint32_t uid = 0;
        uint32_t gid = 0;
        uint32_t mode = 0;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
    };

    struct ExtentCacheKey {
        uint64_t disk_bytenr = 0;
        uint64_t disk_num_bytes = 0;
        uint8_t compression = 0;
        bool operator==(const ExtentCacheKey &o) const noexcept {
            return disk_bytenr == o.disk_bytenr &&
                   disk_num_bytes == o.disk_num_bytes &&
                   compression == o.compression;
        }
    };

    struct ExtentCacheKeyHash {
        size_t operator()(const ExtentCacheKey &k) const noexcept {
            return static_cast<size_t>((k.disk_bytenr * 11400714819323198485ULL) ^
                                       (k.disk_num_bytes << 8) ^
                                       k.compression);
        }
    };

    struct ExtentCacheEntry {
        ExtentCacheKey key;
        std::vector<uint8_t> data;
    };

    bool init_fs();
    const ChunkMapping *find_chunk(uint64_t logical) const noexcept;
    bool read_chunk_piece(const ChunkMapping &c, uint64_t logical, void *buf,
                          size_t len, size_t mirror_idx) const;
    bool read_logical_with_mirror(uint64_t logical, void *buf, size_t len,
                                  size_t mirror_idx) const;
    bool read_logical(uint64_t logical, void *buf, size_t len) const;
    bool read_node(uint64_t logical, std::vector<uint8_t> *out) const;
    bool load_chunk_tree(uint64_t chunk_root_bytenr, uint8_t chunk_root_level);

    static bool parse_chunk_item(uint64_t logical, const uint8_t *data, size_t size,
                                 ChunkMapping *out);
    static int cmp_key(const DiskKey &a, const DiskKey &b) noexcept;
    static DiskKey parse_key(const uint8_t *p) noexcept;

    using LeafVisitor = bool (*)(const DiskKey &key, const uint8_t *data, uint32_t size, void *ctx);
    bool scan_tree(uint64_t root_bytenr, uint8_t root_level,
                   const DiskKey &min_key, const DiskKey &max_key,
                   LeafVisitor visitor, void *ctx) const;

    bool find_exact_item(uint64_t root_bytenr, uint8_t root_level,
                         const DiskKey &target, std::vector<uint8_t> *data_out) const;
    bool lookup_root_item(uint64_t root_id, uint64_t *bytenr_out,
                          uint8_t *level_out, uint64_t *dirid_out = nullptr) const;
    bool read_inode_item(uint64_t root_bytenr, uint8_t root_level,
                         uint64_t ino, InodeData *out) const;
    bool resolve_path(const char *path, uint64_t *root_bytenr_out,
                      uint8_t *root_level_out, uint64_t *ino_out,
                      InodeData *inode_out) const;
    const std::vector<uint8_t> *lookup_cached_extent(const ExtentCacheKey &key) const;
    void insert_cached_extent(const ExtentCacheKey &key, std::vector<uint8_t> data) const;
    int read_file_data(uint64_t root_bytenr, uint8_t root_level, uint64_t ino,
                       uint64_t file_size, void *buf, size_t size,
                       uint64_t offset, size_t *bytes_read,
                       const std::vector<CachedExtentItem> *cached_extents = nullptr) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    mutable std::mutex mu_;
    bool loaded_ = false;
    bool strict_crc32c_ = false;
    uint32_t sectorsize_ = 4096;
    uint32_t nodesize_ = 16384;
    uint64_t root_tree_bytenr_ = 0;
    uint8_t root_tree_level_ = 0;
    uint64_t fs_root_bytenr_ = 0;
    uint8_t fs_root_level_ = 0;
    uint64_t fs_root_dirid_ = 256;
    std::vector<ChunkMapping> chunks_;

    mutable std::list<ExtentCacheEntry> cache_lru_;
    mutable std::unordered_map<ExtentCacheKey, std::list<ExtentCacheEntry>::iterator, ExtentCacheKeyHash> cache_map_;
    mutable size_t cache_bytes_ = 0;
};

} // namespace btrfs_backend
