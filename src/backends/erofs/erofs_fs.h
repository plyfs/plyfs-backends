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

namespace erofs_backend {

struct ErofsOpenHandle {
    uint64_t nid = 0;
    uint64_t file_size = 0;
    uint8_t datalayout = 0;
    uint32_t raw_blkaddr = 0;
    uint64_t inline_offset = 0;
    uint64_t m_off = 0;
    uint16_t h_advise = 0;
    uint16_t h_idata_size = 0;
    uint8_t h_alg1 = 0;
    uint8_t h_alg2 = 0;
    uint32_t lclusterbits = 12;
    uint64_t index_end_off = 0;
    uint32_t chunk_format = 0;
    uint64_t chunk_index_off = 0;
};

/**
 * 纯 MIT 协议 Linux EROFS 只读文件系统引擎（FA14.07 / FA15.03b）。
 *
 * 支持：
 *   - 标准 EROFS Superblock (0xE0F5E1E2, meta_blkaddr@+40, COMPR_CFGS 字典解析)
 *   - compact (32B) 与 extended (64B) inode 及 i_xattr_icount 内联扩展属性偏移
 *   - FLAT_PLAIN (0)、FLAT_INLINE (2)、CHUNK_BASED (4)、
 *     FLAT_COMPRESSION_LEGACY (1) 与 FLAT_COMPRESSION_COMPACT (3, 4B / 2B / BIG_PCLUSTER / ztailpacking)
 *   - LZ4（含 ZERO_PADDING）与 MicroLZMA 解压及有界 LRU 块缓存
 */
class ErofsFs final : public plyfs::PosixFsOps {
public:
    explicit ErofsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~ErofsFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }

    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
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
    struct InodeInfo {
        uint64_t nid = 0;
        uint16_t mode = 0;
        uint32_t nlink = 1;
        uint32_t uid = 0;
        uint32_t gid = 0;
        uint64_t size = 0;
        int64_t mtime_ns = 0;
        uint8_t datalayout = 0;
        uint32_t raw_blkaddr = 0;
        uint64_t inline_offset = 0;
        uint64_t m_off = 0;
        uint16_t h_advise = 0;
        uint16_t h_idata_size = 0;
        uint8_t h_alg1 = 0;
        uint8_t h_alg2 = 0;
        uint32_t lclusterbits = 12;
        uint64_t index_end_off = 0;
        uint32_t chunk_format = 0;
        uint64_t chunk_index_off = 0;
        bool is_dir = false;
        bool is_symlink = false;
    };

    struct DirItem {
        uint64_t nid = 0;
        uint8_t file_type = 0;
        std::string name;
    };

    struct CompressedExtent {
        uint64_t logical_start = 0;
        uint64_t logical_end = 0;
        uint32_t blkaddr = 0;
        uint32_t compressedblks = 1;
        uint8_t alg = 0;
        bool is_plain = false;
        bool is_inline = false;
        uint64_t inline_off = 0;
        uint16_t inline_len = 0;
    };

    struct LclusterInfo {
        uint8_t type = 0; // 0=PLAIN, 1=HEAD1, 2=NONHEAD, 3=HEAD2
        uint16_t lo = 0;
        uint32_t blkaddr = 0;
        uint32_t cblkcnt = 0; // non-zero only on HEAD in BIG_PCLUSTER when next NONHEAD carries D0_CBLKCNT
    };

    struct CacheKey {
        uint64_t nid = 0;
        uint64_t logical_start = 0;
        bool operator==(const CacheKey &o) const noexcept {
            return nid == o.nid && logical_start == o.logical_start;
        }
    };

    struct CacheKeyHash {
        size_t operator()(const CacheKey &k) const noexcept {
            return static_cast<size_t>(k.nid * 1315423911ULL ^ k.logical_start);
        }
    };

    struct CacheEntry {
        CacheKey key;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };

    bool load_superblock();
    bool read_inode(uint64_t nid, InodeInfo *out);
    bool read_inode_data(const InodeInfo &in, void *buf, size_t size, uint64_t offset, size_t *bytes_read);
    bool read_chunk_based_data(const InodeInfo &in, void *buf, size_t avail, uint64_t offset, size_t *bytes_read);
    bool read_compressed_data(const InodeInfo &in, void *buf, size_t avail, uint64_t offset, size_t *bytes_read);
    bool decode_compacted_extent(const InodeInfo &in, uint64_t target_lcn, LclusterInfo *out, std::vector<LclusterInfo> *pack_cache = nullptr) const;
    bool read_legacy_lcluster(const InodeInfo &in, uint64_t lcn, LclusterInfo *out) const;
    bool map_compressed_extent(const InodeInfo &in, uint64_t offset, CompressedExtent *ext_out, int recurse_depth = 0) const;
    bool decompress_extent(const InodeInfo &in, const CompressedExtent &ext, std::vector<uint8_t> *out);
    std::shared_ptr<const std::vector<uint8_t>> lookup_cached_extent(uint64_t nid, uint64_t logical_start);
    void insert_cached_extent(uint64_t nid, uint64_t logical_start, std::shared_ptr<const std::vector<uint8_t>> data);

    bool list_dir_inode(const InodeInfo &dir, std::vector<DirItem> *out);
    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_path(const char *path, InodeInfo *out);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    uint8_t blkszbits_ = 12;
    uint32_t block_size_ = 4096;
    uint8_t sb_extslots_ = 0;
    uint32_t meta_blkaddr_ = 0;
    uint64_t root_nid_ = 0;
    uint32_t feature_compat_ = 0;
    uint32_t feature_incompat_ = 0;
    uint16_t available_compr_algs_ = 0;
    uint64_t packed_nid_ = 0;
    uint32_t lzma_dict_size_ = 8u * 1024u * 1024u;

    mutable std::mutex cache_mu_;
    std::list<CacheEntry> cache_lru_;
    std::unordered_map<CacheKey, std::list<CacheEntry>::iterator, CacheKeyHash> cache_map_;
    size_t cache_bytes_ = 0;
    mutable std::mutex mu_;
};

} // namespace erofs_backend
