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

namespace f2fs_backend {

struct F2fsOpenHandle {
    uint32_t ino = 0;
    uint64_t file_size = 0;
};

struct F2fsNatJournalEntry {
    uint32_t nid = 0;
    uint8_t version = 0;
    uint32_t ino = 0;
    uint32_t blkaddr = 0;
};

struct F2fsSitJournalEntry {
    uint32_t segno = 0;
    uint16_t vblocks = 0;
    uint8_t valid_map[64] = {};
    uint64_t mtime = 0;
};

/**
 * 纯 MIT 协议 F2FS（Flash-Friendly File System）只读引擎（FA14.13 / FA15.03b）。
 *
 * 支持：
 *   - 偏移 1024 / 5120 处标准 Linux F2FS Superblock (0xF2F52010, 4096B 块)
 *   - 双 Checkpoint 包版本择优、撕裂包尾块一致性校验与 cp_payload 大 NAT Bitmap
 *   - NAT / SIT Journal 摘要解析（CP_COMPACT_SUM_FLAG、UMOUNT 数据区汇总与 SSA 回退）
 *   - 普通 Inode / EXTRA_ATTR / INLINE_DATA / INLINE_DENTRY / FLEXIBLE_INLINE_XATTR
 *   - F2FS_COMPR_FL 压缩簇（LZ4 / Zstd, COMPRESS_ADDR=0xFFFFFFFE, F2FS CRC32 校验）
 *   - Direct / Direct Node / Indirect Node / Double-Indirect Node 多级块映射与稀疏空洞
 */
class F2fsFs final : public plyfs::PosixFsOps {
public:
    explicit F2fsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~F2fsFs() override = default;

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

    size_t nat_journal_count() const noexcept { return nat_journal_.size(); }
    size_t sit_journal_count() const noexcept { return sit_journal_.size(); }
    bool lookup_sit_journal(uint32_t segno, F2fsSitJournalEntry *out) const;

    static bool probe_port(unionfs_backends::BlockImagePort &port);

private:
    struct InodeMeta {
        uint32_t ino = 0;
        uint32_t blkaddr = 0;
        uint16_t mode = 0;
        uint8_t inline_flags = 0;
        uint32_t uid = 0;
        uint32_t gid = 0;
        uint32_t links = 1;
        uint64_t size = 0;
        uint64_t blocks = 0;
        uint32_t i_flags = 0;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
        uint16_t extra_isize = 0;
        uint16_t inline_xattr_addrs = 0;
        uint32_t addrs_count = 923;
        uint32_t addrs_byte_off = 360;
        uint8_t compress_algorithm = 0;
        uint8_t log_cluster_size = 0;
        uint16_t compress_flag = 0;
        bool is_compressed = false;
        bool is_dir = false;
        bool is_symlink = false;
        bool has_inline_data = false;
        bool has_inline_dentry = false;
        std::vector<uint8_t> raw_block;
    };

    struct DirItem {
        std::string name;
        uint32_t ino = 0;
        uint8_t file_type = 0;
    };

    struct ClusterCacheKey {
        uint32_t ino = 0;
        uint64_t cluster_idx = 0;
        bool operator==(const ClusterCacheKey &o) const noexcept {
            return ino == o.ino && cluster_idx == o.cluster_idx;
        }
    };

    struct ClusterCacheHash {
        size_t operator()(const ClusterCacheKey &k) const noexcept {
            return static_cast<size_t>(k.ino * 1315423911ULL ^ k.cluster_idx);
        }
    };

    struct ClusterCacheEntry {
        ClusterCacheKey key;
        std::vector<uint8_t> data;
    };

    bool load_super_and_checkpoint();
    bool parse_journals_for_cp(const uint8_t *cp_blk0, uint32_t cp_pack_blk, uint32_t ckpt_flags);
    bool read_block(uint32_t blkaddr, void *buf4096) const;
    bool lookup_nid(uint32_t nid, uint32_t *blkaddr_out) const;
    bool load_inode(uint32_t ino, InodeMeta *out) const;
    bool map_data_block(const InodeMeta &inode, uint64_t file_blk_idx, uint32_t *blkaddr_out) const;
    bool read_compressed_cluster(const InodeMeta &inode, uint64_t cluster_idx, const std::vector<uint8_t> **out) const;
    bool read_inode_data(const InodeMeta &inode, uint64_t offset, void *buf, size_t size, size_t *bytes_read) const;
    bool list_dir_inode(const InodeMeta &inode, std::vector<DirItem> *out) const;

    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_path(const char *path, InodeMeta *out) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    [[maybe_unused]] uint32_t block_size_ = 4096u;
    uint32_t log_blocks_per_seg_ = 9u;
    uint32_t blocks_per_seg_ = 512u;
    uint32_t segment_count_sit_ = 0;
    uint32_t segment_count_nat_ = 0;
    uint32_t cp_payload_ = 0;
    uint32_t cp_blkaddr_ = 0;
    uint32_t nat_blkaddr_ = 0;
    uint32_t ssa_blkaddr_ = 0;
    uint32_t main_blkaddr_ = 0;
    uint32_t root_ino_ = 3u;
    uint32_t sb_feature_ = 0;
    std::vector<uint8_t> nat_bitmap_;
    std::unordered_map<uint32_t, F2fsNatJournalEntry> nat_journal_;
    std::unordered_map<uint32_t, F2fsSitJournalEntry> sit_journal_;
    mutable std::unordered_map<uint32_t, std::vector<uint8_t>> nat_block_cache_;
    mutable std::list<ClusterCacheEntry> cluster_lru_;
    mutable std::unordered_map<ClusterCacheKey, std::list<ClusterCacheEntry>::iterator, ClusterCacheHash> cluster_map_;
    mutable std::mutex mu_;
};

} // namespace f2fs_backend
