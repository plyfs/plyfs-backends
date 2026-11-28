#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace xfs_backend {

/**
 * 纯 MIT 64-bit 安全 XFS 只读解析引擎（基于 BlockImagePort）。
 *
 * 支持：
 *   - XFS v4 与 v5 Superblock ("XFSB")、AG 块寻址与 Inode 定位
 *   - XFS v5 CRC32C (__le32) 全链路校验（SB / Inode / BMA3 / XDB3 / XDD3 / XDL3 / XSLM）
 *   - nrext64 (di_big_nextents) 与 bigtime (di_flags2) 对齐
 *   - Inline symlink (LOCAL) 与 远程 symlink (XSLM / Raw Extent)
 *   - Shortform 目录 (LOCAL) 与 Block/Leaf/Node 多块目录 (XD2B / XDB3 / XD2D / XDD3 / XDL3)
 *   - Extent 列表 (EXTENTS) 与任意层 B+tree Extent 树 (BTREE: BMAP / BMA3)
 */
class XfsFs final : public plyfs::PosixFsOps {
public:
    explicit XfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~XfsFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    bool is_strict_crc() const noexcept { return strict_crc_; }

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
    struct Extent {
        uint64_t startoff = 0;   // 文件逻辑块号
        uint64_t startblock = 0; // FS 块号 (fsbno)
        uint64_t blockcount = 0; // 块数
        bool unwritten = false;
    };

    struct InodeInfo {
        uint64_t ino = 0;
        uint16_t mode = 0;
        uint8_t version = 2;
        uint8_t format = 0;
        uint32_t nlink = 1;
        uint32_t uid = 0;
        uint32_t gid = 0;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
        uint64_t size = 0;
        uint64_t nextents = 0;
        std::vector<uint8_t> raw;
        size_t fork_offset = 100;
        size_t fork_size = 0;
    };

    struct OpenFile {
        InodeInfo inode;
        std::vector<Extent> extents;
    };

    bool init_fs();
    bool fsbno_to_phys(uint64_t fsbno, uint64_t *phys_out) const noexcept;
    bool ino_to_phys(uint64_t ino, uint64_t *phys_out) const noexcept;
    bool read_inode(uint64_t ino, InodeInfo *out) const;
    bool collect_extents(const InodeInfo &inode, std::vector<Extent> *out) const;
    bool collect_btree_extents(uint64_t root_fsbno, uint64_t expected_ino,
                               int expected_level, int depth_guard,
                               uint32_t *visit_cnt, std::vector<Extent> *out) const;
    bool read_dir_block_extent(const std::vector<Extent> &extents, uint64_t dir_off_blk,
                               std::vector<uint8_t> *out) const;
    bool read_dir_entries(const InodeInfo &dir,
                          std::vector<std::pair<std::string, uint64_t>> *out) const;
    bool resolve_path(const char *path, InodeInfo *out) const;
    int read_inode_data(const InodeInfo &inode, const std::vector<Extent> &extents,
                        void *buf, size_t size, uint64_t offset, size_t *bytes_read) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    mutable std::mutex mu_;
    bool loaded_ = false;
    bool strict_crc_ = false;
    uint32_t blocksize_ = 4096;
    uint16_t sectsize_ = 512;
    uint32_t agblocks_ = 0;
    uint32_t agcount_ = 0;
    uint16_t inodesize_ = 256;
    uint8_t agblklog_ = 0;
    uint8_t inopblog_ = 0;
    uint64_t rootino_ = 128;
    bool is_v5_ = false;
    bool has_ftype_ = false;
    uint32_t dirblksize_ = 4096;
};

} // namespace xfs_backend
