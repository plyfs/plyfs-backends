#pragma once

/**
 * @file apfs_fs.h
 * @brief FA15.10 纯 MIT Apple File System (APFS) 只读引擎（基于 BlockImagePort）。
 *
 * 支持：
 *   - NXSB 容器超块与 Fletcher-64 校验和验证（4 KiB～64 KiB 块）
 *   - 容器/卷 OMAP 对象映射 B-Tree 与 APSB 卷超块解析
 *   - 文件系统 B-Tree（INODE / DIR_REC / FILE_EXTENT 多 extent + 稀疏空洞 / XATTR）
 *   - 接入 CachedPosixFsOps + PosixBackendAdapter，严格只读（写返回 EROFS）
 */

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace apfs_backend {

uint64_t apfs_fletcher64(const uint8_t *block, size_t len) noexcept;

class ApfsFs final : public plyfs::PosixFsOps {
public:
    explicit ApfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~ApfsFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    const std::string &volume_name() const noexcept { return volume_name_; }
    uint32_t block_size() const noexcept { return block_size_; }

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
    std::string root_utf8() const override { return volume_name_.empty() ? "/" : volume_name_; }

    static bool probe_port(unionfs_backends::BlockImagePort &port);

private:
    struct ExtentRec {
        uint64_t logical_offset = 0;
        uint64_t length = 0;
        uint64_t phys_block = 0; // 0 => sparse hole
    };

    struct InodeEntry {
        uint64_t oid = 0;
        uint16_t mode = 0;
        uint64_t size = 0;
        uint64_t mtime_ns = 0;
        uint64_t atime_ns = 0;
        uint64_t ctime_ns = 0;
        uint32_t links = 1;
        std::vector<ExtentRec> extents;
        std::string symlink_target;
    };

    struct DirChild {
        std::string name;
        uint64_t file_id = 0;
        uint16_t dt_type = 0;
    };

    struct OpenHandle {
        uint64_t oid = 0;
    };

    bool read_verified_block(uint64_t pblock, std::vector<uint8_t> *out) const;
    bool load_omap(uint64_t omap_paddr, std::map<uint64_t, uint64_t> *oid_to_paddr) const;
    bool parse_omap_btree(uint64_t tree_paddr,
                          std::map<uint64_t, uint64_t> *oid_to_paddr,
                          int depth,
                          std::unordered_set<uint64_t> *active_path,
                          size_t *visit_count) const;
    bool parse_fs_btree(uint64_t tree_oid,
                        const std::map<uint64_t, uint64_t> &vol_omap,
                        int depth,
                        std::unordered_set<uint64_t> *active_path,
                        size_t *visit_count);
    bool resolve_path(const char *path, uint64_t *out_oid) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    uint32_t block_size_ = 4096u;
    uint64_t block_count_ = 0;
    std::string volume_name_;
    std::map<uint64_t, InodeEntry> inodes_;
    std::map<uint64_t, std::vector<DirChild>> children_;
    size_t total_dir_records_ = 0;
    mutable std::mutex io_mu_;
    bool loaded_ = false;
};

} // namespace apfs_backend
