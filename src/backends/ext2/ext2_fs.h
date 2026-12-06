#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace ext2_backend {

struct Ext2DiskInode {
    uint16_t mode = 0;
    uint16_t uid = 0;
    uint32_t size_lo = 0;
    uint32_t atime = 0;
    uint32_t ctime = 0;
    uint32_t mtime = 0;
    uint32_t dtime = 0;
    uint16_t gid = 0;
    uint16_t links_count = 0;
    uint32_t blocks_512 = 0;
    uint32_t flags = 0;
    uint32_t block[15] = {};
    uint32_t file_acl_lo = 0;
    uint32_t dir_acl_or_size_hi = 0;
};

struct Ext2OpenHandle {
    uint32_t ino = 0;
    bool writeable = false;
    bool has_cached_inode = false;
    Ext2DiskInode cached_inode{};
};

/**
 * 纯 MIT 协议 ext2 读写文件系统引擎（基于 PosixFsOps + BlockImagePort，FA14.04）。
 *
 * 特点：
 *   - 零 Windows 类型、零 std::wstring、零 FILETIME（全部由 PosixBackendAdapter 桥接）；
 *   - 支持 inode 分配/释放、硬链接（link）、符号链接（symlink/readlink）、
 *     直接/一级/二级间接块、大文件（i_size_high）、跨目录 rename 覆盖与截断。
 */
class Ext2Fs final : public plyfs::PosixFsOps {
public:
    explicit Ext2Fs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~Ext2Fs() override;

    bool is_loaded() const noexcept { return loaded_; }

    /// 格式化标准 ext2 镜像（4 KiB 块，rev 1 + FILETYPE + LARGE_FILE），可供 e2fsck 校验。
    static bool format_image(const std::wstring &image_path,
                             uint64_t size_bytes,
                             const std::string &volume_label = "fastfs_ext2",
                             std::string *error_out = nullptr);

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
    int truncate(const char *path, uint64_t size) override;
    int link(const char *target, const char *linkpath) override;
    int symlink(const char *target, const char *linkpath) override;
    int readlink(const char *path, std::string *target_out) override;

    bool is_readonly() const override {
        return !port_ || port_->is_readonly() || force_readonly_;
    }
    std::string root_utf8() const override { return root_utf8_; }

private:
    using DiskInode = Ext2DiskInode;

    struct GroupDesc {
        uint64_t block_bitmap = 0;
        uint64_t inode_bitmap = 0;
        uint64_t inode_table = 0;
        uint16_t free_blocks = 0;
        uint16_t free_inodes = 0;
        uint16_t used_dirs = 0;
    };

    struct RawDirEntry {
        uint32_t ino = 0;
        uint8_t file_type = 0;
        std::string name;
    };

    bool load_superblock();
    bool write_superblock();
    bool read_group_desc(uint32_t group, GroupDesc *out);
    bool write_group_desc(uint32_t group, const GroupDesc &gd);
    bool read_block(uint64_t blk, std::vector<uint8_t> *out);
    bool write_block(uint32_t blk, const void *data, size_t len);
    bool read_inode(uint32_t ino, DiskInode *out);
    bool write_inode(uint32_t ino, const DiskInode &in);

    uint32_t alloc_block();
    void free_block(uint32_t blk);
    uint32_t alloc_inode(bool is_dir);
    void free_inode(uint32_t ino, bool is_dir);

    uint64_t inode_size(const DiskInode &in) const noexcept;
    void set_inode_size(DiskInode *in, uint64_t sz) noexcept;
    uint64_t get_file_block(const DiskInode &in, uint32_t lbn);
    uint64_t find_extent_block(const uint8_t *hdr_bytes, size_t hdr_bytes_len, uint32_t lbn, int depth_guard, int expected_depth = -1);
    bool set_file_block(uint32_t ino, DiskInode *in, uint32_t lbn, uint32_t phys_blk);
    void free_inode_blocks(DiskInode *in);
    void release_inode_if_unlinked(uint32_t ino, DiskInode *in);

    bool split_path(const char *path, std::vector<std::string> *parts) const;
    bool list_dir_entries(uint32_t dir_ino, std::vector<RawDirEntry> *out);
    bool find_in_dir(uint32_t dir_ino, const std::string &name, uint32_t *ino_out, uint8_t *ftype_out);
    int resolve_parent(const char *path, uint32_t *parent_ino, std::string *leaf);
    int resolve_path(const char *path, uint32_t *parent_ino, uint32_t *ino_out);

    bool add_dir_entry(uint32_t dir_ino, uint32_t child_ino, uint8_t file_type, const std::string &name);
    bool remove_dir_entry(uint32_t dir_ino, const std::string &name);
    bool update_dir_dotdot(uint32_t dir_ino, uint32_t new_parent_ino);
    bool is_dir_empty(uint32_t dir_ino);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    mutable std::mutex mu_;

    uint32_t inodes_count_ = 0;
    uint64_t blocks_count_ = 0;
    uint32_t free_blocks_count_ = 0;
    uint32_t free_inodes_count_ = 0;
    uint32_t first_data_block_ = 0;
    uint32_t block_size_ = 4096;
    uint32_t blocks_per_group_ = 0;
    uint32_t inodes_per_group_ = 0;
    uint16_t inode_size_ = 128;
    uint16_t desc_size_ = 32;
    uint32_t first_ino_ = 11;
    uint32_t groups_count_ = 0;
    uint32_t bgdt_block_ = 1;
    bool has_meta_bg_ = false;
    bool has_sparse_super_ = false;
    uint32_t first_meta_bg_ = 0;
    bool force_readonly_ = false;
};

} // namespace ext2_backend
