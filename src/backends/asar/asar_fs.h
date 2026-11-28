#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace asar_backend {

struct AsarNode {
    uint64_t ino = 1;
    uint64_t size = 0;
    uint64_t offset = 0; // 相对 base_data_offset 的偏移
    uint32_t mode = 0;
    bool is_dir = false;
    bool is_symlink = false;
    bool is_unpacked = false;
    std::string symlink_target;
    std::string rel_path_utf8;
    std::unordered_map<std::string, size_t> children;
};

struct AsarOpenHandle {
    uint64_t file_size = 0;
    uint64_t abs_offset = 0;
    bool is_unpacked = false;
#ifdef _WIN32
    HANDLE unpacked_handle = INVALID_HANDLE_VALUE;
#else
    int unpacked_fd = -1;
#endif
};

/**
 * 纯 MIT Electron .asar 只读归档后端（FA14.11）。
 *
 * 解析 16 字节 Chromium Pickle 头 + JSON 文件树索引：
 *   - 严格 fail-closed 边界与越界检查
 *   - 支持普通文件、空文件、executable 位、符号链接 ("link")
 *   - 支持 unpacked 文件回退读取 <archive>.unpacked/ 下的实体只读文件
 *   - 强制只读，所有写操作返回 EROFS
 */
class AsarFs final : public plyfs::PosixFsOps {
public:
    explicit AsarFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~AsarFs() override;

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

    static bool probe_port(unionfs_backends::BlockImagePort &port);

private:
    bool load_archive();
    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_node(const char *path, size_t *idx_out) const;
#ifdef _WIN32
    int open_unpacked_file(const AsarNode &node, HANDLE *out_handle, uint64_t *out_size) const;
    std::wstring archive_wpath_;
    std::wstring unpacked_root_w_;
#else
    int open_unpacked_file(const AsarNode &node, int *out_fd, uint64_t *out_size) const;
    std::string unpacked_root_utf8_;
#endif

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    int64_t mtime_ns_ = 0;
    uint64_t base_data_offset_ = 0;
    std::vector<AsarNode> nodes_;
    bool loaded_ = false;
    mutable std::mutex mu_;
};

} // namespace asar_backend
