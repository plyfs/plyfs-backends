/**
 * @file squashfs_backend.h
 *
 * SquashFSBackend — 基于 squashfuse (libsquash) 的 SquashFS 只读后端。
 *
 * squashfuse 核心库（BSD-2-Clause）直接编译进本 DLL。
 * 使用 Win32 API 打开镜像文件。
 *
 * 许可证隔离：本 DLL 是 MIT 插件，squashfuse 是 BSD-2-Clause。
 */

#pragma once
#include "vfsbridge/backend.h"
#include "vfsbridge/vfsbridge.h"
#include <windows.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <mutex>

/* 前向声明 squashfuse 类型 */
struct sqfs;
struct sqfs_inode;

/**
 * SquashFSBackend — 读取 SquashFS 镜像文件。
 *
 * 构造时打开镜像，遍历所有目录构建内存索引。
 * 后续 stat/readdir 使用索引完成 O(1) 查找。
 */
class SquashFSBackend : public Backend {
public:
    explicit SquashFSBackend(const std::wstring &image_path);
    ~SquashFSBackend() override;

    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return image_path_; }
    int snapshot_evidence(BackendSnapshotEvidence *out) override;
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return EROFS; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }

    bool is_loaded() const { return sqfs_ != nullptr; }

private:
    // 内存索引条目
    struct SqfsEntry {
        std::wstring name;      // 文件名
        uint64_t size = 0;
        uint64_t mtime = 0;
        bool is_directory = false;
        uint64_t inode_number = 0;
        uint64_t inode_offset = 0;  // 在 inode 表中的偏移
    };

    std::unordered_map<std::wstring, SqfsEntry> entries_;
    std::unordered_map<std::wstring, std::vector<DirEntry>> dir_children_;
    bool index_built_ = false;

    // 构建索引
    bool build_index();
    // 从索引按父目录过滤
    void list_dir(const std::wstring &parent, std::vector<DirEntry> *out) const;
    // 路径规范化
    static std::wstring normalize(const std::wstring &path);
    // Unix mtime → FILETIME
    static uint64_t mtime_to_ft(int64_t mtime);

    std::wstring image_path_;
    HANDLE file_handle_ = INVALID_HANDLE_VALUE;
    struct sqfs *sqfs_ = nullptr;
    mutable std::mutex sqfs_mu_;
    BackendSnapshotEvidence initial_evidence_{};

    // 打开文件
    bool open_image();
    bool capture_snapshot_evidence(BackendSnapshotEvidence *out) const;
};
