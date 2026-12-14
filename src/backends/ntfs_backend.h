/**
 * @file ntfs_backend.h
 *
 * NtfsBackend — 基于 Win32 API 的 NTFS 目录后端。
 *
 * 封装一个本地目录，对外呈现为 Backend 接口。
 * 用于 OverlayFS 的 Upper 层（可写）和 Phase 0 的 Lower 层。
 */

#pragma once
#include "vfsbridge/backend.h"
#include <windows.h>
#include <mutex>
#include <string>

class NtfsBackend : public Backend {
public:
    /// @param root_path 后端根目录的绝对路径（如 L"c:\\data\\lower"）
    explicit NtfsBackend(const std::wstring &root_path);
    ~NtfsBackend() override;

    // --- Backend 接口实现 ---
    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &path, uint32_t file_attributes,
               FileHandle *out) override;
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override;
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset,
              size_t *bytes_written) override;
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &path) override;
    int unlink(const std::wstring &path) override;
    int rmdir(const std::wstring &path) override;
    int rename(const std::wstring &from, const std::wstring &to) override;
    bool is_readonly() const override;
    std::wstring base_path() const override;

    // --- Block-level COW 支持 ---
    int create_sparse(const std::wstring &path, uint64_t size,
                      uint32_t attributes, FileHandle *out) override;
    int query_block(const std::wstring &path, uint64_t block_index,
                    bool *written) override;
    int mark_block(const std::wstring &path, uint64_t block_index) override;

    // --- Snapshot / Rollback 支持 ---
    int snapshot(const std::wstring &path, const std::wstring &snapshot_name) override;
    int rollback(const std::wstring &path, const std::wstring &snapshot_name) override;

    // --- 快速存在性探测 ---
    bool path_exists(const std::wstring &path) override;

private:
    /// 将相对路径拼接到根目录后，返回完整 Win32 路径
    std::wstring full_path(const std::wstring &relative) const;

    /// 内部: 用 CreateFile 打开路径，返回 HANDLE 或 INVALID_HANDLE_VALUE
    /// 设置适当的 FILE_FLAG_BACKUP_SEMANTICS 以支持目录
    HANDLE open_handle(const std::wstring &full, DWORD access, DWORD creation,
                       DWORD flags = FILE_FLAG_BACKUP_SEMANTICS) const;

    std::wstring root_path_;
    mutable std::mutex cowmap_mu_;
};
