/**
 * @file archive_basic_backend.h
 *
 * archive-basic — 纯 MIT 轻量化归档只读后端（开源占位版本）。
 *
 * 定位（M1.1）：
 *   - 零 `#include src/backends/archive/`，零静态/导入链接 `libarchive` 或 `libiconv`；
 *   - 原生纯 MIT 支持标准 ZIP（Store + zlib Deflate，含 ZIP64 与隐式目录）
 *     和标准 TAR（USTAR / PAX 扩展头 / GNU LongName）；
 *   - 其他归档格式（如 7z / RAR / tar.gz / tar.zst / xz 等）可选在运行时按需
 *     `LoadLibraryW(L"libarchive-13.dll")` 回退；当宿主机无该 DLL 时安全失败并
 *     给出明确诊断，不阻塞开源构建与发布。
 */

#pragma once

#include "vfsbridge/backend.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace archive_basic {

class ArchiveBasicBackend final : public Backend {
public:
    explicit ArchiveBasicBackend(const std::wstring &archive_path);
    ~ArchiveBasicBackend() override;

    ArchiveBasicBackend(const ArchiveBasicBackend &) = delete;
    ArchiveBasicBackend &operator=(const ArchiveBasicBackend &) = delete;

    // --- Backend 只读接口 ---
    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) override;
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(FileHandle fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &path) override;
    int unlink(const std::wstring &path) override;
    int rmdir(const std::wstring &path) override;
    int rename(const std::wstring &from, const std::wstring &to) override;
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override { return archive_path_; }

    // --- 稀疏 COW / 快照接口（只读后端一律 EROFS） ---
    int create_sparse(const std::wstring &path, uint64_t size,
                      uint32_t attributes, FileHandle *out) override;
    int query_block(const std::wstring &path, uint64_t block_index, bool *written) override;
    int mark_block(const std::wstring &path, uint64_t block_index) override;
    int snapshot(const std::wstring &path, const std::wstring &snapshot_name) override;
    int rollback(const std::wstring &path, const std::wstring &snapshot_name) override;

    // --- 诊断与状态 ---
    bool is_loaded() const noexcept;
    const std::string &engine_name() const noexcept;
    const std::string &last_error() const noexcept;
    size_t entry_count() const noexcept;

private:
    struct Impl;
    std::wstring archive_path_;
    std::unique_ptr<Impl> impl_;
};

} // namespace archive_basic
