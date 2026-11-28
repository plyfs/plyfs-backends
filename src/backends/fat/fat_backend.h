#pragma once

#include "vfsbridge/backend.h"
#include "fat32_image.h"
#include <memory>
#include <string>

/**
 * FatBackend — 基于纯 MIT FAT32 镜像引擎的可写 Backend 实现（FA14.02）。
 */
class FatBackend final : public Backend {
public:
    explicit FatBackend(const std::wstring &image_path, bool readonly = false);
    ~FatBackend() override;

    bool is_loaded() const noexcept;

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
    bool is_readonly() const override;
    std::wstring base_path() const override;

    int create_sparse(const std::wstring &path, uint64_t size, uint32_t attributes, FileHandle *out) override;
    int query_block(const std::wstring &path, uint64_t block_index, bool *allocated) override;
    int mark_block(const std::wstring &path, uint64_t block_index) override;
    int snapshot(const std::wstring &path, const std::wstring &snap_path) override;
    int rollback(const std::wstring &path, const std::wstring &snap_path) override;

private:
    std::unique_ptr<fat_backend::Fat32Image> image_;
};
