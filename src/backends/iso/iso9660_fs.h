#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace iso_backend {

struct IsoOpenHandle {
    uint64_t extent_offset = 0;
    uint64_t file_size = 0;
};

/**
 * 纯 MIT 协议 ISO 9660（含 Joliet UCS-2BE 与 Rock Ridge NM/PX/SL）只读引擎（FA14.07）。
 */
class Iso9660Fs final : public plyfs::PosixFsOps {
public:
    explicit Iso9660Fs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~Iso9660Fs() override = default;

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
    struct IsoEntry {
        std::string name;
        uint32_t extent_lba = 0;
        uint32_t data_len = 0;
        uint32_t mode = 0;
        int64_t mtime_ns = 0;
        bool is_dir = false;
        bool is_symlink = false;
        std::string symlink_target;
    };

    bool load_volume_descriptors();
    bool split_path(const char *path, std::vector<std::string> *parts) const;
    bool list_dir_extent(uint32_t lba, uint32_t data_len, std::vector<IsoEntry> *out);
    int resolve_path(const char *path, IsoEntry *out);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    bool is_joliet_ = false;
    uint32_t logical_block_size_ = 2048;
    IsoEntry root_entry_;
    mutable std::mutex mu_;
};

} // namespace iso_backend
