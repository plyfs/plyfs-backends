#pragma once

/**
 * @file webdav_fs.h
 * @brief Pure-MIT cross-platform WebDAV (`dav://` / `davs://` / `webdav://` /
 *        `webdavs://`) PosixFsOps filesystem using RFC 4918 `PROPFIND`,
 *        `GET` (Range), and optional writable `PUT` / `MKCOL` / `DELETE` / `MOVE`.
 */

#include "vfsbridge/posix_backend_adapter.h"
#include "../common/http_range_port.h"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace unionfs_backends {
namespace webdav_backend {

class WebDavFs final : public plyfs::PosixFsOps {
public:
    explicit WebDavFs(const std::string &url_utf8,
                      bool read_only = true,
                      const HttpRangeOptions *http_opts = nullptr);
    ~WebDavFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    std::string last_error() const;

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
    bool is_readonly() const override { return read_only_; }
    std::string root_utf8() const override { return root_url_; }

private:
    struct DavHandle {
        std::string rel_path;
        bool writable = false;
        bool dirty = false;
        std::vector<uint8_t> write_buf;
    };

    struct DavItem {
        std::string href_path;
        std::string name;
        bool is_dir = false;
        uint64_t size = 0;
        int64_t mtime_ns = 0;
    };

    std::string build_item_url(const std::string &rel, bool trailing_slash = false) const;
    int do_propfind(const std::string &rel, int depth, std::vector<DavItem> *items_out) const;
    static std::vector<DavItem> parse_multistatus_xml(const std::string &xml);

    std::string root_url_;  // Normalized http(s)://host[:port]/base (no trailing '/')
    std::string base_path_; // Normalized URL path prefix (e.g. "/dav" or "")
    HttpRangeOptions opts_;
    bool read_only_ = true;
    bool loaded_ = false;
    mutable std::mutex err_mu_;
    mutable std::string last_error_;
};

} // namespace webdav_backend
} // namespace unionfs_backends
