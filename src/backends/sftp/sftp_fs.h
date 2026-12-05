/**
 * @file sftp_fs.h
 * @brief Pure MIT SFTP read-only PosixFsOps backend powered by libssh2.
 *
 * Features:
 *   - Public key / ssh-agent / password / keyboard-interactive auth
 *   - OpenSSH known_hosts host-key verification (yes | accept-new | no)
 *   - Bounded session pool + transparent disconnect recovery
 *   - Per-session open SFTP handle LRU + block-aligned ranged read LRU cache
 *   - TTL-bounded directory + stat metadata cache (with negative ENOENT TTL)
 *   - Idle session/cache trimming via trim_idle_caches()
 */

#pragma once

#include "sftp_uri.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace sftp_backend {

struct SftpStats {
    uint64_t connections_opened = 0;
    uint64_t reconnects = 0;
    uint64_t stat_hits = 0;
    uint64_t stat_misses = 0;
    uint64_t dir_hits = 0;
    uint64_t dir_misses = 0;
    uint64_t block_hits = 0;
    uint64_t block_misses = 0;
    uint64_t remote_bytes_read = 0;
};

class SftpFs final : public plyfs::PosixFsOps {
public:
    explicit SftpFs(const SftpUriSpec &spec);
    ~SftpFs() override;

    SftpFs(const SftpFs &) = delete;
    SftpFs &operator=(const SftpFs &) = delete;

    bool is_open() const noexcept;
    const std::string &last_error() const noexcept;
    SftpStats stats() const;

    /// Invalidate cached metadata/blocks (primarily for testing / refresh).
    void clear_caches();

    /// Force-close all currently idle sessions (useful for reconnect testing).
    void drop_idle_sessions();

    // PosixFsOps implementation (read-only by default, optional read-write via #opt=rw=1)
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
    int ftruncate(void *fh, uint64_t size) override;
    int flush(void *fh) override;
    int fsync(void *fh, bool datasync) override;
    int chmod(const char *path, uint32_t mode) override;
    int utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) override;
    int readlink(const char *path, std::string *target_out) override;

    bool is_readonly() const override;
    std::string root_utf8() const override;
    void configure_cache(const BackendCacheHints &hints) override;
    void trim_idle_caches(uint64_t idle_sec) override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sftp_backend
