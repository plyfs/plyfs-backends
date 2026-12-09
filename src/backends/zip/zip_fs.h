#pragma once

#include "../common/block_image_port.h"
#include "../common/deflate_checkpoint.h"
#include "vfsbridge/bounded_lru_cache.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace unionfs_backends {
namespace zip_backend {

struct ZipFsOptions {
    size_t small_entry_cache_max_bytes = 16u * 1024u * 1024u;
    uint64_t small_entry_threshold = 2ULL * 1024ULL * 1024ULL;
    DeflateCheckpointOptions checkpoint_opts{};
};

/**
 * Pure-MIT cross-platform ZIP reader layered over `BlockImagePort`.
 *
 * Designed for both local archives and remote HTTP Range ZIP streaming:
 *   - Reads only the EOCD tail + Central Directory on open (lazy Local File Header lookup).
 *   - Supports Store (0), Deflate (8), and optional Zstd (93), plus ZIP64, Info-ZIP 0x7075,
 *     0x5455 UTC timestamps, Unix permissions/symlinks, and ZipSlip path sanitization.
 *   - Small compressed entries use a bounded LRU cache; large Deflate entries use
 *     `DeflateCheckpointReader` for fast random/backward seeks with O(1) bounded memory.
 */
class ZipFs final : public plyfs::PosixFsOps {
public:
    explicit ZipFs(std::unique_ptr<BlockImagePort> port, ZipFsOptions opts = {});
    ~ZipFs() override;

    ZipFs(const ZipFs &) = delete;
    ZipFs &operator=(const ZipFs &) = delete;

    static bool probe_port(BlockImagePort &port);

    bool is_loaded() const noexcept { return loaded_; }
    bool has_unsupported_methods() const noexcept { return has_unsupported_methods_; }
    const std::string &last_error() const noexcept { return error_; }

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
    int statfs(plyfs::PosixStatVfs *out) override;
    int access(const char *path, int mask) override;

    bool is_readonly() const override { return !writable_; }
    std::string root_utf8() const override { return root_utf8_; }
    void configure_cache(const BackendCacheHints &hints) override;

private:
    struct Node {
        uint64_t ino = 1;
        uint64_t size = 0;
        uint64_t comp_size = 0;
        uint64_t lfh_offset = 0;
        uint32_t crc32 = 0;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
        uint32_t mode = 0;
        uint16_t flags = 0;
        uint16_t method = 0;
        bool is_dir = false;
        bool is_symlink = false;
        bool staged = false;
        std::vector<uint8_t> staged_data;
        std::map<std::string, size_t> children;
    };

    struct ZstdStreamState;

    struct NodeRuntime {
        std::mutex mu;
        bool data_offset_ready = false;
        uint64_t data_offset = 0;
        std::shared_ptr<DeflateCheckpointReader> deflate_reader;
        std::unique_ptr<ZstdStreamState> zstd_stream;
    };

    struct OpenHandle {
        size_t node_idx = 0;
        bool writeable = false;
    };

    bool load_archive();
    bool is_supported_method(uint16_t method) const noexcept;
    size_t ensure_dir_chain(const std::vector<std::string> &segments,
                            size_t dir_count,
                            int64_t default_mtime_ns);
    int resolve_node(const char *path, size_t *idx_out) const;
    int resolve_parent(const char *path, size_t *parent_idx_out, std::string *leaf_out) const;
    int materialize_node_locked(size_t node_idx);
    int commit_archive_locked();
    int ensure_data_offset(size_t node_idx, uint64_t *data_offset_out);
    int read_node_range(size_t node_idx,
                        void *buf,
                        size_t size,
                        uint64_t offset,
                        size_t *bytes_read_out);
    int inflate_whole_deflate(uint64_t data_offset,
                              uint64_t comp_size,
                              uint64_t uncomp_size,
                              std::vector<uint8_t> *out);
#ifdef PLYFS_HAVE_ZSTD_HEADER
    int decompress_whole_zstd(uint64_t data_offset,
                              uint64_t comp_size,
                              uint64_t uncomp_size,
                              std::vector<uint8_t> *out);
    int read_zstd_streaming(size_t node_idx,
                            uint64_t data_offset,
                            void *buf,
                            size_t size,
                            uint64_t offset,
                            size_t *bytes_read_out);
#endif

    std::unique_ptr<BlockImagePort> port_;
    ZipFsOptions opts_{};
    std::string root_utf8_ = "zip://port";
    std::string backing_utf8_path_;
    std::string error_;
    bool loaded_ = false;
    bool writable_ = false;
    bool archive_dirty_ = false;
    bool has_unsupported_methods_ = false;
    size_t open_write_handles_ = 0;
    uint64_t next_ino_ = 2;
    uint64_t total_uncomp_bytes_ = 0;

    mutable std::recursive_mutex fs_mu_;
    std::vector<Node> nodes_;
    std::deque<NodeRuntime> runtime_;

    mutable std::mutex cache_mu_;
    plyfs::BoundedLruCache<uint64_t, std::shared_ptr<const std::vector<uint8_t>>> small_entry_lru_;
    size_t small_cache_bytes_ = 0;
};

} // namespace zip_backend
} // namespace unionfs_backends
