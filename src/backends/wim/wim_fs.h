#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <array>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace wim_backend {

struct WimResource {
    uint64_t offset = 0;
    uint64_t comp_size = 0;
    uint64_t orig_size = 0;
    uint16_t part_number = 1;
    uint8_t flags = 0; // 0x02=METADATA, 0x04=COMPRESSED, 0x10=SOLID
    bool is_solid_member = false;
    uint32_t solid_pack_idx = 0;
    uint64_t solid_intra_offset = 0;
};

struct WimSolidPack {
    uint16_t part_number = 1;
    uint64_t file_offset = 0;
    uint64_t comp_size = 0;
    uint64_t logical_base = 0;
    uint64_t uncomp_size = 0;
    uint32_t chunk_size = 0;
    uint32_t comp_type = 0; // 0=None, 1=Xpress, 2=Lzx, 3=Lzms
    uint64_t chunks_data_offset = 0;
    std::vector<uint64_t> chunk_rel_offsets; // 长度 = num_chunks + 1
};

struct WimNode {
    uint64_t ino = 1;
    uint64_t size = 0;
    uint32_t mode = 0;
    int64_t ctime_ns = 0;
    int64_t atime_ns = 0;
    int64_t mtime_ns = 0;
    bool is_dir = false;
    bool has_stream = false;
    WimResource stream{};
    std::unordered_map<std::string, size_t> children;
};

struct WimOpenHandle {
    bool has_stream = false;
    WimResource stream{};
    uint64_t file_size = 0;
    uint64_t resource_id = 0;
};

/**
 * 纯 MIT 协议 Windows WIM / ESD / SWM 只读引擎（FA14.14 + FA15.03a）。
 *
 * 支持：
 *   - 单卷 WIM、Solid Resource ESD（含多 Pack / 多镜像 #img=N）与分卷 SWM（GUID 兄弟卷自动装配）
 *   - 无压缩、XPRESS（ntdll）、LZX（32 KiB 窗口纯 MIT 解码）与 LZMS（系统 cabinet.dll RAW 解码）
 *   - 块级内存 LRU 缓存，搭配 HttpRangeBlockImagePort 可远程按需挂载云端 .wim
 *   - 强制只读（EROFS）
 */
class WimFs final : public plyfs::PosixFsOps {
public:
    WimFs(std::unique_ptr<unionfs_backends::BlockImagePort> port,
          uint32_t image_index_1based = 1);
    WimFs(std::vector<std::unique_ptr<unionfs_backends::BlockImagePort>> part_ports,
          uint32_t image_index_1based = 1);
    ~WimFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    uint32_t image_count() const noexcept { return image_count_; }
    uint16_t total_parts() const noexcept { return total_parts_; }
    size_t solid_pack_count() const noexcept { return solid_packs_.size(); }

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

    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return root_utf8_; }

    static bool probe_port(unionfs_backends::BlockImagePort &port);
    static void strip_image_suffix(const std::wstring &spec,
                                   std::wstring *base_path_out,
                                   uint32_t *image_index_out);

private:
    enum class CompressionKind : uint8_t {
        None = 0,
        Xpress = 1,
        Lzx = 2,
        Lzms = 3,
    };

    struct HashKey {
        std::array<uint8_t, 20> sha1{};
        bool operator==(const HashKey &o) const noexcept { return sha1 == o.sha1; }
    };
    struct HashKeyHasher {
        size_t operator()(const HashKey &k) const noexcept {
            size_t h = 14695981039346656037ULL;
            for (uint8_t b : k.sha1) {
                h ^= b;
                h *= 1099511628211ULL;
            }
            return h;
        }
    };

    struct ChunkCacheKey {
        uint64_t res_offset = 0;
        uint32_t chunk_idx = 0;
        uint16_t part_number = 1;
        uint8_t is_solid = 0;
        bool operator==(const ChunkCacheKey &o) const noexcept {
            return res_offset == o.res_offset &&
                   chunk_idx == o.chunk_idx &&
                   part_number == o.part_number &&
                   is_solid == o.is_solid;
        }
    };
    struct ChunkCacheHasher {
        size_t operator()(const ChunkCacheKey &k) const noexcept {
            size_t h = static_cast<size_t>(k.res_offset * 1315423911ULL ^ k.chunk_idx);
            h ^= static_cast<size_t>(k.part_number) * 2654435761ULL;
            h ^= static_cast<size_t>(k.is_solid) * 40503ULL;
            return h;
        }
    };
    struct CachedChunk {
        ChunkCacheKey key;
        std::vector<uint8_t> data;
    };

    unionfs_backends::BlockImagePort *port_for_part(uint16_t part_no) const noexcept;
    bool assemble_parts(std::unique_ptr<unionfs_backends::BlockImagePort> initial_port);
    bool load_wim();
    bool read_resource_range(const WimResource &res, uint64_t offset, void *buf, size_t len) const;
    bool read_solid_member_range(const WimResource &res, uint64_t offset, void *buf, size_t len) const;
    bool decompress_chunk(const std::vector<uint8_t> &comp, size_t expected_uncomp, std::vector<uint8_t> *out) const;
    bool decompress_chunk_by_kind(CompressionKind kind,
                                  uint32_t chunk_size_hint,
                                  const std::vector<uint8_t> &comp,
                                  size_t expected_uncomp,
                                  std::vector<uint8_t> *out) const;
    bool parse_directory_tree(const std::vector<uint8_t> &meta,
                              uint64_t dir_offset,
                              size_t parent_idx,
                              int depth,
                              std::set<uint64_t> *active_dirs);

    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_node(const char *path, size_t *idx_out) const;

    std::vector<std::unique_ptr<unionfs_backends::BlockImagePort>> parts_; // 1-based [1..total_parts_]
    uint32_t image_index_ = 1;
    uint32_t image_count_ = 0;
    uint16_t total_parts_ = 1;
    uint32_t chunk_size_ = 32768u;
    CompressionKind compression_ = CompressionKind::None;
    std::string root_utf8_;
    std::unordered_map<HashKey, WimResource, HashKeyHasher> streams_by_hash_;
    std::vector<WimSolidPack> solid_packs_;
    std::vector<WimNode> nodes_;
    bool loaded_ = false;

    struct ChunkTableKey {
        uint64_t res_offset = 0;
        uint16_t part_number = 1;
        bool operator==(const ChunkTableKey &o) const noexcept {
            return res_offset == o.res_offset && part_number == o.part_number;
        }
    };
    struct ChunkTableHasher {
        size_t operator()(const ChunkTableKey &k) const noexcept {
            return static_cast<size_t>(k.res_offset * 1315423911ULL) ^
                   (static_cast<size_t>(k.part_number) * 2654435761ULL);
        }
    };
    struct CachedChunkTable {
        ChunkTableKey key;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };

    mutable std::mutex cache_mu_;
    mutable std::list<CachedChunk> chunk_lru_;
    mutable std::unordered_map<ChunkCacheKey, std::list<CachedChunk>::iterator, ChunkCacheHasher> chunk_map_;
    mutable size_t chunk_cache_bytes_ = 0;
    mutable std::list<CachedChunkTable> ctable_lru_;
    mutable std::unordered_map<ChunkTableKey, std::list<CachedChunkTable>::iterator, ChunkTableHasher> ctable_map_;
    mutable size_t ctable_cache_bytes_ = 0;
    mutable std::mutex mu_;
};

} // namespace wim_backend
