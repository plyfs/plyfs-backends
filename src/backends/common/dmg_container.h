#pragma once

/**
 * @file dmg_container.h
 * @brief FA15.10 macOS UDIF (.dmg) 只读块容器适配器（纯 MIT，动态按需加载 zlib1.dll / libbz2-1.dll）。
 *
 * 解析 UDIF koly trailer -> XML plist `blkx` array -> Base64 mish BLKX runs：
 * 支持 ZERO_FILL (0x0)、RAW (0x1)、IGNORE (0x2)、ZLIB (0x80000005)、BZIP2 (0x80000006)。
 */

#include "block_image_port.h"

#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace unionfs_backends {

struct DmgPartitionEntry {
    std::string name;
    uint64_t byte_offset = 0;
    uint64_t byte_length = 0;
};

class DmgBlockImagePort final : public BlockImagePort {
public:
    explicit DmgBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                               std::string *error_out = nullptr);
    ~DmgBlockImagePort() override = default;

    static bool is_dmg(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && valid_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return virtual_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    const std::vector<DmgPartitionEntry> &partitions() const noexcept { return partitions_; }

private:
    enum class ChunkType : uint32_t {
        Zero = 0x00000000u,
        Raw = 0x00000001u,
        Ignore = 0x00000002u,
        Zlib = 0x80000005u,
        Bzip2 = 0x80000006u,
    };

    struct BlkxRun {
        uint64_t virt_offset = 0;
        uint64_t virt_length = 0;
        uint64_t comp_offset = 0;
        uint64_t comp_length = 0;
        ChunkType type = ChunkType::Zero;
    };

    bool load_chunk_locked(size_t run_idx, const std::vector<uint8_t> **out_data);

    std::unique_ptr<BlockImagePort> inner_;
    uint64_t virtual_size_ = 0;
    uint64_t data_fork_offset_ = 0;
    std::vector<BlkxRun> runs_;
    std::vector<DmgPartitionEntry> partitions_;

    static constexpr size_t kMaxChunkCache = 16;
    std::unordered_map<size_t, std::vector<uint8_t>> chunk_cache_;
    std::list<size_t> chunk_lru_;
    std::mutex mu_;
    bool valid_ = false;
};

} // namespace unionfs_backends
