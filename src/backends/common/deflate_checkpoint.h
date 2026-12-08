#pragma once

#include "block_image_port.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

namespace unionfs_backends {

struct DeflateCheckpointOptions {
    uint64_t checkpoint_span = 1024ULL * 1024ULL;
    size_t max_checkpoints = 256u;
    size_t io_chunk_size = 64u * 1024u;
};

struct DeflateCheckpoint {
    uint64_t out_offset = 0;
    uint64_t in_offset = 0; // Relative to compressed stream start
    int bits = 0;           // 0..7 unused bits from previous byte
    uint8_t bit_byte = 0;   // Byte immediately preceding in_offset
    std::vector<uint8_t> window;
};

/**
 * Container-agnostic random-read adapter over raw Deflate streams (`-MAX_WBITS`).
 *
 * Maintains lazy sliding-window checkpoints at configurable output byte spans on
 * demand during forward decompression so subsequent backward or random seeks resume
 * from the nearest preceding block boundary instead of restarting from offset 0.
 */
class DeflateCheckpointReader final {
public:
    DeflateCheckpointReader(BlockImagePort *port,
                            uint64_t comp_offset,
                            uint64_t comp_size,
                            uint64_t uncomp_size,
                            DeflateCheckpointOptions opts = {});
    ~DeflateCheckpointReader();

    DeflateCheckpointReader(const DeflateCheckpointReader &) = delete;
    DeflateCheckpointReader &operator=(const DeflateCheckpointReader &) = delete;

    bool read(void *buf, size_t size, uint64_t offset, size_t *bytes_read_out);

    size_t checkpoint_count() const;
    uint64_t total_compressed_bytes_read() const;
    uint64_t uncomp_size() const noexcept { return uncomp_size_; }

private:
    struct StreamState;

    const DeflateCheckpoint *find_best_checkpoint_locked(uint64_t target_out_offset) const noexcept;
    void maybe_record_checkpoint_locked(uint64_t out_pos,
                                        uint64_t in_rel,
                                        int rem_bits,
                                        uint8_t bit_byte);
    void append_window_bytes_locked(const uint8_t *data, size_t len) noexcept;
    std::vector<uint8_t> snapshot_window_locked() const;
    void set_window_from_checkpoint_locked(const std::vector<uint8_t> &win) noexcept;
    void close_stream_locked() noexcept;
    bool open_stream_at_checkpoint_locked(const DeflateCheckpoint *cp);

    BlockImagePort *port_ = nullptr;
    uint64_t comp_offset_ = 0;
    uint64_t comp_size_ = 0;
    uint64_t uncomp_size_ = 0;
    DeflateCheckpointOptions opts_{};
    uint64_t effective_span_ = 1024ULL * 1024ULL;

    mutable std::mutex mu_;
    std::vector<DeflateCheckpoint> checkpoints_;
    uint64_t total_comp_bytes_read_ = 0;

    StreamState *stream_ = nullptr;
    bool cursor_valid_ = false;
    bool stream_finished_ = false;
    uint64_t cursor_out_pos_ = 0;
    uint64_t next_fill_rel_ = 0;
    uint64_t in_buf_start_rel_ = 0;
    size_t in_buf_len_ = 0;
    uint8_t prev_in_byte_ = 0;
    std::vector<uint8_t> in_buf_;
    std::vector<uint8_t> out_chunk_;

    uint8_t window_ring_[32768]{};
    size_t ring_pos_ = 0;
    size_t ring_filled_ = 0;
};

} // namespace unionfs_backends
