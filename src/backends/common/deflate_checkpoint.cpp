#include "deflate_checkpoint.h"

#include <zlib.h>

#include <algorithm>
#include <cstring>

namespace unionfs_backends {

struct DeflateCheckpointReader::StreamState {
    z_stream zs{};
    bool active = false;
};

DeflateCheckpointReader::DeflateCheckpointReader(BlockImagePort *port,
                                                 uint64_t comp_offset,
                                                 uint64_t comp_size,
                                                 uint64_t uncomp_size,
                                                 DeflateCheckpointOptions opts)
    : port_(port),
      comp_offset_(comp_offset),
      comp_size_(comp_size),
      uncomp_size_(uncomp_size),
      opts_(opts),
      stream_(new StreamState()) {
    if (opts_.io_chunk_size < 4096u) {
        opts_.io_chunk_size = 4096u;
    } else if (opts_.io_chunk_size > 1024u * 1024u) {
        opts_.io_chunk_size = 1024u * 1024u;
    }

    effective_span_ = (std::max<uint64_t>)(opts_.checkpoint_span, 32768ULL);
    if (opts_.max_checkpoints > 0 && uncomp_size_ > 0) {
        const uint64_t min_span =
            (uncomp_size_ + opts_.max_checkpoints - 1ULL) / opts_.max_checkpoints;
        if (min_span > effective_span_) {
            effective_span_ = min_span;
        }
    }

    in_buf_.resize(opts_.io_chunk_size);
    out_chunk_.resize(64u * 1024u);
}

DeflateCheckpointReader::~DeflateCheckpointReader() {
    std::lock_guard<std::mutex> lk(mu_);
    close_stream_locked();
    delete stream_;
    stream_ = nullptr;
}

size_t DeflateCheckpointReader::checkpoint_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return checkpoints_.size();
}

uint64_t DeflateCheckpointReader::total_compressed_bytes_read() const {
    std::lock_guard<std::mutex> lk(mu_);
    return total_comp_bytes_read_;
}

void DeflateCheckpointReader::close_stream_locked() noexcept {
    if (stream_ && stream_->active) {
        ::inflateEnd(&stream_->zs);
        stream_->active = false;
    }
    cursor_valid_ = false;
    stream_finished_ = false;
}

void DeflateCheckpointReader::append_window_bytes_locked(const uint8_t *data, size_t len) noexcept {
    if (!data || len == 0) return;
    constexpr size_t kWin = sizeof(window_ring_);
    if (len >= kWin) {
        std::memcpy(window_ring_, data + (len - kWin), kWin);
        ring_pos_ = 0;
        ring_filled_ = kWin;
        return;
    }
    const size_t first = (std::min)(len, kWin - ring_pos_);
    std::memcpy(window_ring_ + ring_pos_, data, first);
    if (first < len) {
        std::memcpy(window_ring_, data + first, len - first);
    }
    ring_pos_ = (ring_pos_ + len) % kWin;
    ring_filled_ = (std::min)(kWin, ring_filled_ + len);
}

std::vector<uint8_t> DeflateCheckpointReader::snapshot_window_locked() const {
    constexpr size_t kWin = sizeof(window_ring_);
    std::vector<uint8_t> win(ring_filled_);
    if (ring_filled_ == 0) return win;
    if (ring_filled_ < kWin) {
        std::memcpy(win.data(), window_ring_, ring_filled_);
        return win;
    }
    const size_t tail = kWin - ring_pos_;
    std::memcpy(win.data(), window_ring_ + ring_pos_, tail);
    if (ring_pos_ > 0) {
        std::memcpy(win.data() + tail, window_ring_, ring_pos_);
    }
    return win;
}

void DeflateCheckpointReader::set_window_from_checkpoint_locked(const std::vector<uint8_t> &win) noexcept {
    constexpr size_t kWin = sizeof(window_ring_);
    if (win.empty()) {
        ring_pos_ = 0;
        ring_filled_ = 0;
        return;
    }
    const size_t copy_len = (std::min)(win.size(), kWin);
    const size_t src_off = win.size() - copy_len;
    std::memcpy(window_ring_, win.data() + src_off, copy_len);
    ring_pos_ = copy_len % kWin;
    ring_filled_ = copy_len;
}

const DeflateCheckpoint *DeflateCheckpointReader::find_best_checkpoint_locked(
    uint64_t target_out_offset) const noexcept {
    const DeflateCheckpoint *best = nullptr;
    if (checkpoints_.empty()) return nullptr;
    auto it = std::upper_bound(
        checkpoints_.begin(), checkpoints_.end(), target_out_offset,
        [](uint64_t val, const DeflateCheckpoint &cp) { return val < cp.out_offset; });
    if (it != checkpoints_.begin()) {
        --it;
        best = &(*it);
    }
    return best;
}

void DeflateCheckpointReader::maybe_record_checkpoint_locked(uint64_t out_pos,
                                                             uint64_t in_rel,
                                                             int rem_bits,
                                                             uint8_t bit_byte) {
    if (opts_.max_checkpoints == 0 || out_pos == 0) return;
    if (checkpoints_.size() >= opts_.max_checkpoints) return;

    auto it = std::lower_bound(
        checkpoints_.begin(), checkpoints_.end(), out_pos,
        [](const DeflateCheckpoint &cp, uint64_t val) { return cp.out_offset < val; });
    if (it != checkpoints_.end()) {
        if (it->out_offset == out_pos || (it->out_offset - out_pos) < effective_span_) {
            return;
        }
    }
    if (it != checkpoints_.begin()) {
        const auto prev = std::prev(it);
        if ((out_pos - prev->out_offset) < effective_span_) {
            return;
        }
    }

    DeflateCheckpoint cp;
    cp.out_offset = out_pos;
    cp.in_offset = in_rel;
    cp.bits = rem_bits;
    cp.bit_byte = bit_byte;
    cp.window = snapshot_window_locked();
    checkpoints_.insert(it, std::move(cp));
}

bool DeflateCheckpointReader::open_stream_at_checkpoint_locked(const DeflateCheckpoint *cp) {
    close_stream_locked();

    std::memset(&stream_->zs, 0, sizeof(stream_->zs));
    if (::inflateInit2(&stream_->zs, -MAX_WBITS) != Z_OK) {
        return false;
    }
    stream_->active = true;

    if (cp && cp->out_offset > 0) {
        if (cp->bits > 0) {
            const int bit_val = static_cast<int>(cp->bit_byte) >> (8 - cp->bits);
            if (::inflatePrime(&stream_->zs, cp->bits, bit_val) != Z_OK) {
                close_stream_locked();
                return false;
            }
        }
        if (!cp->window.empty()) {
            if (::inflateSetDictionary(&stream_->zs,
                                       cp->window.data(),
                                       static_cast<uInt>(cp->window.size())) != Z_OK) {
                close_stream_locked();
                return false;
            }
        }
        cursor_out_pos_ = cp->out_offset;
        next_fill_rel_ = cp->in_offset;
        in_buf_start_rel_ = cp->in_offset;
        prev_in_byte_ = cp->bit_byte;
        set_window_from_checkpoint_locked(cp->window);
    } else {
        cursor_out_pos_ = 0;
        next_fill_rel_ = 0;
        in_buf_start_rel_ = 0;
        prev_in_byte_ = 0;
        ring_pos_ = 0;
        ring_filled_ = 0;
    }

    in_buf_len_ = 0;
    stream_->zs.next_in = nullptr;
    stream_->zs.avail_in = 0;
    cursor_valid_ = true;
    stream_finished_ = false;
    return true;
}

bool DeflateCheckpointReader::read(void *buf, size_t size, uint64_t offset, size_t *bytes_read_out) {
    if (bytes_read_out) *bytes_read_out = 0;
    if (offset >= uncomp_size_ || size == 0) {
        return true;
    }
    if (!buf || !port_ || !port_->is_open() || !stream_) {
        return false;
    }

    const uint64_t avail = uncomp_size_ - offset;
    const size_t want = static_cast<size_t>((std::min<uint64_t>)(avail, size));
    uint8_t *dst = static_cast<uint8_t *>(buf);

    std::lock_guard<std::mutex> lk(mu_);

    // Note: if `find_best_checkpoint_locked` returns a pointer into `checkpoints_`,
    // copy it by value because `maybe_record_checkpoint_locked` may reallocate `checkpoints_` later.
    const DeflateCheckpoint *best_ptr = find_best_checkpoint_locked(offset);
    DeflateCheckpoint best_copy;
    bool has_best = false;
    if (best_ptr) {
        best_copy = *best_ptr;
        has_best = true;
    }

    const bool need_reopen =
        !cursor_valid_ ||
        stream_finished_ ||
        offset < cursor_out_pos_ ||
        (has_best && best_copy.out_offset > cursor_out_pos_);

    if (need_reopen) {
        if (!open_stream_at_checkpoint_locked(has_best ? &best_copy : nullptr)) {
            return false;
        }
    }

    size_t copied = 0;
    const uint64_t req_end = offset + want;

    while (copied < want) {
        bool in_eof = false;
        if (stream_->zs.avail_in == 0) {
            if (in_buf_len_ > 0) {
                prev_in_byte_ = in_buf_[in_buf_len_ - 1];
            }
            if (next_fill_rel_ >= comp_size_) {
                in_eof = true;
                in_buf_start_rel_ = next_fill_rel_;
                in_buf_len_ = 0;
            } else {
                const uint64_t comp_rem = comp_size_ - next_fill_rel_;
                const size_t to_read = static_cast<size_t>((std::min<uint64_t>)(in_buf_.size(), comp_rem));
                if (!port_->pread(in_buf_.data(), to_read, comp_offset_ + next_fill_rel_)) {
                    close_stream_locked();
                    return false;
                }
                total_comp_bytes_read_ += to_read;
                in_buf_start_rel_ = next_fill_rel_;
                in_buf_len_ = to_read;
                next_fill_rel_ += to_read;
                stream_->zs.next_in = in_buf_.data();
                stream_->zs.avail_in = static_cast<uInt>(to_read);
            }
        }

        stream_->zs.next_out = out_chunk_.data();
        stream_->zs.avail_out = static_cast<uInt>(out_chunk_.size());

        const int ret = ::inflate(&stream_->zs, Z_BLOCK);
        const size_t produced = out_chunk_.size() - static_cast<size_t>(stream_->zs.avail_out);

        if (produced > 0) {
            append_window_bytes_locked(out_chunk_.data(), produced);

            const uint64_t blk_start = cursor_out_pos_;
            const uint64_t blk_end = blk_start + produced;
            if (blk_end > offset && blk_start < req_end) {
                const uint64_t ov_start = (std::max)(blk_start, offset);
                const uint64_t ov_end = (std::min)(blk_end, req_end);
                const size_t copy_n = static_cast<size_t>(ov_end - ov_start);
                std::memcpy(dst + (ov_start - offset),
                            out_chunk_.data() + (ov_start - blk_start),
                            copy_n);
                copied += copy_n;
            }
            cursor_out_pos_ = blk_end;
        }

        if (ret == Z_OK && (stream_->zs.data_type & 128) != 0 && (stream_->zs.data_type & 64) == 0) {
            const int rem_bits = stream_->zs.data_type & 7;
            const size_t consumed_in_buf = in_buf_len_ - static_cast<size_t>(stream_->zs.avail_in);
            const uint64_t cur_in_rel = in_buf_start_rel_ + consumed_in_buf;
            const uint8_t bbyte = (rem_bits > 0)
                ? (consumed_in_buf > 0 ? in_buf_[consumed_in_buf - 1] : prev_in_byte_)
                : 0u;
            maybe_record_checkpoint_locked(cursor_out_pos_, cur_in_rel, rem_bits, bbyte);
        }

        if (ret == Z_STREAM_END) {
            stream_finished_ = true;
            close_stream_locked();
            break;
        }
        if (ret == Z_BUF_ERROR) {
            if (in_eof && stream_->zs.avail_in == 0 && produced == 0) {
                close_stream_locked();
                return false;
            }
            continue;
        }
        if (ret != Z_OK) {
            close_stream_locked();
            return false;
        }
    }

    if (bytes_read_out) *bytes_read_out = copied;
    return true;
}

} // namespace unionfs_backends
