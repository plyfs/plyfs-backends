#include "virtual_disk_container.h"
#include "io_diagnostics.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#ifdef PLYFS_HAVE_ZLIB_HEADER
#include <zlib.h>
#endif
#ifdef PLYFS_HAVE_ZSTD_HEADER
#include <zstd.h>
#endif
#endif

namespace unionfs_backends {
namespace {

inline uint16_t rd16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd64_le(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(rd32_le(p)) |
           (static_cast<uint64_t>(rd32_le(p + 4)) << 32);
}

inline uint32_t rd32_be(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t rd64_be(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(rd32_be(p)) << 32) |
           static_cast<uint64_t>(rd32_be(p + 4));
}

inline void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

inline bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a != 0 && b > (std::numeric_limits<uint64_t>::max)() / a)
        return false;
    *out = a * b;
    return true;
}

inline bool safe_add_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a > (std::numeric_limits<uint64_t>::max)() - b)
        return false;
    *out = a + b;
    return true;
}

inline uint64_t ceil_div_u64(uint64_t a, uint64_t b) noexcept {
    if (b == 0)
        return 0;
    return (a / b) + ((a % b) != 0 ? 1ull : 0ull);
}

// =========================================================================
// 运行时动态加载 zlib1.dll 与 libzstd.dll（不引入静态链接依赖）
// =========================================================================

#ifdef _WIN32
struct RawZStream {
    const unsigned char *next_in;
    unsigned int avail_in;
    unsigned long total_in;
    unsigned char *next_out;
    unsigned int avail_out;
    unsigned long total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    unsigned long adler;
    unsigned long reserved;
};

struct DynCodecApi {
    typedef int(__cdecl *PfnInflateInit2)(void *strm, int windowBits,
                                          const char *version, int stream_size);
    typedef int(__cdecl *PfnInflate)(void *strm, int flush);
    typedef int(__cdecl *PfnInflateEnd)(void *strm);
    typedef size_t(__cdecl *PfnZstdDecompress)(void *dst, size_t dstCapacity,
                                               const void *src, size_t compressedSize);
    typedef unsigned(__cdecl *PfnZstdIsError)(size_t code);

    HMODULE zlib_dll = nullptr;
    PfnInflateInit2 inflateInit2_ = nullptr;
    PfnInflate inflate = nullptr;
    PfnInflateEnd inflateEnd = nullptr;
    bool zlib_ok = false;

    HMODULE zstd_dll = nullptr;
    PfnZstdDecompress zstd_decompress = nullptr;
    PfnZstdIsError zstd_is_error = nullptr;
    bool zstd_ok = false;

    static DynCodecApi &get() {
        static DynCodecApi inst;
        static std::once_flag once;
        std::call_once(once, []() {
            inst.zlib_dll = LoadLibraryW(L"zlib1.dll");
            if (inst.zlib_dll) {
                inst.inflateInit2_ = reinterpret_cast<PfnInflateInit2>(
                    GetProcAddress(inst.zlib_dll, "inflateInit2_"));
                inst.inflate = reinterpret_cast<PfnInflate>(
                    GetProcAddress(inst.zlib_dll, "inflate"));
                inst.inflateEnd = reinterpret_cast<PfnInflateEnd>(
                    GetProcAddress(inst.zlib_dll, "inflateEnd"));
                inst.zlib_ok = inst.inflateInit2_ && inst.inflate && inst.inflateEnd;
            }
            inst.zstd_dll = LoadLibraryW(L"libzstd.dll");
            if (inst.zstd_dll) {
                inst.zstd_decompress = reinterpret_cast<PfnZstdDecompress>(
                    GetProcAddress(inst.zstd_dll, "ZSTD_decompress"));
                inst.zstd_is_error = reinterpret_cast<PfnZstdIsError>(
                    GetProcAddress(inst.zstd_dll, "ZSTD_isError"));
                inst.zstd_ok = inst.zstd_decompress && inst.zstd_is_error;
            }
        });
        return inst;
    }
};

bool qcow2_decompress_raw_deflate(const uint8_t *src, size_t src_len,
                                  uint8_t *dst, size_t dst_len) {
    auto &api = DynCodecApi::get();
    if (!api.zlib_ok)
        return false;
    RawZStream strm{};
    strm.next_in = src;
    strm.avail_in = static_cast<unsigned int>(src_len);
    strm.next_out = dst;
    strm.avail_out = static_cast<unsigned int>(dst_len);
    // QCOW2 使用 raw deflate (无 zlib/gzip 包装头)，windowBits = -15 兼容 <=32K 窗口
    if (api.inflateInit2_(&strm, -15, "1.3.1", static_cast<int>(sizeof(strm))) != 0)
        return false;
    int rc = api.inflate(&strm, 4 /* Z_FINISH */);
    api.inflateEnd(&strm);
    // Z_STREAM_END (1) 或已解出完整簇大小均视为成功
    return (rc == 1 || (rc == 0 && strm.total_out == dst_len));
}

bool qcow2_decompress_zstd(const uint8_t *src, size_t src_len,
                           uint8_t *dst, size_t dst_len) {
    auto &api = DynCodecApi::get();
    if (!api.zstd_ok)
        return false;
    size_t res = api.zstd_decompress(dst, dst_len, src, src_len);
    return !api.zstd_is_error(res) && res == dst_len;
}
#else
struct RawZStream {
    const unsigned char *next_in;
    unsigned int avail_in;
    unsigned long total_in;
    unsigned char *next_out;
    unsigned int avail_out;
    unsigned long total_out;
    const char *msg;
    void *state;
    void *zalloc;
    void *zfree;
    void *opaque;
    int data_type;
    unsigned long adler;
    unsigned long reserved;
};

struct DynPosixCodecApi {
    using PfnInflateInit2 = int (*)(void *strm, int windowBits,
                                    const char *version, int stream_size);
    using PfnInflate = int (*)(void *strm, int flush);
    using PfnInflateEnd = int (*)(void *strm);
    using PfnZstdDecompress = size_t (*)(void *dst, size_t dstCapacity,
                                         const void *src, size_t compressedSize);
    using PfnZstdIsError = unsigned (*)(size_t code);

    PfnInflateInit2 inflateInit2_ = nullptr;
    PfnInflate inflate = nullptr;
    PfnInflateEnd inflateEnd = nullptr;
    bool zlib_ok = false;

    PfnZstdDecompress zstd_decompress = nullptr;
    PfnZstdIsError zstd_is_error = nullptr;
    bool zstd_ok = false;

    static DynPosixCodecApi &get() {
        static DynPosixCodecApi inst;
        static std::once_flag once;
        std::call_once(once, []() {
#ifdef __APPLE__
            void *zh = ::dlopen("libz.1.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!zh) zh = ::dlopen("libz.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *zh = ::dlopen("libz.so.1", RTLD_LAZY | RTLD_LOCAL);
            if (!zh) zh = ::dlopen("libz.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (zh) {
                inst.inflateInit2_ = reinterpret_cast<PfnInflateInit2>(::dlsym(zh, "inflateInit2_"));
                inst.inflate = reinterpret_cast<PfnInflate>(::dlsym(zh, "inflate"));
                inst.inflateEnd = reinterpret_cast<PfnInflateEnd>(::dlsym(zh, "inflateEnd"));
                inst.zlib_ok = inst.inflateInit2_ && inst.inflate && inst.inflateEnd;
            }
#ifdef __APPLE__
            void *sh = ::dlopen("libzstd.1.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!sh) sh = ::dlopen("libzstd.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *sh = ::dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
            if (!sh) sh = ::dlopen("libzstd.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (sh) {
                inst.zstd_decompress = reinterpret_cast<PfnZstdDecompress>(::dlsym(sh, "ZSTD_decompress"));
                inst.zstd_is_error = reinterpret_cast<PfnZstdIsError>(::dlsym(sh, "ZSTD_isError"));
                inst.zstd_ok = inst.zstd_decompress && inst.zstd_is_error;
            }
        });
        return inst;
    }
};

bool qcow2_decompress_raw_deflate(const uint8_t *src, size_t src_len,
                                  uint8_t *dst, size_t dst_len) {
#ifdef PLYFS_HAVE_ZLIB_HEADER
    z_stream strm{};
    strm.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(src));
    strm.avail_in = static_cast<uInt>(src_len);
    strm.next_out = reinterpret_cast<Bytef *>(dst);
    strm.avail_out = static_cast<uInt>(dst_len);
    if (::inflateInit2(&strm, -15) != Z_OK)
        return false;
    const int rc = ::inflate(&strm, Z_FINISH);
    ::inflateEnd(&strm);
    return (rc == Z_STREAM_END || (rc == Z_OK && strm.total_out == dst_len));
#else
    auto &api = DynPosixCodecApi::get();
    if (!api.zlib_ok)
        return false;
    RawZStream strm{};
    strm.next_in = src;
    strm.avail_in = static_cast<unsigned int>(src_len);
    strm.next_out = dst;
    strm.avail_out = static_cast<unsigned int>(dst_len);
    if (api.inflateInit2_(&strm, -15, "1.3.1", static_cast<int>(sizeof(strm))) != 0)
        return false;
    const int rc = api.inflate(&strm, 4 /* Z_FINISH */);
    api.inflateEnd(&strm);
    return (rc == 1 || (rc == 0 && strm.total_out == dst_len));
#endif
}

bool qcow2_decompress_zstd(const uint8_t *src, size_t src_len,
                           uint8_t *dst, size_t dst_len) {
#ifdef PLYFS_HAVE_ZSTD_HEADER
    const size_t res = ::ZSTD_decompress(dst, dst_len, src, src_len);
    return !::ZSTD_isError(res) && res == dst_len;
#else
    auto &api = DynPosixCodecApi::get();
    if (!api.zstd_ok)
        return false;
    const size_t res = api.zstd_decompress(dst, dst_len, src, src_len);
    return !api.zstd_is_error(res) && res == dst_len;
#endif
}
#endif

} // namespace

// =========================================================================
// DynamicVhdBlockImagePort
// =========================================================================

uint32_t DynamicVhdBlockImagePort::compute_checksum(const uint8_t *buf, size_t len,
                                                    size_t skip_offset,
                                                    size_t skip_len) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; ++i) {
        if (i >= skip_offset && i < skip_offset + skip_len)
            continue;
        sum += buf[i];
    }
    return ~sum;
}

bool DynamicVhdBlockImagePort::is_dynamic_vhd(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 1536)
        return false;
    uint8_t footer[512] = {};
    if (!inner->pread(footer, sizeof(footer), inner->size() - 512ull))
        return false;
    if (std::memcmp(footer, "conectix", 8) != 0)
        return false;
    if (rd32_be(footer + 60) != 3u) // 3 = Dynamic Hard Disk
        return false;
    return rd32_be(footer + 64) == compute_checksum(footer, 512, 64, 4);
}

DynamicVhdBlockImagePort::DynamicVhdBlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (!is_dynamic_vhd(inner_.get()))
        return;

    if (!inner_->pread(footer_cache_, 512, inner_->size() - 512ull))
        return;

    const uint64_t cur_sz = rd64_be(footer_cache_ + 48);
    const uint64_t data_off = rd64_be(footer_cache_ + 16);
    if (cur_sz == 0 || (cur_sz & 511ull) != 0 ||
        inner_->size() < 1536ull || data_off > inner_->size() - 1536ull)
        return;

    uint8_t dyn_hdr[1024] = {};
    if (!inner_->pread(dyn_hdr, sizeof(dyn_hdr), data_off))
        return;
    if (std::memcmp(dyn_hdr, "cxsparse", 8) != 0)
        return;
    if (rd32_be(dyn_hdr + 36) != compute_checksum(dyn_hdr, sizeof(dyn_hdr), 36, 4))
        return;

    const uint64_t table_off = rd64_be(dyn_hdr + 16);
    const uint32_t max_entries = rd32_be(dyn_hdr + 28);
    const uint32_t blk_sz = rd32_be(dyn_hdr + 32);

    // BlockSize 必须 >= 512 且为 2 的幂（典型 2 MiB）
    if (blk_sz < 512u || (blk_sz & (blk_sz - 1u)) != 0 || blk_sz > (64u << 20))
        return;
    const uint64_t required_entries = ceil_div_u64(cur_sz, blk_sz);
    if (max_entries == 0 || max_entries < required_entries || max_entries > (4u << 20))
        return;

    const uint64_t bat_bytes = static_cast<uint64_t>(max_entries) * 4ull;
    if (table_off > inner_->size() - 512ull ||
        bat_bytes > inner_->size() - 512ull - table_off)
        return;

    std::vector<uint8_t> raw_bat(bat_bytes);
    if (!inner_->pread(raw_bat.data(), raw_bat.size(), table_off))
        return;

    bat_.resize(max_entries);
    for (uint32_t i = 0; i < max_entries; ++i)
        bat_[i] = rd32_be(raw_bat.data() + static_cast<size_t>(i) * 4u);

    virtual_size_ = cur_sz;
    backing_size_ = inner_->size();
    table_offset_ = table_off;
    max_table_entries_ = max_entries;
    block_size_ = blk_sz;
    sectors_per_block_ = blk_sz / 512u;
    const uint32_t raw_bm_bytes = (sectors_per_block_ + 7u) / 8u;
    bitmap_size_ = ((raw_bm_bytes + 511u) / 512u) * 512u;
    valid_ = true;
}

std::vector<uint8_t> *DynamicVhdBlockImagePort::get_bitmap_locked(uint32_t block_idx,
                                                                  uint64_t blk_file_off) {
    auto it = bitmap_map_.find(block_idx);
    if (it != bitmap_map_.end()) {
        bitmap_lru_.splice(bitmap_lru_.begin(), bitmap_lru_, it->second);
        return &it->second->data;
    }
    std::vector<uint8_t> bm(bitmap_size_);
    if (!inner_->pread(bm.data(), bitmap_size_, blk_file_off))
        return nullptr;
    if (bitmap_lru_.size() >= kMaxCachedBitmaps) {
        bitmap_map_.erase(bitmap_lru_.back().block_idx);
        bitmap_lru_.pop_back();
    }
    bitmap_lru_.push_front(BitmapCacheEntry{block_idx, std::move(bm)});
    bitmap_map_[block_idx] = bitmap_lru_.begin();
    return &bitmap_lru_.begin()->data;
}

bool DynamicVhdBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lock(mu_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t remain = size;
    uint64_t cur = offset;

    while (remain > 0) {
        const uint32_t blk_idx = static_cast<uint32_t>(cur / block_size_);
        const uint32_t in_blk = static_cast<uint32_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(remain, block_size_ - in_blk);

        const uint32_t bat_sec = bat_[blk_idx];
        if (bat_sec == 0xFFFFFFFFu) {
            std::memset(dst, 0, chunk);
        } else {
            const uint64_t blk_file_off = static_cast<uint64_t>(bat_sec) * 512ull;
            const uint64_t blk_total = static_cast<uint64_t>(bitmap_size_) + block_size_;
            if (backing_size_ < 512ull ||
                blk_file_off > backing_size_ - 512ull ||
                blk_total > backing_size_ - 512ull - blk_file_off)
                return false;
            const std::vector<uint8_t> *bm = get_bitmap_locked(blk_idx, blk_file_off);
            if (!bm)
                return false;

            size_t sub_done = 0;
            while (sub_done < chunk) {
                const uint32_t blk_off = in_blk + static_cast<uint32_t>(sub_done);
                const uint32_t sec_idx = blk_off / 512u;
                const uint32_t in_sec = blk_off % 512u;
                const size_t sec_chunk = std::min<size_t>(chunk - sub_done, 512u - in_sec);

                const bool present = ((*bm)[sec_idx >> 3] & (0x80u >> (sec_idx & 7u))) != 0;
                if (!present) {
                    std::memset(dst + sub_done, 0, sec_chunk);
                    sub_done += sec_chunk;
                } else {
                    // 合并连续存在扇区，避免逐 512B 调用 inner_->pread
                    size_t run_len = sec_chunk;
                    uint32_t next_sec = sec_idx + 1u;
                    while (sub_done + run_len < chunk &&
                           next_sec < sectors_per_block_ &&
                           (((*bm)[next_sec >> 3] & (0x80u >> (next_sec & 7u))) != 0)) {
                        run_len += std::min<size_t>(chunk - (sub_done + run_len), 512u);
                        ++next_sec;
                    }
                    if (!inner_->pread(dst + sub_done, run_len,
                                       blk_file_off + bitmap_size_ + blk_off))
                        return false;
                    sub_done += run_len;
                }
            }
        }

        dst += chunk;
        cur += chunk;
        remain -= chunk;
    }
    io_tracker.commit(size);
    return true;
}

bool DynamicVhdBlockImagePort::allocate_block_locked(uint32_t block_idx) {
    if (block_idx >= max_table_entries_)
        return false;
    // 在当前 Footer 偏移分配新块（512B 对齐），并将 Footer 后移
    uint64_t alloc_off = backing_size_ - 512ull;
    if ((alloc_off & 511ull) != 0)
        alloc_off = (alloc_off + 511ull) & ~511ull;

    const uint64_t total_blk_bytes = static_cast<uint64_t>(bitmap_size_) + block_size_;
    std::vector<uint8_t> zero_blk(65536, 0);
    uint64_t written = 0;
    while (written < total_blk_bytes) {
        const size_t step = static_cast<size_t>(
            std::min<uint64_t>(zero_blk.size(), total_blk_bytes - written));
        if (!inner_->pwrite(zero_blk.data(), step, alloc_off + written))
            return false;
        written += step;
    }

    if (!inner_->pwrite(footer_cache_, 512, alloc_off + total_blk_bytes))
        return false;

    const uint32_t new_sec = static_cast<uint32_t>(alloc_off / 512ull);
    uint8_t raw_entry[4] = {};
    wr32_be(raw_entry, new_sec);
    if (!inner_->pwrite(raw_entry, 4, table_offset_ + static_cast<uint64_t>(block_idx) * 4ull))
        return false;

    bat_[block_idx] = new_sec;
    backing_size_ = alloc_off + total_blk_bytes + 512ull;
    // 新分配块位图全 0，顺手失效旧缓存或写入全 0 位图
    auto old = bitmap_map_.find(block_idx);
    if (old != bitmap_map_.end()) {
        old->second->data.assign(bitmap_size_, 0);
        bitmap_lru_.splice(bitmap_lru_.begin(), bitmap_lru_, old->second);
    }
    return true;
}

bool DynamicVhdBlockImagePort::pwrite(const void *buf, size_t size, uint64_t offset) {
    if (!is_open() || is_readonly()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    std::lock_guard<std::mutex> lock(mu_);
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t remain = size;
    uint64_t cur = offset;

    while (remain > 0) {
        const uint32_t blk_idx = static_cast<uint32_t>(cur / block_size_);
        const uint32_t in_blk = static_cast<uint32_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(remain, block_size_ - in_blk);

        if (bat_[blk_idx] == 0xFFFFFFFFu) {
            if (!allocate_block_locked(blk_idx))
                return false;
        }

        const uint64_t blk_file_off = static_cast<uint64_t>(bat_[blk_idx]) * 512ull;
        if (!inner_->pwrite(src, chunk, blk_file_off + bitmap_size_ + in_blk))
            return false;

        std::vector<uint8_t> *bm = get_bitmap_locked(blk_idx, blk_file_off);
        if (!bm)
            return false;

        const uint32_t start_sec = in_blk / 512u;
        const uint32_t end_sec = (in_blk + static_cast<uint32_t>(chunk) - 1u) / 512u;
        bool bm_dirty = false;
        for (uint32_t s = start_sec; s <= end_sec; ++s) {
            const uint8_t mask = static_cast<uint8_t>(0x80u >> (s & 7u));
            if (((*bm)[s >> 3] & mask) == 0) {
                (*bm)[s >> 3] |= mask;
                bm_dirty = true;
            }
        }
        if (bm_dirty && !inner_->pwrite(bm->data(), bitmap_size_, blk_file_off)) {
            auto bad = bitmap_map_.find(blk_idx);
            if (bad != bitmap_map_.end()) {
                bitmap_lru_.erase(bad->second);
                bitmap_map_.erase(bad);
            }
            return false;
        }

        src += chunk;
        cur += chunk;
        remain -= chunk;
    }
    return true;
}

// =========================================================================
// VhdxBlockImagePort
// =========================================================================

uint32_t VhdxBlockImagePort::crc32c(const void *data, size_t len,
                                    size_t zero_offset, size_t zero_len) noexcept {
    static uint32_t table[256];
    static std::once_flag once;
    std::call_once(once, []() {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
    });

    const auto *p = static_cast<const uint8_t *>(data);
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = (i >= zero_offset && i < zero_offset + zero_len) ? 0u : p[i];
        crc = table[(crc ^ b) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
}

bool VhdxBlockImagePort::is_vhdx(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < (320ull << 10))
        return false;
    uint8_t magic[8] = {};
    if (!inner->pread(magic, 8, 0))
        return false;
    return std::memcmp(magic, "vhdxfile", 8) == 0;
}

VhdxBlockImagePort::VhdxBlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (!is_vhdx(inner_.get()))
        return;
    if (!parse_headers() || !parse_regions() || !parse_metadata())
        return;

    // 加载 BAT（仅读取实际 payload 所需的 BAT 条目即可，也可整体读入）
    if (bat_offset_ == 0 || bat_length_ < 8 ||
        bat_offset_ > inner_->size() || bat_length_ > inner_->size() - bat_offset_)
        return;

    const uint64_t total_payload_blocks = ceil_div_u64(virtual_size_, block_size_);
    if (total_payload_blocks == 0 || total_payload_blocks > (4ull << 20))
        return;
    const uint64_t total_bat_entries =
        total_payload_blocks + ((total_payload_blocks - 1ull) / chunk_ratio_);
    uint64_t bat_need = 0;
    if (total_bat_entries > (4ull << 20) ||
        !safe_mul_u64(total_bat_entries, 8ull, &bat_need) ||
        bat_need > bat_length_)
        return;

    std::vector<uint8_t> raw_bat(static_cast<size_t>(bat_need));
    if (!inner_->pread(raw_bat.data(), raw_bat.size(), bat_offset_))
        return;

    bat_.resize(static_cast<size_t>(total_bat_entries));
    for (size_t i = 0; i < bat_.size(); ++i)
        bat_[i] = rd64_le(raw_bat.data() + i * 8u);

    backing_size_ = inner_->size();
    valid_ = true;
}

VhdxBlockImagePort::~VhdxBlockImagePort() {
    if (valid_ && !is_readonly()) {
        flush();
    }
}

bool VhdxBlockImagePort::parse_headers() {
    uint64_t best_seq = 0;
    bool found = false;
    const uint64_t offsets[2] = {0x10000ull, 0x20000ull};
    std::vector<uint8_t> hdr(4096);

    for (uint64_t off : offsets) {
        if (!inner_->pread(hdr.data(), hdr.size(), off))
            continue;
        if (std::memcmp(hdr.data(), "head", 4) != 0)
            continue;
        const uint32_t stored_crc = rd32_le(hdr.data() + 4);
        if (stored_crc != crc32c(hdr.data(), hdr.size(), 4, 4))
            continue;
        const uint16_t version = rd16_le(hdr.data() + 66);
        if (version != 1u)
            continue;
        const uint64_t seq = rd64_le(hdr.data() + 8);
        if (!found || seq >= best_seq) {
            best_seq = seq;
            active_hdr_offset_ = off;
            active_hdr_seq_ = seq;
            active_hdr_bytes_ = hdr;
            found = true;
        }
    }
    if (found) {
        // MS-VHDX: non-zero LogGuid (bytes 48..63) indicates an un-replayed log; stay read-only.
        log_dirty_ = false;
        for (size_t i = 48; i < 64; ++i) {
            if (active_hdr_bytes_[i] != 0) {
                log_dirty_ = true;
                break;
            }
        }
    }
    return found;
}

bool VhdxBlockImagePort::parse_regions() {
    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};

    const uint64_t offsets[2] = {0x30000ull, 0x40000ull};
    std::vector<uint8_t> reg(65536);
    bool ok = false;

    for (uint64_t off : offsets) {
        if (!inner_->pread(reg.data(), reg.size(), off))
            continue;
        if (std::memcmp(reg.data(), "regi", 4) != 0)
            continue;
        if (rd32_le(reg.data() + 4) != crc32c(reg.data(), reg.size(), 4, 4))
            continue;

        const uint32_t count = rd32_le(reg.data() + 8);
        if (count > 2047u)
            continue;

        for (uint32_t i = 0; i < count; ++i) {
            const uint8_t *ent = reg.data() + 16 + static_cast<size_t>(i) * 32u;
            const uint64_t foff = rd64_le(ent + 16);
            const uint32_t flen = rd32_le(ent + 24);
            if (std::memcmp(ent, kBatGuid, 16) == 0) {
                bat_offset_ = foff;
                bat_length_ = flen;
            } else if (std::memcmp(ent, kMetaGuid, 16) == 0) {
                meta_offset_ = foff;
                meta_length_ = flen;
            }
        }
        if (bat_offset_ != 0 && meta_offset_ != 0) {
            ok = true;
            break;
        }
    }
    return ok;
}

bool VhdxBlockImagePort::parse_metadata() {
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static constexpr uint8_t kLogSecSizeGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};

    if (meta_length_ < 64 || meta_length_ > (4u << 20) ||
        meta_offset_ > inner_->size() || meta_length_ > inner_->size() - meta_offset_)
        return false;

    std::vector<uint8_t> meta(meta_length_);
    if (!inner_->pread(meta.data(), meta.size(), meta_offset_))
        return false;
    if (std::memcmp(meta.data(), "metadata", 8) != 0)
        return false;

    const uint16_t count = rd16_le(meta.data() + 10);
    if (static_cast<size_t>(32u) + static_cast<size_t>(count) * 32u > meta.size())
        return false;

    bool has_params = false;
    bool has_vsize = false;
    bool has_lsec = false;

    for (uint16_t i = 0; i < count; ++i) {
        const uint8_t *ent = meta.data() + 32u + static_cast<size_t>(i) * 32u;
        const uint32_t item_off = rd32_le(ent + 16);
        const uint32_t item_len = rd32_le(ent + 20);
        if (static_cast<uint64_t>(item_off) + item_len > meta.size())
            continue;
        const uint8_t *val = meta.data() + item_off;

        if (std::memcmp(ent, kFileParamsGuid, 16) == 0 && item_len >= 8) {
            block_size_ = rd32_le(val);
            const uint32_t flags = rd32_le(val + 4);
            if ((flags & 2u) != 0) // HasParent (Differencing VHDX 暂不支持)
                return false;
            has_params = true;
        } else if (std::memcmp(ent, kVirtSizeGuid, 16) == 0 && item_len >= 8) {
            virtual_size_ = rd64_le(val);
            has_vsize = true;
        } else if (std::memcmp(ent, kLogSecSizeGuid, 16) == 0 && item_len >= 4) {
            logical_sector_size_ = rd32_le(val);
            has_lsec = true;
        }
    }

    if (!has_params || !has_vsize || !has_lsec)
        return false;
    if (virtual_size_ == 0 || (logical_sector_size_ != 512u && logical_sector_size_ != 4096u))
        return false;
    if (block_size_ < (1u << 20) || block_size_ > (256u << 20) ||
        (block_size_ & (block_size_ - 1u)) != 0)
        return false;

    chunk_ratio_ = ((1ull << 23) * logical_sector_size_) / block_size_;
    return chunk_ratio_ > 0;
}

bool VhdxBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lock(mu_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t remain = size;
    uint64_t cur = offset;

    while (remain > 0) {
        const uint64_t blk_idx = cur / block_size_;
        const uint32_t in_blk = static_cast<uint32_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(remain, block_size_ - in_blk);

        const uint64_t bat_idx = blk_idx + (blk_idx / chunk_ratio_);
        if (bat_idx >= bat_.size())
            return false;

        const uint64_t entry = bat_[static_cast<size_t>(bat_idx)];
        const uint8_t state = static_cast<uint8_t>(entry & 0x7u);

        if (state == 6u) { // PAYLOAD_BLOCK_FULLY_PRESENT
            uint64_t file_off = 0;
            uint64_t read_off = 0;
            if (!safe_mul_u64((entry >> 20) & 0xFFFFFFFFFFFull, 1048576ull, &file_off) ||
                file_off == 0 ||
                !safe_add_u64(file_off, in_blk, &read_off) ||
                read_off > inner_->size() || chunk > inner_->size() - read_off)
                return false;
            if (!inner_->pread(dst, chunk, read_off))
                return false;
        } else if (state <= 3u) {
            // NOT_PRESENT(0) / UNDEFINED(1) / ZERO(2) / UNMAPPED(3)
            std::memset(dst, 0, chunk);
        } else {
            return false;
        }

        dst += chunk;
        cur += chunk;
        remain -= chunk;
    }
    io_tracker.commit(size);
    return true;
}

bool VhdxBlockImagePort::allocate_block_locked(uint64_t bat_idx, uint64_t *file_off_out) {
    if (!inner_ || is_readonly() || bat_idx >= bat_.size())
        return false;
    constexpr uint64_t kAlign = 1048576ull; // VHDX payload blocks MUST be 1 MiB aligned
    const uint64_t alloc_off = ((backing_size_ + kAlign - 1ull) / kAlign) * kAlign;
    if (alloc_off == 0)
        return false;

    // Zero-initialize the new payload block on disk before publishing its BAT entry
    std::vector<uint8_t> zeros(65536u, 0u);
    uint64_t written = 0;
    while (written < block_size_) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(zeros.size(), block_size_ - written));
        if (!inner_->pwrite(zeros.data(), n, alloc_off + written))
            return false;
        written += n;
    }

    const uint64_t new_entry = ((alloc_off / kAlign) << 20) | 6ull; // PAYLOAD_BLOCK_FULLY_PRESENT
    uint8_t raw_ent[8] = {};
    for (int i = 0; i < 8; ++i)
        raw_ent[i] = static_cast<uint8_t>((new_entry >> (i * 8)) & 0xFFu);

    if (!inner_->pwrite(raw_ent, sizeof(raw_ent), bat_offset_ + bat_idx * 8ull))
        return false;

    bat_[static_cast<size_t>(bat_idx)] = new_entry;
    backing_size_ = alloc_off + block_size_;
    if (file_off_out)
        *file_off_out = alloc_off;
    return true;
}

bool VhdxBlockImagePort::commit_header_locked() {
    if (!header_dirty_ || active_hdr_bytes_.size() != 4096u || is_readonly())
        return true;

    // Bump SequenceNumber (offset 8, u64 LE) and DataWriteGuid (offset 32..47) into alternate header
    active_hdr_seq_ += 1ull;
    const uint64_t next_off = (active_hdr_offset_ == 0x10000ull) ? 0x20000ull : 0x10000ull;
    for (int i = 0; i < 8; ++i)
        active_hdr_bytes_[8 + i] = static_cast<uint8_t>((active_hdr_seq_ >> (i * 8)) & 0xFFu);
    // Increment DataWriteGuid low 64-bit word (bytes 32..39) to signal data mutation
    uint64_t dw_lo = rd64_le(active_hdr_bytes_.data() + 32) + 1ull;
    for (int i = 0; i < 8; ++i)
        active_hdr_bytes_[32 + i] = static_cast<uint8_t>((dw_lo >> (i * 8)) & 0xFFu);
    // Recompute CRC-32C with checksum field (bytes 4..7) zeroed
    const uint32_t crc = crc32c(active_hdr_bytes_.data(), active_hdr_bytes_.size(), 4, 4);
    for (int i = 0; i < 4; ++i)
        active_hdr_bytes_[4 + i] = static_cast<uint8_t>((crc >> (i * 8)) & 0xFFu);

    if (!inner_->pwrite(active_hdr_bytes_.data(), active_hdr_bytes_.size(), next_off))
        return false;
    active_hdr_offset_ = next_off;
    header_dirty_ = false;
    return true;
}

bool VhdxBlockImagePort::pwrite(const void *buf, size_t size, uint64_t offset) {
    if (!is_open() || is_readonly()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    std::lock_guard<std::mutex> lock(mu_);
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t remain = size;
    uint64_t cur = offset;

    while (remain > 0) {
        const uint64_t blk_idx = cur / block_size_;
        const uint32_t in_blk = static_cast<uint32_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(remain, block_size_ - in_blk);

        const uint64_t bat_idx = blk_idx + (blk_idx / chunk_ratio_);
        if (bat_idx >= bat_.size())
            return false;

        const uint64_t entry = bat_[static_cast<size_t>(bat_idx)];
        const uint8_t state = static_cast<uint8_t>(entry & 0x7u);
        uint64_t file_off = 0;

        if (state == 6u) { // PAYLOAD_BLOCK_FULLY_PRESENT
            if (!safe_mul_u64((entry >> 20) & 0xFFFFFFFFFFFull, 1048576ull, &file_off) ||
                file_off == 0)
                return false;
        } else if (state <= 3u) {
            if (!allocate_block_locked(bat_idx, &file_off))
                return false;
        } else {
            return false;
        }

        uint64_t write_off = 0;
        if (!safe_add_u64(file_off, in_blk, &write_off))
            return false;
        if (!inner_->pwrite(src, chunk, write_off))
            return false;
        if (write_off + chunk > backing_size_)
            backing_size_ = write_off + chunk;

        header_dirty_ = true;
        src += chunk;
        cur += chunk;
        remain -= chunk;
    }
    return true;
}

bool VhdxBlockImagePort::flush() {
    std::lock_guard<std::mutex> lock(mu_);
    if (!is_open()) return false;
    if (is_readonly()) return true;
    if (!commit_header_locked()) return false;
    return inner_->flush();
}

// =========================================================================
// Qcow2BlockImagePort
// =========================================================================

bool Qcow2BlockImagePort::is_qcow2(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 72)
        return false;
    uint8_t hdr[8] = {};
    if (!inner->pread(hdr, 8, 0))
        return false;
    const uint32_t magic = rd32_be(hdr);
    const uint32_t ver = rd32_be(hdr + 4);
    return magic == 0x514649FBu && (ver == 2u || ver == 3u);
}

Qcow2BlockImagePort::Qcow2BlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (!is_qcow2(inner_.get()))
        return;

    uint8_t hdr[112] = {};
    const size_t read_len = std::min<size_t>(sizeof(hdr), static_cast<size_t>(inner_->size()));
    if (read_len < 72 || !inner_->pread(hdr, read_len, 0))
        return;

    version_ = rd32_be(hdr + 4);
    const uint64_t backing_off = rd64_be(hdr + 8);
    cluster_bits_ = rd32_be(hdr + 20);
    virtual_size_ = rd64_be(hdr + 24);
    const uint32_t crypt_method = rd32_be(hdr + 32);
    l1_size_ = rd32_be(hdr + 36);
    l1_table_offset_ = rd64_be(hdr + 40);

    if (backing_off != 0 || crypt_method != 0)
        return; // 暂不支持 backing file 或加密 QCOW2
    if (cluster_bits_ < 9u || cluster_bits_ > 21u || virtual_size_ == 0)
        return;

    if (version_ == 3u) {
        if (read_len < 104)
            return;
        const uint64_t incompat = rd64_be(hdr + 72);
        // 支持 bit 0 (dirty, 只读可忽略) 与 bit 3 (compression_type)
        // 注：QCOW2 v3 规范 bit 3 (0x08) = compression type bit
        const uint64_t supported_incompat = (1ull << 0) | (1ull << 3);
        if ((incompat & ~supported_incompat) != 0)
            return;
        if ((incompat & (1ull << 3)) != 0) {
            if (read_len < 105)
                return;
            compression_type_ = hdr[104];
            if (compression_type_ > 1u)
                return;
        }
    }

    cluster_size_ = 1u << cluster_bits_;
    l2_entries_ = cluster_size_ / 8u;

    if (l1_size_ > 0) {
        if (l1_size_ > (4u << 20))
            return;
        const uint64_t l1_bytes = static_cast<uint64_t>(l1_size_) * 8ull;
        if (l1_table_offset_ > inner_->size() || l1_bytes > inner_->size() - l1_table_offset_)
            return;
        std::vector<uint8_t> raw_l1(static_cast<size_t>(l1_bytes));
        if (!inner_->pread(raw_l1.data(), raw_l1.size(), l1_table_offset_))
            return;
        l1_table_.resize(l1_size_);
        for (uint32_t i = 0; i < l1_size_; ++i)
            l1_table_[i] = rd64_be(raw_l1.data() + static_cast<size_t>(i) * 8u);
    }

    valid_ = true;
}

bool Qcow2BlockImagePort::load_l2_table_locked(uint64_t l2_offset,
                                                std::vector<uint64_t> *out_l2) {
    auto it = l2_cache_.find(l2_offset);
    if (it != l2_cache_.end()) {
        l2_lru_.remove(l2_offset);
        l2_lru_.push_front(l2_offset);
        *out_l2 = it->second;
        return true;
    }

    if (l2_offset > inner_->size() || cluster_size_ > inner_->size() - l2_offset)
        return false;

    std::vector<uint8_t> raw(cluster_size_);
    if (!inner_->pread(raw.data(), raw.size(), l2_offset))
        return false;

    std::vector<uint64_t> table(l2_entries_);
    for (uint32_t i = 0; i < l2_entries_; ++i)
        table[i] = rd64_be(raw.data() + static_cast<size_t>(i) * 8u);

    if (l2_cache_.size() >= kMaxL2Cache) {
        const uint64_t evict = l2_lru_.back();
        l2_lru_.pop_back();
        l2_cache_.erase(evict);
    }
    l2_lru_.push_front(l2_offset);
    auto [ins_it, _] = l2_cache_.emplace(l2_offset, std::move(table));
    *out_l2 = ins_it->second;
    return true;
}

bool Qcow2BlockImagePort::read_cluster_locked(uint64_t cluster_idx,
                                               const std::vector<uint8_t> **out_cluster) {
    auto cit = cluster_cache_.find(cluster_idx);
    if (cit != cluster_cache_.end()) {
        cluster_lru_.remove(cluster_idx);
        cluster_lru_.push_front(cluster_idx);
        global_io_diagnostics().record_l1_hit(1);
        *out_cluster = &cit->second;
        return true;
    }

    const uint64_t l1_idx = cluster_idx / l2_entries_;
    const uint64_t l2_idx = cluster_idx % l2_entries_;
    if (l1_idx >= l1_table_.size()) {
        *out_cluster = nullptr;
        return true;
    }

    const uint64_t l1_ent = l1_table_[static_cast<size_t>(l1_idx)];
    const uint64_t l2_off = l1_ent & 0x00FFFFFFFFFFFE00ull;
    if (l2_off == 0) {
        *out_cluster = nullptr;
        return true;
    }

    std::vector<uint64_t> l2;
    if (!load_l2_table_locked(l2_off, &l2))
        return false;

    const uint64_t l2_ent = l2[static_cast<size_t>(l2_idx)];
    const bool compressed = (l2_ent & (1ull << 62)) != 0;

    if (!compressed) {
        const uint64_t host_off = l2_ent & 0x00FFFFFFFFFFFE00ull;
        if ((l2_ent & 1ull) != 0 || host_off == 0) {
            *out_cluster = nullptr;
            return true;
        }
        // 标准未压缩簇在 pread 里直接分段读取，不占用解压缓存
        *out_cluster = nullptr;
        return true;
    }

    // 压缩簇解析（QCOW2 规范）
    const uint32_t csize_shift = 62u - (cluster_bits_ - 8u);
    const uint64_t csize_mask = (1ull << (cluster_bits_ - 8u)) - 1ull;
    const uint64_t coffset_mask = (1ull << csize_shift) - 1ull;

    const uint64_t coffset = l2_ent & coffset_mask;
    const uint64_t nb_csectors = ((l2_ent >> csize_shift) & csize_mask) + 1ull;
    const uint64_t align_adj = coffset & 511ull;
    const uint64_t raw_bytes = nb_csectors * 512ull;
    if (coffset >= inner_->size() || raw_bytes <= align_adj)
        return false;
    uint64_t csize = raw_bytes - align_adj;
    const uint64_t max_comp_chunk = static_cast<uint64_t>(cluster_size_) * 2ull + 4096ull;
    if (csize == 0 || csize > max_comp_chunk)
        return false;
    csize = std::min<uint64_t>(csize, inner_->size() - coffset);

    global_io_diagnostics().record_miss(1);
    std::vector<uint8_t> comp_buf(static_cast<size_t>(csize));
    if (!inner_->pread(comp_buf.data(), comp_buf.size(), coffset))
        return false;

    std::vector<uint8_t> decomp(cluster_size_);
    bool ok = false;
    const auto t0 = std::chrono::steady_clock::now();
    if (compression_type_ == 0u) {
        ok = qcow2_decompress_raw_deflate(comp_buf.data(), comp_buf.size(),
                                           decomp.data(), decomp.size());
    } else if (compression_type_ == 1u) {
        ok = qcow2_decompress_zstd(comp_buf.data(), comp_buf.size(),
                                   decomp.data(), decomp.size());
    }
    const auto t1 = std::chrono::steady_clock::now();
    if (!ok)
        return false;
    const uint64_t decomp_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    global_io_diagnostics().record_decompression(decomp_ns, 1);

    if (cluster_cache_.size() >= kMaxClusterCache) {
        const uint64_t evict = cluster_lru_.back();
        cluster_lru_.pop_back();
        cluster_cache_.erase(evict);
    }
    cluster_lru_.push_front(cluster_idx);
    auto [ins_it, _] = cluster_cache_.emplace(cluster_idx, std::move(decomp));
    *out_cluster = &ins_it->second;
    return true;
}

bool Qcow2BlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lock(mu_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t remain = size;
    uint64_t cur = offset;

    while (remain > 0) {
        const uint64_t cluster_idx = cur >> cluster_bits_;
        const uint32_t in_cluster = static_cast<uint32_t>(cur & (cluster_size_ - 1u));
        const size_t chunk = std::min<size_t>(remain, cluster_size_ - in_cluster);

        const uint64_t l1_idx = cluster_idx / l2_entries_;
        const uint64_t l2_idx = cluster_idx % l2_entries_;
        if (l1_idx >= l1_table_.size()) {
            std::memset(dst, 0, chunk);
        } else {
            const uint64_t l2_off = l1_table_[static_cast<size_t>(l1_idx)] & 0x00FFFFFFFFFFFE00ull;
            if (l2_off == 0) {
                std::memset(dst, 0, chunk);
            } else {
                std::vector<uint64_t> l2;
                if (!load_l2_table_locked(l2_off, &l2))
                    return false;
                const uint64_t l2_ent = l2[static_cast<size_t>(l2_idx)];
                const bool compressed = (l2_ent & (1ull << 62)) != 0;

                if (compressed) {
                    const std::vector<uint8_t> *decomp = nullptr;
                    if (!read_cluster_locked(cluster_idx, &decomp) || !decomp)
                        return false;
                    std::memcpy(dst, decomp->data() + in_cluster, chunk);
                } else {
                    const uint64_t host_off = l2_ent & 0x00FFFFFFFFFFFE00ull;
                    if ((l2_ent & 1ull) != 0 || host_off == 0) {
                        std::memset(dst, 0, chunk);
                    } else {
                        if (host_off > inner_->size() ||
                            in_cluster > inner_->size() - host_off ||
                            chunk > inner_->size() - host_off - in_cluster)
                            return false;
                        if (!inner_->pread(dst, chunk, host_off + in_cluster))
                            return false;
                    }
                }
            }
        }

        dst += chunk;
        cur += chunk;
        remain -= chunk;
    }
    io_tracker.commit(size);
    return true;
}

bool Qcow2BlockImagePort::pwrite(const void *, size_t, uint64_t) {
    return false;
}

// =========================================================================
// SeekableZstdBlockImagePort
// =========================================================================

bool SeekableZstdBlockImagePort::is_seekable_zstd(BlockImagePort *inner) {
    if (!inner || !inner->is_open()) return false;
    const uint64_t fsz = inner->size();
    // Minimal seek table skippable frame: 8B header + 9B footer = 17 bytes
    if (fsz < 17ull) return false;

    uint8_t footer[9] = {};
    if (!inner->pread(footer, sizeof(footer), fsz - sizeof(footer)))
        return false;
    const uint32_t num_frames = rd32_le(footer + 0);
    const uint8_t desc = footer[4];
    const uint32_t seek_magic = rd32_le(footer + 5);
    if (seek_magic != kSeekTableFooterMagic) return false;
    if ((desc & 0x7Fu) != 0) return false;
    if (num_frames == 0 || num_frames > kMaxFrames) return false;

    const uint64_t entry_sz = ((desc & 0x80u) != 0) ? 12ull : 8ull;
    const uint64_t payload_sz = static_cast<uint64_t>(num_frames) * entry_sz + 9ull;
    if (payload_sz > 0xFFFFFFFFull || payload_sz + 8ull > fsz) return false;

    uint8_t hdr[8] = {};
    const uint64_t table_start = fsz - (payload_sz + 8ull);
    if (!inner->pread(hdr, sizeof(hdr), table_start))
        return false;
    return rd32_le(hdr + 0) == kSkippableSeekMagic &&
           rd32_le(hdr + 4) == static_cast<uint32_t>(payload_sz);
}

SeekableZstdBlockImagePort::SeekableZstdBlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (!is_seekable_zstd(inner_.get()))
        return;

    const uint64_t fsz = inner_->size();
    uint8_t footer[9] = {};
    if (!inner_->pread(footer, sizeof(footer), fsz - sizeof(footer)))
        return;
    const uint32_t num_frames = rd32_le(footer + 0);
    const uint8_t desc = footer[4];
    const size_t entry_sz = ((desc & 0x80u) != 0) ? 12u : 8u;
    const uint64_t entries_bytes = static_cast<uint64_t>(num_frames) * entry_sz;
    const uint64_t payload_sz = entries_bytes + 9ull;
    const uint64_t table_start = fsz - (payload_sz + 8ull);

    if (entries_bytes > 32ull * 1024ull * 1024ull)
        return;
    std::vector<uint8_t> raw(static_cast<size_t>(entries_bytes));
    if (entries_bytes > 0 && !inner_->pread(raw.data(), raw.size(), table_start + 8ull))
        return;

    frames_.reserve(num_frames);
    uint64_t comp_off = 0;
    uint64_t decomp_off = 0;
    for (uint32_t i = 0; i < num_frames; ++i) {
        const uint8_t *ep = raw.data() + static_cast<size_t>(i) * entry_sz;
        const uint32_t c_sz = rd32_le(ep + 0);
        const uint32_t d_sz = rd32_le(ep + 4);
        if (c_sz == 0 || d_sz > kMaxDecompFrameBytes)
            return;
        if (comp_off > table_start || c_sz > table_start - comp_off)
            return;
        if (decomp_off > (std::numeric_limits<uint64_t>::max)() - d_sz)
            return;
        if (d_sz > 0) {
            frames_.push_back(SeekFrame{comp_off, c_sz, decomp_off, d_sz});
        }
        comp_off += c_sz;
        decomp_off += d_sz;
    }
    virtual_size_ = decomp_off;
    valid_ = true;
}

std::shared_ptr<const std::vector<uint8_t>> SeekableZstdBlockImagePort::read_frame(uint32_t frame_idx) {
    if (frame_idx >= frames_.size())
        return nullptr;
    {
        std::lock_guard<std::mutex> lk(cache_mu_);
        auto it = frame_map_.find(frame_idx);
        if (it != frame_map_.end()) {
            frame_lru_.splice(frame_lru_.begin(), frame_lru_, it->second);
            global_io_diagnostics().record_l1_hit(1);
            return it->second->data;
        }
    }

    global_io_diagnostics().record_miss(1);
    const SeekFrame &f = frames_[frame_idx];
    std::vector<uint8_t> comp(f.comp_size);
    if (!inner_->pread(comp.data(), comp.size(), f.comp_offset))
        return nullptr;

    auto plain = std::make_shared<std::vector<uint8_t>>(f.decomp_size);
    const auto t0 = std::chrono::steady_clock::now();
    if (!qcow2_decompress_zstd(comp.data(), comp.size(), plain->data(), plain->size()))
        return nullptr;
    const auto t1 = std::chrono::steady_clock::now();
    const uint64_t decomp_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    global_io_diagnostics().record_decompression(decomp_ns, 1);

    if (plain->size() <= kMaxFrameCacheBytes) {
        std::lock_guard<std::mutex> lk(cache_mu_);
        if (frame_map_.find(frame_idx) == frame_map_.end()) {
            while (frame_cache_bytes_ + plain->size() > kMaxFrameCacheBytes && !frame_lru_.empty()) {
                frame_cache_bytes_ -= frame_lru_.back().data->size();
                frame_map_.erase(frame_lru_.back().frame_idx);
                frame_lru_.pop_back();
            }
            frame_cache_bytes_ += plain->size();
            frame_lru_.push_front(CachedFrame{frame_idx, plain});
            frame_map_[frame_idx] = frame_lru_.begin();
        }
    }
    return plain;
}

bool SeekableZstdBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;

    while (done < size) {
        const uint64_t cur = offset + done;
        auto it = std::upper_bound(
            frames_.begin(), frames_.end(), cur,
            [](uint64_t pos, const SeekFrame &f) { return pos < f.decomp_offset; });
        if (it == frames_.begin())
            return false;
        --it;
        const uint32_t fi = static_cast<uint32_t>(it - frames_.begin());
        if (cur < it->decomp_offset || cur >= it->decomp_offset + it->decomp_size)
            return false;

        auto frame_bytes = read_frame(fi);
        if (!frame_bytes)
            return false;
        const size_t intra = static_cast<size_t>(cur - it->decomp_offset);
        const size_t take = std::min<size_t>(size - done, frame_bytes->size() - intra);
        std::memcpy(dst + done, frame_bytes->data() + intra, take);
        done += take;
    }

    io_tracker.commit(size);
    return true;
}

} // namespace unionfs_backends
