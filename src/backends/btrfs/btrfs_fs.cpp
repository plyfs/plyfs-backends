#include "btrfs_fs.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <zlib.h>
#if !defined(PLYFS_BTRFS_NO_ZSTD)
#include <zstd.h>
#endif

namespace btrfs_backend {
namespace {

constexpr uint64_t kBtrfsSuperOffset = 0x10000ULL;
constexpr uint64_t kBtrfsMagic = 0x4D5F53665248425FULL; // "_BHRfS_M"
constexpr size_t kBtrfsHeaderSize = 101;
constexpr size_t kBtrfsKeySize = 17;
constexpr size_t kBtrfsKeyPtrSize = 33;
constexpr size_t kBtrfsItemSize = 25;

constexpr uint64_t kFsTreeObjectId = 5ULL;
constexpr uint64_t kFirstFreeObjectId = 256ULL;
constexpr uint64_t kFirstChunkTreeObjectId = 256ULL;

constexpr uint8_t kInodeItemKey = 1;
constexpr uint8_t kDirIndexKey = 96;
constexpr uint8_t kExtentDataKey = 108;
constexpr uint8_t kRootItemKey = 132;
constexpr uint8_t kChunkItemKey = 228;

constexpr uint8_t kExtentInline = 0;
constexpr uint8_t kExtentPrealloc = 2;

constexpr uint8_t kCompressNone = 0;
constexpr uint8_t kCompressZlib = 1;
constexpr uint8_t kCompressZstd = 3;

constexpr uint8_t kFtDir = 2;

constexpr uint64_t kBlockGroupRaid0 = 1ULL << 3;
constexpr uint64_t kBlockGroupRaid1 = 1ULL << 4;
constexpr uint64_t kBlockGroupDup = 1ULL << 5;
constexpr uint64_t kBlockGroupRaid10 = 1ULL << 6;
constexpr uint64_t kBlockGroupRaid1c3 = 1ULL << 9;
constexpr uint64_t kBlockGroupRaid1c4 = 1ULL << 10;

constexpr size_t kMaxCompressedExtentBytes = 16u * 1024u * 1024u;
constexpr size_t kExtentCacheMaxBytes = 16u * 1024u * 1024u;
constexpr uint32_t kMaxTreeVisitNodes = 65536u;
constexpr uint8_t kMaxTreeLevel = 8u;

uint16_t rd16(const uint8_t *p) noexcept {
    uint16_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}
uint32_t rd32(const uint8_t *p) noexcept {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}
uint64_t rd64(const uint8_t *p) noexcept {
    uint64_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t crc32c_btrfs(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);
    }
    return ~crc;
}

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a != 0 && b > (std::numeric_limits<uint64_t>::max)() / a)
        return false;
    *out = a * b;
    return true;
}

bool safe_add_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a > (std::numeric_limits<uint64_t>::max)() - b)
        return false;
    *out = a + b;
    return true;
}

bool valid_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (char ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0')
            return false;
    }
    return true;
}

bool decompress_zlib(const uint8_t *src, size_t src_len,
                     std::vector<uint8_t> *dst, size_t expected_len) {
    if (expected_len > kMaxCompressedExtentBytes || src_len > kMaxCompressedExtentBytes)
        return false;
    dst->assign(expected_len, 0);
    if (expected_len == 0)
        return true;

    z_stream strm{};
    strm.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(src));
    strm.avail_in = static_cast<uInt>(src_len);
    if (inflateInit(&strm) != Z_OK)
        return false;
    strm.next_out = reinterpret_cast<Bytef *>(dst->data());
    strm.avail_out = static_cast<uInt>(dst->size());

    bool ok = false;
    for (;;) {
        const int rc = inflate(&strm, Z_NO_FLUSH);
        if (rc == Z_STREAM_END || strm.avail_out == 0) {
            ok = true;
            break;
        }
        if (rc != Z_OK || strm.avail_in == 0) {
            break;
        }
    }
    const size_t produced = dst->size() - strm.avail_out;
    inflateEnd(&strm);
    if (!ok)
        return false;
    if (produced < dst->size())
        dst->resize(produced);
    return true;
}

bool decompress_zstd(const uint8_t *src, size_t src_len,
                     std::vector<uint8_t> *dst, size_t expected_len) {
#if defined(PLYFS_BTRFS_NO_ZSTD)
    (void)src;
    (void)src_len;
    (void)dst;
    (void)expected_len;
    return false;
#else
    if (expected_len > kMaxCompressedExtentBytes || src_len > kMaxCompressedExtentBytes)
        return false;
    dst->assign(expected_len, 0);
    if (expected_len == 0)
        return true;

    ZSTD_DStream *dstream = ZSTD_createDStream();
    if (!dstream)
        return false;
    if (ZSTD_isError(ZSTD_initDStream(dstream))) {
        ZSTD_freeDStream(dstream);
        return false;
    }

    size_t in_pos = 0;
    size_t out_pos = 0;
    bool ok = false;

    while (in_pos < src_len && out_pos < expected_len) {
        ZSTD_inBuffer in_buf{src + in_pos, src_len - in_pos, 0};
        ZSTD_outBuffer out_buf{dst->data() + out_pos, expected_len - out_pos, 0};
        const size_t ret = ZSTD_decompressStream(dstream, &out_buf, &in_buf);
        if (ZSTD_isError(ret)) {
            ok = false;
            break;
        }
        in_pos += in_buf.pos;
        out_pos += out_buf.pos;
        if (ret == 0) {
            ok = true;
            if (out_pos >= expected_len)
                break;
            // Real kernel Btrfs pads compressed extents to sector boundary with 0x00,
            // or occasionally concatenates multiple Zstd frames.
            if (in_pos + 4 <= src_len && rd32(src + in_pos) == 0xFD2FB528u) {
                if (ZSTD_isError(ZSTD_initDStream(dstream))) {
                    ok = false;
                    break;
                }
                continue;
            }
            break;
        }
        if (in_buf.pos == 0 && out_buf.pos == 0)
            break;
    }

    ZSTD_freeDStream(dstream);
    if (!ok)
        return false;
    dst->resize(out_pos);
    return true;
#endif
}

std::vector<std::string> split_path(const char *path) {
    std::vector<std::string> parts;
    if (!path) return parts;
    const char *p = path;
    while (*p) {
        while (*p == '/' || *p == '\\') ++p;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/' && *p != '\\') ++p;
        std::string seg(start, static_cast<size_t>(p - start));
        if (seg != "." && !seg.empty())
            parts.push_back(std::move(seg));
    }
    return parts;
}

bool chunk_is_mirrored(uint64_t type) noexcept {
    return (type & (kBlockGroupDup | kBlockGroupRaid1 | kBlockGroupRaid1c3 |
                    kBlockGroupRaid1c4 | kBlockGroupRaid10)) != 0;
}

size_t chunk_mirror_limit(uint64_t type, uint16_t sub_stripes, size_t nstripes) noexcept {
    if ((type & kBlockGroupRaid10) != 0)
        return std::max<size_t>(2u, sub_stripes);
    if (chunk_is_mirrored(type))
        return std::min<size_t>(4u, std::max<size_t>(1u, nstripes));
    return 1u;
}

} // namespace

BtrfsFs::BtrfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (port_) {
        if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
            root_utf8_ = fport->utf8_path();
    }
    loaded_ = init_fs();
}

BtrfsFs::DiskKey BtrfsFs::parse_key(const uint8_t *p) noexcept {
    DiskKey k;
    k.objectid = rd64(p);
    k.type = p[8];
    k.offset = rd64(p + 9);
    return k;
}

int BtrfsFs::cmp_key(const DiskKey &a, const DiskKey &b) noexcept {
    if (a.objectid < b.objectid) return -1;
    if (a.objectid > b.objectid) return 1;
    if (a.type < b.type) return -1;
    if (a.type > b.type) return 1;
    if (a.offset < b.offset) return -1;
    if (a.offset > b.offset) return 1;
    return 0;
}

bool BtrfsFs::parse_chunk_item(uint64_t logical, const uint8_t *data, size_t size,
                               ChunkMapping *out) {
    if (!data || size < 48u)
        return false;
    const uint64_t length = rd64(data + 0);
    const uint64_t stripe_len_raw = rd64(data + 16);
    const uint64_t type = rd64(data + 24);
    const uint16_t num_stripes = rd16(data + 44);
    const uint16_t sub_stripes = rd16(data + 46);
    if (length == 0 || length > (std::numeric_limits<uint64_t>::max)() - logical ||
        num_stripes == 0 || num_stripes > 256u)
        return false;
    const size_t need = 48u + static_cast<size_t>(num_stripes) * 32u;
    if (need > size)
        return false;

    out->logical = logical;
    out->length = length;
    out->type = type;
    out->stripe_len = (stripe_len_raw >= 4096u && stripe_len_raw <= (64u << 20))
                          ? stripe_len_raw
                          : 65536ULL;
    out->sub_stripes = sub_stripes > 0 ? sub_stripes : 1u;
    out->stripes.resize(num_stripes);
    for (uint16_t i = 0; i < num_stripes; ++i) {
        const uint8_t *sp = data + 48u + static_cast<size_t>(i) * 32u;
        out->stripes[i].devid = rd64(sp + 0);
        out->stripes[i].offset = rd64(sp + 8);
    }
    return true;
}

bool BtrfsFs::init_fs() {
    if (!port_ || !port_->is_open() || port_->size() < kBtrfsSuperOffset + 4096)
        return false;

    uint8_t sb[4096] = {};
    if (!port_->pread(sb, sizeof(sb), kBtrfsSuperOffset))
        return false;

    if (rd64(sb + 0x40) != kBtrfsMagic)
        return false;

    // Validate Superblock CRC32C when csum_type == 0 (CRC32C) and stored checksum is non-zero.
    // Zero-checksum synthetic images (e.g., unit fixtures) remain supported.
    const uint16_t csum_type = rd16(sb + 0xC4);
    const uint32_t stored_sb_crc = rd32(sb + 0);
    if (csum_type == 0u && stored_sb_crc != 0u) {
        if (crc32c_btrfs(sb + 0x20, 4096u - 0x20) != stored_sb_crc)
            return false;
        strict_crc32c_ = true;
    }

    root_tree_bytenr_ = rd64(sb + 0x50);
    const uint64_t chunk_root_bytenr = rd64(sb + 0x58);
    sectorsize_ = rd32(sb + 0x90);
    nodesize_ = rd32(sb + 0x94);
    if (sectorsize_ == 0 || nodesize_ < 4096 || nodesize_ > 65536)
        return false;

    const uint32_t sys_chunk_size = rd32(sb + 0xA0);
    root_tree_level_ = sb[0xC6];
    const uint8_t chunk_root_level = sb[0xC7];

    if (sys_chunk_size > 2048 || root_tree_level_ > kMaxTreeLevel || chunk_root_level > kMaxTreeLevel)
        return false;

    // Parse superblock.sys_chunk_array (@ 0x32B)
    const uint8_t *arr = sb + 0x32B;
    size_t pos = 0;
    while (pos + kBtrfsKeySize + 48u <= sys_chunk_size) {
        const DiskKey key = parse_key(arr + pos);
        pos += kBtrfsKeySize;
        if (key.type != kChunkItemKey)
            break;
        ChunkMapping cm{};
        if (!parse_chunk_item(key.offset, arr + pos, sys_chunk_size - pos, &cm))
            break;
        const size_t chunk_sz = 48u + cm.stripes.size() * 32u;
        chunks_.push_back(std::move(cm));
        pos += chunk_sz;
    }

    if (chunks_.empty())
        return false;

    std::sort(chunks_.begin(), chunks_.end(),
              [](const ChunkMapping &a, const ChunkMapping &b) {
                  return a.logical < b.logical;
              });

    if (!load_chunk_tree(chunk_root_bytenr, chunk_root_level))
        return false;

    uint64_t root_dirid = kFirstFreeObjectId;
    if (!lookup_root_item(kFsTreeObjectId, &fs_root_bytenr_, &fs_root_level_, &root_dirid))
        return false;
    fs_root_dirid_ = root_dirid > 0 ? root_dirid : kFirstFreeObjectId;

    return true;
}

const BtrfsFs::ChunkMapping *BtrfsFs::find_chunk(uint64_t logical) const noexcept {
    auto it = std::upper_bound(chunks_.begin(), chunks_.end(), logical,
                               [](uint64_t v, const ChunkMapping &c) {
                                   return v < c.logical;
                               });
    if (it == chunks_.begin())
        return nullptr;
    --it;
    if (logical < it->logical || logical - it->logical >= it->length)
        return nullptr;
    return &(*it);
}

bool BtrfsFs::read_chunk_piece(const ChunkMapping &c, uint64_t logical, void *buf,
                               size_t len, size_t mirror_idx) const {
    if (len == 0 || c.stripes.empty())
        return false;
    const uint64_t chunk_off = logical - c.logical;
    if (chunk_off >= c.length || len > c.length - chunk_off)
        return false;

    uint8_t *dst = static_cast<uint8_t *>(buf);

    if ((c.type & kBlockGroupRaid0) != 0) {
        if (mirror_idx != 0)
            return false;
        const size_t n = c.stripes.size();
        const uint64_t slen = c.stripe_len ? c.stripe_len : 65536ULL;
        size_t done = 0;
        while (done < len) {
            const uint64_t off_in_chunk = chunk_off + done;
            const uint64_t stripe_nr = off_in_chunk / slen;
            const uint64_t in_stripe = off_in_chunk % slen;
            const size_t s_idx = static_cast<size_t>(stripe_nr % n);
            const uint64_t s_row = stripe_nr / n;
            const size_t piece = static_cast<size_t>(
                std::min<uint64_t>(len - done, slen - in_stripe));
            uint64_t stripe_off = 0;
            uint64_t phys = 0;
            if (!safe_mul_u64(s_row, slen, &stripe_off) ||
                !safe_add_u64(c.stripes[s_idx].offset, stripe_off, &phys) ||
                !safe_add_u64(phys, in_stripe, &phys))
                return false;
            if (!port_->pread(dst + done, piece, phys))
                return false;
            done += piece;
        }
        return true;
    }

    if ((c.type & kBlockGroupRaid10) != 0) {
        const size_t sub = std::max<size_t>(2u, c.sub_stripes);
        if (mirror_idx >= sub || c.stripes.size() < sub)
            return false;
        const size_t groups = c.stripes.size() / sub;
        if (groups == 0)
            return false;
        const uint64_t slen = c.stripe_len ? c.stripe_len : 65536ULL;
        size_t done = 0;
        while (done < len) {
            const uint64_t off_in_chunk = chunk_off + done;
            const uint64_t stripe_nr = off_in_chunk / slen;
            const uint64_t in_stripe = off_in_chunk % slen;
            const size_t g_idx = static_cast<size_t>(stripe_nr % groups);
            const uint64_t s_row = stripe_nr / groups;
            const size_t s_idx = g_idx * sub + mirror_idx;
            const size_t piece = static_cast<size_t>(
                std::min<uint64_t>(len - done, slen - in_stripe));
            uint64_t stripe_off = 0;
            uint64_t phys = 0;
            if (!safe_mul_u64(s_row, slen, &stripe_off) ||
                !safe_add_u64(c.stripes[s_idx].offset, stripe_off, &phys) ||
                !safe_add_u64(phys, in_stripe, &phys))
                return false;
            if (!port_->pread(dst + done, piece, phys))
                return false;
            done += piece;
        }
        return true;
    }

    if (chunk_is_mirrored(c.type)) {
        if (mirror_idx >= c.stripes.size())
            return false;
        uint64_t phys = 0;
        if (!safe_add_u64(c.stripes[mirror_idx].offset, chunk_off, &phys))
            return false;
        return port_->pread(dst, len, phys);
    }

    if (mirror_idx != 0)
        return false;
    uint64_t phys = 0;
    if (!safe_add_u64(c.stripes[0].offset, chunk_off, &phys))
        return false;
    return port_->pread(dst, len, phys);
}

bool BtrfsFs::read_logical_with_mirror(uint64_t logical, void *buf, size_t len,
                                       size_t mirror_idx) const {
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const uint64_t cur_log = logical + done;
        const ChunkMapping *c = find_chunk(cur_log);
        if (!c)
            return false;
        const uint64_t avail = c->length - (cur_log - c->logical);
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, avail));
        if (!read_chunk_piece(*c, cur_log, dst + done, chunk, mirror_idx))
            return false;
        done += chunk;
    }
    return true;
}

bool BtrfsFs::read_logical(uint64_t logical, void *buf, size_t len) const {
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const uint64_t cur_log = logical + done;
        const ChunkMapping *c = find_chunk(cur_log);
        if (!c)
            return false;
        const uint64_t avail = c->length - (cur_log - c->logical);
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, avail));
        const size_t max_m = chunk_mirror_limit(c->type, c->sub_stripes, c->stripes.size());
        bool piece_ok = false;
        for (size_t m = 0; m < max_m; ++m) {
            if (read_chunk_piece(*c, cur_log, dst + done, chunk, m)) {
                piece_ok = true;
                break;
            }
        }
        if (!piece_ok)
            return false;
        done += chunk;
    }
    return true;
}

bool BtrfsFs::read_node(uint64_t logical, std::vector<uint8_t> *out) const {
    out->resize(nodesize_);
    const ChunkMapping *c = find_chunk(logical);
    const size_t max_m = c ? chunk_mirror_limit(c->type, c->sub_stripes, c->stripes.size()) : 1u;

    for (size_t m = 0; m < max_m; ++m) {
        if (!read_logical_with_mirror(logical, out->data(), nodesize_, m))
            continue;
        if (rd64(out->data() + 0x30) != logical) // btrfs_header.bytenr
            continue;
        const uint32_t stored_crc = rd32(out->data() + 0);
        if (strict_crc32c_ || stored_crc != 0u) {
            if (crc32c_btrfs(out->data() + 0x20, nodesize_ - 0x20) != stored_crc)
                continue;
        }
        return true;
    }
    return false;
}

bool BtrfsFs::scan_tree(uint64_t root_bytenr, uint8_t root_level,
                        const DiskKey &min_key, const DiskKey &max_key,
                        LeafVisitor visitor, void *ctx) const {
    if (root_level > kMaxTreeLevel)
        return false;
    struct Frame {
        uint64_t bytenr;
        uint8_t level;
    };
    std::vector<Frame> stack;
    stack.push_back({root_bytenr, root_level});
    std::vector<uint8_t> node;
    uint32_t visited = 0;

    while (!stack.empty()) {
        if (++visited > kMaxTreeVisitNodes)
            return false;
        const Frame f = stack.back();
        stack.pop_back();

        if (!read_node(f.bytenr, &node))
            return false;

        const uint32_t nritems = rd32(node.data() + 0x60);
        const uint8_t level = node[0x64];
        if (level != f.level || level > kMaxTreeLevel)
            return false;

        if (level == 0) {
            if (kBtrfsHeaderSize + static_cast<size_t>(nritems) * kBtrfsItemSize > nodesize_)
                return false;
            for (uint32_t i = 0; i < nritems; ++i) {
                const uint8_t *item = node.data() + kBtrfsHeaderSize + i * kBtrfsItemSize;
                const DiskKey k = parse_key(item);
                if (cmp_key(k, min_key) < 0)
                    continue;
                if (cmp_key(k, max_key) > 0)
                    return true;
                const uint32_t off = rd32(item + 17);
                const uint32_t sz = rd32(item + 21);
                if (static_cast<uint64_t>(kBtrfsHeaderSize) + off + sz > nodesize_)
                    return false;
                if (!visitor(k, node.data() + kBtrfsHeaderSize + off, sz, ctx))
                    return true;
            }
        } else {
            if (kBtrfsHeaderSize + static_cast<size_t>(nritems) * kBtrfsKeyPtrSize > nodesize_)
                return false;
            std::vector<Frame> children;
            for (uint32_t i = 0; i < nritems; ++i) {
                const uint8_t *kp = node.data() + kBtrfsHeaderSize + i * kBtrfsKeyPtrSize;
                const DiskKey k = parse_key(kp);
                if (cmp_key(k, max_key) > 0)
                    break;
                if (i + 1 < nritems) {
                    const uint8_t *next_kp = node.data() + kBtrfsHeaderSize + (i + 1) * kBtrfsKeyPtrSize;
                    const DiskKey next_k = parse_key(next_kp);
                    if (cmp_key(next_k, min_key) <= 0)
                        continue;
                }
                const uint64_t child_ptr = rd64(kp + 17);
                children.push_back({child_ptr, static_cast<uint8_t>(level - 1)});
            }
            for (auto it = children.rbegin(); it != children.rend(); ++it)
                stack.push_back(*it);
        }
    }
    return true;
}

bool BtrfsFs::load_chunk_tree(uint64_t chunk_root_bytenr, uint8_t chunk_root_level) {
    std::vector<ChunkMapping> loaded_chunks;
    const DiskKey min_k{kFirstChunkTreeObjectId, kChunkItemKey, 0};
    const DiskKey max_k{kFirstChunkTreeObjectId, kChunkItemKey, UINT64_MAX};

    struct Ctx {
        std::vector<ChunkMapping> *list;
    } ctx{&loaded_chunks};

    auto cb = [](const DiskKey &key, const uint8_t *data, uint32_t size, void *vctx) -> bool {
        auto *c = static_cast<Ctx *>(vctx);
        ChunkMapping cm{};
        if (parse_chunk_item(key.offset, data, size, &cm))
            c->list->push_back(std::move(cm));
        return true;
    };

    if (!scan_tree(chunk_root_bytenr, chunk_root_level, min_k, max_k, cb, &ctx))
        return false;

    if (!loaded_chunks.empty()) {
        std::unordered_map<uint64_t, ChunkMapping> merged;
        for (auto &c : chunks_)
            merged[c.logical] = std::move(c);
        for (auto &c : loaded_chunks)
            merged[c.logical] = std::move(c);
        chunks_.clear();
        chunks_.reserve(merged.size());
        for (auto &kv : merged)
            chunks_.push_back(std::move(kv.second));
        std::sort(chunks_.begin(), chunks_.end(),
                  [](const ChunkMapping &a, const ChunkMapping &b) {
                      return a.logical < b.logical;
                  });
    }
    return true;
}

bool BtrfsFs::find_exact_item(uint64_t root_bytenr, uint8_t root_level,
                              const DiskKey &target, std::vector<uint8_t> *data_out) const {
    struct Ctx {
        bool found = false;
        std::vector<uint8_t> *out;
    } ctx{false, data_out};

    auto cb = [](const DiskKey &, const uint8_t *data, uint32_t size, void *vctx) -> bool {
        auto *c = static_cast<Ctx *>(vctx);
        c->found = true;
        if (c->out)
            c->out->assign(data, data + size);
        return false;
    };

    if (!scan_tree(root_bytenr, root_level, target, target, cb, &ctx))
        return false;
    return ctx.found;
}

bool BtrfsFs::lookup_root_item(uint64_t root_id, uint64_t *bytenr_out,
                               uint8_t *level_out, uint64_t *dirid_out) const {
    const DiskKey min_k{root_id, kRootItemKey, 0};
    const DiskKey max_k{root_id, kRootItemKey, UINT64_MAX};
    struct Ctx {
        bool found = false;
        uint64_t bytenr = 0;
        uint8_t level = 0;
        uint64_t dirid = kFirstFreeObjectId;
    } ctx;

    auto cb = [](const DiskKey &, const uint8_t *data, uint32_t size, void *vctx) -> bool {
        auto *c = static_cast<Ctx *>(vctx);
        // btrfs_root_item: inode(160) + generation(8) + root_dirid(8@168) + bytenr(8@176) ... level(1@238)
        if (size < 239) return true;
        const uint64_t d = rd64(data + 168);
        c->dirid = d > 0 ? d : kFirstFreeObjectId;
        c->bytenr = rd64(data + 176);
        c->level = data[238];
        c->found = true;
        return true;
    };

    if (!scan_tree(root_tree_bytenr_, root_tree_level_, min_k, max_k, cb, &ctx))
        return false;
    if (!ctx.found)
        return false;
    *bytenr_out = ctx.bytenr;
    *level_out = ctx.level;
    if (dirid_out) *dirid_out = ctx.dirid;
    return true;
}

bool BtrfsFs::read_inode_item(uint64_t root_bytenr, uint8_t root_level,
                              uint64_t ino, InodeData *out) const {
    std::vector<uint8_t> raw;
    const DiskKey k{ino, kInodeItemKey, 0};
    if (!find_exact_item(root_bytenr, root_level, k, &raw) || raw.size() < 160)
        return false;
    out->size = rd64(raw.data() + 16);
    out->nlink = rd32(raw.data() + 40);
    out->uid = rd32(raw.data() + 44);
    out->gid = rd32(raw.data() + 48);
    out->mode = rd32(raw.data() + 52);
    auto parse_ts = [](const uint8_t *p) -> int64_t {
        const int64_t sec = static_cast<int64_t>(rd64(p));
        const uint32_t ns = std::min<uint32_t>(rd32(p + 8), 999999999u);
        constexpr int64_t kMaxSec = (std::numeric_limits<int64_t>::max)() / 1000000000LL;
        constexpr int64_t kMinSec = (std::numeric_limits<int64_t>::min)() / 1000000000LL;
        if (sec >= kMaxSec)
            return (std::numeric_limits<int64_t>::max)();
        if (sec <= kMinSec)
            return (std::numeric_limits<int64_t>::min)();
        const int64_t base = sec * 1000000000LL;
        const int64_t add = static_cast<int64_t>(ns);
        if (base > (std::numeric_limits<int64_t>::max)() - add)
            return (std::numeric_limits<int64_t>::max)();
        return base + add;
    };
    out->atime_ns = parse_ts(raw.data() + 112);
    out->ctime_ns = parse_ts(raw.data() + 124);
    out->mtime_ns = parse_ts(raw.data() + 136);
    return true;
}

bool BtrfsFs::resolve_path(const char *path, uint64_t *root_bytenr_out,
                           uint8_t *root_level_out, uint64_t *ino_out,
                           InodeData *inode_out) const {
    uint64_t cur_root_bytenr = fs_root_bytenr_;
    uint8_t cur_root_level = fs_root_level_;
    uint64_t cur_ino = fs_root_dirid_;

    const auto parts = split_path(path);
    for (const auto &name : parts) {
        const DiskKey min_k{cur_ino, kDirIndexKey, 0};
        const DiskKey max_k{cur_ino, kDirIndexKey, UINT64_MAX};
        struct Ctx {
            const std::string *target;
            bool found = false;
            uint64_t child_obj = 0;
            uint8_t child_type = 0;
        } ctx{&name};

        auto cb = [](const DiskKey &, const uint8_t *data, uint32_t size, void *vctx) -> bool {
            auto *c = static_cast<Ctx *>(vctx);
            if (size < 30) return true;
            const uint16_t name_len = rd16(data + 27);
            if (30u + name_len > size) return true;
            if (name_len == c->target->size() &&
                std::memcmp(data + 30, c->target->data(), name_len) == 0) {
                const DiskKey loc = parse_key(data);
                c->child_obj = loc.objectid;
                c->child_type = loc.type;
                c->found = true;
                return false;
            }
            return true;
        };

        if (!scan_tree(cur_root_bytenr, cur_root_level, min_k, max_k, cb, &ctx) || !ctx.found)
            return false;

        if (ctx.child_type == kRootItemKey) {
            uint64_t sub_dirid = kFirstFreeObjectId;
            if (!lookup_root_item(ctx.child_obj, &cur_root_bytenr, &cur_root_level, &sub_dirid))
                return false;
            cur_ino = sub_dirid;
        } else {
            cur_ino = ctx.child_obj;
        }
    }

    InodeData st{};
    if (!read_inode_item(cur_root_bytenr, cur_root_level, cur_ino, &st))
        return false;
    if (root_bytenr_out) *root_bytenr_out = cur_root_bytenr;
    if (root_level_out) *root_level_out = cur_root_level;
    if (ino_out) *ino_out = cur_ino;
    if (inode_out) *inode_out = st;
    return true;
}

int BtrfsFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t rbytenr = 0, ino = 0;
    uint8_t rlevel = 0;
    InodeData idata{};
    if (!resolve_path(path, &rbytenr, &rlevel, &ino, &idata))
        return ENOENT;

    *out = {};
    out->ino = ino;
    out->mode = idata.mode;
    out->nlink = idata.nlink;
    out->uid = idata.uid;
    out->gid = idata.gid;
    out->is_dir = ((idata.mode & 0170000u) == 0040000u);
    out->is_symlink = ((idata.mode & 0170000u) == 0120000u);
    out->size = out->is_dir ? 0 : idata.size;
    out->atime_ns = idata.atime_ns;
    out->mtime_ns = idata.mtime_ns;
    out->ctime_ns = idata.ctime_ns;
    return 0;
}

int BtrfsFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    out->clear();

    uint64_t rbytenr = 0, dir_ino = 0;
    uint8_t rlevel = 0;
    InodeData dir_idata{};
    if (!resolve_path(path, &rbytenr, &rlevel, &dir_ino, &dir_idata))
        return ENOENT;
    if ((dir_idata.mode & 0170000u) != 0040000u)
        return ENOTDIR;

    struct RawEntry {
        std::string name;
        uint64_t obj;
        uint8_t loc_type;
        uint8_t ft;
    };
    std::vector<RawEntry> raw_list;
    const DiskKey min_k{dir_ino, kDirIndexKey, 0};
    const DiskKey max_k{dir_ino, kDirIndexKey, UINT64_MAX};

    auto cb = [](const DiskKey &, const uint8_t *data, uint32_t size, void *vctx) -> bool {
        auto *list = static_cast<std::vector<RawEntry> *>(vctx);
        if (list->size() >= 131072u) return false;
        if (size < 30) return true;
        const uint16_t name_len = rd16(data + 27);
        const uint8_t ft = data[29];
        if (30u + name_len > size || name_len == 0) return true;
        std::string ename(reinterpret_cast<const char *>(data + 30), name_len);
        if (!valid_entry_name(ename)) return true;
        const DiskKey loc = parse_key(data);
        list->push_back(RawEntry{
            std::move(ename),
            loc.objectid,
            loc.type,
            ft
        });
        return true;
    };

    if (!scan_tree(rbytenr, rlevel, min_k, max_k, cb, &raw_list))
        return EIO;

    for (const auto &re : raw_list) {
        plyfs::PosixDirEntry ent{};
        ent.name = re.name;
        uint64_t target_rb = rbytenr;
        uint8_t target_rl = rlevel;
        uint64_t target_ino = re.obj;
        if (re.loc_type == kRootItemKey) {
            uint64_t sub_dirid = kFirstFreeObjectId;
            if (lookup_root_item(re.obj, &target_rb, &target_rl, &sub_dirid))
                target_ino = sub_dirid;
        }
        InodeData st{};
        if (read_inode_item(target_rb, target_rl, target_ino, &st)) {
            ent.ino = target_ino;
            ent.mode = st.mode;
            ent.is_dir = ((st.mode & 0170000u) == 0040000u);
            ent.size = ent.is_dir ? 0 : st.size;
            ent.atime_ns = st.atime_ns;
            ent.mtime_ns = st.mtime_ns;
            ent.ctime_ns = st.ctime_ns;
        } else {
            ent.ino = target_ino;
            ent.is_dir = (re.ft == kFtDir);
            ent.mode = ent.is_dir ? (0040000u | 0555u) : (0100000u | 0444u);
        }
        out->push_back(std::move(ent));
    }
    return 0;
}

int BtrfsFs::open(const char *path, bool writeable, void **fh_out) {
    if (!loaded_) return EIO;
    if (writeable) return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t rbytenr = 0, ino = 0;
    uint8_t rlevel = 0;
    InodeData st{};
    if (!resolve_path(path, &rbytenr, &rlevel, &ino, &st))
        return ENOENT;
    if ((st.mode & 0170000u) == 0040000u)
        return EISDIR;
    *fh_out = new OpenFile{rbytenr, rlevel, ino, st.size};
    return 0;
}

int BtrfsFs::close(void *fh) {
    delete static_cast<OpenFile *>(fh);
    return 0;
}

int BtrfsFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    auto *of = static_cast<OpenFile *>(fh);
    if (!of || !loaded_) return EBADF;
    std::lock_guard<std::mutex> lk(mu_);
    if (!of->extents_loaded && of->size > 0) {
        const DiskKey min_k{of->inode, kExtentDataKey, 0};
        const DiskKey max_k{of->inode, kExtentDataKey, (std::numeric_limits<uint64_t>::max)()};
        auto cb = [](const DiskKey &k, const uint8_t *data, uint32_t sz, void *vctx) -> bool {
            auto *list = static_cast<std::vector<CachedExtentItem> *>(vctx);
            if (list->size() >= 131072u) return false;
            list->push_back(CachedExtentItem{k.offset, std::vector<uint8_t>(data, data + sz)});
            return true;
        };
        of->extents.clear();
        if (!scan_tree(of->root_bytenr, of->root_level, min_k, max_k, cb, &of->extents))
            return EIO;
        of->extents_loaded = true;
    }
    return read_file_data(of->root_bytenr, of->root_level, of->inode, of->size,
                          buf, size, offset, bytes_read,
                          of->extents_loaded ? &of->extents : nullptr);
}

const std::vector<uint8_t> *BtrfsFs::lookup_cached_extent(const ExtentCacheKey &key) const {
    auto it = cache_map_.find(key);
    if (it == cache_map_.end())
        return nullptr;
    cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
    return &it->second->data;
}

void BtrfsFs::insert_cached_extent(const ExtentCacheKey &key, std::vector<uint8_t> data) const {
    if (data.size() > kExtentCacheMaxBytes)
        return;
    auto old = cache_map_.find(key);
    if (old != cache_map_.end()) {
        cache_bytes_ -= old->second->data.size();
        cache_lru_.erase(old->second);
        cache_map_.erase(old);
    }
    while (cache_bytes_ + data.size() > kExtentCacheMaxBytes && !cache_lru_.empty()) {
        const auto &back = cache_lru_.back();
        cache_bytes_ -= back.data.size();
        cache_map_.erase(back.key);
        cache_lru_.pop_back();
    }
    cache_bytes_ += data.size();
    cache_lru_.push_front(ExtentCacheEntry{key, std::move(data)});
    cache_map_.emplace(key, cache_lru_.begin());
}

int BtrfsFs::read_file_data(uint64_t root_bytenr, uint8_t root_level, uint64_t ino,
                            uint64_t file_size, void *buf, size_t size,
                            uint64_t offset, size_t *bytes_read,
                            const std::vector<CachedExtentItem> *cached_extents) const {
    if (bytes_read) *bytes_read = 0;
    if (offset >= file_size || size == 0)
        return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(file_size - offset, size));
    std::memset(buf, 0, want);

    std::vector<CachedExtentItem> local_extents;
    const std::vector<CachedExtentItem> *extents_ptr = cached_extents;
    const uint64_t max_off = (offset > (std::numeric_limits<uint64_t>::max)() - want)
                                 ? (std::numeric_limits<uint64_t>::max)()
                                 : (offset + want);
    if (!extents_ptr) {
        const DiskKey min_k{ino, kExtentDataKey, 0};
        const DiskKey max_k{ino, kExtentDataKey, max_off};

        auto cb = [](const DiskKey &k, const uint8_t *data, uint32_t sz, void *vctx) -> bool {
            auto *list = static_cast<std::vector<CachedExtentItem> *>(vctx);
            if (list->size() >= 131072u) return false;
            list->push_back(CachedExtentItem{k.offset, std::vector<uint8_t>(data, data + sz)});
            return true;
        };

        if (!scan_tree(root_bytenr, root_level, min_k, max_k, cb, &local_extents))
            return EIO;
        extents_ptr = &local_extents;
    }

    const auto &extents = *extents_ptr;
    // 二分定位首个可能覆盖 [offset, max_off) 的 extent（退后 1 项避免错过从 file_offset < offset 起步的区间）
    auto start_it = std::upper_bound(
        extents.begin(), extents.end(), offset,
        [](uint64_t off, const CachedExtentItem &e) { return off < e.file_offset; });
    if (start_it != extents.begin()) {
        --start_it;
    }

    uint8_t *dst = static_cast<uint8_t *>(buf);
    for (auto it = start_it; it != extents.end(); ++it) {
        const auto &ext = *it;
        if (ext.file_offset >= max_off)
            break;
        if (ext.raw.size() < 21)
            continue;
        const uint64_t ram_bytes = rd64(ext.raw.data() + 8);
        const uint8_t compression = ext.raw[16];
        const uint8_t type = ext.raw[20];

        if (type == kExtentInline) {
            const uint8_t *inline_data = ext.raw.data() + 21;
            const size_t inline_sz = ext.raw.size() - 21;
            std::vector<uint8_t> decomp;
            const uint8_t *plain = inline_data;
            size_t plain_len = inline_sz;
            if (compression == kCompressZlib) {
                if (ram_bytes > kMaxCompressedExtentBytes ||
                    !decompress_zlib(inline_data, inline_sz, &decomp, static_cast<size_t>(ram_bytes)))
                    return EIO;
                plain = decomp.data();
                plain_len = decomp.size();
            } else if (compression == kCompressZstd) {
                if (ram_bytes > kMaxCompressedExtentBytes ||
                    !decompress_zstd(inline_data, inline_sz, &decomp, static_cast<size_t>(ram_bytes)))
                    return EIO;
                plain = decomp.data();
                plain_len = decomp.size();
            } else if (compression != kCompressNone) {
                return ENOTSUP;
            }
            const uint64_t ext_start = ext.file_offset;
            uint64_t ext_end = 0;
            if (!safe_add_u64(ext_start, plain_len, &ext_end))
                continue;
            const uint64_t ov_start = std::max(ext_start, offset);
            const uint64_t ov_end = std::min(ext_end, max_off);
            if (ov_start < ov_end) {
                std::memcpy(dst + (ov_start - offset),
                            plain + (ov_start - ext_start),
                            static_cast<size_t>(ov_end - ov_start));
            }
            continue;
        }

        if (ext.raw.size() < 53)
            continue;
        const uint64_t disk_bytenr = rd64(ext.raw.data() + 21);
        const uint64_t disk_num_bytes = rd64(ext.raw.data() + 29);
        const uint64_t extent_offset = rd64(ext.raw.data() + 37);
        const uint64_t num_bytes = rd64(ext.raw.data() + 45);

        if (disk_bytenr == 0 || type == kExtentPrealloc)
            continue;

        const uint64_t ext_start = ext.file_offset;
        uint64_t ext_end = 0;
        if (!safe_add_u64(ext_start, num_bytes, &ext_end))
            continue;
        const uint64_t ov_start = std::max(ext_start, offset);
        const uint64_t ov_end = std::min(ext_end, max_off);
        if (ov_start >= ov_end)
            continue;

        if (compression == kCompressNone) {
            const size_t copy_len = static_cast<size_t>(ov_end - ov_start);
            uint64_t read_log = 0;
            if (!safe_add_u64(disk_bytenr, extent_offset, &read_log) ||
                !safe_add_u64(read_log, ov_start - ext_start, &read_log))
                return EIO;
            if (!read_logical(read_log, dst + (ov_start - offset), copy_len))
                return EIO;
        } else {
            if (disk_num_bytes == 0 || disk_num_bytes > kMaxCompressedExtentBytes ||
                ram_bytes > kMaxCompressedExtentBytes) {
                return EIO;
            }
            const ExtentCacheKey ckey{disk_bytenr, disk_num_bytes, compression};
            const std::vector<uint8_t> *decomp_ptr = lookup_cached_extent(ckey);
            std::vector<uint8_t> local_decomp;
            if (!decomp_ptr) {
                std::vector<uint8_t> comp_buf(static_cast<size_t>(disk_num_bytes));
                if (!read_logical(disk_bytenr, comp_buf.data(), comp_buf.size()))
                    return EIO;
                if (compression == kCompressZlib) {
                    if (!decompress_zlib(comp_buf.data(), comp_buf.size(), &local_decomp,
                                         static_cast<size_t>(ram_bytes)))
                        return EIO;
                } else if (compression == kCompressZstd) {
                    if (!decompress_zstd(comp_buf.data(), comp_buf.size(), &local_decomp,
                                         static_cast<size_t>(ram_bytes)))
                        return EIO;
                } else {
                    return ENOTSUP;
                }
                insert_cached_extent(ckey, std::move(local_decomp));
                decomp_ptr = lookup_cached_extent(ckey);
                if (!decomp_ptr)
                    return EIO;
            }
            uint64_t src_off = 0;
            if (!safe_add_u64(extent_offset, ov_start - ext_start, &src_off) ||
                src_off >= decomp_ptr->size()) {
                return EIO;
            }
            size_t copy_len = static_cast<size_t>(ov_end - ov_start);
            copy_len = std::min<size_t>(copy_len, decomp_ptr->size() - static_cast<size_t>(src_off));
            if (copy_len > 0)
                std::memcpy(dst + (ov_start - offset), decomp_ptr->data() + src_off, copy_len);
        }
    }

    if (bytes_read) *bytes_read = want;
    return 0;
}

int BtrfsFs::readlink(const char *path, std::string *target_out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t rbytenr = 0, ino = 0;
    uint8_t rlevel = 0;
    InodeData st{};
    if (!resolve_path(path, &rbytenr, &rlevel, &ino, &st))
        return ENOENT;
    if ((st.mode & 0170000u) != 0120000u)
        return EINVAL;
    if (st.size > 65536u)
        return ENAMETOOLONG;
    std::vector<uint8_t> buf(static_cast<size_t>(st.size));
    size_t got = 0;
    const int rc = read_file_data(rbytenr, rlevel, ino, st.size, buf.data(), buf.size(), 0, &got);
    if (rc != 0) return rc;
    target_out->assign(reinterpret_cast<const char *>(buf.data()), got);
    return 0;
}

int BtrfsFs::create(const char *, uint32_t, void **) { return EROFS; }
int BtrfsFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }
int BtrfsFs::mkdir(const char *, uint32_t) { return EROFS; }
int BtrfsFs::unlink(const char *) { return EROFS; }
int BtrfsFs::rmdir(const char *) { return EROFS; }
int BtrfsFs::rename(const char *, const char *) { return EROFS; }

} // namespace btrfs_backend
