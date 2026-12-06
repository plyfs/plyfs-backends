#include "erofs_fs.h"

#if defined(_WIN32) || defined(FASTFS_HAVE_LZ4_HEADER)
#include <lz4.h>
#else
#include <dlfcn.h>
#endif
#if defined(_WIN32) || defined(FASTFS_HAVE_LZMA_HEADER)
#include <lzma.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <mutex>

namespace erofs_backend {
namespace {

constexpr uint32_t kErofsMagic = 0xE0F5E1E2u;

constexpr uint8_t kLayoutFlatPlain = 0u;
constexpr uint8_t kLayoutFlatCompressionLegacy = 1u;
constexpr uint8_t kLayoutFlatInline = 2u;
constexpr uint8_t kLayoutFlatCompressionCompact = 3u;
constexpr uint8_t kLayoutChunkBased = 4u;

constexpr uint32_t kFeatureIncompatZeroPadding = 0x00000001u;
constexpr uint32_t kFeatureIncompatComprCfgs = 0x00000002u;

constexpr uint16_t kAdviseCompacted2B = 0x0001u;
constexpr uint16_t kAdviseBigPcluster1 = 0x0002u;
constexpr uint16_t kAdviseBigPcluster2 = 0x0004u;
constexpr uint16_t kAdviseInlinePcluster = 0x0008u;

constexpr uint8_t kLclusterPlain = 0u;
constexpr uint8_t kLclusterHead1 = 1u;
constexpr uint8_t kLclusterNonhead = 2u;
constexpr uint8_t kLclusterHead2 = 3u;

constexpr uint16_t kLclusterD0Cblkcnt = 0x0800u;

constexpr uint8_t kComprAlgLz4 = 0u;
constexpr uint8_t kComprAlgLzma = 1u;

constexpr uint32_t kChunkFormatBlkbitsMask = 0x001Fu;
constexpr uint32_t kChunkFormatIndexes = 0x0020u;
constexpr uint32_t kChunkNullBlkaddr = 0xFFFFFFFFu;

constexpr size_t kExtentCacheMaxBytes = 16u * 1024u * 1024u;
constexpr uint32_t kMaxMapWalkSteps = 65536u;

uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rd64(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(rd32(p)) |
           (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

uint64_t align_up_u64(uint64_t v, uint64_t a) noexcept {
    return (v + a - 1ULL) & ~(a - 1ULL);
}

uint64_t ceil_div_u64(uint64_t a, uint64_t b) noexcept {
    if (b == 0)
        return 0;
    return (a / b) + ((a % b) != 0 ? 1ULL : 0ULL);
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

} // namespace

ErofsFs::ErofsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
        root_utf8_ = fport->utf8_path();
    if (load_superblock())
        loaded_ = true;
}

bool ErofsFs::load_superblock() {
    if (port_->size() < 2048)
        return false;
    uint8_t sb[128] = {};
    if (!port_->pread(sb, sizeof(sb), 1024))
        return false;
    if (rd32(sb + 0) != kErofsMagic)
        return false;

    const uint8_t blkszbits = sb[12];
    if (blkszbits < 9 || blkszbits > 16)
        return false;
    blkszbits_ = blkszbits;
    block_size_ = 1u << blkszbits;
    sb_extslots_ = sb[13];
    root_nid_ = rd16(sb + 14);
    feature_compat_ = rd32(sb + 8);
    meta_blkaddr_ = rd32(sb + 40);
    feature_incompat_ = rd32(sb + 80);
    available_compr_algs_ = rd16(sb + 84);
    packed_nid_ = rd64(sb + 96);

    if (static_cast<uint64_t>(meta_blkaddr_) * block_size_ >= port_->size())
        return false;

    if (feature_incompat_ & kFeatureIncompatComprCfgs) {
        uint64_t pos = 1024ULL + 128ULL + static_cast<uint64_t>(sb_extslots_) * 16ULL;
        for (uint32_t alg = 0; alg < 16u; ++alg) {
            if ((available_compr_algs_ & (1u << alg)) == 0)
                continue;
            if (pos > port_->size() || 2ULL > port_->size() - pos)
                return false;
            uint8_t sz_buf[2] = {};
            if (!port_->pread(sz_buf, 2, pos))
                return false;
            const uint16_t cfg_sz = rd16(sz_buf);
            pos += 2ULL;
            if (cfg_sz > 4096u || pos > port_->size() || cfg_sz > port_->size() - pos)
                return false;
            if (alg == kComprAlgLzma && cfg_sz >= 4u) {
                uint8_t cfg[16] = {};
                const size_t nread = std::min<size_t>(cfg_sz, sizeof(cfg));
                if (!port_->pread(cfg, nread, pos))
                    return false;
                const uint32_t dsz = rd32(cfg + 0);
                if (dsz >= 4096u && dsz <= 64u * 1024u * 1024u)
                    lzma_dict_size_ = dsz;
            }
            pos += cfg_sz;
        }
    }
    return true;
}

bool ErofsFs::read_inode(uint64_t nid, InodeInfo *out) {
    if (nid > (port_->size() / 32ULL))
        return false;
    const uint64_t meta_base = static_cast<uint64_t>(meta_blkaddr_) * block_size_;
    if (nid * 32ULL > port_->size() - meta_base)
        return false;
    const uint64_t off = meta_base + nid * 32ULL;
    uint8_t raw[64] = {};
    if (!port_->pread(raw, 32, off))
        return false;

    const uint16_t format = rd16(raw + 0);
    const uint16_t xattr_icount = rd16(raw + 2);
    const bool extended = (format & 0x01u) != 0;
    const uint8_t layout = static_cast<uint8_t>((format >> 1) & 0x07u);
    if (layout != kLayoutFlatPlain &&
        layout != kLayoutFlatCompressionLegacy &&
        layout != kLayoutFlatInline &&
        layout != kLayoutFlatCompressionCompact &&
        layout != kLayoutChunkBased) {
        return false;
    }

    if (extended) {
        if (off + 64ULL > port_->size() || !port_->pread(raw + 32, 32, off + 32))
            return false;
    }

    const uint64_t inode_isize = extended ? 64ULL : 32ULL;
    const uint64_t xattr_isize =
        (xattr_icount == 0) ? 0ULL : (12ULL + static_cast<uint64_t>(xattr_icount - 1u) * 4ULL);

    *out = {};
    out->nid = nid;
    out->datalayout = layout;
    if (!extended) {
        out->mode = rd16(raw + 4);
        out->nlink = rd16(raw + 6);
        out->size = rd32(raw + 8);
        out->raw_blkaddr = rd32(raw + 16);
        out->uid = rd16(raw + 24);
        out->gid = rd16(raw + 26);
    } else {
        out->mode = rd16(raw + 4);
        out->size = rd64(raw + 8);
        out->raw_blkaddr = rd32(raw + 16);
        out->uid = rd32(raw + 24);
        out->gid = rd32(raw + 28);
        out->mtime_ns = [](uint64_t sec, uint32_t ns) noexcept -> int64_t {
            constexpr uint64_t kMaxSec =
                static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) / 1000000000ULL;
            if (sec >= kMaxSec)
                return (std::numeric_limits<int64_t>::max)();
            const int64_t base = static_cast<int64_t>(sec) * 1000000000LL;
            const int64_t add = static_cast<int64_t>(std::min<uint32_t>(ns, 999999999u));
            return (base > (std::numeric_limits<int64_t>::max)() - add)
                       ? (std::numeric_limits<int64_t>::max)()
                       : (base + add);
        }(rd64(raw + 32), rd32(raw + 40));
        out->nlink = rd32(raw + 44);
    }
    out->inline_offset = off + inode_isize + xattr_isize;
    if (out->inline_offset > port_->size())
        return false;
    out->is_dir = (out->mode & 0170000u) == 0040000u;
    out->is_symlink = (out->mode & 0170000u) == 0120000u;

    if (layout == kLayoutFlatCompressionLegacy || layout == kLayoutFlatCompressionCompact) {
        out->m_off = align_up_u64(out->inline_offset, 8ULL);
        if (out->m_off + 8ULL > port_->size())
            return false;
        uint8_t mh[8] = {};
        if (!port_->pread(mh, sizeof(mh), out->m_off))
            return false;
        out->h_idata_size = rd16(mh + 2);
        out->h_advise = rd16(mh + 4);
        out->h_alg1 = mh[6] & 0x0Fu;
        out->h_alg2 = (mh[6] >> 4) & 0x0Fu;
        const uint32_t cbits_delta = mh[7] & 0x07u;
        out->lclusterbits = blkszbits_ + cbits_delta;
        if (out->lclusterbits > 16u)
            return false;

        const uint64_t lcluster_size = 1ULL << out->lclusterbits;
        const uint64_t total_lclusters =
            (out->size == 0) ? 0ULL : ceil_div_u64(out->size, lcluster_size);
        if (total_lclusters > port_->size())
            return false;
        const uint64_t ebase = out->m_off + ((layout == kLayoutFlatCompressionLegacy) ? 16ULL : 8ULL);
        if (layout == kLayoutFlatCompressionLegacy) {
            out->index_end_off = ebase + total_lclusters * 8ULL;
        } else {
            uint64_t initial = ((32ULL - (ebase % 32ULL)) / 4ULL) % 8ULL;
            if (initial > total_lclusters)
                initial = total_lclusters;
            uint64_t compacted_2b = 0;
            if ((out->h_advise & kAdviseCompacted2B) && out->lclusterbits == 12u) {
                compacted_2b = ((total_lclusters - initial) / 16ULL) * 16ULL;
            }
            const uint64_t end_4b = total_lclusters - initial - compacted_2b;
            const uint64_t initial_packs = (initial + 1ULL) / 2ULL;
            const uint64_t end_packs = (end_4b + 1ULL) / 2ULL;
            out->index_end_off = ebase + initial_packs * 8ULL +
                                 (compacted_2b / 16ULL) * 32ULL +
                                 end_packs * 8ULL;
        }
        if (out->index_end_off > port_->size())
            return false;
    } else if (layout == kLayoutChunkBased) {
        out->chunk_format = out->raw_blkaddr;
        out->chunk_index_off = align_up_u64(out->inline_offset, 4ULL);
        const uint32_t blkbits_diff = out->chunk_format & kChunkFormatBlkbitsMask;
        if (blkszbits_ + blkbits_diff > 30u)
            return false;
    }
    return true;
}

bool ErofsFs::read_chunk_based_data(const InodeInfo &in,
                                    void *buf,
                                    size_t avail,
                                    uint64_t offset,
                                    size_t *bytes_read) {
    const uint32_t chunkbits = blkszbits_ + (in.chunk_format & kChunkFormatBlkbitsMask);
    const uint64_t chunk_size = 1ULL << chunkbits;
    const bool has_indexes = (in.chunk_format & kChunkFormatIndexes) != 0;
    const uint64_t entry_sz = has_indexes ? 8ULL : 4ULL;
    const uint64_t total_chunks = ceil_div_u64(in.size, chunk_size);

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < avail) {
        const uint64_t cur = offset + done;
        const uint64_t chunk_idx = cur / chunk_size;
        if (chunk_idx >= total_chunks)
            return false;
        const uint64_t intra = cur % chunk_size;
        const size_t piece = static_cast<size_t>(std::min<uint64_t>(avail - done, chunk_size - intra));

        if (in.chunk_index_off > port_->size() ||
            chunk_idx > ((std::numeric_limits<uint64_t>::max)() - in.chunk_index_off) / entry_sz)
            return false;
        const uint64_t ent_off = in.chunk_index_off + chunk_idx * entry_sz;
        if (ent_off > port_->size() || entry_sz > port_->size() - ent_off)
            return false;
        uint8_t raw[8] = {};
        if (!port_->pread(raw, static_cast<size_t>(entry_sz), ent_off))
            return false;

        uint32_t blkaddr = kChunkNullBlkaddr;
        if (has_indexes) {
            const uint16_t device_id = rd16(raw + 2);
            if (device_id != 0)
                return false;
            blkaddr = rd32(raw + 4);
        } else {
            blkaddr = rd32(raw);
        }

        if (blkaddr == kChunkNullBlkaddr) {
            std::memset(dst + done, 0, piece);
        } else {
            const uint64_t phys = static_cast<uint64_t>(blkaddr) * block_size_ + intra;
            if (phys > port_->size() || piece > port_->size() - phys)
                return false;
            if (!port_->pread(dst + done, piece, phys))
                return false;
        }
        done += piece;
    }
    if (bytes_read)
        *bytes_read = done;
    return true;
}

bool ErofsFs::read_legacy_lcluster(const InodeInfo &in, uint64_t lcn, LclusterInfo *out) const {
    const uint64_t off = in.m_off + 16ULL + lcn * 8ULL;
    if (off + 8ULL > port_->size())
        return false;
    uint8_t raw[8] = {};
    if (!port_->pread(raw, sizeof(raw), off))
        return false;
    const uint16_t advise = rd16(raw + 0);
    const uint16_t clusterofs = rd16(raw + 2);
    const uint32_t u32 = rd32(raw + 4);
    out->type = static_cast<uint8_t>(advise & 0x03u);
    out->lo = clusterofs;
    out->blkaddr = u32;
    out->cblkcnt = 0;
    if (out->type == kLclusterNonhead) {
        const uint16_t d0 = rd16(raw + 4);
        if (d0 & kLclusterD0Cblkcnt) {
            out->cblkcnt = d0 & ~kLclusterD0Cblkcnt;
            out->lo = 1u;
        } else {
            out->lo = d0;
        }
    }
    return true;
}

bool ErofsFs::decode_compacted_extent(const InodeInfo &in,
                                      uint64_t target_lcn,
                                      LclusterInfo *out,
                                      std::vector<LclusterInfo> *pack_cache) const {
    const uint64_t lcluster_size = 1ULL << in.lclusterbits;
    const uint64_t total_lclusters =
        (in.size == 0) ? 0ULL : ceil_div_u64(in.size, lcluster_size);
    if (target_lcn >= total_lclusters)
        return false;

    const uint64_t ebase = in.m_off + 8ULL;
    uint64_t initial = ((32ULL - (ebase % 32ULL)) / 4ULL) % 8ULL;
    if (initial > total_lclusters)
        initial = total_lclusters;
    uint64_t compacted_2b = 0;
    if ((in.h_advise & kAdviseCompacted2B) && in.lclusterbits == 12u) {
        compacted_2b = ((total_lclusters - initial) / 16ULL) * 16ULL;
    }

    uint64_t pack_off = 0;
    uint32_t vcnt = 0;
    uint32_t encodebits = 16;
    uint32_t idx_in_pack = 0;
    uint32_t pack_lcn_count = 0;

    if (target_lcn < initial) {
        const uint64_t p_idx = target_lcn / 2ULL;
        pack_off = ebase + p_idx * 8ULL;
        vcnt = 2u;
        encodebits = 16u;
        idx_in_pack = static_cast<uint32_t>(target_lcn % 2ULL);
        pack_lcn_count = static_cast<uint32_t>(std::min<uint64_t>(2ULL, initial - p_idx * 2ULL));
    } else if (target_lcn < initial + compacted_2b) {
        const uint64_t rel = target_lcn - initial;
        const uint64_t p_idx = rel / 16ULL;
        pack_off = ebase + (initial / 2ULL) * 8ULL + p_idx * 32ULL;
        vcnt = 16u;
        encodebits = 2u + in.lclusterbits; // 14 bits
        idx_in_pack = static_cast<uint32_t>(rel % 16ULL);
        pack_lcn_count = 16u;
    } else {
        const uint64_t rel = target_lcn - (initial + compacted_2b);
        const uint64_t p_idx = rel / 2ULL;
        pack_off = ebase + (initial / 2ULL) * 8ULL + (compacted_2b / 16ULL) * 32ULL + p_idx * 8ULL;
        vcnt = 2u;
        encodebits = 16u;
        idx_in_pack = static_cast<uint32_t>(rel % 2ULL);
        pack_lcn_count = static_cast<uint32_t>(
            std::min<uint64_t>(2ULL, total_lclusters - (initial + compacted_2b + p_idx * 2ULL)));
    }

    const uint64_t pack_bytes = (vcnt == 2u) ? 8ULL : 32ULL;
    if (pack_off + pack_bytes > port_->size())
        return false;

    uint8_t pack[32] = {};
    if (!port_->pread(pack, static_cast<size_t>(pack_bytes), pack_off))
        return false;

    const uint32_t pack_blk = rd32(pack + pack_bytes - 4u);
    const uint32_t lo_mask = (1u << in.lclusterbits) - 1u;
    const bool big_pcluster = (in.h_advise & (kAdviseBigPcluster1 | kAdviseBigPcluster2)) != 0;

    auto decode_item = [&](uint32_t i) -> LclusterInfo {
        LclusterInfo info{};
        if (encodebits == 16u) {
            const uint16_t v = rd16(pack + static_cast<size_t>(i) * 2u);
            info.type = static_cast<uint8_t>((v >> in.lclusterbits) & 0x03u);
            info.lo = static_cast<uint16_t>(v & lo_mask);
        } else {
            const uint32_t bit = i * encodebits;
            const size_t boff = bit >> 3;
            const uint32_t bshift = bit & 7u;
            uint8_t tmp[4] = {};
            const size_t avail = std::min<size_t>(4u, static_cast<size_t>(pack_bytes - 4u - boff));
            std::memcpy(tmp, pack + boff, avail);
            const uint32_t v = (rd32(tmp) >> bshift) & ((1u << encodebits) - 1u);
            info.type = static_cast<uint8_t>((v >> in.lclusterbits) & 0x03u);
            info.lo = static_cast<uint16_t>(v & lo_mask);
        }
        return info;
    };

    std::vector<LclusterInfo> items(pack_lcn_count);
    for (uint32_t i = 0; i < pack_lcn_count; ++i)
        items[i] = decode_item(i);

    if (!big_pcluster) {
        uint32_t cur_blk = pack_blk;
        for (uint32_t i = 0; i < pack_lcn_count; ++i) {
            if (items[i].type == kLclusterHead1 ||
                items[i].type == kLclusterHead2 ||
                items[i].type == kLclusterPlain) {
                ++cur_blk;
                items[i].blkaddr = cur_blk;
                items[i].cblkcnt = 1u;
            }
        }
    } else {
        uint32_t cur_blk = pack_blk;
        int last_head_idx = -1;
        for (uint32_t i = 0; i < pack_lcn_count; ++i) {
            if (items[i].type == kLclusterNonhead) {
                if ((items[i].lo & kLclusterD0Cblkcnt) != 0) {
                    const uint32_t cnt = static_cast<uint32_t>(items[i].lo & ~kLclusterD0Cblkcnt);
                    if (cnt == 0)
                        return false;
                    if (last_head_idx >= 0) {
                        items[last_head_idx].cblkcnt = cnt;
                    } else if (i == 0) {
                        // First entry of this pack finishes an extent started in a previous pack.
                    }
                    cur_blk += cnt;
                    last_head_idx = -1;
                }
            } else {
                if (last_head_idx >= 0) {
                    // Previous HEAD had no CBLKCNT NONHEAD: single-block pcluster.
                    if (items[last_head_idx].cblkcnt == 0)
                        items[last_head_idx].cblkcnt = 1u;
                    ++cur_blk;
                }
                items[i].blkaddr = cur_blk;
                if (items[i].type == kLclusterPlain) {
                    items[i].cblkcnt = 1u;
                    ++cur_blk;
                    last_head_idx = -1;
                } else {
                    last_head_idx = static_cast<int>(i);
                }
            }
        }
        // If trailing HEAD in this pack is followed by a NONHEAD in the NEXT pack carrying CBLKCNT,
        // map_compressed_extent forward-scan resolves its cblkcnt.
    }

    if (idx_in_pack >= items.size())
        return false;
    *out = items[idx_in_pack];
    if (pack_cache)
        *pack_cache = std::move(items);
    return true;
}

bool ErofsFs::map_compressed_extent(const InodeInfo &in,
                                    uint64_t offset,
                                    CompressedExtent *ext_out,
                                    int recurse_depth) const {
    if (recurse_depth > 4 || offset >= in.size)
        return false;
    const uint64_t lcluster_size = 1ULL << in.lclusterbits;
    const uint64_t total_lclusters = ceil_div_u64(in.size, lcluster_size);
    uint64_t lcn = offset >> in.lclusterbits;
    if (lcn >= total_lclusters)
        return false;

    auto load_lcluster = [&](uint64_t idx, LclusterInfo *li) -> bool {
        if (in.datalayout == kLayoutFlatCompressionLegacy)
            return read_legacy_lcluster(in, idx, li);
        return decode_compacted_extent(in, idx, li, nullptr);
    };

    LclusterInfo cur{};
    if (!load_lcluster(lcn, &cur))
        return false;

    const uint64_t init_ofs = offset & (lcluster_size - 1ULL);
    if (cur.type != kLclusterNonhead && init_ofs < cur.lo && lcn > 0) {
        // Offset falls before this HEAD/PLAIN extent's start inside this lcluster: step back to previous extent!
        --lcn;
        if (!load_lcluster(lcn, &cur))
            return false;
    }

    uint32_t steps = 0;
    while (cur.type == kLclusterNonhead) {
        if (++steps > kMaxMapWalkSteps)
            return false;
        uint32_t back = 1u;
        if ((cur.lo & kLclusterD0Cblkcnt) == 0 && cur.lo > 0)
            back = cur.lo;
        if (back > lcn)
            return false;
        lcn -= back;
        if (!load_lcluster(lcn, &cur))
            return false;
    }

    const uint64_t logical_start = lcn * lcluster_size + cur.lo;
    if (logical_start > offset || logical_start >= in.size)
        return false;

    uint64_t logical_end = in.size;
    uint32_t cblkcnt = cur.cblkcnt;
    for (uint64_t k = lcn + 1ULL; k < total_lclusters; ++k) {
        if (k - lcn > kMaxMapWalkSteps)
            return false;
        LclusterInfo next{};
        if (!load_lcluster(k, &next))
            return false;
        if (next.type == kLclusterNonhead) {
            if (k == lcn + 1ULL && (next.lo & kLclusterD0Cblkcnt) != 0) {
                const uint32_t c = static_cast<uint32_t>(next.lo & ~kLclusterD0Cblkcnt);
                if (c > 0)
                    cblkcnt = c;
            }
            continue;
        }
        logical_end = k * lcluster_size + next.lo;
        break;
    }
    if (logical_end <= logical_start || logical_end > in.size)
        logical_end = std::min<uint64_t>(in.size, std::max<uint64_t>(logical_start + 1ULL, logical_end));

    if (offset >= logical_end) {
        // Rare edge case when previous step landed on an earlier extent in same cluster.
        return map_compressed_extent(in, logical_end, ext_out, recurse_depth + 1);
    }
    if (logical_start > offset || offset >= logical_end)
        return false;

    if (cblkcnt == 0)
        cblkcnt = 1u;

    ext_out->logical_start = logical_start;
    ext_out->logical_end = logical_end;
    ext_out->blkaddr = cur.blkaddr;
    ext_out->compressedblks = cblkcnt;
    ext_out->is_plain = (cur.type == kLclusterPlain);
    ext_out->alg = (cur.type == kLclusterHead2) ? in.h_alg2 : in.h_alg1;
    ext_out->is_inline =
        (!ext_out->is_plain) &&
        ((in.h_advise & kAdviseInlinePcluster) != 0) &&
        (in.h_idata_size > 0) &&
        (logical_end == in.size);
    ext_out->inline_off = in.index_end_off;
    ext_out->inline_len = in.h_idata_size;
    return true;
}

std::shared_ptr<const std::vector<uint8_t>> ErofsFs::lookup_cached_extent(uint64_t nid, uint64_t logical_start) {
    std::lock_guard<std::mutex> clk(cache_mu_);
    const CacheKey key{nid, logical_start};
    auto it = cache_map_.find(key);
    if (it == cache_map_.end())
        return nullptr;
    cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
    return it->second->data;
}

void ErofsFs::insert_cached_extent(uint64_t nid,
                                   uint64_t logical_start,
                                   std::shared_ptr<const std::vector<uint8_t>> data) {
    if (!data || data->size() > kExtentCacheMaxBytes)
        return;
    std::lock_guard<std::mutex> clk(cache_mu_);
    const CacheKey key{nid, logical_start};
    auto old = cache_map_.find(key);
    if (old != cache_map_.end()) {
        cache_bytes_ -= old->second->data->size();
        cache_lru_.erase(old->second);
        cache_map_.erase(old);
    }
    while (cache_bytes_ + data->size() > kExtentCacheMaxBytes && !cache_lru_.empty()) {
        const auto &back = cache_lru_.back();
        cache_bytes_ -= back.data->size();
        cache_map_.erase(back.key);
        cache_lru_.pop_back();
    }
    cache_bytes_ += data->size();
    cache_lru_.push_front(CacheEntry{key, std::move(data)});
    cache_map_.emplace(key, cache_lru_.begin());
}

bool ErofsFs::decompress_extent(const InodeInfo &in,
                                const CompressedExtent &ext,
                                std::vector<uint8_t> *out) {
    if (ext.logical_end <= ext.logical_start)
        return false;
    const uint64_t llen_u64 = ext.logical_end - ext.logical_start;
    if (llen_u64 > 16ULL * 1024ULL * 1024ULL)
        return false;
    const size_t llen = static_cast<size_t>(llen_u64);

    if (ext.is_plain) {
        const uint64_t phys = static_cast<uint64_t>(ext.blkaddr) * block_size_;
        if (phys > port_->size() || llen > port_->size() - phys)
            return false;
        out->resize(llen);
        return port_->pread(out->data(), llen, phys);
    }

    std::vector<uint8_t> raw_comp;
    size_t input_off = 0;
    if (ext.is_inline) {
        if (ext.inline_off > port_->size() || ext.inline_len > port_->size() - ext.inline_off)
            return false;
        raw_comp.resize(ext.inline_len);
        if (!port_->pread(raw_comp.data(), raw_comp.size(), ext.inline_off))
            return false;
    } else {
        if (ext.compressedblks == 0 || ext.compressedblks > 1024u)
            return false;
        const uint64_t phys = static_cast<uint64_t>(ext.blkaddr) * block_size_;
        const uint64_t pbytes = static_cast<uint64_t>(ext.compressedblks) * block_size_;
        if (phys > port_->size() || pbytes > port_->size() - phys)
            return false;
        raw_comp.resize(static_cast<size_t>(pbytes));
        if (!port_->pread(raw_comp.data(), raw_comp.size(), phys))
            return false;

        const bool skip_zero_padding =
            (ext.alg == kComprAlgLzma) ||
            ((ext.alg == kComprAlgLz4) && ((feature_incompat_ & kFeatureIncompatZeroPadding) != 0));
        if (skip_zero_padding) {
            const size_t scan_limit = std::min<size_t>(raw_comp.size(), block_size_);
            while (input_off < scan_limit && raw_comp[input_off] == 0)
                ++input_off;
            if (input_off >= raw_comp.size())
                return false;
        }
    }

    const uint8_t *src = raw_comp.data() + input_off;
    const size_t src_sz = raw_comp.size() - input_off;
    out->resize(llen);

    if (ext.alg == kComprAlgLz4) {
        if (src_sz > static_cast<size_t>((std::numeric_limits<int>::max)()) ||
            llen > static_cast<size_t>((std::numeric_limits<int>::max)())) {
            return false;
        }
#if defined(_WIN32) || defined(FASTFS_HAVE_LZ4_HEADER)
        const int dec = LZ4_decompress_safe_partial(
            reinterpret_cast<const char *>(src),
            reinterpret_cast<char *>(out->data()),
            static_cast<int>(src_sz),
            static_cast<int>(llen),
            static_cast<int>(llen));
#else
        using PfnLz4Partial = int (*)(const char *, char *, int, int, int);
        static PfnLz4Partial pfn = nullptr;
        static std::once_flag once;
        std::call_once(once, []() {
#ifdef __APPLE__
            void *h = ::dlopen("liblz4.1.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("liblz4.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *h = ::dlopen("liblz4.so.1", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("liblz4.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (h) pfn = reinterpret_cast<PfnLz4Partial>(::dlsym(h, "LZ4_decompress_safe_partial"));
        });
        if (!pfn) return false;
        const int dec = pfn(
            reinterpret_cast<const char *>(src),
            reinterpret_cast<char *>(out->data()),
            static_cast<int>(src_sz),
            static_cast<int>(llen),
            static_cast<int>(llen));
#endif
        return dec == static_cast<int>(llen);
    }

    if (ext.alg == kComprAlgLzma) {
#if defined(_WIN32) || defined(FASTFS_HAVE_LZMA_HEADER)
        lzma_stream strm = LZMA_STREAM_INIT;
        const lzma_ret init_ret = lzma_microlzma_decoder(
            &strm, src_sz, llen, true, lzma_dict_size_);
        if (init_ret != LZMA_OK)
            return false;
        strm.next_in = src;
        strm.avail_in = src_sz;
        strm.next_out = out->data();
        strm.avail_out = llen;
        const lzma_ret dec_ret = lzma_code(&strm, LZMA_FINISH);
        const size_t produced = llen - strm.avail_out;
        lzma_end(&strm);
        return (dec_ret == LZMA_STREAM_END || dec_ret == LZMA_OK) && produced == llen;
#else
        return false;
#endif
    }

    return false;
}

bool ErofsFs::read_compressed_data(const InodeInfo &in,
                                   void *buf,
                                   size_t avail,
                                   uint64_t offset,
                                   size_t *bytes_read) {
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < avail) {
        const uint64_t cur = offset + done;
        CompressedExtent ext{};
        if (!map_compressed_extent(in, cur, &ext))
            return false;

        std::shared_ptr<const std::vector<uint8_t>> cached = lookup_cached_extent(in.nid, ext.logical_start);
        if (!cached) {
            auto fresh = std::make_shared<std::vector<uint8_t>>();
            if (!decompress_extent(in, ext, fresh.get()))
                return false;
            cached = fresh;
            if (fresh->size() <= kExtentCacheMaxBytes) {
                insert_cached_extent(in.nid, ext.logical_start, cached);
            }
        }
        const uint64_t intra = cur - ext.logical_start;
        if (intra >= cached->size())
            return false;
        const size_t piece = static_cast<size_t>(
            std::min<uint64_t>(avail - done, cached->size() - intra));
        std::memcpy(dst + done, cached->data() + intra, piece);
        done += piece;
    }
    if (bytes_read)
        *bytes_read = done;
    return true;
}

bool ErofsFs::read_inode_data(const InodeInfo &in,
                              void *buf,
                              size_t size,
                              uint64_t offset,
                              size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (offset >= in.size || size == 0) return true;

    const size_t avail = static_cast<size_t>(std::min<uint64_t>(size, in.size - offset));
    if (in.datalayout == kLayoutFlatCompressionLegacy ||
        in.datalayout == kLayoutFlatCompressionCompact) {
        return read_compressed_data(in, buf, avail, offset, bytes_read);
    }
    if (in.datalayout == kLayoutChunkBased) {
        return read_chunk_based_data(in, buf, avail, offset, bytes_read);
    }

    const uint64_t full_blocks = in.size / block_size_;
    const uint64_t full_bytes =
        (in.datalayout == kLayoutFlatInline) ? (full_blocks * block_size_) : in.size;

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    if (offset < full_bytes) {
        const size_t head = static_cast<size_t>(std::min<uint64_t>(avail, full_bytes - offset));
        const uint64_t disk_base = static_cast<uint64_t>(in.raw_blkaddr) * block_size_;
        if (disk_base > port_->size() || offset > port_->size() - disk_base ||
            head > port_->size() - disk_base - offset)
            return false;
        if (!port_->pread(dst, head, disk_base + offset))
            return false;
        done += head;
    }
    if (done < avail && in.datalayout == kLayoutFlatInline) {
        const size_t tail = avail - done;
        const uint64_t tail_off = (offset + done) - full_bytes;
        if (in.inline_offset > port_->size() ||
            tail_off > port_->size() - in.inline_offset ||
            tail > port_->size() - in.inline_offset - tail_off) {
            return false;
        }
        if (!port_->pread(dst + done, tail, in.inline_offset + tail_off))
            return false;
        done += tail;
    }
    if (bytes_read) *bytes_read = done;
    return true;
}

bool ErofsFs::list_dir_inode(const InodeInfo &dir, std::vector<DirItem> *out) {
    out->clear();
    if (!dir.is_dir || dir.size == 0) return true;
    if (dir.size > 64ULL * 1024ULL * 1024ULL) return false;
    const uint64_t nblocks = ceil_div_u64(dir.size, block_size_);
    std::vector<uint8_t> blk(block_size_);

    for (uint64_t b = 0; b < nblocks; ++b) {
        const uint64_t blk_off = b * block_size_;
        const size_t to_read = static_cast<size_t>(std::min<uint64_t>(block_size_, dir.size - blk_off));
        size_t got = 0;
        if (!read_inode_data(dir, blk.data(), to_read, blk_off, &got) || got < 12)
            return false;

        const uint16_t first_nameoff = rd16(blk.data() + 8);
        if (first_nameoff < 12 || first_nameoff > got)
            return false;
        const uint32_t count = first_nameoff / 12u;
        for (uint32_t i = 0; i < count; ++i) {
            const uint8_t *de = blk.data() + i * 12u;
            const uint64_t nid = rd64(de + 0);
            const uint16_t nameoff = rd16(de + 8);
            const uint8_t ftype = de[10];
            const uint16_t next_off = (i + 1u < count)
                                          ? rd16(blk.data() + (i + 1u) * 12u + 8)
                                          : static_cast<uint16_t>(got);
            if (nameoff >= next_off || next_off > got)
                return false;
            size_t nlen = next_off - nameoff;
            while (nlen > 0 && blk[nameoff + nlen - 1] == '\0')
                --nlen;
            std::string name(reinterpret_cast<const char *>(blk.data() + nameoff), nlen);
            if (valid_entry_name(name))
                out->push_back(DirItem{nid, ftype, std::move(name)});
        }
    }
    return true;
}

bool ErofsFs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path) return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == "..") return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == "..") return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

int ErofsFs::resolve_path(const char *path, InodeInfo *out) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts)) return EINVAL;
    InodeInfo cur{};
    if (!read_inode(root_nid_, &cur)) return EIO;
    for (const auto &part : parts) {
        if (!cur.is_dir) return ENOTDIR;
        std::vector<DirItem> items;
        if (!list_dir_inode(cur, &items)) return EIO;
        bool found = false;
        for (const auto &it : items) {
            if (it.name == part) {
                if (!read_inode(it.nid, &cur)) return EIO;
                found = true;
                break;
            }
        }
        if (!found) return ENOENT;
    }
    if (out) *out = cur;
    return 0;
}

int ErofsFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    InodeInfo in{};
    const int rc = resolve_path(path, &in);
    if (rc != 0) return rc;
    if (out) {
        *out = {};
        out->ino = in.nid;
        out->mode = in.mode;
        out->nlink = in.nlink;
        out->uid = in.uid;
        out->gid = in.gid;
        out->is_dir = in.is_dir;
        out->is_symlink = in.is_symlink;
        out->size = in.is_dir ? 0 : in.size;
        out->mtime_ns = in.mtime_ns;
        out->atime_ns = in.mtime_ns;
        out->ctime_ns = in.mtime_ns;
    }
    return 0;
}

int ErofsFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    InodeInfo in{};
    const int rc = resolve_path(path, &in);
    if (rc != 0) return rc;
    if (in.is_dir) return EISDIR;
    auto *h = new ErofsOpenHandle();
    h->nid = in.nid;
    h->file_size = in.size;
    h->datalayout = in.datalayout;
    h->raw_blkaddr = in.raw_blkaddr;
    h->inline_offset = in.inline_offset;
    h->m_off = in.m_off;
    h->h_advise = in.h_advise;
    h->h_idata_size = in.h_idata_size;
    h->h_alg1 = in.h_alg1;
    h->h_alg2 = in.h_alg2;
    h->lclusterbits = in.lclusterbits;
    h->index_end_off = in.index_end_off;
    h->chunk_format = in.chunk_format;
    h->chunk_index_off = in.chunk_index_off;
    *fh_out = h;
    return 0;
}

int ErofsFs::create(const char *, uint32_t, void **) { return EROFS; }

int ErofsFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<ErofsOpenHandle *>(fh);
    if (!loaded_) return EIO;
    InodeInfo in{};
    in.nid = h->nid;
    in.size = h->file_size;
    in.datalayout = h->datalayout;
    in.raw_blkaddr = h->raw_blkaddr;
    in.inline_offset = h->inline_offset;
    in.m_off = h->m_off;
    in.h_advise = h->h_advise;
    in.h_idata_size = h->h_idata_size;
    in.h_alg1 = h->h_alg1;
    in.h_alg2 = h->h_alg2;
    in.lclusterbits = h->lclusterbits;
    in.index_end_off = h->index_end_off;
    in.chunk_format = h->chunk_format;
    in.chunk_index_off = h->chunk_index_off;
    return read_inode_data(in, buf, size, offset, bytes_read) ? 0 : EIO;
}

int ErofsFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int ErofsFs::close(void *fh) {
    delete static_cast<ErofsOpenHandle *>(fh);
    return 0;
}

int ErofsFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    InodeInfo dir{};
    const int rc = resolve_path(path, &dir);
    if (rc != 0) return rc;
    if (!dir.is_dir) return ENOTDIR;
    std::vector<DirItem> items;
    if (!list_dir_inode(dir, &items)) return EIO;
    out->clear();
    for (const auto &it : items) {
        InodeInfo cin{};
        if (!read_inode(it.nid, &cin)) continue;
        plyfs::PosixDirEntry de;
        de.name = it.name;
        de.ino = it.nid;
        de.mode = cin.mode;
        de.is_dir = cin.is_dir;
        de.size = cin.is_dir ? 0 : cin.size;
        de.mtime_ns = cin.mtime_ns;
        de.atime_ns = cin.mtime_ns;
        de.ctime_ns = cin.mtime_ns;
        out->push_back(std::move(de));
    }
    return 0;
}

int ErofsFs::mkdir(const char *, uint32_t) { return EROFS; }
int ErofsFs::unlink(const char *) { return EROFS; }
int ErofsFs::rmdir(const char *) { return EROFS; }
int ErofsFs::rename(const char *, const char *) { return EROFS; }

int ErofsFs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    InodeInfo in{};
    const int rc = resolve_path(path, &in);
    if (rc != 0) return rc;
    if (!in.is_symlink) return EINVAL;
    if (in.size > 65536u) return ENAMETOOLONG;
    std::string buf(static_cast<size_t>(in.size), '\0');
    size_t got = 0;
    if (!read_inode_data(in, buf.data(), buf.size(), 0, &got))
        return EIO;
    buf.resize(got);
    *target_out = std::move(buf);
    return 0;
}

} // namespace erofs_backend
