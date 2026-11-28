#include "xfs_fs.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <set>

namespace xfs_backend {

namespace {

constexpr uint32_t kXfsSbMagic = 0x58465342u;      // "XFSB"
constexpr uint16_t kXfsDinodeMagic = 0x494Eu;      // "IN"
constexpr uint32_t kXfsDir2BlockMagic = 0x58443242u; // "XD2B"
constexpr uint32_t kXfsDir3BlockMagic = 0x58444233u; // "XDB3"
constexpr uint32_t kXfsDir2DataMagic  = 0x58443244u; // "XD2D"
constexpr uint32_t kXfsDir3DataMagic  = 0x58444433u; // "XDD3"
constexpr uint32_t kXfsBmbtMagic  = 0x424D4150u;     // "BMAP"
constexpr uint32_t kXfsBmbt3Magic = 0x424D4133u;     // "BMA3"
constexpr uint32_t kXfsSymlinkMagic = 0x58534C4Du;   // "XSLM"

constexpr uint16_t kXfsDir3Leaf1Magic = 0x3DF1u;
constexpr uint16_t kXfsDir3LeafnMagic = 0x3DFDu;
constexpr uint16_t kXfsDa3NodeMagic   = 0x3EBEu;

constexpr uint8_t kFmtLocal = 1;
constexpr uint8_t kFmtExtents = 2;
constexpr uint8_t kFmtBtree = 3;

constexpr uint64_t kDiFlag2Bigtime = 0x08ULL;
constexpr uint64_t kDiFlag2Nrext64 = 0x10ULL;
constexpr int64_t kXfsBigtimeEpochOffsetNs = 2147483648LL * 1000000000LL;

constexpr int kMaxBtreeDepth = 8;
constexpr uint32_t kMaxBtreeVisit = 65536u;

uint16_t be16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t be32(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}
uint64_t be64(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(be32(p)) << 32) | be32(p + 4);
}
uint32_t rd32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint32_t crc32c_xfs(const uint8_t *data, size_t len, size_t zero_off, size_t zero_len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        const uint8_t b = (i >= zero_off && i < zero_off + zero_len) ? 0u : data[i];
        crc ^= b;
        for (int k = 0; k < 8; ++k)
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

} // namespace

XfsFs::XfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (port_) {
        if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
            root_utf8_ = fport->utf8_path();
    }
    loaded_ = init_fs();
}

bool XfsFs::init_fs() {
    if (!port_ || !port_->is_open() || port_->size() < 512)
        return false;

    uint8_t sb[512] = {};
    if (!port_->pread(sb, sizeof(sb), 0))
        return false;
    if (be32(sb + 0x00) != kXfsSbMagic)
        return false;

    blocksize_ = be32(sb + 0x04);
    rootino_ = be64(sb + 0x38);
    agblocks_ = be32(sb + 0x54);
    agcount_ = be32(sb + 0x58);
    const uint16_t versionnum = be16(sb + 0x64);
    const uint16_t raw_sect = be16(sb + 0x66);
    sectsize_ = (raw_sect >= 512u && raw_sect <= 4096u) ? raw_sect : 512u;
    inodesize_ = be16(sb + 0x68);
    inopblog_ = sb[0x7B];
    agblklog_ = sb[0x7C];
    const uint8_t dirblklog = sb[0xC0];

    if (blocksize_ < 512 || blocksize_ > 65536 || agblocks_ == 0 || agcount_ == 0 ||
        inodesize_ < 256 || inodesize_ > 2048 || agblklog_ + inopblog_ >= 64) {
        return false;
    }

    is_v5_ = ((versionnum & 0x000Fu) == 5u);
    if (is_v5_) {
        const uint32_t stored_crc = rd32_le(sb + 0xE0);
        if (stored_crc != 0u) {
            if (sectsize_ > port_->size())
                return false;
            std::vector<uint8_t> full_sb(sectsize_, 0);
            if (!port_->pread(full_sb.data(), full_sb.size(), 0))
                return false;
            if (crc32c_xfs(full_sb.data(), full_sb.size(), 0xE0, 4u) != stored_crc)
                return false;
            strict_crc_ = true;
        }
        const uint32_t features_incompat = be32(sb + 0xD8);
        has_ftype_ = (features_incompat & 0x00000001u) != 0;
    } else {
        const bool has_more = (versionnum & 0x8000u) != 0;
        const uint32_t features2 = has_more ? be32(sb + 0xCC) : 0u;
        has_ftype_ = ((features2 & 0x00000200u) != 0) || ((versionnum & 0x2000u) != 0);
    }

    dirblksize_ = (dirblklog <= 16u) ? (blocksize_ << dirblklog) : blocksize_;
    if (dirblksize_ < blocksize_ || dirblksize_ > 65536)
        dirblksize_ = blocksize_;

    return true;
}

bool XfsFs::fsbno_to_phys(uint64_t fsbno, uint64_t *phys_out) const noexcept {
    const uint64_t agno = fsbno >> agblklog_;
    const uint64_t agbno = fsbno & ((1ULL << agblklog_) - 1ULL);
    if (agno >= agcount_ || agbno >= agblocks_)
        return false;
    uint64_t ag_off = 0, abs_blk = 0;
    if (!safe_mul_u64(agno, agblocks_, &ag_off) ||
        !safe_add_u64(ag_off, agbno, &abs_blk))
        return false;
    return safe_mul_u64(abs_blk, blocksize_, phys_out);
}

bool XfsFs::ino_to_phys(uint64_t ino, uint64_t *phys_out) const noexcept {
    const uint64_t agno = ino >> (agblklog_ + inopblog_);
    const uint64_t agbno = (ino >> inopblog_) & ((1ULL << agblklog_) - 1ULL);
    const uint64_t idx = ino & ((1ULL << inopblog_) - 1ULL);
    if (agno >= agcount_ || agbno >= agblocks_)
        return false;
    uint64_t ag_off = 0, abs_blk = 0, blk_phys = 0, ino_off = 0;
    if (!safe_mul_u64(agno, agblocks_, &ag_off) ||
        !safe_add_u64(ag_off, agbno, &abs_blk) ||
        !safe_mul_u64(abs_blk, blocksize_, &blk_phys) ||
        !safe_mul_u64(idx, inodesize_, &ino_off))
        return false;
    return safe_add_u64(blk_phys, ino_off, phys_out);
}

bool XfsFs::read_inode(uint64_t ino, InodeInfo *out) const {
    uint64_t phys = 0;
    if (!ino_to_phys(ino, &phys) || phys > port_->size() || inodesize_ > port_->size() - phys)
        return false;
    out->raw.resize(inodesize_);
    if (!port_->pread(out->raw.data(), inodesize_, phys))
        return false;

    const uint8_t *p = out->raw.data();
    if (be16(p + 0x00) != kXfsDinodeMagic)
        return false;

    out->ino = ino;
    out->mode = be16(p + 0x02);
    out->version = p[0x04];
    out->format = p[0x05];

    if (out->version >= 3 && strict_crc_) {
        const uint32_t stored_crc = rd32_le(p + 0x64);
        if (crc32c_xfs(out->raw.data(), inodesize_, 0x64, 4u) != stored_crc)
            return false;
        if (be64(p + 0x98) != ino)
            return false;
    }

    out->nlink = (out->version >= 2) ? be32(p + 0x10) : be16(p + 0x06);
    out->uid = be32(p + 0x08);
    out->gid = be32(p + 0x0C);

    const uint64_t flags2 = (out->version >= 3) ? be64(p + 0x78) : 0ULL;
    const bool has_bigtime = (flags2 & kDiFlag2Bigtime) != 0;
    const bool has_nrext64 = (flags2 & kDiFlag2Nrext64) != 0;

    auto parse_ts = [&](const uint8_t *tp) -> int64_t {
        if (has_bigtime) {
            const uint64_t ns_raw = be64(tp);
            if (ns_raw > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()))
                return 0;
            return static_cast<int64_t>(ns_raw) - kXfsBigtimeEpochOffsetNs;
        }
        const int32_t sec = static_cast<int32_t>(be32(tp));
        const int32_t nsec = static_cast<int32_t>(be32(tp + 4));
        return static_cast<int64_t>(sec) * 1000000000LL + static_cast<int64_t>(nsec);
    };
    out->atime_ns = parse_ts(p + 0x20);
    out->mtime_ns = parse_ts(p + 0x28);
    out->ctime_ns = parse_ts(p + 0x30);
    out->size = be64(p + 0x38);
    out->nextents = has_nrext64 ? be64(p + 0x18) : static_cast<uint64_t>(be32(p + 0x4C));

    out->fork_offset = (out->version >= 3) ? 176u : 100u;
    if (out->fork_offset >= inodesize_)
        return false;
    const uint8_t forkoff_units = p[0x56];
    size_t fork_end = (forkoff_units > 0)
        ? (out->fork_offset + static_cast<size_t>(forkoff_units) * 8u)
        : inodesize_;
    if (fork_end > inodesize_)
        fork_end = inodesize_;
    out->fork_size = fork_end - out->fork_offset;
    return true;
}

bool XfsFs::collect_btree_extents(uint64_t root_fsbno, uint64_t expected_ino,
                                  int expected_level, int depth_guard,
                                  uint32_t *visit_cnt, std::vector<Extent> *out) const {
    if (depth_guard > kMaxBtreeDepth || ++(*visit_cnt) > kMaxBtreeVisit)
        return false;

    uint64_t phys = 0;
    if (!fsbno_to_phys(root_fsbno, &phys) || phys > port_->size() || blocksize_ > port_->size() - phys)
        return false;
    std::vector<uint8_t> blk(blocksize_);
    if (!port_->pread(blk.data(), blk.size(), phys))
        return false;

    const uint32_t magic = be32(blk.data());
    if (magic != kXfsBmbtMagic && magic != kXfsBmbt3Magic)
        return false;
    const uint16_t level = be16(blk.data() + 4);
    const uint16_t numrecs = be16(blk.data() + 6);
    const size_t hdr_sz = (magic == kXfsBmbt3Magic) ? 72u : 24u;
    if (blk.size() < hdr_sz)
        return false;

    if (magic == kXfsBmbt3Magic && strict_crc_) {
        const uint32_t stored_crc = rd32_le(blk.data() + 0x40);
        if (crc32c_xfs(blk.data(), blk.size(), 0x40, 4u) != stored_crc)
            return false;
        if (be64(blk.data() + 0x38) != expected_ino)
            return false;
    }
    if (expected_level >= 0 && level != static_cast<uint16_t>(expected_level))
        return false;

    if (level == 0) {
        if (hdr_sz + static_cast<size_t>(numrecs) * 16u > blk.size())
            return false;
        for (uint16_t i = 0; i < numrecs; ++i) {
            if (out->size() >= 131072u)
                return false;
            const uint8_t *r = blk.data() + hdr_sz + i * 16u;
            const uint64_t l0 = be64(r);
            const uint64_t l1 = be64(r + 8);
            Extent ex;
            ex.unwritten = ((l0 >> 63) & 1ULL) != 0;
            ex.startoff = (l0 >> 9) & ((1ULL << 54) - 1ULL);
            ex.startblock = ((l0 & 0x1FFULL) << 43) | (l1 >> 21);
            ex.blockcount = l1 & ((1ULL << 21) - 1ULL);
            out->push_back(ex);
        }
        return true;
    }

    const size_t maxrecs = (blk.size() - hdr_sz) / 16u;
    const size_t ptr_base = hdr_sz + maxrecs * 8u;
    if (numrecs > maxrecs || ptr_base + static_cast<size_t>(numrecs) * 8u > blk.size())
        return false;
    for (uint16_t i = 0; i < numrecs; ++i) {
        const uint64_t child = be64(blk.data() + ptr_base + i * 8u);
        if (!collect_btree_extents(child, expected_ino, static_cast<int>(level) - 1,
                                   depth_guard + 1, visit_cnt, out)) {
            return false;
        }
    }
    return true;
}

bool XfsFs::collect_extents(const InodeInfo &inode, std::vector<Extent> *out) const {
    out->clear();
    if (inode.format == kFmtLocal)
        return true;

    const uint8_t *fork = inode.raw.data() + inode.fork_offset;
    if (inode.format == kFmtExtents) {
        if (inode.nextents > inode.fork_size / 16u)
            return false;
        for (uint64_t i = 0; i < inode.nextents; ++i) {
            const uint8_t *r = fork + static_cast<size_t>(i) * 16u;
            const uint64_t l0 = be64(r);
            const uint64_t l1 = be64(r + 8);
            Extent ex;
            ex.unwritten = ((l0 >> 63) & 1ULL) != 0;
            ex.startoff = (l0 >> 9) & ((1ULL << 54) - 1ULL);
            ex.startblock = ((l0 & 0x1FFULL) << 43) | (l1 >> 21);
            ex.blockcount = l1 & ((1ULL << 21) - 1ULL);
            out->push_back(ex);
        }
        return true;
    }

    if (inode.format == kFmtBtree) {
        if (inode.fork_size < 4) return false;
        const uint16_t level = be16(fork);
        const uint16_t numrecs = be16(fork + 2);
        if (level == 0) return false;
        const size_t maxrecs = (inode.fork_size - 4u) / 16u;
        const size_t ptr_base = 4u + maxrecs * 8u;
        if (numrecs > maxrecs || ptr_base + static_cast<size_t>(numrecs) * 8u > inode.fork_size)
            return false;
        uint32_t visit_cnt = 0;
        for (uint16_t i = 0; i < numrecs; ++i) {
            const uint64_t child = be64(fork + ptr_base + i * 8u);
            if (!collect_btree_extents(child, inode.ino, static_cast<int>(level) - 1,
                                       1, &visit_cnt, out)) {
                return false;
            }
        }
        return true;
    }

    return false;
}

bool XfsFs::read_dir_block_extent(const std::vector<Extent> &extents, uint64_t dir_off_blk,
                                  std::vector<uint8_t> *out) const {
    const uint64_t blks_per_dirblk = dirblksize_ / blocksize_;
    out->assign(dirblksize_, 0);
    for (uint64_t sub = 0; sub < blks_per_dirblk; ++sub) {
        const uint64_t target_blk = dir_off_blk + sub;
        bool mapped = false;
        for (const auto &ex : extents) {
            if (ex.unwritten) continue;
            if (target_blk >= ex.startoff && target_blk < ex.startoff + ex.blockcount) {
                const uint64_t fsbno = ex.startblock + (target_blk - ex.startoff);
                uint64_t phys = 0;
                if (!fsbno_to_phys(fsbno, &phys) || phys > port_->size() ||
                    blocksize_ > port_->size() - phys) {
                    return false;
                }
                if (!port_->pread(out->data() + sub * blocksize_, blocksize_, phys))
                    return false;
                mapped = true;
                break;
            }
        }
        if (!mapped)
            return false;
    }
    return true;
}

bool XfsFs::read_dir_entries(const InodeInfo &dir,
                             std::vector<std::pair<std::string, uint64_t>> *out) const {
    out->clear();
    if (dir.format == kFmtLocal) {
        const uint8_t *sf = dir.raw.data() + dir.fork_offset;
        if (dir.fork_size < 6) return false;
        const uint8_t count = sf[0];
        const uint8_t i8count = sf[1];
        const size_t ino_sz = (i8count > 0) ? 8u : 4u;
        size_t pos = 2u + ino_sz; // skip parent ino
        if (pos > dir.fork_size) return false;
        for (uint8_t i = 0; i < count; ++i) {
            if (pos + 3u > dir.fork_size) return false;
            const uint8_t namelen = sf[pos];
            pos += 3u; // namelen(1) + offset(2)
            if (pos + namelen + (has_ftype_ ? 1u : 0u) + ino_sz > dir.fork_size)
                return false;
            std::string name(reinterpret_cast<const char *>(sf + pos), namelen);
            pos += namelen;
            if (has_ftype_) ++pos;
            const uint64_t child_ino = (ino_sz == 8u) ? be64(sf + pos) : be32(sf + pos);
            pos += ino_sz;
            if (valid_entry_name(name)) {
                if (out->size() >= 131072u) return false;
                out->emplace_back(std::move(name), child_ino);
            }
        }
        return true;
    }

    std::vector<Extent> extents;
    if (!collect_extents(dir, &extents))
        return false;

    const uint64_t kLeafStartBlk = (1ULL << 35) / blocksize_;
    const uint64_t kFreeStartBlk = (2ULL << 35) / blocksize_;
    const uint64_t blks_per_dirblk = std::max<uint32_t>(1u, dirblksize_ / blocksize_);

    std::set<uint64_t> data_dirblks;
    std::set<uint64_t> leaf_dirblks;
    for (const auto &ex : extents) {
        if (ex.unwritten || ex.blockcount == 0) continue;
        if (ex.startoff < kLeafStartBlk) {
            const uint64_t end_blk = std::min<uint64_t>(kLeafStartBlk, ex.startoff + ex.blockcount);
            for (uint64_t b = ex.startoff; b < end_blk; b += blks_per_dirblk) {
                data_dirblks.insert((b / blks_per_dirblk) * blks_per_dirblk);
                if (data_dirblks.size() > 16384u)
                    return false;
            }
        } else if (ex.startoff < kFreeStartBlk) {
            const uint64_t end_blk = std::min<uint64_t>(kFreeStartBlk, ex.startoff + ex.blockcount);
            for (uint64_t b = ex.startoff; b < end_blk; b += blks_per_dirblk) {
                leaf_dirblks.insert((b / blks_per_dirblk) * blks_per_dirblk);
                if (leaf_dirblks.size() > 16384u)
                    return false;
            }
        }
    }

    std::vector<uint8_t> dblk;
    if (strict_crc_) {
        for (uint64_t lb : leaf_dirblks) {
            if (!read_dir_block_extent(extents, lb, &dblk))
                return false;
            if (dblk.size() >= 64u) {
                const uint16_t lmagic = be16(dblk.data() + 8);
                if (lmagic == kXfsDir3Leaf1Magic ||
                    lmagic == kXfsDir3LeafnMagic ||
                    lmagic == kXfsDa3NodeMagic) {
                    const uint32_t stored_crc = rd32_le(dblk.data() + 12);
                    if (crc32c_xfs(dblk.data(), dblk.size(), 12u, 4u) != stored_crc)
                        return false;
                    if (be64(dblk.data() + 48) != dir.ino)
                        return false;
                }
            }
        }
    }

    for (uint64_t db : data_dirblks) {
        if (!read_dir_block_extent(extents, db, &dblk))
            return false;
        const uint8_t *blk = dblk.data();
        const uint32_t magic = be32(blk);
        size_t hdr_sz = 0;
        size_t end_off = dirblksize_;
        if (magic == kXfsDir2BlockMagic || magic == kXfsDir2DataMagic) {
            hdr_sz = 16;
            if (magic == kXfsDir2BlockMagic) {
                const uint32_t tail_count = be32(blk + dirblksize_ - 8);
                const size_t tail_bytes = 8u + static_cast<size_t>(tail_count) * 8u;
                if (static_cast<uint64_t>(tail_count) > dirblksize_ / 8u ||
                    tail_bytes > dirblksize_ - hdr_sz) {
                    return false;
                }
                end_off = dirblksize_ - tail_bytes;
            }
        } else if (magic == kXfsDir3BlockMagic || magic == kXfsDir3DataMagic) {
            hdr_sz = 64;
            if (strict_crc_) {
                const uint32_t stored_crc = rd32_le(blk + 4);
                if (crc32c_xfs(blk, dirblksize_, 4u, 4u) != stored_crc)
                    return false;
                if (be64(blk + 0x28) != dir.ino)
                    return false;
            }
            if (magic == kXfsDir3BlockMagic) {
                const uint32_t tail_count = be32(blk + dirblksize_ - 8);
                const size_t tail_bytes = 8u + static_cast<size_t>(tail_count) * 8u;
                if (static_cast<uint64_t>(tail_count) > dirblksize_ / 8u ||
                    tail_bytes > dirblksize_ - hdr_sz) {
                    return false;
                }
                end_off = dirblksize_ - tail_bytes;
            }
        } else {
            continue;
        }

        size_t pos = hdr_sz;
        while (pos + 4 <= end_off) {
            const uint16_t freetag = be16(blk + pos);
            if (freetag == 0xFFFFu) {
                const uint16_t len = be16(blk + pos + 2);
                if (len < 4u || (len & 7u) != 0u || pos + len > end_off)
                    return false;
                pos += len;
                continue;
            }
            if (pos + 9 > end_off) break;
            const uint64_t ino = be64(blk + pos);
            const uint8_t namelen = blk[pos + 8];
            if (ino == 0 || namelen == 0) break;
            const size_t raw_sz = 9u + namelen + (has_ftype_ ? 1u : 0u) + 2u; // + tag(2)
            const size_t aligned = (raw_sz + 7u) & ~7u;
            if (pos + 9 + namelen > end_off || pos + aligned > end_off)
                return false;
            std::string name(reinterpret_cast<const char *>(blk + pos + 9), namelen);
            if (valid_entry_name(name)) {
                if (out->size() >= 131072u) return false;
                out->emplace_back(std::move(name), ino);
            }
            pos += aligned;
        }
    }
    return true;
}

bool XfsFs::resolve_path(const char *path, InodeInfo *out) const {
    InodeInfo cur{};
    if (!read_inode(rootino_, &cur))
        return false;
    const auto parts = split_path(path);
    for (const auto &seg : parts) {
        if ((cur.mode & 0170000u) != 0040000u)
            return false;
        std::vector<std::pair<std::string, uint64_t>> entries;
        if (!read_dir_entries(cur, &entries))
            return false;
        bool found = false;
        for (const auto &kv : entries) {
            if (kv.first == seg) {
                if (!read_inode(kv.second, &cur))
                    return false;
                found = true;
                break;
            }
        }
        if (!found)
            return false;
    }
    *out = std::move(cur);
    return true;
}

int XfsFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    InodeInfo ino{};
    if (!resolve_path(path, &ino))
        return ENOENT;
    *out = {};
    out->ino = ino.ino;
    out->mode = ino.mode;
    out->nlink = ino.nlink;
    out->uid = ino.uid;
    out->gid = ino.gid;
    out->is_dir = ((ino.mode & 0170000u) == 0040000u);
    out->is_symlink = ((ino.mode & 0170000u) == 0120000u);
    out->size = out->is_dir ? 0 : ino.size;
    out->atime_ns = ino.atime_ns;
    out->mtime_ns = ino.mtime_ns;
    out->ctime_ns = ino.ctime_ns;
    return 0;
}

int XfsFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    out->clear();
    InodeInfo dir{};
    if (!resolve_path(path, &dir))
        return ENOENT;
    if ((dir.mode & 0170000u) != 0040000u)
        return ENOTDIR;

    std::vector<std::pair<std::string, uint64_t>> entries;
    if (!read_dir_entries(dir, &entries))
        return EIO;

    for (const auto &kv : entries) {
        plyfs::PosixDirEntry ent{};
        ent.name = kv.first;
        InodeInfo child{};
        if (read_inode(kv.second, &child)) {
            ent.ino = child.ino;
            ent.mode = child.mode;
            ent.is_dir = ((child.mode & 0170000u) == 0040000u);
            ent.size = ent.is_dir ? 0 : child.size;
            ent.atime_ns = child.atime_ns;
            ent.mtime_ns = child.mtime_ns;
            ent.ctime_ns = child.ctime_ns;
        } else {
            ent.ino = kv.second;
            ent.mode = 0100000u | 0444u;
        }
        out->push_back(std::move(ent));
    }
    return 0;
}

int XfsFs::open(const char *path, bool writeable, void **fh_out) {
    if (!loaded_) return EIO;
    if (writeable) return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    auto *of = new OpenFile();
    if (!resolve_path(path, &of->inode)) {
        delete of;
        return ENOENT;
    }
    if ((of->inode.mode & 0170000u) == 0040000u) {
        delete of;
        return EISDIR;
    }
    if (!collect_extents(of->inode, &of->extents)) {
        delete of;
        return EIO;
    }
    *fh_out = of;
    return 0;
}

int XfsFs::close(void *fh) {
    delete static_cast<OpenFile *>(fh);
    return 0;
}

int XfsFs::read_inode_data(const InodeInfo &inode, const std::vector<Extent> &extents,
                           void *buf, size_t size, uint64_t offset, size_t *bytes_read) const {
    if (bytes_read) *bytes_read = 0;
    if (offset >= inode.size || size == 0)
        return 0;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(inode.size - offset, size));
    std::memset(buf, 0, want);

    if (inode.format == kFmtLocal) {
        const size_t avail = std::min(inode.fork_size, static_cast<size_t>(inode.size));
        if (offset < avail) {
            const size_t cp = std::min(want, avail - static_cast<size_t>(offset));
            std::memcpy(buf, inode.raw.data() + inode.fork_offset + offset, cp);
        }
        if (bytes_read) *bytes_read = want;
        return 0;
    }

    uint8_t *dst = static_cast<uint8_t *>(buf);
    const uint64_t max_off = offset + want;
    for (const auto &ex : extents) {
        if (ex.unwritten) continue;
        uint64_t ex_start = 0, ex_bytes = 0, ex_end = 0;
        if (!safe_mul_u64(ex.startoff, blocksize_, &ex_start) ||
            !safe_mul_u64(ex.blockcount, blocksize_, &ex_bytes) ||
            !safe_add_u64(ex_start, ex_bytes, &ex_end)) {
            return EIO;
        }
        const uint64_t ov_start = std::max(ex_start, offset);
        const uint64_t ov_end = std::min(ex_end, max_off);
        if (ov_start >= ov_end) continue;

        uint64_t phys_base = 0, read_off = 0;
        if (!fsbno_to_phys(ex.startblock, &phys_base) ||
            !safe_add_u64(phys_base, ov_start - ex_start, &read_off))
            return EIO;
        const size_t cp = static_cast<size_t>(ov_end - ov_start);
        if (read_off > port_->size() || cp > port_->size() - read_off)
            return EIO;
        if (!port_->pread(dst + (ov_start - offset), cp, read_off))
            return EIO;
    }

    if (bytes_read) *bytes_read = want;
    return 0;
}

int XfsFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    auto *of = static_cast<OpenFile *>(fh);
    if (!of || !loaded_) return EBADF;
    std::lock_guard<std::mutex> lk(mu_);
    return read_inode_data(of->inode, of->extents, buf, size, offset, bytes_read);
}

int XfsFs::readlink(const char *path, std::string *target_out) {
    if (!loaded_) return EIO;
    std::lock_guard<std::mutex> lk(mu_);
    InodeInfo ino{};
    if (!resolve_path(path, &ino))
        return ENOENT;
    if ((ino.mode & 0170000u) != 0120000u)
        return EINVAL;
    if (ino.size > 4096u)
        return ENAMETOOLONG;

    std::vector<Extent> exts;
    if (!collect_extents(ino, &exts))
        return EIO;

    if (ino.format != kFmtLocal && is_v5_ && !exts.empty()) {
        // Detect XFS v5 remote symlink blocks ("XSLM"); fall back to raw data when unheadered (e.g. mkfs.xfs proto)
        std::string assembled;
        std::vector<uint8_t> blk(blocksize_);
        bool has_xslm = false;
        for (const auto &ex : exts) {
            if (ex.unwritten) continue;
            for (uint64_t b = 0; b < ex.blockcount && assembled.size() < ino.size; ++b) {
                uint64_t cur_fsbno = 0, phys = 0;
                if (!safe_add_u64(ex.startblock, b, &cur_fsbno) ||
                    !fsbno_to_phys(cur_fsbno, &phys) ||
                    phys > port_->size() || blk.size() > port_->size() - phys ||
                    !port_->pread(blk.data(), blk.size(), phys)) {
                    return EIO;
                }
                if (blk.size() >= 56u && be32(blk.data()) == kXfsSymlinkMagic) {
                    has_xslm = true;
                    if (strict_crc_) {
                        const uint32_t stored_crc = rd32_le(blk.data() + 0x1C);
                        if (crc32c_xfs(blk.data(), blk.size(), 0x1Cu, 4u) != stored_crc)
                            return EIO;
                        if (be64(blk.data() + 0x30) != ino.ino)
                            return EIO;
                    }
                    const uint32_t sl_off = be32(blk.data() + 0x10);
                    const uint32_t sl_bytes = be32(blk.data() + 0x14);
                    if (sl_bytes == 0 || sl_off < 56u || sl_off > blk.size() ||
                        sl_bytes > blk.size() - sl_off)
                        return EIO;
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(sl_bytes, ino.size - assembled.size()));
                    assembled.append(reinterpret_cast<const char *>(blk.data() + sl_off), take);
                } else {
                    break;
                }
            }
            if (!has_xslm)
                break;
        }
        if (has_xslm) {
            *target_out = std::move(assembled);
            return 0;
        }
    }

    std::vector<uint8_t> buf(static_cast<size_t>(ino.size));
    size_t got = 0;
    const int rc = read_inode_data(ino, exts, buf.data(), buf.size(), 0, &got);
    if (rc != 0) return rc;
    target_out->assign(reinterpret_cast<const char *>(buf.data()), got);
    return 0;
}

int XfsFs::create(const char *, uint32_t, void **) { return EROFS; }
int XfsFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }
int XfsFs::mkdir(const char *, uint32_t) { return EROFS; }
int XfsFs::unlink(const char *) { return EROFS; }
int XfsFs::rmdir(const char *) { return EROFS; }
int XfsFs::rename(const char *, const char *) { return EROFS; }

} // namespace xfs_backend
