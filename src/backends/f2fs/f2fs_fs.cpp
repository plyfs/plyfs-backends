#include "f2fs_fs.h"

#if defined(_WIN32) || defined(FASTFS_HAVE_LZ4_HEADER)
#include <lz4.h>
#endif
#if defined(_WIN32) || defined(FASTFS_HAVE_ZSTD_HEADER)
#include <zstd.h>
#endif
#if !defined(_WIN32) && (!defined(FASTFS_HAVE_LZ4_HEADER) || !defined(FASTFS_HAVE_ZSTD_HEADER))
#include <dlfcn.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>
#include <mutex>

namespace f2fs_backend {
namespace {

constexpr uint32_t kF2fsSuperMagic = 0xF2F52010u;
constexpr uint32_t kF2fsBlockSize = 4096u;
constexpr uint32_t kNatEntrySize = 9u;
constexpr uint32_t kNatEntriesPerBlock = 455u;
constexpr uint32_t kNidsPerBlock = 1018u;
constexpr uint32_t kDefAddrsPerInode = 923u;
constexpr uint32_t kDefInlineXattrAddrs = 50u;
constexpr uint32_t kNormalDirSlots = 214u;
constexpr uint32_t kDirEntryBytes = 11u;
constexpr uint32_t kSlotNameBytes = 8u;

constexpr uint8_t kInlineXattr = 0x01u;
constexpr uint8_t kInlineData = 0x02u;
constexpr uint8_t kInlineDentry = 0x04u;
constexpr uint8_t kExtraAttr = 0x20u;

constexpr uint32_t kF2fsComprFl = 0x00000004u;
constexpr uint32_t kF2fsFeatureFlexibleInlineXattr = 0x00000040u;

constexpr uint32_t kNullAddr = 0u;
constexpr uint32_t kNewAddr = 0xFFFFFFFFu;
constexpr uint32_t kCompressAddr = 0xFFFFFFFEu;

constexpr uint32_t kCpUmountFlag = 0x00000001u;
constexpr uint32_t kCpCompactSumFlag = 0x00000004u;
constexpr uint32_t kCpLargeNatBitmapFlag = 0x00000400u;

constexpr uint32_t kSumJournalOffset = 3584u; // 512 * 7
constexpr uint32_t kCompactSitJournalOff = 507u;
constexpr uint32_t kNatJournalEntrySize = 13u;
constexpr uint32_t kSitJournalEntrySize = 78u;
constexpr uint16_t kMaxNatJournalEntries = 38u;
constexpr uint16_t kMaxSitJournalEntries = 6u;

constexpr uint8_t kCompressLz4 = 1u;
constexpr uint8_t kCompressZstd = 2u;
constexpr uint16_t kCompressChksum = 0x0001u;
constexpr size_t kClusterCacheMaxEntries = 8u;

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

uint32_t f2fs_crc32(uint32_t seed, const uint8_t *data, size_t len) noexcept {
    uint32_t crc = seed;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            if (crc & 1u)
                crc = (crc >> 1) ^ 0xEDB88320u;
            else
                crc >>= 1;
        }
    }
    return crc;
}

bool valid_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (char c : name) {
        if (c == '/' || c == '\\' || c == '\0')
            return false;
    }
    return true;
}

bool check_f2fs_sb(const uint8_t *sb) noexcept {
    if (rd32(sb) != kF2fsSuperMagic)
        return false;
    const uint32_t log_bsz = rd32(sb + 16);
    const uint32_t log_bps = rd32(sb + 20);
    return log_bsz == 12u && log_bps <= 16u;
}

uint32_t ft_to_mode(uint8_t ft) noexcept {
    switch (ft) {
    case 2: return 0040555u; // FT_DIR
    case 7: return 0120777u; // FT_SYMLINK
    default: return 0100444u;
    }
}

} // namespace

F2fsFs::F2fsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
        root_utf8_ = fport->utf8_path();
    if (load_super_and_checkpoint())
        loaded_ = true;
}

bool F2fsFs::probe_port(unionfs_backends::BlockImagePort &port) {
    if (!port.is_open())
        return false;
    uint8_t sb[64] = {};
    for (uint64_t off : {1024ULL, 5120ULL}) {
        if (off + sizeof(sb) > port.size())
            continue;
        if (port.pread(sb, sizeof(sb), off) && check_f2fs_sb(sb))
            return true;
    }
    return false;
}

bool F2fsFs::read_block(uint32_t blkaddr, void *buf4096) const {
    if (blkaddr == kNullAddr || blkaddr == kNewAddr || blkaddr == kCompressAddr)
        return false;
    const uint64_t off = static_cast<uint64_t>(blkaddr) * kF2fsBlockSize;
    if (off > port_->size() || kF2fsBlockSize > port_->size() - off)
        return false;
    return port_->pread(buf4096, kF2fsBlockSize, off);
}

bool F2fsFs::parse_journals_for_cp(const uint8_t *cp_blk0,
                                   uint32_t cp_pack_blk,
                                   uint32_t ckpt_flags) {
    nat_journal_.clear();
    sit_journal_.clear();

    auto parse_nat_at = [&](const uint8_t *base) {
        const uint16_t n_nats = rd16(base);
        if (n_nats == 0 || n_nats > kMaxNatJournalEntries)
            return;
        for (uint16_t i = 0; i < n_nats; ++i) {
            const uint8_t *e = base + 2u + static_cast<size_t>(i) * kNatJournalEntrySize;
            F2fsNatJournalEntry je{};
            je.nid = rd32(e + 0);
            je.version = e[4];
            je.ino = rd32(e + 5);
            je.blkaddr = rd32(e + 9);
            if (je.nid != 0)
                nat_journal_[je.nid] = je;
        }
    };

    auto parse_sit_at = [&](const uint8_t *base) {
        const uint16_t n_sits = rd16(base);
        if (n_sits == 0 || n_sits > kMaxSitJournalEntries)
            return;
        for (uint16_t i = 0; i < n_sits; ++i) {
            const uint8_t *e = base + 2u + static_cast<size_t>(i) * kSitJournalEntrySize;
            F2fsSitJournalEntry je{};
            je.segno = rd32(e + 0);
            je.vblocks = rd16(e + 4);
            std::memcpy(je.valid_map, e + 6, 64);
            je.mtime = rd64(e + 70);
            sit_journal_[je.segno] = je;
        }
    };

    const uint32_t cp_start_sum = rd32(cp_blk0 + 140);
    if (ckpt_flags & kCpCompactSumFlag) {
        if (cp_start_sum == 0 || cp_start_sum >= blocks_per_seg_)
            return true;
        const uint64_t sum_blk64 = static_cast<uint64_t>(cp_pack_blk) + cp_start_sum;
        if (sum_blk64 > 0xFFFFFFFFULL)
            return true;
        std::vector<uint8_t> sum_blk(kF2fsBlockSize);
        if (!read_block(static_cast<uint32_t>(sum_blk64), sum_blk.data()))
            return true;
        parse_nat_at(sum_blk.data());
        parse_sit_at(sum_blk.data() + kCompactSitJournalOff);
        return true;
    }

    uint64_t nat_sum_blk = 0;
    uint64_t sit_sum_blk = 0;
    if ((ckpt_flags & kCpUmountFlag) != 0 && cp_start_sum > 0 && cp_start_sum < blocks_per_seg_) {
        nat_sum_blk = static_cast<uint64_t>(cp_pack_blk) + cp_start_sum;
        sit_sum_blk = static_cast<uint64_t>(cp_pack_blk) + cp_start_sum + 2ULL;
    } else if (ssa_blkaddr_ > 0) {
        const uint32_t cur_hot_data_segno = rd32(cp_blk0 + 84);
        const uint32_t cur_cold_data_segno = rd32(cp_blk0 + 92);
        nat_sum_blk = static_cast<uint64_t>(ssa_blkaddr_) + cur_hot_data_segno;
        sit_sum_blk = static_cast<uint64_t>(ssa_blkaddr_) + cur_cold_data_segno;
    }

    if (nat_sum_blk > 0 && nat_sum_blk <= 0xFFFFFFFFULL) {
        std::vector<uint8_t> sum_blk(kF2fsBlockSize);
        if (read_block(static_cast<uint32_t>(nat_sum_blk), sum_blk.data()))
            parse_nat_at(sum_blk.data() + kSumJournalOffset);
    }
    if (sit_sum_blk > 0 && sit_sum_blk <= 0xFFFFFFFFULL) {
        std::vector<uint8_t> sum_blk(kF2fsBlockSize);
        if (read_block(static_cast<uint32_t>(sit_sum_blk), sum_blk.data()))
            parse_sit_at(sum_blk.data() + kSumJournalOffset);
    }
    return true;
}

bool F2fsFs::load_super_and_checkpoint() {
    std::vector<uint8_t> sb(3072u, 0);
    size_t sb_len = 0;
    for (uint64_t off : {1024ULL, 5120ULL}) {
        if (off >= port_->size() || port_->size() - off < 128ULL)
            continue;
        const size_t want = static_cast<size_t>(std::min<uint64_t>(sb.size(), port_->size() - off));
        if (port_->pread(sb.data(), want, off) && check_f2fs_sb(sb.data())) {
            sb_len = want;
            break;
        }
    }
    if (sb_len < 128u)
        return false;

    log_blocks_per_seg_ = rd32(sb.data() + 20);
    blocks_per_seg_ = 1u << log_blocks_per_seg_;
    segment_count_sit_ = rd32(sb.data() + 56);
    segment_count_nat_ = rd32(sb.data() + 60);
    cp_blkaddr_ = rd32(sb.data() + 76);
    nat_blkaddr_ = rd32(sb.data() + 84);
    ssa_blkaddr_ = rd32(sb.data() + 88);
    main_blkaddr_ = rd32(sb.data() + 92);
    root_ino_ = rd32(sb.data() + 96);
    if (root_ino_ == 0)
        root_ino_ = 3u;
    cp_payload_ = (sb_len >= 1668u) ? rd32(sb.data() + 1664) : 0u;
    if (cp_payload_ > 64u)
        cp_payload_ = 64u;
    sb_feature_ = (sb_len >= 2184u) ? rd32(sb.data() + 2180) : 0u;

    struct CpCandidate {
        bool valid = false;
        uint32_t base_blk = 0;
        uint64_t ver = 0;
        std::vector<uint8_t> blocks;
    };

    auto load_cp_pack = [&](uint32_t base_blk, CpCandidate *out) {
        out->valid = false;
        out->base_blk = base_blk;
        std::vector<uint8_t> blk0(kF2fsBlockSize);
        if (!read_block(base_blk, blk0.data()))
            return;
        const uint64_t ver = rd64(blk0.data() + 0);
        const uint32_t total_blks = rd32(blk0.data() + 136);
        if (total_blks >= 2u && total_blks <= blocks_per_seg_) {
            const uint64_t tail_blk64 = static_cast<uint64_t>(base_blk) + total_blks - 1ULL;
            if (tail_blk64 > 0xFFFFFFFFULL)
                return;
            std::vector<uint8_t> tail(kF2fsBlockSize);
            if (!read_block(static_cast<uint32_t>(tail_blk64), tail.data()) ||
                rd64(tail.data() + 0) != ver) {
                return; // Torn checkpoint pack: reject and fall back to sibling pack
            }
        }
        const uint32_t read_cnt = 1u + cp_payload_;
        out->blocks.resize(static_cast<size_t>(read_cnt) * kF2fsBlockSize, 0);
        std::memcpy(out->blocks.data(), blk0.data(), kF2fsBlockSize);
        for (uint32_t i = 1; i < read_cnt; ++i) {
            const uint64_t next_blk64 = static_cast<uint64_t>(base_blk) + i;
            if (next_blk64 > 0xFFFFFFFFULL ||
                !read_block(static_cast<uint32_t>(next_blk64),
                            out->blocks.data() + static_cast<size_t>(i) * kF2fsBlockSize))
                return;
        }
        out->ver = ver;
        out->valid = true;
    };

    CpCandidate c0, c1;
    load_cp_pack(cp_blkaddr_, &c0);
    if (static_cast<uint64_t>(cp_blkaddr_) + blocks_per_seg_ <= 0xFFFFFFFFULL)
        load_cp_pack(cp_blkaddr_ + blocks_per_seg_, &c1);
    if (!c0.valid && !c1.valid)
        return false;

    const CpCandidate *best = nullptr;
    if (c0.valid && c1.valid)
        best = (c1.ver > c0.ver) ? &c1 : &c0;
    else
        best = c0.valid ? &c0 : &c1;

    const uint8_t *best_cp = best->blocks.data();
    const uint32_t ckpt_flags = rd32(best_cp + 132);
    const uint32_t sit_bm_sz = rd32(best_cp + 156);
    const uint32_t nat_bm_sz = rd32(best_cp + 160);
    const size_t nat_off = (ckpt_flags & kCpLargeNatBitmapFlag)
                               ? 196u // 192 + 4B bitmap checksum
                               : (192u + sit_bm_sz);
    if (nat_bm_sz > 0 && nat_off < best->blocks.size() &&
        nat_bm_sz <= best->blocks.size() - nat_off) {
        nat_bitmap_.assign(best_cp + nat_off, best_cp + nat_off + nat_bm_sz);
    } else {
        nat_bitmap_.clear();
    }

    parse_journals_for_cp(best_cp, best->base_blk, ckpt_flags);

    InodeMeta root{};
    return load_inode(root_ino_, &root) && root.is_dir;
}

bool F2fsFs::lookup_sit_journal(uint32_t segno, F2fsSitJournalEntry *out) const {
    auto it = sit_journal_.find(segno);
    if (it == sit_journal_.end())
        return false;
    if (out)
        *out = it->second;
    return true;
}

bool F2fsFs::lookup_nid(uint32_t nid, uint32_t *blkaddr_out) const {
    if (nid == 0)
        return false;

    auto jit = nat_journal_.find(nid);
    if (jit != nat_journal_.end()) {
        *blkaddr_out = jit->second.blkaddr;
        return *blkaddr_out != kNullAddr &&
               *blkaddr_out != kNewAddr &&
               *blkaddr_out != kCompressAddr;
    }

    const uint32_t nat_blk_idx = nid / kNatEntriesPerBlock;
    const uint32_t entry_idx = nid % kNatEntriesPerBlock;
    const uint64_t seg_off = static_cast<uint64_t>(nat_blk_idx) >> log_blocks_per_seg_;
    if (seg_off * 2ULL >= segment_count_nat_)
        return false;

    uint64_t nat_blk64 = static_cast<uint64_t>(nat_blkaddr_) +
                         ((seg_off << log_blocks_per_seg_) << 1ULL) +
                         (nat_blk_idx & (blocks_per_seg_ - 1u));
    const size_t byte_i = nat_blk_idx >> 3;
    const uint8_t bit_m = static_cast<uint8_t>(1u << (nat_blk_idx & 7u));
    if (byte_i < nat_bitmap_.size() && (nat_bitmap_[byte_i] & bit_m) != 0)
        nat_blk64 += blocks_per_seg_;
    if (nat_blk64 > 0xFFFFFFFFULL)
        return false;
    const uint32_t nat_blk = static_cast<uint32_t>(nat_blk64);

    auto it = nat_block_cache_.find(nat_blk);
    if (it == nat_block_cache_.end()) {
        if (nat_block_cache_.size() >= 4096u)
            nat_block_cache_.clear();
        std::vector<uint8_t> blk(kF2fsBlockSize);
        if (!read_block(nat_blk, blk.data()))
            return false;
        it = nat_block_cache_.emplace(nat_blk, std::move(blk)).first;
    }

    const uint8_t *ent = it->second.data() + static_cast<size_t>(entry_idx) * kNatEntrySize;
    *blkaddr_out = rd32(ent + 5);
    return *blkaddr_out != kNullAddr &&
           *blkaddr_out != kNewAddr &&
           *blkaddr_out != kCompressAddr;
}

bool F2fsFs::load_inode(uint32_t ino, InodeMeta *out) const {
    uint32_t blkaddr = 0;
    if (!lookup_nid(ino, &blkaddr))
        return false;
    std::vector<uint8_t> blk(kF2fsBlockSize);
    if (!read_block(blkaddr, blk.data()))
        return false;

    const uint8_t *b = blk.data();
    *out = {};
    out->ino = ino;
    out->blkaddr = blkaddr;
    out->mode = rd16(b + 0);
    out->inline_flags = b[3];
    out->uid = rd32(b + 4);
    out->gid = rd32(b + 8);
    out->links = rd32(b + 12);
    out->size = rd64(b + 16);
    out->blocks = rd64(b + 24);
    auto safe_ts = [](uint64_t sec, uint32_t ns) noexcept -> int64_t {
        constexpr uint64_t kMaxSec =
            static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) / 1000000000ULL;
        if (sec >= kMaxSec)
            return (std::numeric_limits<int64_t>::max)();
        const int64_t base = static_cast<int64_t>(sec) * 1000000000LL;
        const int64_t add = static_cast<int64_t>(std::min<uint32_t>(ns, 999999999u));
        return (base > (std::numeric_limits<int64_t>::max)() - add)
                   ? (std::numeric_limits<int64_t>::max)()
                   : (base + add);
    };
    out->atime_ns = safe_ts(rd64(b + 32), rd32(b + 56));
    out->ctime_ns = safe_ts(rd64(b + 40), rd32(b + 60));
    out->mtime_ns = safe_ts(rd64(b + 48), rd32(b + 64));
    out->i_flags = rd32(b + 80);

    if (out->inline_flags & kExtraAttr) {
        const uint16_t extra = rd16(b + 360);
        if (extra > 2048u || (extra % 4u) != 0u)
            return false;
        out->extra_isize = extra;
        if (out->inline_flags & kInlineXattr) {
            const bool flex =
                ((sb_feature_ & kF2fsFeatureFlexibleInlineXattr) != 0) ||
                (sb_feature_ == 0 && extra >= 4u && rd16(b + 362) > 0);
            if (flex && extra >= 4u) {
                const uint16_t xs = rd16(b + 362);
                if (xs == 0)
                    return false;
                out->inline_xattr_addrs = xs;
            } else {
                out->inline_xattr_addrs = kDefInlineXattrAddrs;
            }
        }
    } else if (out->inline_flags & kInlineXattr) {
        out->inline_xattr_addrs = kDefInlineXattrAddrs;
    }

    const uint32_t extra_slots = out->extra_isize / 4u;
    if (extra_slots + out->inline_xattr_addrs >= kDefAddrsPerInode)
        return false;
    out->addrs_count = kDefAddrsPerInode - extra_slots - out->inline_xattr_addrs;
    out->addrs_byte_off = 360u + out->extra_isize;

    if ((out->i_flags & kF2fsComprFl) != 0 &&
        (out->inline_flags & kExtraAttr) != 0 &&
        out->extra_isize >= 36u) {
        out->compress_algorithm = b[392];
        out->log_cluster_size = b[393];
        out->compress_flag = rd16(b + 394);
        if (out->log_cluster_size < 2u || out->log_cluster_size > 8u)
            return false;
        if (out->compress_algorithm != kCompressLz4 && out->compress_algorithm != kCompressZstd)
            return false;
        out->is_compressed = true;
    }

    out->is_dir = (out->mode & 0170000u) == 0040000u;
    out->is_symlink = (out->mode & 0170000u) == 0120000u;
    out->has_inline_data = (out->inline_flags & kInlineData) != 0;
    out->has_inline_dentry = (out->inline_flags & kInlineDentry) != 0;

    // 剥离只读写权限位
    out->mode = static_cast<uint16_t>(out->mode & ~0222u);
    if (out->is_symlink)
        out->mode = 0120777u;

    out->raw_block = std::move(blk);
    return true;
}

bool F2fsFs::map_data_block(const InodeMeta &inode,
                            uint64_t file_blk_idx,
                            uint32_t *blkaddr_out) const {
    *blkaddr_out = kNullAddr;
    if (file_blk_idx < inode.addrs_count) {
        *blkaddr_out = rd32(inode.raw_block.data() + inode.addrs_byte_off +
                            static_cast<size_t>(file_blk_idx) * 4u);
        return true;
    }

    const uint8_t *i_nid = inode.raw_block.data() + 4052u;
    uint64_t rem = file_blk_idx - inode.addrs_count;

    auto read_node_slot = [&](uint32_t node_nid, uint64_t slot, uint32_t *val_out) -> bool {
        *val_out = kNullAddr;
        if (node_nid == 0)
            return true;
        if (slot >= kNidsPerBlock)
            return false;
        uint32_t node_blk = 0;
        if (!lookup_nid(node_nid, &node_blk))
            return false;
        std::vector<uint8_t> nb(kF2fsBlockSize);
        if (!read_block(node_blk, nb.data()))
            return false;
        *val_out = rd32(nb.data() + static_cast<size_t>(slot) * 4u);
        return true;
    };

    // 2 direct nodes: i_nid[0..1]
    if (rem < 2ULL * kNidsPerBlock) {
        const uint32_t which = static_cast<uint32_t>(rem / kNidsPerBlock);
        const uint64_t slot = rem % kNidsPerBlock;
        return read_node_slot(rd32(i_nid + which * 4u), slot, blkaddr_out);
    }
    rem -= 2ULL * kNidsPerBlock;

    // 2 indirect nodes: i_nid[2..3]
    const uint64_t ind_span = static_cast<uint64_t>(kNidsPerBlock) * kNidsPerBlock;
    if (rem < 2ULL * ind_span) {
        const uint32_t which = 2u + static_cast<uint32_t>(rem / ind_span);
        const uint64_t sub = rem % ind_span;
        uint32_t dnode_nid = 0;
        if (!read_node_slot(rd32(i_nid + which * 4u), sub / kNidsPerBlock, &dnode_nid))
            return false;
        return read_node_slot(dnode_nid, sub % kNidsPerBlock, blkaddr_out);
    }
    rem -= 2ULL * ind_span;

    // 1 double indirect node: i_nid[4]
    const uint64_t dind_span = ind_span * kNidsPerBlock;
    if (rem < dind_span) {
        uint32_t ind_nid = 0;
        uint32_t dnode_nid = 0;
        if (!read_node_slot(rd32(i_nid + 16u), rem / ind_span, &ind_nid))
            return false;
        const uint64_t sub = rem % ind_span;
        if (!read_node_slot(ind_nid, sub / kNidsPerBlock, &dnode_nid))
            return false;
        return read_node_slot(dnode_nid, sub % kNidsPerBlock, blkaddr_out);
    }
    return false;
}

bool F2fsFs::read_compressed_cluster(const InodeMeta &inode,
                                     uint64_t cluster_idx,
                                     const std::vector<uint8_t> **out) const {
    const ClusterCacheKey key{inode.ino, cluster_idx};
    auto cit = cluster_map_.find(key);
    if (cit != cluster_map_.end()) {
        cluster_lru_.splice(cluster_lru_.begin(), cluster_lru_, cit->second);
        *out = &cit->second->data;
        return true;
    }

    const uint32_t cluster_blocks = 1u << inode.log_cluster_size;
    if (cluster_idx > ((std::numeric_limits<uint64_t>::max)() - cluster_blocks) / cluster_blocks)
        return false;
    const uint64_t start_blk = cluster_idx * cluster_blocks;
    std::vector<uint32_t> comp_blks;
    comp_blks.reserve(cluster_blocks);
    for (uint32_t j = 1; j < cluster_blocks; ++j) {
        uint32_t addr = kNullAddr;
        if (!map_data_block(inode, start_blk + j, &addr))
            return false;
        if (addr != kNullAddr && addr != kNewAddr && addr != kCompressAddr)
            comp_blks.push_back(addr);
    }
    if (comp_blks.empty() || comp_blks.size() >= cluster_blocks)
        return false;

    std::vector<uint8_t> raw(comp_blks.size() * kF2fsBlockSize);
    for (size_t i = 0; i < comp_blks.size(); ++i) {
        if (!read_block(comp_blks[i], raw.data() + i * kF2fsBlockSize))
            return false;
    }

    if (raw.size() <= 24u)
        return false;
    const uint32_t clen = rd32(raw.data() + 0);
    const uint32_t chksum = rd32(raw.data() + 4);
    if (clen == 0 || static_cast<uint64_t>(clen) + 24ULL > raw.size())
        return false;

    if (inode.compress_flag & kCompressChksum) {
        const uint32_t calc = f2fs_crc32(kF2fsSuperMagic, raw.data() + 24u, clen);
        if (calc != chksum)
            return false;
    }

    const size_t raw_cluster_bytes = static_cast<size_t>(cluster_blocks) * kF2fsBlockSize;
    std::vector<uint8_t> decompressed(raw_cluster_bytes, 0);
    if (inode.compress_algorithm == kCompressLz4) {
#if defined(_WIN32) || defined(FASTFS_HAVE_LZ4_HEADER)
        const int dec = LZ4_decompress_safe(
            reinterpret_cast<const char *>(raw.data() + 24u),
            reinterpret_cast<char *>(decompressed.data()),
            static_cast<int>(clen),
            static_cast<int>(raw_cluster_bytes));
#else
        using PfnLz4Safe = int (*)(const char *, char *, int, int);
        static PfnLz4Safe pfn = nullptr;
        static std::once_flag once;
        std::call_once(once, []() {
#ifdef __APPLE__
            void *h = ::dlopen("liblz4.1.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("liblz4.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *h = ::dlopen("liblz4.so.1", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("liblz4.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (h) pfn = reinterpret_cast<PfnLz4Safe>(::dlsym(h, "LZ4_decompress_safe"));
        });
        if (!pfn) return false;
        const int dec = pfn(
            reinterpret_cast<const char *>(raw.data() + 24u),
            reinterpret_cast<char *>(decompressed.data()),
            static_cast<int>(clen),
            static_cast<int>(raw_cluster_bytes));
#endif
        if (dec != static_cast<int>(raw_cluster_bytes))
            return false;
    } else if (inode.compress_algorithm == kCompressZstd) {
#if defined(_WIN32) || defined(FASTFS_HAVE_ZSTD_HEADER)
        const size_t dec = ZSTD_decompress(
            decompressed.data(), raw_cluster_bytes,
            raw.data() + 24u, clen);
        if (ZSTD_isError(dec) || dec != raw_cluster_bytes)
            return false;
#else
        using PfnZstdDec = size_t (*)(void *, size_t, const void *, size_t);
        using PfnZstdErr = unsigned (*)(size_t);
        static PfnZstdDec pdec = nullptr;
        static PfnZstdErr perr = nullptr;
        static std::once_flag once;
        std::call_once(once, []() {
#ifdef __APPLE__
            void *h = ::dlopen("libzstd.1.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("libzstd.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *h = ::dlopen("libzstd.so.1", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("libzstd.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (h) {
                pdec = reinterpret_cast<PfnZstdDec>(::dlsym(h, "ZSTD_decompress"));
                perr = reinterpret_cast<PfnZstdErr>(::dlsym(h, "ZSTD_isError"));
            }
        });
        if (!pdec || !perr) return false;
        const size_t dec = pdec(decompressed.data(), raw_cluster_bytes, raw.data() + 24u, clen);
        if (perr(dec) || dec != raw_cluster_bytes)
            return false;
#endif
    } else {
        return false;
    }

    while (cluster_lru_.size() >= kClusterCacheMaxEntries) {
        cluster_map_.erase(cluster_lru_.back().key);
        cluster_lru_.pop_back();
    }
    cluster_lru_.push_front(ClusterCacheEntry{key, std::move(decompressed)});
    cluster_map_.emplace(key, cluster_lru_.begin());
    *out = &cluster_lru_.front().data;
    return true;
}

bool F2fsFs::read_inode_data(const InodeMeta &inode,
                             uint64_t offset,
                             void *buf,
                             size_t size,
                             size_t *bytes_read) const {
    if (bytes_read)
        *bytes_read = 0;
    if (offset >= inode.size || size == 0)
        return true;

    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(size, inode.size - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);

    if (inode.has_inline_data) {
        const size_t inline_off = inode.addrs_byte_off + 4u;
        const size_t inline_cap = (inode.addrs_count > 1u) ? ((inode.addrs_count - 1u) * 4u) : 0u;
        if (offset >= inline_cap) {
            std::memset(dst, 0, want);
        } else {
            const size_t avail = std::min<size_t>(
                want, inline_cap - static_cast<size_t>(offset));
            std::memcpy(dst, inode.raw_block.data() + inline_off + offset, avail);
            if (avail < want)
                std::memset(dst + avail, 0, want - avail);
        }
        if (bytes_read)
            *bytes_read = want;
        return true;
    }

    const uint32_t cluster_blocks =
        inode.is_compressed ? (1u << inode.log_cluster_size) : 1u;

    std::vector<uint8_t> blk(kF2fsBlockSize);
    size_t done = 0;
    while (done < want) {
        const uint64_t cur = offset + done;
        const uint64_t blk_idx = cur / kF2fsBlockSize;
        const size_t intra = static_cast<size_t>(cur % kF2fsBlockSize);
        const size_t chunk = std::min<size_t>(want - done, kF2fsBlockSize - intra);

        if (inode.is_compressed) {
            const uint64_t cluster_idx = blk_idx / cluster_blocks;
            const uint64_t cluster_head_blk = cluster_idx * cluster_blocks;
            uint32_t head_addr = kNullAddr;
            if (!map_data_block(inode, cluster_head_blk, &head_addr))
                return false;
            if (head_addr == kCompressAddr) {
                const std::vector<uint8_t> *cbytes = nullptr;
                if (!read_compressed_cluster(inode, cluster_idx, &cbytes))
                    return false;
                const uint64_t in_cluster_blk = blk_idx % cluster_blocks;
                const size_t c_off = static_cast<size_t>(in_cluster_blk) * kF2fsBlockSize + intra;
                if (c_off + chunk > cbytes->size())
                    return false;
                std::memcpy(dst + done, cbytes->data() + c_off, chunk);
                done += chunk;
                continue;
            }
        }

        uint32_t blkaddr = 0;
        if (!map_data_block(inode, blk_idx, &blkaddr))
            return false;
        if (blkaddr == kNullAddr || blkaddr == kNewAddr) {
            std::memset(dst + done, 0, chunk);
        } else {
            if (!read_block(blkaddr, blk.data()))
                return false;
            std::memcpy(dst + done, blk.data() + intra, chunk);
        }
        done += chunk;
    }
    if (bytes_read)
        *bytes_read = done;
    return true;
}

bool F2fsFs::list_dir_inode(const InodeMeta &inode, std::vector<DirItem> *out) const {
    out->clear();
    if (!inode.is_dir)
        return false;

    auto scan_dentry_table = [&](const uint8_t *bitmap,
                                 const uint8_t *dentries,
                                 const uint8_t *filenames,
                                 uint32_t max_slots) {
        uint32_t slot = 0;
        while (slot < max_slots) {
            const uint8_t bm = bitmap[slot >> 3];
            if ((bm & (1u << (slot & 7u))) == 0) {
                ++slot;
                continue;
            }
            const uint8_t *de = dentries + static_cast<size_t>(slot) * kDirEntryBytes;
            const uint32_t ino = rd32(de + 4);
            uint16_t name_len = rd16(de + 8);
            const uint8_t ft = de[10];
            if (name_len == 0) {
                ++slot;
                continue;
            }
            const uint32_t slots = (static_cast<uint32_t>(name_len) + kSlotNameBytes - 1u) / kSlotNameBytes;
            if (slot + slots > max_slots)
                break;
            std::string name(reinterpret_cast<const char *>(
                                 filenames + static_cast<size_t>(slot) * kSlotNameBytes),
                             name_len);
            if (valid_entry_name(name) && ino != 0)
                out->push_back(DirItem{std::move(name), ino, ft});
            slot += slots;
        }
    };

    if (inode.has_inline_dentry) {
        const size_t inline_off = inode.addrs_byte_off + 4u;
        const size_t max_inline = (inode.addrs_count > 1u) ? ((inode.addrs_count - 1u) * 4u) : 0u;
        if (max_inline < 32u || inline_off + max_inline > kF2fsBlockSize)
            return false;
        const uint32_t nr = static_cast<uint32_t>(
            (max_inline * 8u) / ((kDirEntryBytes + kSlotNameBytes) * 8u + 1u));
        const size_t bm_sz = (nr + 7u) / 8u;
        const size_t used = bm_sz + static_cast<size_t>(nr) * (kDirEntryBytes + kSlotNameBytes);
        if (used > max_inline)
            return false;
        const size_t rsvd = max_inline - used;
        const uint8_t *base = inode.raw_block.data() + inline_off;
        const uint8_t *dentries = base + bm_sz + rsvd;
        const uint8_t *filenames = dentries + static_cast<size_t>(nr) * kDirEntryBytes;
        scan_dentry_table(base, dentries, filenames, nr);
        return true;
    }

    if (inode.size > 64ULL * 1024ULL * 1024ULL)
        return false;
    const uint64_t num_blks = (inode.size / kF2fsBlockSize) + ((inode.size % kF2fsBlockSize) != 0 ? 1ULL : 0ULL);
    std::vector<uint8_t> dblk(kF2fsBlockSize);
    for (uint64_t b = 0; b < num_blks; ++b) {
        uint32_t blkaddr = 0;
        if (!map_data_block(inode, b, &blkaddr))
            return false;
        if (blkaddr == kNullAddr || blkaddr == kNewAddr)
            continue;
        if (!read_block(blkaddr, dblk.data()))
            return false;
        const uint8_t *bitmap = dblk.data();
        const uint8_t *dentries = dblk.data() + 30u; // 27B bitmap + 3B reserved
        const uint8_t *filenames = dentries + kNormalDirSlots * kDirEntryBytes;
        scan_dentry_table(bitmap, dentries, filenames, kNormalDirSlots);
    }
    return true;
}

bool F2fsFs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path)
        return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == "..")
                    return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == "..")
            return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

int F2fsFs::resolve_path(const char *path, InodeMeta *out) const {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    InodeMeta cur{};
    if (!load_inode(root_ino_, &cur))
        return EIO;
    for (const auto &seg : parts) {
        if (!cur.is_dir)
            return ENOTDIR;
        std::vector<DirItem> entries;
        if (!list_dir_inode(cur, &entries))
            return EIO;
        bool matched = false;
        for (const auto &de : entries) {
            if (de.name == seg) {
                InodeMeta next{};
                if (!load_inode(de.ino, &next))
                    return EIO;
                cur = std::move(next);
                matched = true;
                break;
            }
        }
        if (!matched)
            return ENOENT;
    }
    if (out)
        *out = std::move(cur);
    return 0;
}

int F2fsFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    InodeMeta inode{};
    const int rc = resolve_path(path, &inode);
    if (rc != 0)
        return rc;
    if (out) {
        *out = {};
        out->is_dir = inode.is_dir;
        out->is_symlink = inode.is_symlink;
        out->size = inode.is_dir ? 0 : inode.size;
        out->blocks = (out->size / 512ULL) + ((out->size % 512ULL) != 0 ? 1ULL : 0ULL);
        out->mode = inode.mode;
        out->nlink = inode.links;
        out->uid = inode.uid;
        out->gid = inode.gid;
        out->ino = inode.ino;
        out->atime_ns = inode.atime_ns;
        out->mtime_ns = inode.mtime_ns;
        out->ctime_ns = inode.ctime_ns;
    }
    return 0;
}

int F2fsFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable)
        return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    InodeMeta inode{};
    const int rc = resolve_path(path, &inode);
    if (rc != 0)
        return rc;
    if (inode.is_dir)
        return EISDIR;
    auto *h = new F2fsOpenHandle();
    h->ino = inode.ino;
    h->file_size = inode.size;
    *fh_out = h;
    return 0;
}

int F2fsFs::create(const char *, uint32_t, void **) { return EROFS; }

int F2fsFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read)
        *bytes_read = 0;
    if (!fh)
        return EBADF;
    auto *h = static_cast<F2fsOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    InodeMeta inode{};
    if (!load_inode(h->ino, &inode))
        return EIO;
    return read_inode_data(inode, offset, buf, size, bytes_read) ? 0 : EIO;
}

int F2fsFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int F2fsFs::close(void *fh) {
    delete static_cast<F2fsOpenHandle *>(fh);
    return 0;
}

int F2fsFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    InodeMeta dir{};
    const int rc = resolve_path(path, &dir);
    if (rc != 0)
        return rc;
    if (!dir.is_dir)
        return ENOTDIR;
    std::vector<DirItem> raw;
    if (!list_dir_inode(dir, &raw))
        return EIO;
    out->clear();
    out->reserve(raw.size());
    for (const auto &de_item : raw) {
        InodeMeta child{};
        plyfs::PosixDirEntry pe;
        pe.name = de_item.name;
        pe.ino = de_item.ino;
        if (load_inode(de_item.ino, &child)) {
            pe.mode = child.mode;
            pe.is_dir = child.is_dir;
            pe.size = child.is_dir ? 0 : child.size;
            pe.atime_ns = child.atime_ns;
            pe.mtime_ns = child.mtime_ns;
            pe.ctime_ns = child.ctime_ns;
        } else {
            pe.mode = ft_to_mode(de_item.file_type);
            pe.is_dir = (de_item.file_type == 2u);
        }
        out->push_back(std::move(pe));
    }
    return 0;
}

int F2fsFs::mkdir(const char *, uint32_t) { return EROFS; }
int F2fsFs::unlink(const char *) { return EROFS; }
int F2fsFs::rmdir(const char *) { return EROFS; }
int F2fsFs::rename(const char *, const char *) { return EROFS; }

int F2fsFs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    InodeMeta inode{};
    const int rc = resolve_path(path, &inode);
    if (rc != 0)
        return rc;
    if (!inode.is_symlink)
        return EINVAL;
    if (inode.size == 0 || inode.size > 65536u)
        return EIO;
    std::string target(static_cast<size_t>(inode.size), '\0');
    size_t br = 0;
    if (!read_inode_data(inode, 0, target.data(), target.size(), &br) || br != target.size())
        return EIO;
    while (!target.empty() && target.back() == '\0')
        target.pop_back();
    *target_out = std::move(target);
    return target_out->empty() ? EINVAL : 0;
}

} // namespace f2fs_backend
