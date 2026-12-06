#include "ext2_fs.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <limits>

namespace ext2_backend {
namespace {

constexpr uint16_t kExt2Magic = 0xEF53u;
constexpr uint16_t kExt2ValidFs = 1u;
constexpr uint32_t kExt2DynamicRev = 1u;
constexpr uint32_t kExt2IncompatFiletype = 0x0002u;
constexpr uint32_t kExt2RoCompatSparseSuper = 0x0001u;
constexpr uint32_t kExt2RoCompatLargeFile = 0x0002u;

constexpr uint32_t kExt3CompatHasJournal = 0x0004u;
constexpr uint32_t kExt4IncompatExtents = 0x0040u;
constexpr uint32_t kExt4Incompat64Bit = 0x0080u;
constexpr uint32_t kExt4IncompatFlexBg = 0x0200u;
constexpr uint32_t kExt4IncompatMetaBg = 0x0010u;
constexpr uint32_t kExt4IncompatRecover = 0x0004u;
constexpr uint32_t kExt4IncompatCsumSeed = 0x2000u;
constexpr uint32_t kExt4IncompatLargeDir = 0x4000u;
constexpr uint32_t kExt4IncompatEaInode = 0x0400u;
constexpr uint32_t kExt4IncompatDirdata = 0x1000u;
constexpr uint32_t kExt4SupportedIncompat =
    kExt2IncompatFiletype | kExt4IncompatRecover | kExt4IncompatMetaBg |
    kExt4IncompatExtents | kExt4Incompat64Bit | kExt4IncompatFlexBg |
    kExt4IncompatCsumSeed | kExt4IncompatLargeDir |
    kExt4IncompatEaInode | kExt4IncompatDirdata;
constexpr uint32_t kExt4FlagExtents = 0x00080000u;
constexpr uint16_t kExt4ExtentMagic = 0xF30Au;

constexpr uint16_t kSIfmt = 0xF000u;
constexpr uint16_t kSIfreg = 0x8000u;
constexpr uint16_t kSIfdir = 0x4000u;
constexpr uint16_t kSIflnk = 0xA000u;

constexpr uint8_t kFtRegFile = 1u;
constexpr uint8_t kFtDir = 2u;
constexpr uint8_t kFtSymlink = 7u;

uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void wr16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

uint32_t now_epoch_sec() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto sec = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return sec > 0 ? static_cast<uint32_t>(sec) : 0u;
}

uint16_t align4(uint16_t v) noexcept {
    return static_cast<uint16_t>((v + 3u) & ~3u);
}

} // namespace

Ext2Fs::Ext2Fs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get())) {
        root_utf8_ = fport->utf8_path();
    }
    if (load_superblock()) {
        loaded_ = true;
    }
}

Ext2Fs::~Ext2Fs() {
    std::lock_guard<std::mutex> lk(mu_);
    if (loaded_ && port_ && !port_->is_readonly()) {
        write_superblock();
        port_->flush();
    }
}

bool Ext2Fs::load_superblock() {
    if (port_->size() < 2048)
        return false;
    uint8_t sb[1024] = {};
    if (!port_->pread(sb, sizeof(sb), 1024))
        return false;
    if (rd16(sb + 56) != kExt2Magic)
        return false;

    inodes_count_ = rd32(sb + 0);
    blocks_count_ = rd32(sb + 4);
    free_blocks_count_ = rd32(sb + 12);
    free_inodes_count_ = rd32(sb + 16);
    first_data_block_ = rd32(sb + 20);
    const uint32_t log_bs = rd32(sb + 24);
    if (log_bs > 4) return false;
    block_size_ = 1024u << log_bs;
    blocks_per_group_ = rd32(sb + 32);
    inodes_per_group_ = rd32(sb + 40);
    const uint32_t rev = rd32(sb + 76);
    first_ino_ = (rev >= 1) ? rd32(sb + 84) : 11u;
    inode_size_ = (rev >= 1) ? rd16(sb + 88) : 128u;

    const uint32_t feat_compat = (rev >= 1) ? rd32(sb + 92) : 0u;
    const uint32_t feat_incompat = (rev >= 1) ? rd32(sb + 96) : 0u;
    const uint32_t feat_ro_compat = (rev >= 1) ? rd32(sb + 100) : 0u;
    if ((feat_incompat & ~kExt4SupportedIncompat) != 0)
        return false;

    desc_size_ = 32u;
    if (feat_incompat & kExt4Incompat64Bit) {
        const uint16_t raw_desc = rd16(sb + 254);
        if (raw_desc >= 64u) {
            if (raw_desc > 1024u) return false;
            desc_size_ = raw_desc;
        }
        blocks_count_ |= static_cast<uint64_t>(rd32(sb + 336)) << 32;
    }

    // 含 ext3/ext4 特性（journal/extents/64bit/flex_bg/ro_compat 扩展）时强制只读保护
    if ((feat_compat & kExt3CompatHasJournal) != 0 ||
        (feat_incompat & (kExt4IncompatExtents | kExt4Incompat64Bit | kExt4IncompatFlexBg |
                          kExt4IncompatMetaBg | kExt4IncompatCsumSeed | kExt4IncompatLargeDir |
                          kExt4IncompatRecover | kExt4IncompatEaInode | kExt4IncompatDirdata)) != 0 ||
        (feat_ro_compat & ~(kExt2RoCompatSparseSuper | kExt2RoCompatLargeFile)) != 0) {
        force_readonly_ = true;
    }

    has_meta_bg_ = (feat_incompat & kExt4IncompatMetaBg) != 0;
    has_sparse_super_ = (feat_ro_compat & kExt2RoCompatSparseSuper) != 0;
    first_meta_bg_ = (rev >= 1 && has_meta_bg_) ? rd32(sb + 260) : 0u;

    if (blocks_per_group_ == 0 || inodes_per_group_ == 0 || inode_size_ < 128 || desc_size_ > block_size_)
        return false;
    if (blocks_count_ <= first_data_block_)
        return false;

    const uint64_t rem_blks = blocks_count_ - first_data_block_;
    const uint64_t grp64 = (rem_blks / blocks_per_group_) + ((rem_blks % blocks_per_group_) != 0 ? 1ULL : 0ULL);
    if (grp64 == 0 || grp64 > 0x0FFFFFFFULL)
        return false;
    groups_count_ = static_cast<uint32_t>(grp64);
    bgdt_block_ = first_data_block_ + 1u;
    return inodes_count_ >= 2;
}

bool Ext2Fs::write_superblock() {
    if (is_readonly()) return false;
    uint8_t sb[1024] = {};
    if (!port_->pread(sb, sizeof(sb), 1024))
        return false;
    wr32(sb + 12, free_blocks_count_);
    wr32(sb + 16, free_inodes_count_);
    wr32(sb + 48, now_epoch_sec()); // s_wtime
    return port_->pwrite(sb, sizeof(sb), 1024);
}

bool Ext2Fs::read_group_desc(uint32_t group, GroupDesc *out) {
    if (group >= groups_count_) return false;
    uint64_t off = static_cast<uint64_t>(bgdt_block_) * block_size_ +
                   static_cast<uint64_t>(group) * desc_size_;
    if (has_meta_bg_ && desc_size_ > 0u) {
        const uint32_t desc_per_blk = block_size_ / desc_size_;
        const uint32_t desc_blk_idx = (desc_per_blk > 0u) ? (group / desc_per_blk) : 0u;
        if (desc_per_blk > 0u && desc_blk_idx >= first_meta_bg_) {
            const uint32_t meta_bg = desc_blk_idx * desc_per_blk;
            auto bg_has_super = [&](uint32_t bg) {
                if (!has_sparse_super_) return true;
                if (bg <= 1u) return true;
                if ((bg & 1u) == 0u) return false;
                auto is_pow = [](uint32_t n, uint32_t base) {
                    while (n > 1u && (n % base) == 0u) n /= base;
                    return n == 1u;
                };
                return is_pow(bg, 3u) || is_pow(bg, 5u) || is_pow(bg, 7u);
            };
            const uint64_t grp_first = static_cast<uint64_t>(first_data_block_) +
                                       static_cast<uint64_t>(meta_bg) * blocks_per_group_;
            const uint64_t gdt_blk = grp_first + (bg_has_super(meta_bg) ? 1ULL : 0ULL);
            off = gdt_blk * block_size_ + static_cast<uint64_t>(group % desc_per_blk) * desc_size_;
        }
    }
    std::vector<uint8_t> raw(desc_size_, 0);
    if (!port_->pread(raw.data(), raw.size(), off))
        return false;
    out->block_bitmap = rd32(raw.data() + 0);
    out->inode_bitmap = rd32(raw.data() + 4);
    out->inode_table = rd32(raw.data() + 8);
    if (desc_size_ >= 64u) {
        out->block_bitmap |= static_cast<uint64_t>(rd32(raw.data() + 32)) << 32;
        out->inode_bitmap |= static_cast<uint64_t>(rd32(raw.data() + 36)) << 32;
        out->inode_table |= static_cast<uint64_t>(rd32(raw.data() + 40)) << 32;
    }
    out->free_blocks = rd16(raw.data() + 12);
    out->free_inodes = rd16(raw.data() + 14);
    out->used_dirs = rd16(raw.data() + 16);
    return true;
}

bool Ext2Fs::write_group_desc(uint32_t group, const GroupDesc &gd) {
    if (is_readonly() || group >= groups_count_) return false;
    const uint64_t off = static_cast<uint64_t>(bgdt_block_) * block_size_ +
                         static_cast<uint64_t>(group) * desc_size_;
    uint8_t raw[32] = {};
    wr32(raw + 0, static_cast<uint32_t>(gd.block_bitmap));
    wr32(raw + 4, static_cast<uint32_t>(gd.inode_bitmap));
    wr32(raw + 8, static_cast<uint32_t>(gd.inode_table));
    wr16(raw + 12, gd.free_blocks);
    wr16(raw + 14, gd.free_inodes);
    wr16(raw + 16, gd.used_dirs);
    return port_->pwrite(raw, sizeof(raw), off);
}

bool Ext2Fs::read_block(uint64_t blk, std::vector<uint8_t> *out) {
    if (blk >= blocks_count_) return false;
    if (blk > (std::numeric_limits<uint64_t>::max)() / block_size_) return false;
    const uint64_t off = blk * block_size_;
    if (port_->size() < block_size_ || off > port_->size() - block_size_) return false;
    out->resize(block_size_);
    return port_->pread(out->data(), block_size_, off);
}

bool Ext2Fs::write_block(uint32_t blk, const void *data, size_t len) {
    if (is_readonly() || blk >= blocks_count_ || len != block_size_)
        return false;
    return port_->pwrite(data, block_size_, static_cast<uint64_t>(blk) * block_size_);
}

bool Ext2Fs::read_inode(uint32_t ino, DiskInode *out) {
    if (ino == 0 || ino > inodes_count_) return false;
    const uint32_t idx = ino - 1u;
    const uint32_t grp = idx / inodes_per_group_;
    const uint32_t local = idx % inodes_per_group_;
    GroupDesc gd;
    if (!read_group_desc(grp, &gd)) return false;

    const uint64_t off = static_cast<uint64_t>(gd.inode_table) * block_size_ +
                         static_cast<uint64_t>(local) * inode_size_;
    uint8_t raw[128] = {};
    if (!port_->pread(raw, sizeof(raw), off))
        return false;

    out->mode = rd16(raw + 0);
    out->uid = rd16(raw + 2);
    out->size_lo = rd32(raw + 4);
    out->atime = rd32(raw + 8);
    out->ctime = rd32(raw + 12);
    out->mtime = rd32(raw + 16);
    out->dtime = rd32(raw + 20);
    out->gid = rd16(raw + 24);
    out->links_count = rd16(raw + 26);
    out->blocks_512 = rd32(raw + 28);
    out->flags = rd32(raw + 32);
    for (int i = 0; i < 15; ++i)
        out->block[i] = rd32(raw + 40 + i * 4);
    out->file_acl_lo = rd32(raw + 104);
    out->dir_acl_or_size_hi = rd32(raw + 108);
    return true;
}

bool Ext2Fs::write_inode(uint32_t ino, const DiskInode &in) {
    if (is_readonly() || ino == 0 || ino > inodes_count_) return false;
    const uint32_t idx = ino - 1u;
    const uint32_t grp = idx / inodes_per_group_;
    const uint32_t local = idx % inodes_per_group_;
    GroupDesc gd;
    if (!read_group_desc(grp, &gd)) return false;

    const uint64_t off = static_cast<uint64_t>(gd.inode_table) * block_size_ +
                         static_cast<uint64_t>(local) * inode_size_;
    std::vector<uint8_t> raw(inode_size_, 0);
    port_->pread(raw.data(), raw.size(), off);

    wr16(raw.data() + 0, in.mode);
    wr16(raw.data() + 2, in.uid);
    wr32(raw.data() + 4, in.size_lo);
    wr32(raw.data() + 8, in.atime);
    wr32(raw.data() + 12, in.ctime);
    wr32(raw.data() + 16, in.mtime);
    wr32(raw.data() + 20, in.dtime);
    wr16(raw.data() + 24, in.gid);
    wr16(raw.data() + 26, in.links_count);
    wr32(raw.data() + 28, in.blocks_512);
    wr32(raw.data() + 32, in.flags);
    for (int i = 0; i < 15; ++i)
        wr32(raw.data() + 40 + i * 4, in.block[i]);
    wr32(raw.data() + 108, in.dir_acl_or_size_hi);
    return port_->pwrite(raw.data(), raw.size(), off);
}

uint32_t Ext2Fs::alloc_block() {
    if (is_readonly() || free_blocks_count_ == 0)
        return 0;
    for (uint32_t g = 0; g < groups_count_; ++g) {
        GroupDesc gd;
        if (!read_group_desc(g, &gd) || gd.free_blocks == 0)
            continue;
        std::vector<uint8_t> bmp;
        if (!read_block(gd.block_bitmap, &bmp))
            continue;
        const uint32_t group_start = first_data_block_ + g * blocks_per_group_;
        const uint32_t max_in_group = static_cast<uint32_t>(
            std::min<uint64_t>(blocks_per_group_, blocks_count_ - group_start));
        for (uint32_t bit = 0; bit < max_in_group; ++bit) {
            if ((bmp[bit / 8u] & (1u << (bit % 8u))) == 0) {
                bmp[bit / 8u] |= static_cast<uint8_t>(1u << (bit % 8u));
                if (!write_block(gd.block_bitmap, bmp.data(), bmp.size()))
                    return 0;
                --gd.free_blocks;
                --free_blocks_count_;
                write_group_desc(g, gd);
                const uint32_t blk = group_start + bit;
                std::vector<uint8_t> zeros(block_size_, 0);
                write_block(blk, zeros.data(), zeros.size());
                return blk;
            }
        }
    }
    return 0;
}

void Ext2Fs::free_block(uint32_t blk) {
    if (is_readonly() || blk < first_data_block_ || blk >= blocks_count_)
        return;
    const uint32_t rel = blk - first_data_block_;
    const uint32_t g = rel / blocks_per_group_;
    const uint32_t bit = rel % blocks_per_group_;
    GroupDesc gd;
    std::vector<uint8_t> bmp;
    if (!read_group_desc(g, &gd) || !read_block(gd.block_bitmap, &bmp))
        return;
    if (bmp[bit / 8u] & (1u << (bit % 8u))) {
        bmp[bit / 8u] &= static_cast<uint8_t>(~(1u << (bit % 8u)));
        if (write_block(gd.block_bitmap, bmp.data(), bmp.size())) {
            ++gd.free_blocks;
            ++free_blocks_count_;
            write_group_desc(g, gd);
        }
    }
}

uint32_t Ext2Fs::alloc_inode(bool is_dir) {
    if (is_readonly() || free_inodes_count_ == 0)
        return 0;
    for (uint32_t g = 0; g < groups_count_; ++g) {
        GroupDesc gd;
        if (!read_group_desc(g, &gd) || gd.free_inodes == 0)
            continue;
        std::vector<uint8_t> bmp;
        if (!read_block(gd.inode_bitmap, &bmp))
            continue;
        for (uint32_t bit = 0; bit < inodes_per_group_; ++bit) {
            const uint32_t ino = g * inodes_per_group_ + bit + 1u;
            if (ino < first_ino_ || ino > inodes_count_)
                continue;
            if ((bmp[bit / 8u] & (1u << (bit % 8u))) == 0) {
                bmp[bit / 8u] |= static_cast<uint8_t>(1u << (bit % 8u));
                if (!write_block(gd.inode_bitmap, bmp.data(), bmp.size()))
                    return 0;
                --gd.free_inodes;
                if (is_dir) ++gd.used_dirs;
                --free_inodes_count_;
                write_group_desc(g, gd);
                return ino;
            }
        }
    }
    return 0;
}

void Ext2Fs::free_inode(uint32_t ino, bool is_dir) {
    if (is_readonly() || ino < first_ino_ || ino > inodes_count_)
        return;
    const uint32_t idx = ino - 1u;
    const uint32_t g = idx / inodes_per_group_;
    const uint32_t bit = idx % inodes_per_group_;
    GroupDesc gd;
    std::vector<uint8_t> bmp;
    if (!read_group_desc(g, &gd) || !read_block(gd.inode_bitmap, &bmp))
        return;
    if (bmp[bit / 8u] & (1u << (bit % 8u))) {
        bmp[bit / 8u] &= static_cast<uint8_t>(~(1u << (bit % 8u)));
        if (write_block(gd.inode_bitmap, bmp.data(), bmp.size())) {
            ++gd.free_inodes;
            if (is_dir && gd.used_dirs > 0) --gd.used_dirs;
            ++free_inodes_count_;
            write_group_desc(g, gd);
        }
    }
}

uint64_t Ext2Fs::inode_size(const DiskInode &in) const noexcept {
    if ((in.mode & kSIfmt) == kSIfreg) {
        return static_cast<uint64_t>(in.size_lo) |
               (static_cast<uint64_t>(in.dir_acl_or_size_hi) << 32);
    }
    return in.size_lo;
}

void Ext2Fs::set_inode_size(DiskInode *in, uint64_t sz) noexcept {
    in->size_lo = static_cast<uint32_t>(sz & 0xFFFFFFFFu);
    if ((in->mode & kSIfmt) == kSIfreg) {
        in->dir_acl_or_size_hi = static_cast<uint32_t>(sz >> 32);
    }
}

uint64_t Ext2Fs::find_extent_block(const uint8_t *hdr_bytes, size_t hdr_bytes_len,
                                   uint32_t lbn, int depth_guard, int expected_depth) {
    if (depth_guard > 6 || !hdr_bytes || hdr_bytes_len < 12u) return 0;
    if (rd16(hdr_bytes + 0) != kExt4ExtentMagic)
        return 0;
    const uint16_t entries = rd16(hdr_bytes + 2);
    const uint16_t depth = rd16(hdr_bytes + 6);
    if (expected_depth >= 0 && depth != static_cast<uint16_t>(expected_depth))
        return 0;
    const uint16_t max_entries = static_cast<uint16_t>((hdr_bytes_len - 12u) / 12u);
    if (entries > max_entries)
        return 0;
    if (depth == 0) {
        for (uint16_t i = 0; i < entries; ++i) {
            const uint8_t *ex = hdr_bytes + 12 + static_cast<size_t>(i) * 12u;
            const uint32_t ee_block = rd32(ex + 0);
            uint16_t ee_len = rd16(ex + 4);
            const bool unwritten = (ee_len > 32768u);
            if (unwritten) ee_len = static_cast<uint16_t>(ee_len - 32768u);
            const uint64_t ee_end = static_cast<uint64_t>(ee_block) + ee_len;
            if (static_cast<uint64_t>(lbn) >= ee_block && static_cast<uint64_t>(lbn) < ee_end) {
                if (unwritten) return 0;
                const uint64_t start = static_cast<uint64_t>(rd32(ex + 8)) |
                                       (static_cast<uint64_t>(rd16(ex + 6)) << 32);
                return start + (lbn - ee_block);
            }
        }
        return 0;
    }

    uint64_t chosen_leaf = 0;
    for (uint16_t i = 0; i < entries; ++i) {
        const uint8_t *ix = hdr_bytes + 12 + static_cast<size_t>(i) * 12u;
        const uint32_t ei_block = rd32(ix + 0);
        if (ei_block <= lbn) {
            chosen_leaf = static_cast<uint64_t>(rd32(ix + 4)) |
                          (static_cast<uint64_t>(rd16(ix + 8)) << 32);
        } else {
            break;
        }
    }
    if (chosen_leaf == 0) return 0;
    std::vector<uint8_t> child;
    if (!read_block(chosen_leaf, &child) || child.size() < 12)
        return 0;
    return find_extent_block(child.data(), child.size(), lbn, depth_guard + 1,
                             static_cast<int>(depth) - 1);
}

uint64_t Ext2Fs::get_file_block(const DiskInode &in, uint32_t lbn) {
    if (in.flags & kExt4FlagExtents) {
        uint8_t hdr[60] = {};
        for (int i = 0; i < 15; ++i)
            wr32(hdr + i * 4, in.block[i]);
        return find_extent_block(hdr, sizeof(hdr), lbn, 0);
    }
    const uint32_t ptrs = block_size_ / 4u;
    if (lbn < 12u)
        return in.block[lbn];
    lbn -= 12u;
    if (lbn < ptrs) {
        if (in.block[12] == 0) return 0;
        std::vector<uint8_t> ind;
        if (!read_block(in.block[12], &ind)) return 0;
        return rd32(ind.data() + lbn * 4u);
    }
    lbn -= ptrs;
    if (lbn < ptrs * ptrs) {
        if (in.block[13] == 0) return 0;
        std::vector<uint8_t> dind;
        if (!read_block(in.block[13], &dind)) return 0;
        const uint32_t l1 = rd32(dind.data() + (lbn / ptrs) * 4u);
        if (l1 == 0) return 0;
        std::vector<uint8_t> ind;
        if (!read_block(l1, &ind)) return 0;
        return rd32(ind.data() + (lbn % ptrs) * 4u);
    }
    return 0;
}

bool Ext2Fs::set_file_block(uint32_t ino, DiskInode *in, uint32_t lbn, uint32_t phys_blk) {
    const uint32_t ptrs = block_size_ / 4u;
    const uint32_t sec_per_blk = block_size_ / 512u;
    if (lbn < 12u) {
        if (in->block[lbn] == 0 && phys_blk != 0)
            in->blocks_512 += sec_per_blk;
        else if (in->block[lbn] != 0 && phys_blk == 0)
            in->blocks_512 -= sec_per_blk;
        in->block[lbn] = phys_blk;
        return write_inode(ino, *in);
    }
    lbn -= 12u;
    if (lbn < ptrs) {
        if (in->block[12] == 0) {
            if (phys_blk == 0) return true;
            const uint32_t ind_blk = alloc_block();
            if (ind_blk == 0) return false;
            in->block[12] = ind_blk;
            in->blocks_512 += sec_per_blk;
        }
        std::vector<uint8_t> ind;
        if (!read_block(in->block[12], &ind)) return false;
        const uint32_t old_blk = rd32(ind.data() + lbn * 4u);
        if (old_blk == 0 && phys_blk != 0)
            in->blocks_512 += sec_per_blk;
        else if (old_blk != 0 && phys_blk == 0)
            in->blocks_512 -= sec_per_blk;
        wr32(ind.data() + lbn * 4u, phys_blk);
        return write_block(in->block[12], ind.data(), ind.size()) && write_inode(ino, *in);
    }
    lbn -= ptrs;
    if (lbn < ptrs * ptrs) {
        if (in->block[13] == 0) {
            if (phys_blk == 0) return true;
            const uint32_t dind_blk = alloc_block();
            if (dind_blk == 0) return false;
            in->block[13] = dind_blk;
            in->blocks_512 += sec_per_blk;
        }
        std::vector<uint8_t> dind;
        if (!read_block(in->block[13], &dind)) return false;
        const uint32_t i1 = lbn / ptrs;
        const uint32_t i2 = lbn % ptrs;
        uint32_t l1_blk = rd32(dind.data() + i1 * 4u);
        if (l1_blk == 0) {
            if (phys_blk == 0) return true;
            l1_blk = alloc_block();
            if (l1_blk == 0) return false;
            in->blocks_512 += sec_per_blk;
            wr32(dind.data() + i1 * 4u, l1_blk);
            if (!write_block(in->block[13], dind.data(), dind.size())) return false;
        }
        std::vector<uint8_t> ind;
        if (!read_block(l1_blk, &ind)) return false;
        const uint32_t old_blk = rd32(ind.data() + i2 * 4u);
        if (old_blk == 0 && phys_blk != 0)
            in->blocks_512 += sec_per_blk;
        else if (old_blk != 0 && phys_blk == 0)
            in->blocks_512 -= sec_per_blk;
        wr32(ind.data() + i2 * 4u, phys_blk);
        return write_block(l1_blk, ind.data(), ind.size()) && write_inode(ino, *in);
    }
    return false;
}

void Ext2Fs::free_inode_blocks(DiskInode *in) {
    if ((in->mode & kSIfmt) == kSIflnk && inode_size(*in) < 60 && in->blocks_512 == 0) {
        std::memset(in->block, 0, sizeof(in->block));
        return;
    }
    for (int i = 0; i < 12; ++i) {
        if (in->block[i] != 0) {
            free_block(in->block[i]);
            in->block[i] = 0;
        }
    }
    const uint32_t ptrs = block_size_ / 4u;
    if (in->block[12] != 0) {
        std::vector<uint8_t> ind;
        if (read_block(in->block[12], &ind)) {
            for (uint32_t i = 0; i < ptrs; ++i) {
                const uint32_t b = rd32(ind.data() + i * 4u);
                if (b != 0) free_block(b);
            }
        }
        free_block(in->block[12]);
        in->block[12] = 0;
    }
    if (in->block[13] != 0) {
        std::vector<uint8_t> dind;
        if (read_block(in->block[13], &dind)) {
            for (uint32_t i = 0; i < ptrs; ++i) {
                const uint32_t l1 = rd32(dind.data() + i * 4u);
                if (l1 != 0) {
                    std::vector<uint8_t> ind;
                    if (read_block(l1, &ind)) {
                        for (uint32_t j = 0; j < ptrs; ++j) {
                            const uint32_t b = rd32(ind.data() + j * 4u);
                            if (b != 0) free_block(b);
                        }
                    }
                    free_block(l1);
                }
            }
        }
        free_block(in->block[13]);
        in->block[13] = 0;
    }
    in->blocks_512 = 0;
}

void Ext2Fs::release_inode_if_unlinked(uint32_t ino, DiskInode *in) {
    if (in->links_count == 0) {
        const bool is_dir = (in->mode & kSIfmt) == kSIfdir;
        free_inode_blocks(in);
        in->dtime = now_epoch_sec();
        set_inode_size(in, 0);
        write_inode(ino, *in);
        free_inode(ino, is_dir);
    } else {
        write_inode(ino, *in);
    }
}

bool Ext2Fs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path) return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == ".." || cur.size() > 255) return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == ".." || cur.size() > 255) return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

bool Ext2Fs::list_dir_entries(uint32_t dir_ino, std::vector<RawDirEntry> *out) {
    out->clear();
    DiskInode din;
    if (!read_inode(dir_ino, &din) || (din.mode & kSIfmt) != kSIfdir)
        return false;
    const uint64_t sz = inode_size(din);
    if (sz > 64ULL * 1024ULL * 1024ULL)
        return false;
    const uint32_t nblocks = static_cast<uint32_t>((sz + block_size_ - 1u) / block_size_);
    for (uint32_t lbn = 0; lbn < nblocks; ++lbn) {
        const uint64_t blk = get_file_block(din, lbn);
        if (blk == 0) continue;
        std::vector<uint8_t> buf;
        if (!read_block(blk, &buf)) return false;
        uint32_t off = 0;
        while (off + 8 <= block_size_) {
            const uint32_t ino = rd32(buf.data() + off);
            const uint16_t rec_len = rd16(buf.data() + off + 4);
            const uint8_t name_len = buf[off + 6];
            const uint8_t ftype = buf[off + 7];
            if (rec_len < 8 || off + rec_len > block_size_)
                break;
            if (ino != 0 && name_len > 0 && off + 8 + name_len <= block_size_) {
                std::string ename(reinterpret_cast<const char *>(buf.data() + off + 8), name_len);
                bool bad = false;
                for (char ch : ename) {
                    if (ch == '/' || ch == '\\' || ch == '\0') {
                        bad = true;
                        break;
                    }
                }
                if (!bad) {
                    RawDirEntry e;
                    e.ino = ino;
                    e.file_type = ftype;
                    e.name = std::move(ename);
                    out->push_back(std::move(e));
                }
            }
            off += rec_len;
        }
    }
    return true;
}

bool Ext2Fs::find_in_dir(uint32_t dir_ino, const std::string &name,
                         uint32_t *ino_out, uint8_t *ftype_out) {
    std::vector<RawDirEntry> entries;
    if (!list_dir_entries(dir_ino, &entries))
        return false;
    for (const auto &e : entries) {
        if (e.name == name) {
            if (ino_out) *ino_out = e.ino;
            if (ftype_out) *ftype_out = e.file_type;
            return true;
        }
    }
    return false;
}

int Ext2Fs::resolve_parent(const char *path, uint32_t *parent_ino, std::string *leaf) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts) || parts.empty())
        return EINVAL;
    uint32_t cur = 2u;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        uint32_t next_ino = 0;
        if (!find_in_dir(cur, parts[i], &next_ino, nullptr))
            return ENOENT;
        DiskInode in;
        if (!read_inode(next_ino, &in)) return EIO;
        if ((in.mode & kSIfmt) != kSIfdir)
            return ENOTDIR;
        cur = next_ino;
    }
    *parent_ino = cur;
    *leaf = parts.back();
    return 0;
}

int Ext2Fs::resolve_path(const char *path, uint32_t *parent_ino, uint32_t *ino_out) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    if (parts.empty()) {
        if (parent_ino) *parent_ino = 2u;
        if (ino_out) *ino_out = 2u;
        return 0;
    }
    uint32_t cur = 2u;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        uint32_t next_ino = 0;
        if (!find_in_dir(cur, parts[i], &next_ino, nullptr))
            return ENOENT;
        DiskInode in;
        if (!read_inode(next_ino, &in)) return EIO;
        if ((in.mode & kSIfmt) != kSIfdir)
            return ENOTDIR;
        cur = next_ino;
    }
    uint32_t leaf_ino = 0;
    if (!find_in_dir(cur, parts.back(), &leaf_ino, nullptr))
        return ENOENT;
    if (parent_ino) *parent_ino = cur;
    if (ino_out) *ino_out = leaf_ino;
    return 0;
}

bool Ext2Fs::add_dir_entry(uint32_t dir_ino, uint32_t child_ino,
                           uint8_t file_type, const std::string &name) {
    if (is_readonly() || name.empty() || name.size() > 255)
        return false;
    DiskInode din;
    if (!read_inode(dir_ino, &din) || (din.mode & kSIfmt) != kSIfdir)
        return false;

    const uint16_t need = align4(static_cast<uint16_t>(8u + name.size()));
    const uint32_t nblocks = static_cast<uint32_t>((inode_size(din) + block_size_ - 1u) / block_size_);
    for (uint32_t lbn = 0; lbn < nblocks; ++lbn) {
        const uint64_t blk = get_file_block(din, lbn);
        if (blk == 0) continue;
        std::vector<uint8_t> buf;
        if (!read_block(blk, &buf)) return false;
        uint32_t off = 0;
        while (off + 8 <= block_size_) {
            const uint32_t cur_ino = rd32(buf.data() + off);
            const uint16_t rec_len = rd16(buf.data() + off + 4);
            const uint8_t cur_nlen = buf[off + 6];
            if (rec_len < 8 || off + rec_len > block_size_) break;
            if (cur_ino == 0 && rec_len >= need) {
                wr32(buf.data() + off, child_ino);
                buf[off + 6] = static_cast<uint8_t>(name.size());
                buf[off + 7] = file_type;
                std::memcpy(buf.data() + off + 8, name.data(), name.size());
                return write_block(blk, buf.data(), buf.size());
            }
            const uint16_t actual = (cur_ino == 0) ? 8u : align4(static_cast<uint16_t>(8u + cur_nlen));
            if (rec_len >= actual + need) {
                wr16(buf.data() + off + 4, actual);
                const uint32_t noff = off + actual;
                wr32(buf.data() + noff, child_ino);
                wr16(buf.data() + noff + 4, static_cast<uint16_t>(rec_len - actual));
                buf[noff + 6] = static_cast<uint8_t>(name.size());
                buf[noff + 7] = file_type;
                std::memcpy(buf.data() + noff + 8, name.data(), name.size());
                return write_block(blk, buf.data(), buf.size());
            }
            off += rec_len;
        }
    }

    const uint32_t nblk = alloc_block();
    if (nblk == 0) return false;
    if (!set_file_block(dir_ino, &din, nblocks, nblk)) {
        free_block(nblk);
        return false;
    }
    set_inode_size(&din, static_cast<uint64_t>(nblocks + 1u) * block_size_);
    din.mtime = din.ctime = now_epoch_sec();
    write_inode(dir_ino, din);

    std::vector<uint8_t> buf(block_size_, 0);
    wr32(buf.data(), child_ino);
    wr16(buf.data() + 4, static_cast<uint16_t>(block_size_));
    buf[6] = static_cast<uint8_t>(name.size());
    buf[7] = file_type;
    std::memcpy(buf.data() + 8, name.data(), name.size());
    return write_block(nblk, buf.data(), buf.size());
}

bool Ext2Fs::remove_dir_entry(uint32_t dir_ino, const std::string &name) {
    if (is_readonly()) return false;
    DiskInode din;
    if (!read_inode(dir_ino, &din) || (din.mode & kSIfmt) != kSIfdir)
        return false;
    const uint32_t nblocks = static_cast<uint32_t>((inode_size(din) + block_size_ - 1u) / block_size_);
    for (uint32_t lbn = 0; lbn < nblocks; ++lbn) {
        const uint64_t blk = get_file_block(din, lbn);
        if (blk == 0) continue;
        std::vector<uint8_t> buf;
        if (!read_block(blk, &buf)) return false;
        uint32_t off = 0;
        uint32_t prev_off = UINT32_MAX;
        while (off + 8 <= block_size_) {
            const uint32_t ino = rd32(buf.data() + off);
            const uint16_t rec_len = rd16(buf.data() + off + 4);
            const uint8_t nlen = buf[off + 6];
            if (rec_len < 8 || off + rec_len > block_size_) break;
            if (ino != 0 && nlen == name.size() &&
                std::memcmp(buf.data() + off + 8, name.data(), nlen) == 0) {
                if (prev_off != UINT32_MAX) {
                    const uint16_t prev_rec = rd16(buf.data() + prev_off + 4);
                    wr16(buf.data() + prev_off + 4, static_cast<uint16_t>(prev_rec + rec_len));
                } else {
                    wr32(buf.data() + off, 0);
                }
                din.mtime = din.ctime = now_epoch_sec();
                write_inode(dir_ino, din);
                return write_block(blk, buf.data(), buf.size());
            }
            prev_off = off;
            off += rec_len;
        }
    }
    return false;
}

bool Ext2Fs::update_dir_dotdot(uint32_t dir_ino, uint32_t new_parent_ino) {
    DiskInode din;
    if (!read_inode(dir_ino, &din) || din.block[0] == 0)
        return false;
    std::vector<uint8_t> buf;
    if (!read_block(din.block[0], &buf))
        return false;
    uint32_t off = 0;
    while (off + 8 <= block_size_) {
        const uint16_t rec_len = rd16(buf.data() + off + 4);
        const uint8_t nlen = buf[off + 6];
        if (rec_len < 8 || off + rec_len > block_size_) break;
        if (nlen == 2 && std::memcmp(buf.data() + off + 8, "..", 2) == 0) {
            wr32(buf.data() + off, new_parent_ino);
            return write_block(din.block[0], buf.data(), buf.size());
        }
        off += rec_len;
    }
    return false;
}

bool Ext2Fs::is_dir_empty(uint32_t dir_ino) {
    std::vector<RawDirEntry> entries;
    if (!list_dir_entries(dir_ino, &entries)) return false;
    for (const auto &e : entries) {
        if (e.name != "." && e.name != "..")
            return false;
    }
    return true;
}

int Ext2Fs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    uint32_t ino = 0;
    const int rc = resolve_path(path, nullptr, &ino);
    if (rc != 0) return rc;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if (out) {
        *out = {};
        out->ino = ino;
        out->mode = in.mode;
        out->nlink = in.links_count;
        out->uid = in.uid;
        out->gid = in.gid;
        out->is_dir = (in.mode & kSIfmt) == kSIfdir;
        out->is_symlink = (in.mode & kSIfmt) == kSIflnk;
        out->size = out->is_dir ? 0 : inode_size(in);
        out->blocks = in.blocks_512;
        out->atime_ns = static_cast<int64_t>(in.atime) * 1000000000LL;
        out->mtime_ns = static_cast<int64_t>(in.mtime) * 1000000000LL;
        out->ctime_ns = static_cast<int64_t>(in.ctime) * 1000000000LL;
    }
    return 0;
}

int Ext2Fs::open(const char *path, bool writeable, void **fh_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (writeable && is_readonly()) return EROFS;
    uint32_t ino = 0;
    const int rc = resolve_path(path, nullptr, &ino);
    if (rc != 0) return rc;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if ((in.mode & kSIfmt) == kSIfdir)
        return EISDIR;
    auto *h = new Ext2OpenHandle();
    h->ino = ino;
    h->writeable = writeable;
    if (is_readonly()) {
        h->cached_inode = in;
        h->has_cached_inode = true;
    }
    *fh_out = h;
    return 0;
}

int Ext2Fs::create(const char *path, uint32_t mode, void **fh_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t parent_ino = 0;
    std::string leaf;
    const int rc = resolve_parent(path, &parent_ino, &leaf);
    if (rc != 0) return rc;

    uint32_t existing = 0;
    if (find_in_dir(parent_ino, leaf, &existing, nullptr))
        return EEXIST;

    const uint32_t ino = alloc_inode(false);
    if (ino == 0) return ENOSPC;

    DiskInode in{};
    in.mode = static_cast<uint16_t>(kSIfreg | (mode & 0777u));
    in.links_count = 1;
    in.atime = in.ctime = in.mtime = now_epoch_sec();
    if (!write_inode(ino, in) || !add_dir_entry(parent_ino, ino, kFtRegFile, leaf)) {
        free_inode(ino, false);
        return ENOSPC;
    }

    auto *h = new Ext2OpenHandle();
    h->ino = ino;
    h->writeable = true;
    *fh_out = h;
    return 0;
}

int Ext2Fs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<Ext2OpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;

    DiskInode in;
    if (is_readonly() && h->has_cached_inode) {
        in = h->cached_inode;
    } else {
        if (!read_inode(h->ino, &in)) return EIO;
    }
    const uint64_t fsz = inode_size(in);
    if (offset >= fsz || size == 0)
        return 0;

    const size_t avail = static_cast<size_t>(std::min<uint64_t>(size, fsz - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < avail) {
        const uint64_t pos = offset + done;
        const uint32_t lbn = static_cast<uint32_t>(pos / block_size_);
        const uint32_t in_blk = static_cast<uint32_t>(pos % block_size_);
        const size_t first_take = std::min<size_t>(avail - done, block_size_ - in_blk);
        const uint64_t phys = get_file_block(in, lbn);
        if (phys == 0) {
            std::memset(dst + done, 0, first_take);
            done += first_take;
        } else {
            if (phys >= blocks_count_ ||
                phys > (std::numeric_limits<uint64_t>::max)() / block_size_) {
                return EIO;
            }
            // 合并连续物理块为单次直接 pread，避免逐块临时 vector 分配与拷贝
            size_t run_take = first_take;
            uint32_t next_lbn = lbn + 1u;
            uint64_t expect_phys = phys + 1ULL;
            while (done + run_take < avail &&
                   expect_phys < blocks_count_ &&
                   run_take < 1024u * 1024u) {
                if (get_file_block(in, next_lbn) != expect_phys)
                    break;
                const size_t step = std::min<size_t>(avail - (done + run_take), block_size_);
                run_take += step;
                ++next_lbn;
                ++expect_phys;
            }
            const uint64_t byte_off = phys * block_size_ + in_blk;
            if (port_->size() < run_take || byte_off > port_->size() - run_take)
                return EIO;
            if (!port_->pread(dst + done, run_take, byte_off))
                return EIO;
            done += run_take;
        }
    }
    if (bytes_read) *bytes_read = done;
    return 0;
}

int Ext2Fs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<Ext2OpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly() || !h->writeable) return EROFS;
    if (size == 0) return 0;

    DiskInode in;
    if (!read_inode(h->ino, &in)) return EIO;

    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t pos = offset + done;
        const uint32_t lbn = static_cast<uint32_t>(pos / block_size_);
        const uint32_t in_blk = static_cast<uint32_t>(pos % block_size_);
        const size_t put = std::min<size_t>(size - done, block_size_ - in_blk);

        uint32_t phys = get_file_block(in, lbn);
        if (phys == 0) {
            phys = alloc_block();
            if (phys == 0) return ENOSPC;
            if (!set_file_block(h->ino, &in, lbn, phys)) {
                free_block(phys);
                return ENOSPC;
            }
        }
        std::vector<uint8_t> blk;
        if (in_blk != 0 || put < block_size_) {
            if (!read_block(phys, &blk)) return EIO;
        } else {
            blk.resize(block_size_);
        }
        std::memcpy(blk.data() + in_blk, src + done, put);
        if (!write_block(phys, blk.data(), blk.size())) return EIO;
        done += put;
    }

    const uint64_t end_pos = offset + done;
    if (end_pos > inode_size(in))
        set_inode_size(&in, end_pos);
    in.mtime = in.ctime = now_epoch_sec();
    if (!write_inode(h->ino, in)) return EIO;
    if (bytes_written) *bytes_written = done;
    return 0;
}

int Ext2Fs::close(void *fh) {
    if (!fh) return 0;
    delete static_cast<Ext2OpenHandle *>(fh);
    return 0;
}

int Ext2Fs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    uint32_t ino = 0;
    const int rc = resolve_path(path, nullptr, &ino);
    if (rc != 0) return rc;
    std::vector<RawDirEntry> raw;
    if (!list_dir_entries(ino, &raw)) return ENOTDIR;

    out->clear();
    for (const auto &r : raw) {
        if (r.name == "." || r.name == "..")
            continue;
        DiskInode cin{};
        if (!read_inode(r.ino, &cin)) continue;
        plyfs::PosixDirEntry de;
        de.name = r.name;
        de.ino = r.ino;
        de.mode = cin.mode;
        de.is_dir = (cin.mode & kSIfmt) == kSIfdir;
        de.size = de.is_dir ? 0 : inode_size(cin);
        de.atime_ns = static_cast<int64_t>(cin.atime) * 1000000000LL;
        de.mtime_ns = static_cast<int64_t>(cin.mtime) * 1000000000LL;
        de.ctime_ns = static_cast<int64_t>(cin.ctime) * 1000000000LL;
        out->push_back(std::move(de));
    }
    return 0;
}

int Ext2Fs::mkdir(const char *path, uint32_t mode) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t parent_ino = 0;
    std::string leaf;
    const int rc = resolve_parent(path, &parent_ino, &leaf);
    if (rc != 0) return rc;

    uint32_t existing = 0;
    if (find_in_dir(parent_ino, leaf, &existing, nullptr))
        return EEXIST;

    const uint32_t dir_ino = alloc_inode(true);
    if (dir_ino == 0) return ENOSPC;
    const uint32_t dir_blk = alloc_block();
    if (dir_blk == 0) {
        free_inode(dir_ino, true);
        return ENOSPC;
    }

    std::vector<uint8_t> blk(block_size_, 0);
    // "." entry (12 bytes)
    wr32(blk.data() + 0, dir_ino);
    wr16(blk.data() + 4, 12);
    blk[6] = 1;
    blk[7] = kFtDir;
    blk[8] = '.';
    // ".." entry (rest of block)
    wr32(blk.data() + 12, parent_ino);
    wr16(blk.data() + 16, static_cast<uint16_t>(block_size_ - 12));
    blk[18] = 2;
    blk[19] = kFtDir;
    blk[20] = '.';
    blk[21] = '.';
    if (!write_block(dir_blk, blk.data(), blk.size())) {
        free_block(dir_blk);
        free_inode(dir_ino, true);
        return EIO;
    }

    DiskInode din{};
    din.mode = static_cast<uint16_t>(kSIfdir | (mode & 0777u));
    din.links_count = 2;
    din.blocks_512 = block_size_ / 512u;
    din.block[0] = dir_blk;
    din.atime = din.ctime = din.mtime = now_epoch_sec();
    set_inode_size(&din, block_size_);
    if (!write_inode(dir_ino, din) || !add_dir_entry(parent_ino, dir_ino, kFtDir, leaf)) {
        free_block(dir_blk);
        free_inode(dir_ino, true);
        return ENOSPC;
    }

    DiskInode pin{};
    if (read_inode(parent_ino, &pin)) {
        ++pin.links_count;
        pin.mtime = pin.ctime = now_epoch_sec();
        write_inode(parent_ino, pin);
    }
    return 0;
}

int Ext2Fs::unlink(const char *path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t parent_ino = 0;
    std::string leaf;
    int rc = resolve_parent(path, &parent_ino, &leaf);
    if (rc != 0) return rc;

    uint32_t ino = 0;
    if (!find_in_dir(parent_ino, leaf, &ino, nullptr))
        return ENOENT;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if ((in.mode & kSIfmt) == kSIfdir)
        return EISDIR;
    if (!remove_dir_entry(parent_ino, leaf))
        return EIO;
    if (in.links_count > 0) --in.links_count;
    in.ctime = now_epoch_sec();
    release_inode_if_unlinked(ino, &in);
    return 0;
}

int Ext2Fs::rmdir(const char *path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t parent_ino = 0;
    std::string leaf;
    int rc = resolve_parent(path, &parent_ino, &leaf);
    if (rc != 0) return rc;

    uint32_t ino = 0;
    if (!find_in_dir(parent_ino, leaf, &ino, nullptr))
        return ENOENT;
    if (ino == 2u) return EBUSY;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if ((in.mode & kSIfmt) != kSIfdir)
        return ENOTDIR;
    if (!is_dir_empty(ino))
        return ENOTEMPTY;
    if (!remove_dir_entry(parent_ino, leaf))
        return EIO;

    in.links_count = 0;
    release_inode_if_unlinked(ino, &in);

    DiskInode pin{};
    if (read_inode(parent_ino, &pin) && pin.links_count > 0) {
        --pin.links_count;
        pin.mtime = pin.ctime = now_epoch_sec();
        write_inode(parent_ino, pin);
    }
    return 0;
}

int Ext2Fs::rename(const char *from, const char *to) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;

    uint32_t from_parent = 0;
    std::string from_leaf;
    int rc = resolve_parent(from, &from_parent, &from_leaf);
    if (rc != 0) return rc;

    uint32_t from_ino = 0;
    uint8_t from_ft = 0;
    if (!find_in_dir(from_parent, from_leaf, &from_ino, &from_ft))
        return ENOENT;
    if (from_ino == 2u) return EINVAL;

    uint32_t to_parent = 0;
    std::string to_leaf;
    rc = resolve_parent(to, &to_parent, &to_leaf);
    if (rc != 0) return rc;

    if (from_parent == to_parent && from_leaf == to_leaf)
        return 0;

    uint32_t to_ino = 0;
    if (find_in_dir(to_parent, to_leaf, &to_ino, nullptr)) {
        DiskInode from_in, to_in;
        if (!read_inode(from_ino, &from_in) || !read_inode(to_ino, &to_in))
            return EIO;
        const bool from_dir = (from_in.mode & kSIfmt) == kSIfdir;
        const bool to_dir = (to_in.mode & kSIfmt) == kSIfdir;
        if (from_dir != to_dir)
            return to_dir ? EISDIR : ENOTDIR;
        if (to_dir && !is_dir_empty(to_ino))
            return ENOTEMPTY;
        if (!remove_dir_entry(to_parent, to_leaf))
            return EIO;
        if (to_dir) {
            to_in.links_count = 0;
            release_inode_if_unlinked(to_ino, &to_in);
            DiskInode tpin{};
            if (read_inode(to_parent, &tpin) && tpin.links_count > 0) {
                --tpin.links_count;
                write_inode(to_parent, tpin);
            }
        } else {
            if (to_in.links_count > 0) --to_in.links_count;
            release_inode_if_unlinked(to_ino, &to_in);
        }
    }

    if (!add_dir_entry(to_parent, from_ino, from_ft, to_leaf))
        return ENOSPC;
    if (!remove_dir_entry(from_parent, from_leaf))
        return EIO;

    if (from_ft == kFtDir && from_parent != to_parent) {
        update_dir_dotdot(from_ino, to_parent);
        DiskInode fpin{}, tpin{};
        if (read_inode(from_parent, &fpin) && fpin.links_count > 0) {
            --fpin.links_count;
            write_inode(from_parent, fpin);
        }
        if (read_inode(to_parent, &tpin)) {
            ++tpin.links_count;
            write_inode(to_parent, tpin);
        }
    }
    return 0;
}

int Ext2Fs::truncate(const char *path, uint64_t size) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t ino = 0;
    const int rc = resolve_path(path, nullptr, &ino);
    if (rc != 0) return rc;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if ((in.mode & kSIfmt) == kSIfdir) return EISDIR;

    const uint64_t old_sz = inode_size(in);
    if (size < old_sz) {
        const uint32_t keep_blocks = static_cast<uint32_t>((size + block_size_ - 1u) / block_size_);
        const uint32_t old_blocks = static_cast<uint32_t>((old_sz + block_size_ - 1u) / block_size_);
        for (uint32_t lbn = keep_blocks; lbn < old_blocks; ++lbn) {
            const uint32_t phys = get_file_block(in, lbn);
            if (phys != 0) {
                set_file_block(ino, &in, lbn, 0);
                free_block(phys);
            }
        }
    }
    set_inode_size(&in, size);
    in.mtime = in.ctime = now_epoch_sec();
    return write_inode(ino, in) ? 0 : EIO;
}

int Ext2Fs::link(const char *target, const char *linkpath) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    uint32_t target_ino = 0;
    int rc = resolve_path(target, nullptr, &target_ino);
    if (rc != 0) return rc;
    DiskInode tin;
    if (!read_inode(target_ino, &tin)) return EIO;
    if ((tin.mode & kSIfmt) == kSIfdir) return EPERM;

    uint32_t parent_ino = 0;
    std::string leaf;
    rc = resolve_parent(linkpath, &parent_ino, &leaf);
    if (rc != 0) return rc;
    uint32_t existing = 0;
    if (find_in_dir(parent_ino, leaf, &existing, nullptr))
        return EEXIST;

    const uint8_t ft = ((tin.mode & kSIfmt) == kSIflnk) ? kFtSymlink : kFtRegFile;
    if (!add_dir_entry(parent_ino, target_ino, ft, leaf))
        return ENOSPC;
    ++tin.links_count;
    tin.ctime = now_epoch_sec();
    return write_inode(target_ino, tin) ? 0 : EIO;
}

int Ext2Fs::symlink(const char *target, const char *linkpath) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    if (!target) return EINVAL;

    uint32_t parent_ino = 0;
    std::string leaf;
    const int rc = resolve_parent(linkpath, &parent_ino, &leaf);
    if (rc != 0) return rc;
    uint32_t existing = 0;
    if (find_in_dir(parent_ino, leaf, &existing, nullptr))
        return EEXIST;

    const std::string tgt(target);
    const uint32_t ino = alloc_inode(false);
    if (ino == 0) return ENOSPC;

    DiskInode in{};
    in.mode = static_cast<uint16_t>(kSIflnk | 0777u);
    in.links_count = 1;
    in.atime = in.ctime = in.mtime = now_epoch_sec();
    set_inode_size(&in, tgt.size());

    if (tgt.size() < sizeof(in.block)) {
        std::memcpy(in.block, tgt.data(), tgt.size());
    } else {
        const uint32_t blk = alloc_block();
        if (blk == 0 || tgt.size() > block_size_) {
            if (blk != 0) free_block(blk);
            free_inode(ino, false);
            return tgt.size() > block_size_ ? ENAMETOOLONG : ENOSPC;
        }
        std::vector<uint8_t> buf(block_size_, 0);
        std::memcpy(buf.data(), tgt.data(), tgt.size());
        if (!write_block(blk, buf.data(), buf.size())) {
            free_block(blk);
            free_inode(ino, false);
            return EIO;
        }
        in.block[0] = blk;
        in.blocks_512 = block_size_ / 512u;
    }

    if (!write_inode(ino, in) || !add_dir_entry(parent_ino, ino, kFtSymlink, leaf)) {
        free_inode_blocks(&in);
        free_inode(ino, false);
        return ENOSPC;
    }
    return 0;
}

int Ext2Fs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    uint32_t ino = 0;
    const int rc = resolve_path(path, nullptr, &ino);
    if (rc != 0) return rc;
    DiskInode in;
    if (!read_inode(ino, &in)) return EIO;
    if ((in.mode & kSIfmt) != kSIflnk) return EINVAL;

    const uint64_t sz = inode_size(in);
    const uint32_t ea_blocks = (in.file_acl_lo != 0u) ? (block_size_ / 512u) : 0u;
    if (sz <= sizeof(in.block) && (in.flags & kExt4FlagExtents) == 0u && in.blocks_512 <= ea_blocks) {
        target_out->assign(reinterpret_cast<const char *>(in.block), static_cast<size_t>(sz));
        return 0;
    }
    const uint64_t phys = get_file_block(in, 0);
    if (phys == 0 || sz > block_size_)
        return EIO;
    std::vector<uint8_t> buf;
    if (!read_block(phys, &buf)) return EIO;
    target_out->assign(reinterpret_cast<const char *>(buf.data()), static_cast<size_t>(sz));
    return 0;
}

bool Ext2Fs::format_image(const std::wstring &image_path,
                          uint64_t size_bytes,
                          const std::string &volume_label,
                          std::string *error_out) {
    constexpr uint32_t kBlockSize = 4096u;
    constexpr uint32_t kInodeSize = 128u;
    constexpr uint32_t kFirstIno = 11u;

    if (size_bytes < 2ull * 1024ull * 1024ull) {
        if (error_out) *error_out = "ext2 image must be >= 2 MiB";
        return false;
    }
    const uint32_t blocks_count = static_cast<uint32_t>(size_bytes / kBlockSize);
    if (blocks_count > 32768u) {
        if (error_out) *error_out = "single-group formatter supports up to 128 MiB";
        return false;
    }

    const uint32_t inodes_count = 1024u;
    const uint32_t inode_table_blocks = (inodes_count * kInodeSize) / kBlockSize; // 32
    // Block 0: boot+superblock, Block 1: BGDT, Block 2: block bitmap, Block 3: inode bitmap,
    // Blocks 4..35: inode table, Block 36: root dir data
    constexpr uint32_t kBgdtBlk = 1u;
    constexpr uint32_t kBlkBmp = 2u;
    constexpr uint32_t kInoBmp = 3u;
    constexpr uint32_t kInoTbl = 4u;
    const uint32_t root_blk = kInoTbl + inode_table_blocks; // 36
    const uint32_t used_blocks = root_blk + 1u;
    if (blocks_count <= used_blocks + 8u) {
        if (error_out) *error_out = "image too small";
        return false;
    }

    // Create sparse/zeroed file of exact size
    {
#ifdef _WIN32
        FILE *fp = _wfopen(image_path.c_str(), L"wb");
#else
        std::string u8;
        for (wchar_t ch : image_path) {
            const uint32_t cp = static_cast<uint32_t>(ch);
            if (cp < 0x80u) u8.push_back(static_cast<char>(cp));
            else if (cp < 0x800u) {
                u8.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else if (cp < 0x10000u) {
                u8.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else {
                u8.push_back(static_cast<char>(0xF0u | (cp >> 18)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
        }
        FILE *fp = std::fopen(u8.c_str(), "wb");
#endif
        if (!fp) {
            if (error_out) *error_out = "failed creating image file";
            return false;
        }
        std::vector<uint8_t> zeros(kBlockSize, 0);
        for (uint32_t b = 0; b < blocks_count; ++b) {
            if (fwrite(zeros.data(), 1, zeros.size(), fp) != zeros.size()) {
                fclose(fp);
                if (error_out) *error_out = "failed zeroing image";
                return false;
            }
        }
        fclose(fp);
    }

    unionfs_backends::FileBlockImagePort port(image_path, false);
    if (!port.is_open()) {
        if (error_out) *error_out = "failed reopening image";
        return false;
    }

    const uint32_t free_blocks = blocks_count - used_blocks;
    const uint32_t used_inodes = kFirstIno - 1u; // 1..10
    const uint32_t free_inodes = inodes_count - used_inodes;
    const uint32_t now = now_epoch_sec();

    // Superblock at offset 1024
    uint8_t sb[1024] = {};
    wr32(sb + 0, inodes_count);
    wr32(sb + 4, blocks_count);
    wr32(sb + 8, 0);
    wr32(sb + 12, free_blocks);
    wr32(sb + 16, free_inodes);
    wr32(sb + 20, 0); // first_data_block
    wr32(sb + 24, 2); // log_block_size (4096)
    wr32(sb + 28, 2); // log_frag_size
    wr32(sb + 32, blocks_count);
    wr32(sb + 36, blocks_count);
    wr32(sb + 40, inodes_count);
    wr32(sb + 44, now);
    wr32(sb + 48, now);
    wr16(sb + 52, 0);
    wr16(sb + 54, 0xFFFFu);
    wr16(sb + 56, kExt2Magic);
    wr16(sb + 58, kExt2ValidFs);
    wr16(sb + 60, 1); // errors=continue
    wr32(sb + 68, now);
    wr32(sb + 76, kExt2DynamicRev);
    wr32(sb + 84, kFirstIno);
    wr16(sb + 88, kInodeSize);
    wr32(sb + 96, kExt2IncompatFiletype);
    wr32(sb + 100, kExt2RoCompatSparseSuper | kExt2RoCompatLargeFile);
    for (int i = 0; i < 16; ++i) sb[104 + i] = static_cast<uint8_t>(0xA0 + i);
    for (size_t i = 0; i < volume_label.size() && i < 16; ++i)
        sb[120 + i] = static_cast<uint8_t>(volume_label[i]);

    // BGDT at block 1
    std::vector<uint8_t> bgdt(kBlockSize, 0);
    wr32(bgdt.data() + 0, kBlkBmp);
    wr32(bgdt.data() + 4, kInoBmp);
    wr32(bgdt.data() + 8, kInoTbl);
    wr16(bgdt.data() + 12, static_cast<uint16_t>(free_blocks));
    wr16(bgdt.data() + 14, static_cast<uint16_t>(free_inodes));
    wr16(bgdt.data() + 16, 1); // root dir

    // Block bitmap at block 2 (mark 0..used_blocks-1 and padding beyond blocks_count)
    std::vector<uint8_t> bbmp(kBlockSize, 0);
    for (uint32_t b = 0; b < used_blocks; ++b)
        bbmp[b / 8u] |= static_cast<uint8_t>(1u << (b % 8u));
    for (uint32_t b = blocks_count; b < kBlockSize * 8u; ++b)
        bbmp[b / 8u] |= static_cast<uint8_t>(1u << (b % 8u));

    // Inode bitmap at block 3 (mark 1..10 and padding beyond inodes_count)
    std::vector<uint8_t> ibmp(kBlockSize, 0);
    for (uint32_t i = 0; i < used_inodes; ++i)
        ibmp[i / 8u] |= static_cast<uint8_t>(1u << (i % 8u));
    for (uint32_t i = inodes_count; i < kBlockSize * 8u; ++i)
        ibmp[i / 8u] |= static_cast<uint8_t>(1u << (i % 8u));

    // Root inode (#2, index 1) in inode table
    uint8_t root_inode[128] = {};
    wr16(root_inode + 0, static_cast<uint16_t>(kSIfdir | 0755u));
    wr32(root_inode + 4, kBlockSize);
    wr32(root_inode + 8, now);
    wr32(root_inode + 12, now);
    wr32(root_inode + 16, now);
    wr16(root_inode + 26, 2); // links_count
    wr32(root_inode + 28, kBlockSize / 512u);
    wr32(root_inode + 40, root_blk);

    // Root directory block ('.' and '..')
    std::vector<uint8_t> root_dir(kBlockSize, 0);
    wr32(root_dir.data() + 0, 2u);
    wr16(root_dir.data() + 4, 12u);
    root_dir[6] = 1;
    root_dir[7] = kFtDir;
    root_dir[8] = '.';
    wr32(root_dir.data() + 12, 2u);
    wr16(root_dir.data() + 16, static_cast<uint16_t>(kBlockSize - 12u));
    root_dir[18] = 2;
    root_dir[19] = kFtDir;
    root_dir[20] = '.';
    root_dir[21] = '.';

    const bool ok =
        port.pwrite(sb, sizeof(sb), 1024) &&
        port.pwrite(bgdt.data(), bgdt.size(), static_cast<uint64_t>(kBgdtBlk) * kBlockSize) &&
        port.pwrite(bbmp.data(), bbmp.size(), static_cast<uint64_t>(kBlkBmp) * kBlockSize) &&
        port.pwrite(ibmp.data(), ibmp.size(), static_cast<uint64_t>(kInoBmp) * kBlockSize) &&
        port.pwrite(root_inode, sizeof(root_inode),
                    static_cast<uint64_t>(kInoTbl) * kBlockSize + kInodeSize) &&
        port.pwrite(root_dir.data(), root_dir.size(), static_cast<uint64_t>(root_blk) * kBlockSize) &&
        port.flush();
    if (!ok && error_out) *error_out = "failed writing ext2 metadata";
    return ok;
}

} // namespace ext2_backend
