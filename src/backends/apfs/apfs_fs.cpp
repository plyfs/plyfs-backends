#include "apfs_fs.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>

namespace apfs_backend {

namespace {

constexpr uint32_t kNxsbMagic = 0x4253584Eu; // "NXSB" LE
constexpr uint32_t kApsbMagic = 0x42535041u; // "APSB" LE
constexpr uint16_t kBtnodeRoot = 0x0001u;
constexpr uint16_t kBtnodeLeaf = 0x0002u;
constexpr uint16_t kBtnodeFixedKv = 0x0004u;
constexpr uint8_t kApfsTypeInode = 3u;
constexpr uint8_t kApfsTypeXattr = 4u;
constexpr uint8_t kApfsTypeFileExtent = 8u;
constexpr uint8_t kApfsTypeDirRec = 9u;
constexpr uint64_t kRootDirOid = 2ull;

constexpr size_t kMaxApfsTreeVisits = 65536u;
constexpr size_t kMaxApfsInodes = 250000u;
constexpr size_t kMaxApfsDirRecords = 250000u;
constexpr size_t kMaxApfsExtentsPerInode = 65536u;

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

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a != 0 && b > (std::numeric_limits<uint64_t>::max)() / a) return false;
    *out = a * b;
    return true;
}

bool safe_add_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a > (std::numeric_limits<uint64_t>::max)() - b) return false;
    *out = a + b;
    return true;
}

bool is_safe_apfs_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..") return false;
    for (unsigned char ch : name) {
        if (ch < 0x20u || ch == '/' || ch == '\\') return false;
    }
    return true;
}

bool is_power_of_two(uint32_t v) noexcept {
    return v != 0 && (v & (v - 1u)) == 0;
}

uint16_t apfs_dtype_to_mode(uint16_t dt) noexcept {
    switch (dt & 0xFu) {
    case 4u: return 0040555u;  // S_IFDIR
    case 10u: return 0120777u; // S_IFLNK
    default: return 0100444u;  // S_IFREG
    }
}

} // namespace

uint64_t apfs_fletcher64(const uint8_t *block, size_t len) noexcept {
    if (!block || len < 16u || (len % 4u) != 0) return 0;
    uint64_t sum1 = 0;
    uint64_t sum2 = 0;
    constexpr uint64_t kMod = 0xFFFFFFFFULL;
    for (size_t off = 8u; off < len; off += 4u) {
        const uint64_t w = rd32_le(block + off);
        sum1 = (sum1 + w) % kMod;
        sum2 = (sum2 + sum1) % kMod;
    }
    const uint64_t c1 = kMod - ((sum1 + sum2) % kMod);
    const uint64_t c2 = kMod - ((sum1 + c1) % kMod);
    return (c2 << 32) | c1;
}

bool ApfsFs::probe_port(unionfs_backends::BlockImagePort &port) {
    if (!port.is_open() || port.size() < 4096u) return false;
    uint8_t hdr[64]{};
    if (!port.pread(hdr, sizeof(hdr), 0)) return false;
    if (rd32_le(hdr + 32u) != kNxsbMagic) return false;
    const uint32_t blk_sz = rd32_le(hdr + 36u);
    if (blk_sz < 4096u || blk_sz > 65536u || !is_power_of_two(blk_sz) || port.size() < blk_sz)
        return false;
    std::vector<uint8_t> blk(blk_sz);
    if (!port.pread(blk.data(), blk.size(), 0)) return false;
    return apfs_fletcher64(blk.data(), blk.size()) == rd64_le(blk.data());
}

bool ApfsFs::read_verified_block(uint64_t pblock, std::vector<uint8_t> *out) const {
    if (!out || pblock >= block_count_) return false;
    uint64_t byte_off = 0;
    if (!safe_mul_u64(pblock, block_size_, &byte_off) ||
        byte_off > port_->size() || block_size_ > port_->size() - byte_off) {
        return false;
    }
    out->resize(block_size_);
    if (!port_->pread(out->data(), out->size(), byte_off)) return false;
    return apfs_fletcher64(out->data(), out->size()) == rd64_le(out->data());
}

bool ApfsFs::parse_omap_btree(uint64_t tree_paddr,
                              std::map<uint64_t, uint64_t> *oid_to_paddr,
                              int depth,
                              std::unordered_set<uint64_t> *active_path,
                              size_t *visit_count) const {
    if (depth > 8 || !active_path || !visit_count) return false;
    if (++(*visit_count) > kMaxApfsTreeVisits) return false;
    if (!active_path->insert(tree_paddr).second) return false;

    std::vector<uint8_t> node;
    if (!read_verified_block(tree_paddr, &node) || node.size() < 64u) {
        active_path->erase(tree_paddr);
        return false;
    }

    const uint16_t flags = rd16_le(node.data() + 32u);
    const uint16_t nkeys = rd16_le(node.data() + 34u);
    const uint16_t toc_off = rd16_le(node.data() + 36u);
    const uint16_t toc_len = rd16_le(node.data() + 38u);
    const bool is_root = (flags & kBtnodeRoot) != 0;
    const bool is_leaf = (flags & kBtnodeLeaf) != 0;

    const size_t toc_start = 56u + toc_off;
    const size_t key_base = toc_start + toc_len;
    const size_t val_end = node.size() - (is_root ? 40u : 0u);
    if (key_base > val_end || (flags & kBtnodeFixedKv) == 0 ||
        toc_start + static_cast<size_t>(nkeys) * 4u > key_base) {
        active_path->erase(tree_paddr);
        return false;
    }

    for (uint16_t i = 0; i < nkeys; ++i) {
        const size_t t_off = toc_start + static_cast<size_t>(i) * 4u;
        const uint16_t k_off = rd16_le(node.data() + t_off);
        const uint16_t v_off = rd16_le(node.data() + t_off + 2u);
        if (key_base + k_off + 16u > val_end) {
            active_path->erase(tree_paddr);
            return false;
        }
        const uint64_t oid = rd64_le(node.data() + key_base + k_off);
        if (is_leaf) {
            if (v_off < 16u || v_off > val_end - key_base) {
                active_path->erase(tree_paddr);
                return false;
            }
            const uint8_t *vp = node.data() + val_end - v_off;
            const uint64_t paddr = rd64_le(vp + 8u);
            if (oid_to_paddr->size() >= kMaxApfsInodes) {
                active_path->erase(tree_paddr);
                return false;
            }
            (*oid_to_paddr)[oid] = paddr;
        } else {
            if (v_off < 8u || v_off > val_end - key_base) {
                active_path->erase(tree_paddr);
                return false;
            }
            const uint64_t child = rd64_le(node.data() + val_end - v_off);
            if (!parse_omap_btree(child, oid_to_paddr, depth + 1, active_path, visit_count)) {
                active_path->erase(tree_paddr);
                return false;
            }
        }
    }
    active_path->erase(tree_paddr);
    return true;
}

bool ApfsFs::load_omap(uint64_t omap_paddr, std::map<uint64_t, uint64_t> *oid_to_paddr) const {
    std::vector<uint8_t> blk;
    if (!read_verified_block(omap_paddr, &blk) || blk.size() < 64u) return false;
    const uint64_t tree_paddr = rd64_le(blk.data() + 48u);
    std::unordered_set<uint64_t> active_path;
    size_t visits = 0;
    return parse_omap_btree(tree_paddr, oid_to_paddr, 0, &active_path, &visits);
}

bool ApfsFs::parse_fs_btree(uint64_t tree_oid,
                            const std::map<uint64_t, uint64_t> &vol_omap,
                            int depth,
                            std::unordered_set<uint64_t> *active_path,
                            size_t *visit_count) {
    if (depth > 8 || !active_path || !visit_count) return false;
    if (++(*visit_count) > kMaxApfsTreeVisits) return false;
    auto it = vol_omap.find(tree_oid);
    const uint64_t paddr = (it != vol_omap.end()) ? it->second : tree_oid;
    if (!active_path->insert(paddr).second) return false;

    std::vector<uint8_t> node;
    if (!read_verified_block(paddr, &node) || node.size() < 64u) {
        active_path->erase(paddr);
        return false;
    }

    const uint16_t flags = rd16_le(node.data() + 32u);
    const uint16_t nkeys = rd16_le(node.data() + 34u);
    const uint16_t toc_off = rd16_le(node.data() + 36u);
    const uint16_t toc_len = rd16_le(node.data() + 38u);
    const bool is_root = (flags & kBtnodeRoot) != 0;
    const bool is_leaf = (flags & kBtnodeLeaf) != 0;

    const size_t toc_start = 56u + toc_off;
    const size_t key_base = toc_start + toc_len;
    const size_t val_end = node.size() - (is_root ? 40u : 0u);
    if (key_base > val_end || toc_start + static_cast<size_t>(nkeys) * 8u > key_base) {
        active_path->erase(paddr);
        return false;
    }

    for (uint16_t i = 0; i < nkeys; ++i) {
        const size_t t_off = toc_start + static_cast<size_t>(i) * 8u;
        const uint16_t k_off = rd16_le(node.data() + t_off);
        const uint16_t k_len = rd16_le(node.data() + t_off + 2u);
        const uint16_t v_off = rd16_le(node.data() + t_off + 4u);
        const uint16_t v_len = rd16_le(node.data() + t_off + 6u);

        if (key_base + k_off + k_len > val_end || v_off > val_end - key_base || v_off < v_len) {
            active_path->erase(paddr);
            return false;
        }
        const uint8_t *kp = node.data() + key_base + k_off;
        const uint8_t *vp = node.data() + val_end - v_off;

        if (!is_leaf) {
            if (v_len < 8u) {
                active_path->erase(paddr);
                return false;
            }
            const uint64_t child_oid = rd64_le(vp);
            if (!parse_fs_btree(child_oid, vol_omap, depth + 1, active_path, visit_count)) {
                active_path->erase(paddr);
                return false;
            }
            continue;
        }

        if (k_len < 8u) continue;
        const uint64_t hdr = rd64_le(kp);
        const uint64_t obj_id = hdr & 0x0FFFFFFFFFFFFFFFULL;
        const uint8_t jtype = static_cast<uint8_t>(hdr >> 60);

        if (jtype == kApfsTypeInode && v_len >= 92u) {
            if (inodes_.find(obj_id) == inodes_.end() && inodes_.size() >= kMaxApfsInodes) {
                active_path->erase(paddr);
                return false;
            }
            InodeEntry &ino = inodes_[obj_id];
            ino.oid = obj_id;
            ino.atime_ns = rd64_le(vp + 16u);
            ino.mtime_ns = rd64_le(vp + 24u);
            ino.ctime_ns = rd64_le(vp + 32u);
            ino.links = rd32_le(vp + 52u);
            ino.mode = rd16_le(vp + 80u);
            if (v_len >= 96u) {
                const uint16_t xf_num = rd16_le(vp + 92u);
                const uint16_t xf_used = rd16_le(vp + 94u);
                size_t xhdr = 96u;
                size_t xdata = 96u + static_cast<size_t>(xf_num) * 4u;
                if (xdata <= v_len) {
                    for (uint16_t x = 0; x < xf_num && xhdr + 4u <= xdata && xdata <= v_len; ++x) {
                        const uint8_t xtype = vp[xhdr];
                        const uint16_t xlen = rd16_le(vp + xhdr + 2u);
                        const size_t xaligned = (static_cast<size_t>(xlen) + 7u) & ~size_t(7u);
                        if (xaligned > v_len - xdata) break;
                        if (xtype == 8u && xlen >= 8u && xdata + 8u <= v_len) {
                            ino.size = rd64_le(vp + xdata);
                        }
                        xhdr += 4u;
                        xdata += xaligned;
                    }
                }
                (void)xf_used;
            }
        } else if (jtype == kApfsTypeDirRec && k_len >= 12u && v_len >= 18u) {
            const uint32_t nl_hash = rd32_le(kp + 8u);
            size_t nlen = static_cast<size_t>(nl_hash & 0x3FFu);
            if (12u + nlen <= k_len) {
                while (nlen > 0 && kp[12u + nlen - 1u] == 0) --nlen;
                const std::string name(reinterpret_cast<const char *>(kp + 12u), nlen);
                const uint64_t child_id = rd64_le(vp);
                const uint16_t dt = rd16_le(vp + 16u);
                if (is_safe_apfs_entry_name(name)) {
                    if (total_dir_records_ >= kMaxApfsDirRecords) {
                        active_path->erase(paddr);
                        return false;
                    }
                    ++total_dir_records_;
                    children_[obj_id].push_back({name, child_id, dt});
                }
            }
        } else if (jtype == kApfsTypeFileExtent && k_len >= 16u && v_len >= 16u) {
            const uint64_t log_off = rd64_le(kp + 8u);
            const uint64_t len_flags = rd64_le(vp);
            const uint64_t ext_len = len_flags & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t phys_blk = rd64_le(vp + 8u);
            if (inodes_.find(obj_id) == inodes_.end() && inodes_.size() >= kMaxApfsInodes) {
                active_path->erase(paddr);
                return false;
            }
            InodeEntry &ino = inodes_[obj_id];
            if (ino.extents.size() >= kMaxApfsExtentsPerInode) {
                active_path->erase(paddr);
                return false;
            }
            ino.extents.push_back({log_off, ext_len, phys_blk});
        } else if (jtype == kApfsTypeXattr && k_len >= 11u && v_len >= 4u) {
            const uint16_t nlen = rd16_le(kp + 8u);
            if (10u + nlen <= k_len) {
                std::string xname(reinterpret_cast<const char *>(kp + 10u), nlen);
                if (!xname.empty() && xname.back() == '\0') xname.pop_back();
                const uint16_t xflags = rd16_le(vp);
                const uint16_t xlen = rd16_le(vp + 2u);
                if (xname == "com.apple.fs.symlink" && (xflags & 2u) != 0 && 4u + xlen <= v_len) {
                    if (inodes_.find(obj_id) != inodes_.end() || inodes_.size() < kMaxApfsInodes) {
                        inodes_[obj_id].symlink_target.assign(reinterpret_cast<const char *>(vp + 4u), xlen);
                        if (!inodes_[obj_id].symlink_target.empty() &&
                            inodes_[obj_id].symlink_target.back() == '\0') {
                            inodes_[obj_id].symlink_target.pop_back();
                        }
                    }
                }
            }
        }
    }
    active_path->erase(paddr);
    return true;
}

ApfsFs::ApfsFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !probe_port(*port_)) return;

    uint8_t nxsb[4096]{};
    if (!port_->pread(nxsb, sizeof(nxsb), 0)) return;
    block_size_ = rd32_le(nxsb + 36u);
    block_count_ = rd64_le(nxsb + 40u);
    const uint64_t c_omap_paddr = rd64_le(nxsb + 160u);
    const uint64_t vol_v_oid = rd64_le(nxsb + 168u);
    if (block_size_ < 4096u || block_count_ == 0 || vol_v_oid == 0 ||
        block_count_ > port_->size() / block_size_) {
        return;
    }

    std::map<uint64_t, uint64_t> container_omap;
    if (!load_omap(c_omap_paddr, &container_omap)) return;
    auto vit = container_omap.find(vol_v_oid);
    if (vit == container_omap.end()) return;

    std::vector<uint8_t> apsb;
    if (!read_verified_block(vit->second, &apsb) || apsb.size() < 768u) return;
    if (rd32_le(apsb.data() + 32u) != kApsbMagic) return;

    const uint64_t v_omap_paddr = rd64_le(apsb.data() + 48u);
    const uint64_t root_tree_oid = rd64_le(apsb.data() + 56u);
    volume_name_.assign(reinterpret_cast<const char *>(apsb.data() + 704u),
                        strnlen(reinterpret_cast<const char *>(apsb.data() + 704u), 255u));

    std::map<uint64_t, uint64_t> vol_omap;
    if (!load_omap(v_omap_paddr, &vol_omap)) return;
    std::unordered_set<uint64_t> active_path;
    size_t fs_visits = 0;
    if (!parse_fs_btree(root_tree_oid, vol_omap, 0, &active_path, &fs_visits)) return;

    for (auto &kv : inodes_) {
        std::sort(kv.second.extents.begin(), kv.second.extents.end(),
                  [](const ExtentRec &a, const ExtentRec &b) {
                      return a.logical_offset < b.logical_offset;
                  });
        if (kv.second.size == 0 && !kv.second.extents.empty()) {
            const auto &last = kv.second.extents.back();
            uint64_t end_off = 0;
            if (!safe_add_u64(last.logical_offset, last.length, &end_off)) return;
            kv.second.size = end_off;
        }
    }

    if (inodes_.find(kRootDirOid) == inodes_.end()) {
        InodeEntry root_ino{};
        root_ino.oid = kRootDirOid;
        root_ino.mode = 0040555u;
        inodes_[kRootDirOid] = root_ino;
    }
    loaded_ = true;
}

bool ApfsFs::resolve_path(const char *path, uint64_t *out_oid) const {
    if (!loaded_ || !path || !out_oid) return false;
    std::string p(path);
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    while (!p.empty() && p.back() == '/') p.pop_back();
    if (p.empty()) {
        *out_oid = kRootDirOid;
        return true;
    }

    uint64_t cur = kRootDirOid;
    size_t pos = 0;
    while (pos < p.size()) {
        size_t next = p.find('/', pos);
        if (next == std::string::npos) next = p.size();
        const std::string seg = p.substr(pos, next - pos);
        pos = next + 1u;
        if (seg.empty() || seg == ".") continue;
        if (seg == "..") return false;

        auto cit = children_.find(cur);
        if (cit == children_.end()) return false;
        bool found = false;
        for (const auto &ch : cit->second) {
            if (ch.name == seg) {
                cur = ch.file_id;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    *out_oid = cur;
    return true;
}

int ApfsFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_ || !out) return EIO;
    uint64_t oid = 0;
    if (!resolve_path(path, &oid)) return ENOENT;
    auto it = inodes_.find(oid);
    if (it == inodes_.end()) return ENOENT;
    const InodeEntry &ino = it->second;
    *out = plyfs::PosixStat{};
    out->ino = oid;
    out->mode = ino.mode ? ino.mode : 0100444u;
    out->is_dir = (out->mode & 0170000u) == 0040000u;
    out->is_symlink = (out->mode & 0170000u) == 0120000u;
    out->size = ino.size;
    out->atime_ns = static_cast<int64_t>(ino.atime_ns);
    out->mtime_ns = static_cast<int64_t>(ino.mtime_ns);
    out->ctime_ns = static_cast<int64_t>(ino.ctime_ns);
    out->nlink = ino.links;
    return 0;
}

int ApfsFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return EROFS;
    if (!loaded_ || !fh_out) return EIO;
    uint64_t oid = 0;
    if (!resolve_path(path, &oid)) return ENOENT;
    auto it = inodes_.find(oid);
    if (it == inodes_.end()) return ENOENT;
    if ((it->second.mode & 0170000u) == 0040000u) return EISDIR;
    *fh_out = new OpenHandle{oid};
    return 0;
}

int ApfsFs::create(const char *, uint32_t, void **) { return EROFS; }

int ApfsFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (!loaded_ || !fh || !bytes_read) return EINVAL;
    *bytes_read = 0;
    const uint64_t oid = static_cast<OpenHandle *>(fh)->oid;
    auto it = inodes_.find(oid);
    if (it == inodes_.end()) return EBADF;
    const InodeEntry &ino = it->second;
    if (offset >= ino.size || size == 0) return 0;

    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(size, ino.size - offset));
    auto *dst = static_cast<uint8_t *>(buf);
    std::memset(dst, 0, to_read);

    std::lock_guard<std::mutex> lk(io_mu_);
    for (const auto &ext : ino.extents) {
        uint64_t ext_end = 0;
        if (!safe_add_u64(ext.logical_offset, ext.length, &ext_end)) return EIO;
        if (ext_end <= offset) continue;
        if (ext.logical_offset >= offset + to_read) break;

        const uint64_t ov_start = std::max(offset, ext.logical_offset);
        const uint64_t ov_end = std::min(offset + to_read, ext_end);
        const size_t ov_len = static_cast<size_t>(ov_end - ov_start);
        if (ext.phys_block == 0) continue; // 稀疏空洞保持 0

        uint64_t phys_base = 0, disk_off = 0, disk_end = 0;
        if (!safe_mul_u64(ext.phys_block, block_size_, &phys_base) ||
            !safe_add_u64(phys_base, ov_start - ext.logical_offset, &disk_off) ||
            !safe_add_u64(disk_off, ov_len, &disk_end) ||
            disk_end > port_->size()) {
            return EIO;
        }
        if (!port_->pread(dst + (ov_start - offset), ov_len, disk_off)) {
            return EIO;
        }
    }

    *bytes_read = to_read;
    return 0;
}

int ApfsFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int ApfsFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int ApfsFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_ || !out) return EIO;
    out->clear();
    uint64_t oid = 0;
    if (!resolve_path(path, &oid)) return ENOENT;
    auto it = inodes_.find(oid);
    if (it == inodes_.end() || (it->second.mode & 0170000u) != 0040000u) return ENOTDIR;

    auto cit = children_.find(oid);
    if (cit == children_.end()) return 0;
    for (const auto &ch : cit->second) {
        plyfs::PosixDirEntry de{};
        de.name = ch.name;
        de.ino = ch.file_id;
        auto iit = inodes_.find(ch.file_id);
        if (iit != inodes_.end()) {
            de.mode = iit->second.mode ? iit->second.mode : apfs_dtype_to_mode(ch.dt_type);
            de.is_dir = (de.mode & 0170000u) == 0040000u;
            de.size = iit->second.size;
            de.mtime_ns = static_cast<int64_t>(iit->second.mtime_ns);
        } else {
            de.mode = apfs_dtype_to_mode(ch.dt_type);
            de.is_dir = (de.mode & 0170000u) == 0040000u;
        }
        out->push_back(std::move(de));
    }
    return 0;
}

int ApfsFs::mkdir(const char *, uint32_t) { return EROFS; }
int ApfsFs::unlink(const char *) { return EROFS; }
int ApfsFs::rmdir(const char *) { return EROFS; }
int ApfsFs::rename(const char *, const char *) { return EROFS; }

int ApfsFs::readlink(const char *path, std::string *target_out) {
    if (!loaded_ || !target_out) return EINVAL;
    uint64_t oid = 0;
    if (!resolve_path(path, &oid)) return ENOENT;
    auto it = inodes_.find(oid);
    if (it == inodes_.end()) return ENOENT;
    if ((it->second.mode & 0170000u) != 0120000u) return EINVAL;
    *target_out = it->second.symlink_target;
    return 0;
}

} // namespace apfs_backend
