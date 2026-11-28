#include "iso9660_fs.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <ctime>

namespace iso_backend {
namespace {

constexpr uint32_t kIsoSectorSize = 2048u;

uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool ascii_eq_ci(const std::string &a, const std::string &b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

std::string decode_ucs2be_to_utf8(const uint8_t *data, size_t len) {
    std::string out;
    for (size_t i = 0; i + 1 < len; i += 2) {
        const uint16_t cp = (static_cast<uint16_t>(data[i]) << 8) | data[i + 1];
        if (cp == 0) break;
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

int64_t parse_iso_date(const uint8_t *d7) noexcept {
    std::tm t{};
    t.tm_year = d7[0];
    t.tm_mon = d7[1] > 0 ? d7[1] - 1 : 0;
    t.tm_mday = d7[2] > 0 ? d7[2] : 1;
    t.tm_hour = d7[3];
    t.tm_min = d7[4];
    t.tm_sec = d7[5];
    t.tm_isdst = -1;
    const std::time_t tt = std::mktime(&t);
    return tt > 0 ? static_cast<int64_t>(tt) * 1000000000LL : 0;
}

std::string strip_iso_version(const std::string &name) {
    const size_t semi = name.rfind(';');
    if (semi != std::string::npos)
        return name.substr(0, semi);
    return name;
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

bool valid_lbs(uint32_t lbs) noexcept {
    return lbs >= 512u && lbs <= 32768u && (lbs & (lbs - 1u)) == 0u;
}

} // namespace

Iso9660Fs::Iso9660Fs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
        root_utf8_ = fport->utf8_path();
    if (load_volume_descriptors())
        loaded_ = true;
}

bool Iso9660Fs::load_volume_descriptors() {
    if (port_->size() < 17u * kIsoSectorSize)
        return false;

    bool have_pvd = false;
    bool have_joliet = false;
    IsoEntry pvd_root{};
    IsoEntry joliet_root{};
    uint32_t pvd_lbs = kIsoSectorSize;
    uint32_t joliet_lbs = kIsoSectorSize;

    uint8_t sec[kIsoSectorSize] = {};
    for (uint32_t lba = 16u; lba < 64u; ++lba) {
        if (!port_->pread(sec, sizeof(sec), static_cast<uint64_t>(lba) * kIsoSectorSize))
            break;
        if (std::memcmp(sec + 1, "CD001", 5) != 0)
            break;
        const uint8_t vtype = sec[0];
        if (vtype == 0xFFu)
            break;
        if (vtype == 1u) {
            const uint32_t raw_lbs = rd16(sec + 128);
            if (raw_lbs != 0u && !valid_lbs(raw_lbs))
                return false;
            pvd_lbs = (raw_lbs == 0u) ? kIsoSectorSize : raw_lbs;
            const uint8_t *rr = sec + 156;
            pvd_root.extent_lba = rd32(rr + 2);
            pvd_root.data_len = rd32(rr + 10);
            pvd_root.is_dir = true;
            pvd_root.mode = 0040000u | 0555u;
            have_pvd = true;
        } else if (vtype == 2u) {
            const uint8_t *esc = sec + 88;
            const bool joliet_esc =
                esc[0] == 0x25 && esc[1] == 0x2F &&
                (esc[2] == 0x40 || esc[2] == 0x43 || esc[2] == 0x45);
            if (joliet_esc) {
                const uint32_t raw_lbs = rd16(sec + 128);
                if (raw_lbs != 0u && !valid_lbs(raw_lbs))
                    return false;
                joliet_lbs = (raw_lbs == 0u) ? kIsoSectorSize : raw_lbs;
                const uint8_t *rr = sec + 156;
                joliet_root.extent_lba = rd32(rr + 2);
                joliet_root.data_len = rd32(rr + 10);
                joliet_root.is_dir = true;
                joliet_root.mode = 0040000u | 0555u;
                have_joliet = true;
            }
        }
    }

    if (have_joliet) {
        is_joliet_ = true;
        logical_block_size_ = joliet_lbs;
        root_entry_ = joliet_root;
        return true;
    }
    if (have_pvd) {
        is_joliet_ = false;
        logical_block_size_ = pvd_lbs;
        root_entry_ = pvd_root;
        return true;
    }
    return false;
}

bool Iso9660Fs::split_path(const char *path, std::vector<std::string> *parts) const {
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

bool Iso9660Fs::list_dir_extent(uint32_t lba, uint32_t data_len, std::vector<IsoEntry> *out) {
    out->clear();
    if (data_len == 0) return true;
    if (data_len > 16u * 1024u * 1024u)
        return false;
    const uint64_t dir_off = static_cast<uint64_t>(lba) * logical_block_size_;
    if (dir_off > port_->size() || data_len > port_->size() - dir_off)
        return false;
    std::vector<uint8_t> buf(data_len);
    if (!port_->pread(buf.data(), buf.size(), dir_off))
        return false;

    size_t pos = 0;
    while (pos < buf.size()) {
        const uint8_t len_dr = buf[pos];
        if (len_dr == 0) {
            // 对齐到下一个 2048B 扇区边界
            const size_t next_sec = ((pos / kIsoSectorSize) + 1u) * kIsoSectorSize;
            if (next_sec >= buf.size()) break;
            pos = next_sec;
            continue;
        }
        if (pos + len_dr > buf.size() || len_dr < 34u)
            break;

        const uint8_t *dr = buf.data() + pos;
        const uint8_t len_fi = dr[32];
        if (33u + len_fi > len_dr) {
            pos += len_dr;
            continue;
        }

        // 跳过 "." (0x00) 和 ".." (0x01)
        if (len_fi == 1u && (dr[33] == 0x00u || dr[33] == 0x01u)) {
            pos += len_dr;
            continue;
        }

        IsoEntry item;
        item.extent_lba = rd32(dr + 2);
        item.data_len = rd32(dr + 10);
        item.mtime_ns = parse_iso_date(dr + 18);
        item.is_dir = (dr[25] & 0x02u) != 0;
        item.mode = item.is_dir ? (0040000u | 0555u) : (0100000u | 0444u);

        if (is_joliet_) {
            item.name = decode_ucs2be_to_utf8(dr + 33, len_fi);
        } else {
            item.name = strip_iso_version(
                std::string(reinterpret_cast<const char *>(dr + 33), len_fi));
        }

        // 解析 SUSP / Rock Ridge (NM 长名、PX POSIX mode、SL symlink)
        size_t su_off = 33u + len_fi;
        if ((len_fi & 1u) == 0) ++su_off; // padding byte when len_fi is even
        std::string rr_name;
        std::string rr_sym;
        while (su_off + 4u <= len_dr) {
            const uint8_t *su = dr + su_off;
            const uint8_t su_len = su[2];
            if (su_len < 4u || su_off + su_len > len_dr) break;
            if (su[0] == 'N' && su[1] == 'M' && su_len >= 5u) {
                rr_name.append(reinterpret_cast<const char *>(su + 5), su_len - 5u);
            } else if (su[0] == 'P' && su[1] == 'X' && su_len >= 12u) {
                item.mode = rd32(su + 4);
                item.is_symlink = (item.mode & 0170000u) == 0120000u;
                item.is_dir = (item.mode & 0170000u) == 0040000u;
            } else if (su[0] == 'S' && su[1] == 'L' && su_len >= 5u) {
                size_t cp = 5u;
                while (cp + 2u <= su_len) {
                    const uint8_t cflags = su[cp];
                    const uint8_t clen = su[cp + 1];
                    if (cp + 2u + clen > su_len) break;
                    if (!rr_sym.empty() && rr_sym.back() != '/')
                        rr_sym.push_back('/');
                    if (cflags & 0x02u) rr_sym += ".";
                    else if (cflags & 0x04u) rr_sym += "..";
                    else if (cflags & 0x08u) rr_sym = "/";
                    else rr_sym.append(reinterpret_cast<const char *>(su + cp + 2u), clen);
                    cp += 2u + clen;
                }
            }
            su_off += su_len;
        }
        if (!rr_name.empty())
            item.name = std::move(rr_name);
        if (!rr_sym.empty()) {
            item.is_symlink = true;
            item.symlink_target = std::move(rr_sym);
        }

        if (valid_entry_name(item.name))
            out->push_back(std::move(item));
        pos += len_dr;
    }
    return true;
}

int Iso9660Fs::resolve_path(const char *path, IsoEntry *out) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts)) return EINVAL;
    if (parts.empty()) {
        if (out) *out = root_entry_;
        return 0;
    }
    IsoEntry cur = root_entry_;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (!cur.is_dir) return ENOTDIR;
        std::vector<IsoEntry> entries;
        if (!list_dir_extent(cur.extent_lba, cur.data_len, &entries))
            return EIO;
        bool found = false;
        for (const auto &e : entries) {
            if (is_joliet_ ? (e.name == parts[i]) : ascii_eq_ci(e.name, parts[i])) {
                cur = e;
                found = true;
                break;
            }
        }
        if (!found) return ENOENT;
    }
    if (out) *out = std::move(cur);
    return 0;
}

int Iso9660Fs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    IsoEntry e{};
    const int rc = resolve_path(path, &e);
    if (rc != 0) return rc;
    if (out) {
        *out = {};
        out->is_dir = e.is_dir;
        out->is_symlink = e.is_symlink;
        out->size = e.is_dir ? 0 : e.data_len;
        out->mode = e.mode;
        out->ino = e.extent_lba;
        out->mtime_ns = e.mtime_ns;
        out->atime_ns = e.mtime_ns;
        out->ctime_ns = e.mtime_ns;
    }
    return 0;
}

int Iso9660Fs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    IsoEntry e{};
    const int rc = resolve_path(path, &e);
    if (rc != 0) return rc;
    if (e.is_dir) return EISDIR;
    auto *h = new IsoOpenHandle();
    h->extent_offset = static_cast<uint64_t>(e.extent_lba) * logical_block_size_;
    h->file_size = e.data_len;
    *fh_out = h;
    return 0;
}

int Iso9660Fs::create(const char *, uint32_t, void **) { return EROFS; }

int Iso9660Fs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<IsoOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (offset >= h->file_size || size == 0) return 0;
    const size_t avail = static_cast<size_t>(std::min<uint64_t>(size, h->file_size - offset));
    if (!port_->pread(buf, avail, h->extent_offset + offset))
        return EIO;
    if (bytes_read) *bytes_read = avail;
    return 0;
}

int Iso9660Fs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int Iso9660Fs::close(void *fh) {
    delete static_cast<IsoOpenHandle *>(fh);
    return 0;
}

int Iso9660Fs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    IsoEntry dir{};
    const int rc = resolve_path(path, &dir);
    if (rc != 0) return rc;
    if (!dir.is_dir) return ENOTDIR;
    std::vector<IsoEntry> raw;
    if (!list_dir_extent(dir.extent_lba, dir.data_len, &raw))
        return EIO;
    out->clear();
    for (const auto &e : raw) {
        plyfs::PosixDirEntry de;
        de.name = e.name;
        de.ino = e.extent_lba;
        de.mode = e.mode;
        de.is_dir = e.is_dir;
        de.size = e.is_dir ? 0 : e.data_len;
        de.mtime_ns = e.mtime_ns;
        de.atime_ns = e.mtime_ns;
        de.ctime_ns = e.mtime_ns;
        out->push_back(std::move(de));
    }
    return 0;
}

int Iso9660Fs::mkdir(const char *, uint32_t) { return EROFS; }
int Iso9660Fs::unlink(const char *) { return EROFS; }
int Iso9660Fs::rmdir(const char *) { return EROFS; }
int Iso9660Fs::rename(const char *, const char *) { return EROFS; }

int Iso9660Fs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    IsoEntry e{};
    const int rc = resolve_path(path, &e);
    if (rc != 0) return rc;
    if (!e.is_symlink) return EINVAL;
    *target_out = e.symlink_target;
    return 0;
}

} // namespace iso_backend
