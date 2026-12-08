#include "zip_fs.h"

#include "vfsbridge/plyfs_path.h"

#include <zlib.h>
#ifdef PLYFS_HAVE_ZSTD_HEADER
#include <zstd.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <utility>

namespace unionfs_backends {
namespace zip_backend {

namespace {

constexpr uint32_t kZipEocdSig = 0x06054b50u;
constexpr uint32_t kZip64LocatorSig = 0x07064b50u;
constexpr uint32_t kZip64EocdSig = 0x06064b50u;
constexpr uint32_t kZipCdSig = 0x02014b50u;
constexpr uint32_t kZipLfhSig = 0x04034b50u;

constexpr uint16_t kMethodStore = 0u;
constexpr uint16_t kMethodDeflate = 8u;
constexpr uint16_t kMethodZstd = 93u;

constexpr uint16_t kFlagEncrypted = 0x0001u;
constexpr uint16_t kFlagUtf8 = 0x0800u;

constexpr uint64_t kMaxCentralDirBytes = 128ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxZipEntries = 500000u;
constexpr uint32_t kUnixFileTypeMask = 0170000u;
constexpr uint32_t kUnixIfDir = 0040000u;
constexpr uint32_t kUnixIfReg = 0100000u;
constexpr uint32_t kUnixIfLnk = 0120000u;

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
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

int64_t days_from_civil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

int64_t dos_datetime_to_unix_ns(uint16_t dos_date, uint16_t dos_time) noexcept {
    if (dos_date == 0 && dos_time == 0) return 0;
    const int64_t year = static_cast<int64_t>((dos_date >> 9) & 0x7Fu) + 1980;
    unsigned month = static_cast<unsigned>((dos_date >> 5) & 0x0Fu);
    unsigned day = static_cast<unsigned>(dos_date & 0x1Fu);
    if (month < 1 || month > 12) month = 1;
    if (day < 1 || day > 31) day = 1;
    const unsigned hour = (std::min)(static_cast<unsigned>((dos_time >> 11) & 0x1Fu), 23u);
    const unsigned min = (std::min)(static_cast<unsigned>((dos_time >> 5) & 0x3Fu), 59u);
    const unsigned sec = (std::min)(static_cast<unsigned>((dos_time & 0x1Fu) * 2u), 59u);
    const int64_t days = days_from_civil(year, month, day);
    const int64_t unix_sec = days * 86400LL +
                             static_cast<int64_t>(hour) * 3600LL +
                             static_cast<int64_t>(min) * 60LL +
                             static_cast<int64_t>(sec);
    if (unix_sec < 0) return 0;
    return unix_sec * 1000000000LL;
}

bool is_valid_utf8(const char *s, size_t len) noexcept {
    size_t i = 0;
    while (i < len) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 < 0x80u) {
            ++i;
            continue;
        }
        size_t need = 0;
        uint32_t min_cp = 0;
        uint32_t cp = 0;
        if ((b0 & 0xE0u) == 0xC0u) {
            need = 2;
            min_cp = 0x80u;
            cp = b0 & 0x1Fu;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            need = 3;
            min_cp = 0x800u;
            cp = b0 & 0x0Fu;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            need = 4;
            min_cp = 0x10000u;
            cp = b0 & 0x07u;
        } else {
            return false;
        }
        if (i + need > len) return false;
        for (size_t k = 1; k < need; ++k) {
            const uint8_t bk = static_cast<uint8_t>(s[i + k]);
            if ((bk & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (bk & 0x3Fu);
        }
        if (cp < min_cp || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += need;
    }
    return true;
}

std::string decode_zip_name_to_utf8(const char *raw, size_t len, bool utf8_flag) {
    if (!raw || len == 0) return {};
    if (utf8_flag || is_valid_utf8(raw, len)) {
        return std::string(raw, len);
    }
#ifdef _WIN32
    const UINT acp = GetACP();
    const DWORD flags = (acp == 932 || acp == 936 || acp == 949 || acp == 950 || acp == CP_ACP)
        ? MB_ERR_INVALID_CHARS
        : 0u;
    int wlen = MultiByteToWideChar(CP_ACP, flags, raw, static_cast<int>(len), nullptr, 0);
    UINT used_cp = CP_ACP;
    if (wlen <= 0) {
        used_cp = 437u;
        wlen = MultiByteToWideChar(used_cp, 0, raw, static_cast<int>(len), nullptr, 0);
    }
    if (wlen > 0) {
        std::wstring ws(static_cast<size_t>(wlen), L'\0');
        MultiByteToWideChar(used_cp, 0, raw, static_cast<int>(len), ws.data(), wlen);
        const int u8len = WideCharToMultiByte(
            CP_UTF8, 0, ws.data(), wlen, nullptr, 0, nullptr, nullptr);
        if (u8len > 0) {
            std::string u8(static_cast<size_t>(u8len), '\0');
            WideCharToMultiByte(CP_UTF8, 0, ws.data(), wlen, u8.data(), u8len, nullptr, nullptr);
            return u8;
        }
    }
#endif
    // Lossless fallback for ISO-8859-1 / byte-oriented legacy archives on POSIX
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        const uint8_t ch = static_cast<uint8_t>(raw[i]);
        if (ch < 0x80u) {
            out.push_back(static_cast<char>(ch));
        } else {
            out.push_back(static_cast<char>(0xC0u | (ch >> 6)));
            out.push_back(static_cast<char>(0x80u | (ch & 0x3Fu)));
        }
    }
    return out;
}

std::vector<std::string> split_segments(const std::string &norm) {
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos < norm.size()) {
        const size_t slash = norm.find('/', pos);
        if (slash == std::string::npos) {
            parts.push_back(norm.substr(pos));
            break;
        }
        parts.push_back(norm.substr(pos, slash - pos));
        pos = slash + 1;
    }
    return parts;
}

uint32_t sanitize_readonly_unix_mode(uint32_t raw_mode, bool is_dir, bool is_symlink) noexcept {
    if (is_symlink) {
        const uint32_t perm = (raw_mode & 0777u) ? (raw_mode & 0777u) : 0777u;
        return kUnixIfLnk | perm;
    }
    if (is_dir) {
        const uint32_t base = (raw_mode & 0777u) ? (raw_mode & 0555u) : 0555u;
        return kUnixIfDir | base;
    }
    const uint32_t base = (raw_mode & 0777u) ? (raw_mode & 0555u) : 0444u;
    return kUnixIfReg | (base ? base : 0444u);
}

} // namespace

struct ZipFs::ZstdStreamState {
#ifdef PLYFS_HAVE_ZSTD_HEADER
    ZSTD_DStream *dstream = nullptr;
    uint64_t comp_offset = 0;
    uint64_t comp_size = 0;
    uint64_t comp_pos = 0;
    uint64_t out_pos = 0;
    bool initialized = false;
    bool finished = false;
    std::vector<uint8_t> in_buf;
    size_t in_pos = 0;
    size_t in_len = 0;
    std::vector<uint8_t> out_buf;

    ~ZstdStreamState() {
        if (dstream) {
            ZSTD_freeDStream(dstream);
            dstream = nullptr;
        }
    }

    bool reset(uint64_t d_off, uint64_t c_sz) {
        if (!dstream) {
            dstream = ZSTD_createDStream();
            if (!dstream) return false;
        }
        if (ZSTD_isError(ZSTD_initDStream(dstream))) {
            return false;
        }
        comp_offset = d_off;
        comp_size = c_sz;
        comp_pos = 0;
        out_pos = 0;
        in_pos = 0;
        in_len = 0;
        initialized = true;
        finished = false;
        if (in_buf.empty()) in_buf.resize(ZSTD_DStreamInSize());
        if (out_buf.empty()) out_buf.resize(ZSTD_DStreamOutSize());
        return true;
    }
#endif
};

bool ZipFs::probe_port(BlockImagePort &port) {
    if (!port.is_open() || port.size() < 22u) return false;
    uint8_t sig[4]{};
    if (!port.pread(sig, sizeof(sig), 0)) return false;
    const uint32_t le = rd32_le(sig);
    return le == kZipLfhSig || le == kZipEocdSig || le == 0x08074b50u;
}

ZipFs::ZipFs(std::unique_ptr<BlockImagePort> port, ZipFsOptions opts)
    : port_(std::move(port)),
      opts_(opts),
      small_entry_lru_(8192u) {
    Node root;
    root.ino = 1;
    root.is_dir = true;
    root.mode = kUnixIfDir | 0555u;
    nodes_.push_back(std::move(root));

    if (port_ && port_->is_open()) {
        loaded_ = load_archive();
    } else {
        error_ = "ZIP source port is not open";
    }
    runtime_.resize(nodes_.size());
}

ZipFs::~ZipFs() = default;

bool ZipFs::is_supported_method(uint16_t method) const noexcept {
    if (method == kMethodStore || method == kMethodDeflate) return true;
#ifdef PLYFS_HAVE_ZSTD_HEADER
    if (method == kMethodZstd) return true;
#endif
    return false;
}

size_t ZipFs::ensure_dir_chain(const std::vector<std::string> &segments,
                               size_t dir_count,
                               int64_t default_mtime_ns) {
    size_t cur = 0;
    for (size_t i = 0; i < dir_count; ++i) {
        const std::string &seg = segments[i];
        auto it = nodes_[cur].children.find(seg);
        if (it != nodes_[cur].children.end()) {
            const size_t idx = it->second;
            if (!nodes_[idx].is_dir) {
                return SIZE_MAX;
            }
            cur = idx;
            continue;
        }
        if (nodes_.size() >= kMaxZipEntries) {
            return SIZE_MAX;
        }
        Node dir;
        dir.ino = next_ino_++;
        dir.is_dir = true;
        dir.mode = kUnixIfDir | 0555u;
        dir.mtime_ns = default_mtime_ns;
        dir.ctime_ns = default_mtime_ns;
        const size_t idx = nodes_.size();
        nodes_.push_back(std::move(dir));
        nodes_[cur].children.emplace(seg, idx);
        cur = idx;
    }
    return cur;
}

bool ZipFs::load_archive() {
    const uint64_t file_size = port_->size();
    if (file_size < 22u) {
        error_ = "file too small to be a ZIP archive";
        return false;
    }

    auto find_eocd_in_tail = [&](size_t scan_bytes,
                                 std::vector<uint8_t> *tail_out,
                                 size_t *eocd_pos_out) -> bool {
        const size_t tail_len = static_cast<size_t>((std::min<uint64_t>)(file_size, scan_bytes));
        const uint64_t tail_off = file_size - tail_len;
        tail_out->resize(tail_len);
        if (!port_->pread(tail_out->data(), tail_len, tail_off)) {
            return false;
        }
        if (tail_len < 22u) return false;
        for (size_t pos = tail_len - 22u;; --pos) {
            if (rd32_le(tail_out->data() + pos) == kZipEocdSig) {
                const uint16_t clen = rd16_le(tail_out->data() + pos + 20u);
                if (pos + 22u + clen == tail_len) {
                    *eocd_pos_out = pos;
                    return true;
                }
            }
            if (pos == 0) break;
        }
        return false;
    };

    // Fast path: probe only the last 4 KiB first (saves remote HTTP bandwidth when comment == 0).
    std::vector<uint8_t> tail;
    size_t eocd_pos = SIZE_MAX;
    if (!find_eocd_in_tail(4096u, &tail, &eocd_pos)) {
        if (!find_eocd_in_tail(65536u + 22u, &tail, &eocd_pos)) {
            error_ = "ZIP EOCD record not found";
            return false;
        }
    }

    const uint8_t *eocd = tail.data() + eocd_pos;
    const uint16_t disk_no = rd16_le(eocd + 4u);
    const uint16_t cd_disk = rd16_le(eocd + 6u);
    if ((disk_no != 0u && disk_no != 0xFFFFu) || (cd_disk != 0u && cd_disk != 0xFFFFu)) {
        error_ = "multi-volume ZIP archives are not supported";
        return false;
    }

    uint64_t total_entries = rd16_le(eocd + 10u);
    uint64_t cd_size = rd32_le(eocd + 12u);
    uint64_t cd_offset = rd32_le(eocd + 16u);

    const bool need_zip64 =
        (disk_no == 0xFFFFu || cd_disk == 0xFFFFu || rd16_le(eocd + 8u) == 0xFFFFu ||
         total_entries == 0xFFFFu || cd_size == 0xFFFFFFFFULL || cd_offset == 0xFFFFFFFFULL);

    if (need_zip64) {
        if (eocd_pos < 20u) {
            error_ = "missing ZIP64 EOCD locator";
            return false;
        }
        const uint8_t *loc = eocd - 20u;
        if (rd32_le(loc) != kZip64LocatorSig) {
            error_ = "invalid ZIP64 EOCD locator signature";
            return false;
        }
        const uint64_t z64_off = rd64_le(loc + 8u);
        if (z64_off > file_size || file_size - z64_off < 56u) {
            error_ = "ZIP64 EOCD offset out of bounds";
            return false;
        }
        uint8_t z64[56]{};
        if (!port_->pread(z64, sizeof(z64), z64_off) || rd32_le(z64) != kZip64EocdSig) {
            error_ = "invalid ZIP64 EOCD record";
            return false;
        }
        total_entries = rd64_le(z64 + 32u);
        cd_size = rd64_le(z64 + 40u);
        cd_offset = rd64_le(z64 + 48u);
    }

    if (cd_size > kMaxCentralDirBytes || cd_offset > file_size || cd_size > file_size - cd_offset) {
        error_ = "ZIP central directory exceeds file bounds";
        return false;
    }

    std::vector<uint8_t> cd(static_cast<size_t>(cd_size));
    if (!cd.empty() && !port_->pread(cd.data(), cd.size(), cd_offset)) {
        error_ = "failed to read ZIP central directory";
        return false;
    }

    size_t pos = 0;
    size_t parsed_count = 0;
    while (pos < cd.size()) {
        if (cd.size() - pos < 46u || rd32_le(cd.data() + pos) != kZipCdSig) {
            error_ = "malformed ZIP central directory record";
            return false;
        }
        const uint8_t *rec = cd.data() + pos;
        const uint16_t ver_made = rd16_le(rec + 4u);
        const uint16_t flags = rd16_le(rec + 8u);
        const uint16_t method = rd16_le(rec + 10u);
        const uint16_t mod_time = rd16_le(rec + 12u);
        const uint16_t mod_date = rd16_le(rec + 14u);
        uint64_t comp_size = rd32_le(rec + 20u);
        uint64_t uncomp_size = rd32_le(rec + 24u);
        const uint16_t name_len = rd16_le(rec + 28u);
        const uint16_t extra_len = rd16_le(rec + 30u);
        const uint16_t comment_len = rd16_le(rec + 32u);
        const uint32_t ext_attr = rd32_le(rec + 38u);
        uint64_t lfh_offset = rd32_le(rec + 42u);

        const size_t total_rec = 46u + name_len + extra_len + comment_len;
        if (total_rec > cd.size() - pos) {
            error_ = "truncated ZIP central directory record";
            return false;
        }

        const char *raw_name = reinterpret_cast<const char *>(rec + 46u);
        const uint8_t *extra = rec + 46u + name_len;
        std::string unicode_utf8;
        int64_t ext_mtime_ns = 0;
        int64_t ext_atime_ns = 0;
        int64_t ext_ctime_ns = 0;
        bool has_ext_mtime = false;

        size_t ep = 0;
        while (ep + 4u <= extra_len) {
            const uint16_t tag = rd16_le(extra + ep);
            const uint16_t sz = rd16_le(extra + ep + 2u);
            ep += 4u;
            if (sz > extra_len - ep) break;

            if (tag == 0x0001u) {
                size_t zp = 0;
                if (uncomp_size == 0xFFFFFFFFULL && zp + 8u <= sz) {
                    uncomp_size = rd64_le(extra + ep + zp);
                    zp += 8u;
                }
                if (comp_size == 0xFFFFFFFFULL && zp + 8u <= sz) {
                    comp_size = rd64_le(extra + ep + zp);
                    zp += 8u;
                }
                if (lfh_offset == 0xFFFFFFFFULL && zp + 8u <= sz) {
                    lfh_offset = rd64_le(extra + ep + zp);
                    zp += 8u;
                }
            } else if (tag == 0x7075u && sz >= 5u) {
                const uint8_t version = extra[ep];
                const uint32_t expected_crc = rd32_le(extra + ep + 1u);
                const uint32_t actual_crc = static_cast<uint32_t>(
                    ::crc32(0L, reinterpret_cast<const Bytef *>(raw_name), static_cast<uInt>(name_len)));
                if (version == 1u && expected_crc == actual_crc && sz > 5u) {
                    const char *uptr = reinterpret_cast<const char *>(extra + ep + 5u);
                    const size_t ulen = static_cast<size_t>(sz - 5u);
                    if (is_valid_utf8(uptr, ulen)) {
                        unicode_utf8.assign(uptr, ulen);
                    }
                }
            } else if (tag == 0x5455u && sz >= 5u) {
                const uint8_t tflags = extra[ep];
                size_t tp = 1u;
                if ((tflags & 0x01u) != 0 && tp + 4u <= sz) {
                    const uint32_t sec = rd32_le(extra + ep + tp);
                    ext_mtime_ns = static_cast<int64_t>(sec) * 1000000000LL;
                    has_ext_mtime = true;
                    tp += 4u;
                }
                if ((tflags & 0x02u) != 0 && tp + 4u <= sz) {
                    const uint32_t sec = rd32_le(extra + ep + tp);
                    ext_atime_ns = static_cast<int64_t>(sec) * 1000000000LL;
                    tp += 4u;
                }
                if ((tflags & 0x04u) != 0 && tp + 4u <= sz) {
                    const uint32_t sec = rd32_le(extra + ep + tp);
                    ext_ctime_ns = static_cast<int64_t>(sec) * 1000000000LL;
                    tp += 4u;
                }
            }
            ep += sz;
        }

        if (lfh_offset >= file_size) {
            error_ = "ZIP local file header offset out of bounds";
            return false;
        }

        if ((flags & kFlagEncrypted) != 0 || !is_supported_method(method)) {
            has_unsupported_methods_ = true;
        }

        const bool utf8_flag = (flags & kFlagUtf8) != 0;
        std::string raw_utf8 = !unicode_utf8.empty()
            ? std::move(unicode_utf8)
            : decode_zip_name_to_utf8(raw_name, name_len, utf8_flag);
        const bool trailing_slash = !raw_utf8.empty() &&
            (raw_utf8.back() == '/' || raw_utf8.back() == '\\');
        for (char &ch : raw_utf8) {
            if (ch == '\\') ch = '/';
        }

        // Reject explicit leading '/' or '\' (absolute path escape) while allowing "./"
        const bool starts_abs = !raw_utf8.empty() && raw_utf8.front() == '/';
        std::string clean_path;
        if (!starts_abs && !raw_utf8.empty() &&
            plyfs::sanitize_relative_vfs_path(raw_utf8, &clean_path, /*enforce_windows_rules=*/false) &&
            !clean_path.empty()) {
            const std::vector<std::string> segs = split_segments(clean_path);
            const uint8_t host_os = static_cast<uint8_t>((ver_made >> 8) & 0xFFu);
            const uint32_t unix_attr = (ext_attr >> 16) & 0xFFFFu;
            const bool is_unix_symlink = (host_os == 3u || host_os == 19u) &&
                                         ((unix_attr & kUnixFileTypeMask) == kUnixIfLnk);
            const bool is_dir = !is_unix_symlink &&
                                (trailing_slash ||
                                 (ext_attr & 0x10u) != 0 ||
                                 ((host_os == 3u || host_os == 19u) &&
                                  ((unix_attr & kUnixFileTypeMask) == kUnixIfDir)));

            const int64_t mtime_ns = has_ext_mtime
                ? ext_mtime_ns
                : dos_datetime_to_unix_ns(mod_date, mod_time);
            const int64_t atime_ns = ext_atime_ns ? ext_atime_ns : mtime_ns;
            const int64_t ctime_ns = ext_ctime_ns ? ext_ctime_ns : mtime_ns;
            const uint32_t mode = sanitize_readonly_unix_mode(unix_attr, is_dir, is_unix_symlink);

            if (!segs.empty()) {
                const size_t parent_idx = ensure_dir_chain(segs, segs.size() - 1u, mtime_ns);
                if (parent_idx == SIZE_MAX) {
                    error_ = "ZIP entry limit exceeded or path conflict";
                    return false;
                }
                const std::string &leaf = segs.back();
                auto existing = nodes_[parent_idx].children.find(leaf);
                if (existing != nodes_[parent_idx].children.end()) {
                    Node &en = nodes_[existing->second];
                    if (en.is_dir && is_dir) {
                        en.mode = mode;
                        en.mtime_ns = mtime_ns;
                        en.atime_ns = atime_ns;
                        en.ctime_ns = ctime_ns;
                    } else if (!en.is_dir && !is_dir) {
                        en.size = uncomp_size;
                        en.comp_size = comp_size;
                        en.lfh_offset = lfh_offset;
                        en.mtime_ns = mtime_ns;
                        en.atime_ns = atime_ns;
                        en.ctime_ns = ctime_ns;
                        en.mode = mode;
                        en.flags = flags;
                        en.method = method;
                        en.is_symlink = is_unix_symlink;
                    }
                } else {
                    if (nodes_.size() >= kMaxZipEntries) {
                        error_ = "ZIP entry count limit exceeded";
                        return false;
                    }
                    Node node;
                    node.ino = next_ino_++;
                    node.size = is_dir ? 0u : uncomp_size;
                    node.comp_size = is_dir ? 0u : comp_size;
                    node.lfh_offset = lfh_offset;
                    node.mtime_ns = mtime_ns;
                    node.atime_ns = atime_ns;
                    node.ctime_ns = ctime_ns;
                    node.mode = mode;
                    node.flags = flags;
                    node.method = method;
                    node.is_dir = is_dir;
                    node.is_symlink = is_unix_symlink;
                    if (!is_dir) {
                        total_uncomp_bytes_ += node.size;
                    }
                    const size_t idx = nodes_.size();
                    nodes_.push_back(std::move(node));
                    nodes_[parent_idx].children.emplace(leaf, idx);
                }
            }
        }

        pos += total_rec;
        ++parsed_count;
        if (parsed_count > kMaxZipEntries) {
            error_ = "ZIP entry count limit exceeded";
            return false;
        }
    }

    (void)total_entries;
    error_.clear();
    return true;
}

int ZipFs::resolve_node(const char *path, size_t *idx_out) const {
    if (!loaded_) return EIO;
    if (!path) return EINVAL;
    std::string norm;
    if (!plyfs::sanitize_relative_vfs_path(path, &norm, /*enforce_windows_rules=*/false)) {
        return EINVAL;
    }
    if (norm.empty()) {
        *idx_out = 0;
        return 0;
    }
    size_t cur = 0;
    size_t pos = 0;
    while (pos < norm.size()) {
        const size_t slash = norm.find('/', pos);
        const std::string seg = (slash == std::string::npos)
            ? norm.substr(pos)
            : norm.substr(pos, slash - pos);
        auto it = nodes_[cur].children.find(seg);
        if (it == nodes_[cur].children.end()) return ENOENT;
        cur = it->second;
        if (slash == std::string::npos) break;
        if (!nodes_[cur].is_dir) return ENOTDIR;
        pos = slash + 1u;
    }
    *idx_out = cur;
    return 0;
}

int ZipFs::stat(const char *path, plyfs::PosixStat *out) {
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (out) {
        const Node &n = nodes_[idx];
        *out = plyfs::PosixStat{};
        out->ino = n.ino;
        out->mode = n.mode;
        out->is_dir = n.is_dir;
        out->is_symlink = n.is_symlink;
        out->nlink = n.is_dir ? 2u : 1u;
        out->size = n.is_dir ? 0u : n.size;
        out->blocks = n.is_dir ? 0u : ((n.size + 511ULL) / 512ULL);
        out->atime_ns = n.atime_ns;
        out->mtime_ns = n.mtime_ns;
        out->ctime_ns = n.ctime_ns;
    }
    return 0;
}

int ZipFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (!nodes_[idx].is_dir) return ENOTDIR;

    const Node &dir = nodes_[idx];
    out->reserve(dir.children.size());
    for (const auto &kv : dir.children) {
        const Node &c = nodes_[kv.second];
        plyfs::PosixDirEntry de;
        de.name = kv.first;
        de.ino = c.ino;
        de.mode = c.mode;
        de.is_dir = c.is_dir;
        de.size = c.is_dir ? 0u : c.size;
        de.atime_ns = c.atime_ns;
        de.mtime_ns = c.mtime_ns;
        de.ctime_ns = c.ctime_ns;
        out->push_back(std::move(de));
    }
    return 0;
}

int ZipFs::open(const char *path, bool writeable, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (writeable) return EROFS;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (nodes_[idx].is_dir) return EISDIR;
    if ((nodes_[idx].flags & kFlagEncrypted) != 0) return EACCES;
    if (!is_supported_method(nodes_[idx].method)) return ENOTSUP;
    auto h = std::make_unique<OpenHandle>();
    h->node_idx = idx;
    *fh_out = h.release();
    return 0;
}

int ZipFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int ZipFs::ensure_data_offset(size_t node_idx, uint64_t *data_offset_out) {
    NodeRuntime &rt = runtime_[node_idx];
    std::lock_guard<std::mutex> lk(rt.mu);
    if (rt.data_offset_ready) {
        *data_offset_out = rt.data_offset;
        return 0;
    }
    const Node &n = nodes_[node_idx];
    const uint64_t fsz = port_->size();
    if (n.lfh_offset > fsz || fsz - n.lfh_offset < 30u) return EIO;
    uint8_t lfh[30]{};
    if (!port_->pread(lfh, sizeof(lfh), n.lfh_offset) || rd32_le(lfh) != kZipLfhSig) {
        return EIO;
    }
    const uint16_t nlen = rd16_le(lfh + 26u);
    const uint16_t elen = rd16_le(lfh + 28u);
    const uint64_t hdr = 30ULL + nlen + elen;
    if (hdr > fsz - n.lfh_offset) return EIO;
    const uint64_t doff = n.lfh_offset + hdr;
    if (n.comp_size > fsz - doff) return EIO;
    rt.data_offset = doff;
    rt.data_offset_ready = true;
    *data_offset_out = doff;
    return 0;
}

int ZipFs::inflate_whole_deflate(uint64_t data_offset,
                                 uint64_t comp_size,
                                 uint64_t uncomp_size,
                                 std::vector<uint8_t> *out) {
    out->assign(static_cast<size_t>(uncomp_size), 0u);
    if (uncomp_size == 0) return 0;

    z_stream zs{};
    if (::inflateInit2(&zs, -MAX_WBITS) != Z_OK) return EIO;

    std::vector<uint8_t> in_buf(64u * 1024u);
    uint64_t comp_rem = comp_size;
    uint64_t comp_off = data_offset;
    size_t out_pos = 0;

    zs.next_out = out->data();
    zs.avail_out = static_cast<uInt>(out->size());

    int rc = 0;
    for (;;) {
        if (zs.avail_in == 0 && comp_rem > 0) {
            const size_t chunk = static_cast<size_t>((std::min<uint64_t>)(in_buf.size(), comp_rem));
            if (!port_->pread(in_buf.data(), chunk, comp_off)) {
                rc = EIO;
                break;
            }
            comp_off += chunk;
            comp_rem -= chunk;
            zs.next_in = in_buf.data();
            zs.avail_in = static_cast<uInt>(chunk);
        }
        const int zret = ::inflate(&zs, Z_NO_FLUSH);
        out_pos = out->size() - static_cast<size_t>(zs.avail_out);
        if (zret == Z_STREAM_END) {
            rc = 0;
            break;
        }
        if (zret == Z_BUF_ERROR && comp_rem == 0 && zs.avail_in == 0) {
            rc = EIO;
            break;
        }
        if (zret != Z_OK && zret != Z_BUF_ERROR) {
            rc = EIO;
            break;
        }
        if (zs.avail_out == 0 && out_pos >= out->size()) {
            // Drain possible trailer edge bytes
            uint8_t drain[16]{};
            zs.next_out = drain;
            zs.avail_out = sizeof(drain);
            const int end_ret = ::inflate(&zs, Z_FINISH);
            if (end_ret != Z_STREAM_END && zs.avail_out == 0) {
                rc = EIO;
                break;
            }
            if (end_ret == Z_STREAM_END) {
                rc = 0;
                break;
            }
        }
    }

    ::inflateEnd(&zs);
    if (rc == 0) {
        out->resize(out_pos);
    } else {
        out->clear();
    }
    return rc;
}

#ifdef PLYFS_HAVE_ZSTD_HEADER
int ZipFs::decompress_whole_zstd(uint64_t data_offset,
                                 uint64_t comp_size,
                                 uint64_t uncomp_size,
                                 std::vector<uint8_t> *out) {
    out->assign(static_cast<size_t>(uncomp_size), 0u);
    if (uncomp_size == 0) return 0;

    ZSTD_DStream *ds = ZSTD_createDStream();
    if (!ds) return ENOMEM;
    if (ZSTD_isError(ZSTD_initDStream(ds))) {
        ZSTD_freeDStream(ds);
        return EIO;
    }

    std::vector<uint8_t> in_buf(ZSTD_DStreamInSize());
    uint64_t comp_rem = comp_size;
    uint64_t comp_off = data_offset;
    ZSTD_inBuffer zin{nullptr, 0, 0};
    ZSTD_outBuffer zout{out->data(), out->size(), 0};
    int rc = 0;

    while (zout.pos < zout.size) {
        if (zin.pos == zin.size) {
            if (comp_rem == 0) {
                rc = EIO;
                break;
            }
            const size_t chunk = static_cast<size_t>((std::min<uint64_t>)(in_buf.size(), comp_rem));
            if (!port_->pread(in_buf.data(), chunk, comp_off)) {
                rc = EIO;
                break;
            }
            comp_off += chunk;
            comp_rem -= chunk;
            zin = ZSTD_inBuffer{in_buf.data(), chunk, 0};
        }
        const size_t zret = ZSTD_decompressStream(ds, &zout, &zin);
        if (ZSTD_isError(zret)) {
            rc = EIO;
            break;
        }
        if (zret == 0) break;
    }

    ZSTD_freeDStream(ds);
    if (rc == 0) {
        out->resize(zout.pos);
    } else {
        out->clear();
    }
    return rc;
}

int ZipFs::read_zstd_streaming(size_t node_idx,
                               uint64_t data_offset,
                               void *buf,
                               size_t size,
                               uint64_t offset,
                               size_t *bytes_read_out) {
    *bytes_read_out = 0;
    const Node &n = nodes_[node_idx];
    NodeRuntime &rt = runtime_[node_idx];
    std::lock_guard<std::mutex> lk(rt.mu);
    if (!rt.zstd_stream) {
        rt.zstd_stream = std::make_unique<ZstdStreamState>();
    }
    ZstdStreamState &st = *rt.zstd_stream;
    if (!st.initialized || st.finished || offset < st.out_pos) {
        if (!st.reset(data_offset, n.comp_size)) return EIO;
    }

    const size_t want = static_cast<size_t>((std::min<uint64_t>)(n.size - offset, size));
    const uint64_t req_end = offset + want;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t copied = 0;

    while (copied < want) {
        if (st.in_pos == st.in_len) {
            if (st.comp_pos >= st.comp_size) {
                st.initialized = false;
                return EIO;
            }
            const size_t chunk = static_cast<size_t>(
                (std::min<uint64_t>)(st.in_buf.size(), st.comp_size - st.comp_pos));
            if (!port_->pread(st.in_buf.data(), chunk, st.comp_offset + st.comp_pos)) {
                st.initialized = false;
                return EIO;
            }
            st.comp_pos += chunk;
            st.in_pos = 0;
            st.in_len = chunk;
        }

        ZSTD_inBuffer zin{st.in_buf.data(), st.in_len, st.in_pos};
        ZSTD_outBuffer zout{st.out_buf.data(), st.out_buf.size(), 0};
        const size_t zret = ZSTD_decompressStream(st.dstream, &zout, &zin);
        st.in_pos = zin.pos;
        if (ZSTD_isError(zret)) {
            st.initialized = false;
            return EIO;
        }
        if (zout.pos > 0) {
            const uint64_t blk_start = st.out_pos;
            const uint64_t blk_end = blk_start + zout.pos;
            if (blk_end > offset && blk_start < req_end) {
                const uint64_t ov_start = (std::max)(blk_start, offset);
                const uint64_t ov_end = (std::min)(blk_end, req_end);
                const size_t copy_n = static_cast<size_t>(ov_end - ov_start);
                std::memcpy(dst + (ov_start - offset),
                            st.out_buf.data() + (ov_start - blk_start),
                            copy_n);
                copied += copy_n;
            }
            st.out_pos = blk_end;
        }
        if (zret == 0) {
            st.finished = true;
            break;
        }
    }

    *bytes_read_out = copied;
    return 0;
}
#endif

int ZipFs::read_node_range(size_t node_idx,
                           void *buf,
                           size_t size,
                           uint64_t offset,
                           size_t *bytes_read_out) {
    if (bytes_read_out) *bytes_read_out = 0;
    if (node_idx >= nodes_.size()) return EBADF;
    const Node &n = nodes_[node_idx];
    if (n.is_dir) return EISDIR;
    if ((n.flags & kFlagEncrypted) != 0) return EACCES;
    if (!is_supported_method(n.method)) return ENOTSUP;
    if (offset >= n.size || size == 0) return 0;

    const size_t want = static_cast<size_t>((std::min<uint64_t>)(n.size - offset, size));
    if (!buf) return EINVAL;

    uint64_t data_offset = 0;
    const int drc = ensure_data_offset(node_idx, &data_offset);
    if (drc != 0) return drc;

    if (n.method == kMethodStore) {
        const size_t safe_want = (offset <= n.comp_size)
            ? static_cast<size_t>((std::min<uint64_t>)(want, n.comp_size - offset))
            : 0u;
        if (safe_want == 0) return 0;
        if (!port_->pread(buf, safe_want, data_offset + offset)) return EIO;
        if (bytes_read_out) *bytes_read_out = safe_want;
        return 0;
    }

    if (n.size <= opts_.small_entry_threshold && n.size <= (64ULL * 1024ULL * 1024ULL)) {
        std::shared_ptr<const std::vector<uint8_t>> cached;
        if (opts_.small_entry_cache_max_bytes > 0) {
            std::lock_guard<std::mutex> lk(cache_mu_);
            small_entry_lru_.get(n.ino, &cached);
        }
        if (!cached) {
            std::vector<uint8_t> raw;
            int crc = ENOTSUP;
            if (n.method == kMethodDeflate) {
                crc = inflate_whole_deflate(data_offset, n.comp_size, n.size, &raw);
            }
#ifdef PLYFS_HAVE_ZSTD_HEADER
            else if (n.method == kMethodZstd) {
                crc = decompress_whole_zstd(data_offset, n.comp_size, n.size, &raw);
            }
#endif
            if (crc != 0) return crc;
            auto ptr = std::make_shared<const std::vector<uint8_t>>(std::move(raw));
            if (opts_.small_entry_cache_max_bytes > 0 && ptr->size() <= opts_.small_entry_cache_max_bytes) {
                std::lock_guard<std::mutex> lk(cache_mu_);
                while (!small_entry_lru_.empty() &&
                       small_cache_bytes_ + ptr->size() > opts_.small_entry_cache_max_bytes) {
                    const bool popped = small_entry_lru_.pop_lru(
                        [&](uint64_t, std::shared_ptr<const std::vector<uint8_t>> &v) {
                            const size_t vsz = v ? v->size() : 0u;
                            small_cache_bytes_ = (small_cache_bytes_ >= vsz) ? (small_cache_bytes_ - vsz) : 0u;
                        });
                    if (!popped) break;
                }
                if (small_cache_bytes_ + ptr->size() <= opts_.small_entry_cache_max_bytes &&
                    !small_entry_lru_.contains(n.ino)) {
                    small_cache_bytes_ += ptr->size();
                    small_entry_lru_.put(n.ino, ptr);
                }
            }
            cached = std::move(ptr);
        }
        if (offset >= cached->size()) return 0;
        const size_t copy_n = (std::min)(want, cached->size() - static_cast<size_t>(offset));
        std::memcpy(buf, cached->data() + offset, copy_n);
        if (bytes_read_out) *bytes_read_out = copy_n;
        return 0;
    }

    if (n.method == kMethodDeflate) {
        std::shared_ptr<DeflateCheckpointReader> reader;
        {
            NodeRuntime &rt = runtime_[node_idx];
            std::lock_guard<std::mutex> lk(rt.mu);
            if (!rt.deflate_reader) {
                rt.deflate_reader = std::make_shared<DeflateCheckpointReader>(
                    port_.get(), data_offset, n.comp_size, n.size, opts_.checkpoint_opts);
            }
            reader = rt.deflate_reader;
        }
        size_t nr = 0;
        if (!reader->read(buf, want, offset, &nr)) return EIO;
        if (bytes_read_out) *bytes_read_out = nr;
        return 0;
    }

#ifdef PLYFS_HAVE_ZSTD_HEADER
    if (n.method == kMethodZstd) {
        size_t nr = 0;
        const int rc = read_zstd_streaming(node_idx, data_offset, buf, want, offset, &nr);
        if (rc == 0 && bytes_read_out) *bytes_read_out = nr;
        return rc;
    }
#endif

    return ENOTSUP;
}

int ZipFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (!fh) return EBADF;
    const auto *h = static_cast<const OpenHandle *>(fh);
    return read_node_range(h->node_idx, buf, size, offset, bytes_read);
}

int ZipFs::readlink(const char *path, std::string *target_out) {
    if (!target_out) return EINVAL;
    target_out->clear();
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    const Node &n = nodes_[idx];
    if (!n.is_symlink) return EINVAL;
    if (n.size == 0) return 0;
    const size_t cap = static_cast<size_t>((std::min<uint64_t>)(n.size, 4096ULL));
    std::string target(cap, '\0');
    size_t nr = 0;
    const int rrc = read_node_range(idx, target.data(), cap, 0, &nr);
    if (rrc != 0) return rrc;
    target.resize(nr);
    *target_out = std::move(target);
    return 0;
}

int ZipFs::statfs(plyfs::PosixStatVfs *out) {
    if (!out) return EINVAL;
    *out = plyfs::PosixStatVfs{};
    out->bsize = 4096;
    out->frsize = 4096;
    out->blocks = (total_uncomp_bytes_ + 4095ULL) / 4096ULL;
    out->bfree = 0;
    out->bavail = 0;
    out->files = nodes_.size();
    out->ffree = 0;
    out->favail = 0;
    out->namemax = 255;
    return 0;
}

int ZipFs::access(const char *path, int mask) {
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    // W_OK == 2 on POSIX and Windows (PLYFS_W_OK)
    if ((mask & 2) != 0) return EROFS;
    return 0;
}

int ZipFs::create(const char *, uint32_t, void **) { return EROFS; }
int ZipFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }
int ZipFs::mkdir(const char *, uint32_t) { return EROFS; }
int ZipFs::unlink(const char *) { return EROFS; }
int ZipFs::rmdir(const char *) { return EROFS; }
int ZipFs::rename(const char *, const char *) { return EROFS; }

void ZipFs::configure_cache(const BackendCacheHints &hints) {
    if (hints.prefer_zero_data_cache || (hints.has_data_cache_mb && hints.data_cache_mb == 0)) {
        std::lock_guard<std::mutex> lk(cache_mu_);
        opts_.small_entry_cache_max_bytes = 0;
        while (!small_entry_lru_.empty()) {
            if (!small_entry_lru_.pop_lru(
                    [](uint64_t, std::shared_ptr<const std::vector<uint8_t>> &) {})) {
                break;
            }
        }
        small_cache_bytes_ = 0;
    } else if (hints.has_data_cache_mb && hints.data_cache_mb > 0) {
        std::lock_guard<std::mutex> lk(cache_mu_);
        opts_.small_entry_cache_max_bytes = hints.data_cache_mb * 1024u * 1024u;
    }
}

} // namespace zip_backend
} // namespace unionfs_backends
