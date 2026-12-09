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
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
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

inline void append_u16_le(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

inline void append_u32_le(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}

inline void append_u64_le(std::vector<uint8_t> &v, uint64_t x) {
    for (int i = 0; i < 8; ++i) {
        v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFFu));
    }
}

inline int64_t current_wall_ns() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

inline void unix_ns_to_dos_datetime(int64_t unix_ns, uint16_t *dos_date_out, uint16_t *dos_time_out) noexcept {
    std::time_t t = static_cast<std::time_t>(unix_ns / 1000000000LL);
    if (t < 315532800) t = 315532800; // 1980-01-01
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &t);
#else
    gmtime_r(&t, &tm_utc);
#endif
    int year = tm_utc.tm_year + 1900;
    if (year < 1980) year = 1980;
    if (year > 2107) year = 2107;
    const uint16_t d = static_cast<uint16_t>(
        ((year - 1980) << 9) | ((tm_utc.tm_mon + 1) << 5) | tm_utc.tm_mday);
    const uint16_t tm_val = static_cast<uint16_t>(
        (tm_utc.tm_hour << 11) | (tm_utc.tm_min << 5) | (tm_utc.tm_sec / 2));
    *dos_date_out = d;
    *dos_time_out = tm_val;
}

#ifdef _WIN32
inline std::wstring utf8_to_wide_zip(const std::string &u8) {
    if (u8.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, u8.data(), static_cast<int>(u8.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, u8.data(), static_cast<int>(u8.size()), out.data(), n);
    return out;
}
#endif

inline void cleanup_stale_plyfs_tmp_siblings(const std::string &backing_utf8_path) noexcept {
    if (backing_utf8_path.empty()) return;
#ifdef _WIN32
    const std::wstring wbase = utf8_to_wide_zip(backing_utf8_path);
    if (wbase.empty()) return;
    const size_t sep = wbase.find_last_of(L"\\/");
    const std::wstring dir = (sep == std::wstring::npos) ? std::wstring() : wbase.substr(0, sep + 1);
    const std::wstring pattern = wbase + L".plyfs-tmp.*";
    WIN32_FIND_DATAW fd{};
    HANDLE fh = ::FindFirstFileW(pattern.c_str(), &fd);
    if (fh == INVALID_HANDLE_VALUE) return;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        const std::wstring full = dir + fd.cFileName;
        // Best-effort: fails safely with sharing violation if still open by another live process.
        (void)::DeleteFileW(full.c_str());
    } while (::FindNextFileW(fh, &fd));
    ::FindClose(fh);
#else
    const size_t sep = backing_utf8_path.find_last_of('/');
    const std::string dir = (sep == std::string::npos) ? std::string(".") : backing_utf8_path.substr(0, sep);
    const std::string fname = (sep == std::string::npos) ? backing_utf8_path : backing_utf8_path.substr(sep + 1);
    const std::string prefix = fname + ".plyfs-tmp.";
    DIR *dp = ::opendir(dir.c_str());
    if (!dp) return;
    while (struct dirent *de = ::readdir(dp)) {
        const std::string name(de->d_name);
        if (name.size() > prefix.size() && name.compare(0, prefix.size(), prefix) == 0) {
            const std::string full = (sep == std::string::npos) ? name : (dir + "/" + name);
            (void)::unlink(full.c_str());
        }
    }
    ::closedir(dp);
#endif
}

struct TempFileWriter {
#ifdef _WIN32
    HANDLE h = INVALID_HANDLE_VALUE;
    std::wstring wpath;
#else
    int fd = -1;
    std::string path;
#endif
    uint64_t offset = 0;

    bool open_new(const std::string &utf8_path) {
#ifdef _WIN32
        wpath = utf8_to_wide_zip(utf8_path);
        if (wpath.empty()) return false;
        h = ::CreateFileW(wpath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
        return h != INVALID_HANDLE_VALUE;
#else
        path = utf8_path;
        fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        return fd >= 0;
#endif
    }

    bool write_all(const void *buf, size_t len) {
        const auto *p = static_cast<const uint8_t *>(buf);
        size_t done = 0;
        while (done < len) {
#ifdef _WIN32
            const DWORD chunk = static_cast<DWORD>((std::min<size_t>)(len - done, 16u * 1024u * 1024u));
            DWORD nw = 0;
            if (!::WriteFile(h, p + done, chunk, &nw, nullptr) || nw == 0) return false;
            done += nw;
#else
            const ssize_t nw = ::write(fd, p + done, len - done);
            if (nw < 0 && errno == EINTR) continue;
            if (nw <= 0) return false;
            done += static_cast<size_t>(nw);
#endif
        }
        offset += len;
        return true;
    }

    bool flush_and_close() {
#ifdef _WIN32
        if (h == INVALID_HANDLE_VALUE) return false;
        const BOOL ok = ::FlushFileBuffers(h);
        ::CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
        return ok != FALSE;
#else
        if (fd < 0) return false;
        const int rc = ::fsync(fd);
        ::close(fd);
        fd = -1;
        return rc == 0;
#endif
    }

    void abort_and_remove() {
#ifdef _WIN32
        if (h != INVALID_HANDLE_VALUE) {
            ::CloseHandle(h);
            h = INVALID_HANDLE_VALUE;
        }
        if (!wpath.empty()) ::DeleteFileW(wpath.c_str());
#else
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
        if (!path.empty()) ::unlink(path.c_str());
#endif
    }

    ~TempFileWriter() {
#ifdef _WIN32
        if (h != INVALID_HANDLE_VALUE) ::CloseHandle(h);
#else
        if (fd >= 0) ::close(fd);
#endif
    }
};

inline bool deflate_raw_buffer(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    if (in.empty()) return true;
    z_stream zs{};
    if (::deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return false;
    }
    const uLong bound = ::deflateBound(&zs, static_cast<uLong>(in.size()));
    out->resize(static_cast<size_t>(bound) + 64u);
    zs.next_in = const_cast<Bytef *>(in.data());
    zs.avail_in = static_cast<uInt>(in.size());
    zs.next_out = out->data();
    zs.avail_out = static_cast<uInt>(out->size());
    const int zrc = ::deflate(&zs, Z_FINISH);
    const size_t total = static_cast<size_t>(zs.total_out);
    ::deflateEnd(&zs);
    if (zrc != Z_STREAM_END) {
        out->clear();
        return false;
    }
    out->resize(total);
    return true;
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
    if (auto *fp = dynamic_cast<FileBlockImagePort *>(port_.get())) {
        if (!fp->is_readonly() && !fp->utf8_path().empty()) {
            writable_ = true;
            backing_utf8_path_ = fp->utf8_path();
            root_utf8_ = backing_utf8_path_;
        }
    }

    Node root;
    root.ino = 1;
    root.is_dir = true;
    root.mode = kUnixIfDir | (writable_ ? 0755u : 0555u);
    nodes_.push_back(std::move(root));

    if (port_ && port_->is_open()) {
        loaded_ = load_archive();
    } else {
        error_ = "ZIP source port is not open";
    }
    if (writable_ && loaded_) {
        cleanup_stale_plyfs_tmp_siblings(backing_utf8_path_);
        for (auto &n : nodes_) {
            if (n.is_dir) {
                n.mode = kUnixIfDir | ((n.mode & 0777u) | 0700u);
            } else if (!n.is_symlink) {
                n.mode = kUnixIfReg | ((n.mode & 0777u) | 0600u);
            }
        }
    }
    runtime_.resize(nodes_.size());
}

ZipFs::~ZipFs() {
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    if (writable_ && loaded_ && archive_dirty_) {
        (void)commit_archive_locked();
    }
}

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
        const uint32_t entry_crc32 = rd32_le(rec + 16u);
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
                        en.crc32 = entry_crc32;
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
                    node.crc32 = is_dir ? 0u : entry_crc32;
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
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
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
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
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
    if (writeable && !writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (nodes_[idx].is_dir) return EISDIR;
    if (!nodes_[idx].staged) {
        if ((nodes_[idx].flags & kFlagEncrypted) != 0) return EACCES;
        if (!is_supported_method(nodes_[idx].method)) return ENOTSUP;
    }
    auto h = std::make_unique<OpenHandle>();
    h->node_idx = idx;
    h->writeable = writeable;
    if (writeable) ++open_write_handles_;
    *fh_out = h.release();
    return 0;
}

int ZipFs::close(void *fh) {
    if (!fh) return 0;
    auto *h = static_cast<OpenHandle *>(fh);
    const bool was_writable = h->writeable;
    delete h;
    if (was_writable) {
        std::lock_guard<std::recursive_mutex> lk(fs_mu_);
        if (open_write_handles_ > 0) --open_write_handles_;
        if (writable_ && archive_dirty_ && open_write_handles_ == 0) {
            return commit_archive_locked();
        }
    }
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
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    if (node_idx >= nodes_.size()) return EBADF;
    const Node &n = nodes_[node_idx];
    if (n.is_dir) return EISDIR;
    if (n.staged) {
        if (offset >= n.staged_data.size() || size == 0) return 0;
        if (!buf) return EINVAL;
        const size_t want = static_cast<size_t>((std::min<uint64_t>)(n.staged_data.size() - offset, size));
        std::memcpy(buf, n.staged_data.data() + offset, want);
        if (bytes_read_out) *bytes_read_out = want;
        return 0;
    }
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
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    *out = plyfs::PosixStatVfs{};
    out->bsize = 4096;
    out->frsize = 4096;
    const uint64_t used_blocks = (total_uncomp_bytes_ + 4095ULL) / 4096ULL;
    if (writable_) {
        constexpr uint64_t kFreeBlocks = 262144ULL; // 1 GiB advertised free space for Explorer/OS copies
        out->blocks = used_blocks + kFreeBlocks;
        out->bfree = kFreeBlocks;
        out->bavail = kFreeBlocks;
        out->files = nodes_.size() + 65536ULL;
        out->ffree = 65536ULL;
        out->favail = 65536ULL;
    } else {
        out->blocks = used_blocks;
        out->bfree = 0;
        out->bavail = 0;
        out->files = nodes_.size();
        out->ffree = 0;
        out->favail = 0;
    }
    out->namemax = 255;
    return 0;
}

int ZipFs::access(const char *path, int mask) {
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    // W_OK == 2 on POSIX and Windows (PLYFS_W_OK)
    if ((mask & 2) != 0 && !writable_) return EROFS;
    return 0;
}

int ZipFs::resolve_parent(const char *path, size_t *parent_idx_out, std::string *leaf_out) const {
    if (!loaded_) return EIO;
    if (!path || !parent_idx_out || !leaf_out) return EINVAL;
    std::string norm;
    if (!plyfs::sanitize_relative_vfs_path(path, &norm, /*enforce_windows_rules=*/false)) {
        return EINVAL;
    }
    if (norm.empty()) return EINVAL;
    const size_t slash = norm.rfind('/');
    if (slash == std::string::npos) {
        *parent_idx_out = 0;
        *leaf_out = std::move(norm);
        return 0;
    }
    const std::string parent_path = norm.substr(0, slash);
    size_t pidx = 0;
    const int rc = resolve_node(parent_path.c_str(), &pidx);
    if (rc != 0) return rc;
    if (!nodes_[pidx].is_dir) return ENOTDIR;
    *parent_idx_out = pidx;
    *leaf_out = norm.substr(slash + 1u);
    return leaf_out->empty() ? EINVAL : 0;
}

int ZipFs::materialize_node_locked(size_t node_idx) {
    if (node_idx >= nodes_.size()) return EBADF;
    Node &n = nodes_[node_idx];
    if (n.is_dir) return EISDIR;
    if (n.staged) return 0;
    if ((n.flags & kFlagEncrypted) != 0) return EACCES;
    if (!is_supported_method(n.method)) return ENOTSUP;
    std::vector<uint8_t> data;
    if (n.size > 0) {
        if (n.size > 512ULL * 1024ULL * 1024ULL) return EFBIG;
        data.resize(static_cast<size_t>(n.size));
        size_t got = 0;
        const int rc = read_node_range(node_idx, data.data(), data.size(), 0, &got);
        if (rc != 0) return rc;
        data.resize(got);
    }
    n.staged_data = std::move(data);
    n.size = n.staged_data.size();
    n.staged = true;
    return 0;
}

int ZipFs::create(const char *path, uint32_t mode, void **fh_out) {
    if (!writable_) return EROFS;
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t pidx = 0;
    std::string leaf;
    const int prc = resolve_parent(path, &pidx, &leaf);
    if (prc != 0) return prc;

    const int64_t now_ns = current_wall_ns();
    auto it = nodes_[pidx].children.find(leaf);
    size_t idx = 0;
    if (it != nodes_[pidx].children.end()) {
        idx = it->second;
        if (nodes_[idx].is_dir) return EISDIR;
        nodes_[idx].staged = true;
        nodes_[idx].staged_data.clear();
        nodes_[idx].size = 0;
        nodes_[idx].mtime_ns = now_ns;
        nodes_[idx].ctime_ns = now_ns;
    } else {
        if (nodes_.size() >= kMaxZipEntries) return ENOSPC;
        Node node;
        node.ino = next_ino_++;
        node.mode = kUnixIfReg | ((mode & 0777u) ? (mode & 0777u) : 0644u);
        node.atime_ns = now_ns;
        node.mtime_ns = now_ns;
        node.ctime_ns = now_ns;
        node.staged = true;
        idx = nodes_.size();
        nodes_.push_back(std::move(node));
        runtime_.emplace_back();
        nodes_[pidx].children.emplace(leaf, idx);
        nodes_[pidx].mtime_ns = now_ns;
    }
    archive_dirty_ = true;
    auto h = std::make_unique<OpenHandle>();
    h->node_idx = idx;
    h->writeable = true;
    ++open_write_handles_;
    *fh_out = h.release();
    return 0;
}

int ZipFs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!writable_) return EROFS;
    if (!fh) return EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    if (!h->writeable) return EBADF;
    if (size == 0) return 0;
    if (!buf) return EINVAL;

    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    const int mrc = materialize_node_locked(h->node_idx);
    if (mrc != 0) return mrc;

    Node &n = nodes_[h->node_idx];
    if (offset > 512ULL * 1024ULL * 1024ULL || size > (512ULL * 1024ULL * 1024ULL) - offset) {
        return EFBIG;
    }
    const size_t end_pos = static_cast<size_t>(offset + size);
    if (end_pos > n.staged_data.size()) {
        n.staged_data.resize(end_pos, 0u);
    }
    std::memcpy(n.staged_data.data() + offset, buf, size);
    n.size = n.staged_data.size();
    const int64_t now_ns = current_wall_ns();
    n.mtime_ns = now_ns;
    n.ctime_ns = now_ns;
    archive_dirty_ = true;
    if (bytes_written) *bytes_written = size;
    return 0;
}

int ZipFs::truncate(const char *path, uint64_t size) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (nodes_[idx].is_dir) return EISDIR;
    if (size > 512ULL * 1024ULL * 1024ULL) return EFBIG;
    const int mrc = materialize_node_locked(idx);
    if (mrc != 0) return mrc;
    Node &n = nodes_[idx];
    n.staged_data.resize(static_cast<size_t>(size), 0u);
    n.size = size;
    const int64_t now_ns = current_wall_ns();
    n.mtime_ns = now_ns;
    n.ctime_ns = now_ns;
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::ftruncate(void *fh, uint64_t size) {
    if (!writable_) return EROFS;
    if (!fh) return EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    if (!h->writeable) return EBADF;
    if (size > 512ULL * 1024ULL * 1024ULL) return EFBIG;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    const int mrc = materialize_node_locked(h->node_idx);
    if (mrc != 0) return mrc;
    Node &n = nodes_[h->node_idx];
    n.staged_data.resize(static_cast<size_t>(size), 0u);
    n.size = size;
    const int64_t now_ns = current_wall_ns();
    n.mtime_ns = now_ns;
    n.ctime_ns = now_ns;
    archive_dirty_ = true;
    return 0;
}

int ZipFs::flush(void *fh) {
    (void)fh;
    if (!writable_) return 0;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    return archive_dirty_ ? commit_archive_locked() : 0;
}

int ZipFs::fsync(void *fh, bool datasync) {
    (void)fh;
    (void)datasync;
    if (!writable_) return 0;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    return archive_dirty_ ? commit_archive_locked() : 0;
}

int ZipFs::chmod(const char *path, uint32_t mode) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    Node &n = nodes_[idx];
    n.mode = (n.mode & kUnixFileTypeMask) | (mode & 0777u);
    n.ctime_ns = current_wall_ns();
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0) return rc;
    Node &n = nodes_[idx];
    if (atime_ns > 0) n.atime_ns = atime_ns;
    if (mtime_ns > 0) n.mtime_ns = mtime_ns;
    n.ctime_ns = current_wall_ns();
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::mkdir(const char *path, uint32_t mode) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t pidx = 0;
    std::string leaf;
    const int prc = resolve_parent(path, &pidx, &leaf);
    if (prc != 0) return prc;
    if (nodes_[pidx].children.count(leaf) != 0) return EEXIST;
    if (nodes_.size() >= kMaxZipEntries) return ENOSPC;

    const int64_t now_ns = current_wall_ns();
    Node dir;
    dir.ino = next_ino_++;
    dir.is_dir = true;
    dir.mode = kUnixIfDir | ((mode & 0777u) ? (mode & 0777u) : 0755u);
    dir.atime_ns = now_ns;
    dir.mtime_ns = now_ns;
    dir.ctime_ns = now_ns;
    const size_t idx = nodes_.size();
    nodes_.push_back(std::move(dir));
    runtime_.emplace_back();
    nodes_[pidx].children.emplace(leaf, idx);
    nodes_[pidx].mtime_ns = now_ns;
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::unlink(const char *path) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t pidx = 0;
    std::string leaf;
    const int prc = resolve_parent(path, &pidx, &leaf);
    if (prc != 0) return prc;
    auto it = nodes_[pidx].children.find(leaf);
    if (it == nodes_[pidx].children.end()) return ENOENT;
    if (nodes_[it->second].is_dir) return EISDIR;
    nodes_[pidx].children.erase(it);
    nodes_[pidx].mtime_ns = current_wall_ns();
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::rmdir(const char *path) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t pidx = 0;
    std::string leaf;
    const int prc = resolve_parent(path, &pidx, &leaf);
    if (prc != 0) return prc;
    auto it = nodes_[pidx].children.find(leaf);
    if (it == nodes_[pidx].children.end()) return ENOENT;
    const size_t idx = it->second;
    if (!nodes_[idx].is_dir) return ENOTDIR;
    if (!nodes_[idx].children.empty()) return ENOTEMPTY;
    nodes_[pidx].children.erase(it);
    nodes_[pidx].mtime_ns = current_wall_ns();
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::rename(const char *from, const char *to) {
    if (!writable_) return EROFS;
    std::lock_guard<std::recursive_mutex> lk(fs_mu_);
    size_t from_pidx = 0, to_pidx = 0;
    std::string from_leaf, to_leaf;
    int rc = resolve_parent(from, &from_pidx, &from_leaf);
    if (rc != 0) return rc;
    rc = resolve_parent(to, &to_pidx, &to_leaf);
    if (rc != 0) return rc;

    auto fit = nodes_[from_pidx].children.find(from_leaf);
    if (fit == nodes_[from_pidx].children.end()) return ENOENT;
    const size_t moved_idx = fit->second;
    if (from_pidx == to_pidx && from_leaf == to_leaf) return 0;

    auto tit = nodes_[to_pidx].children.find(to_leaf);
    if (tit != nodes_[to_pidx].children.end()) {
        const size_t dst_idx = tit->second;
        if (nodes_[moved_idx].is_dir && !nodes_[dst_idx].is_dir) return ENOTDIR;
        if (!nodes_[moved_idx].is_dir && nodes_[dst_idx].is_dir) return EISDIR;
        if (nodes_[dst_idx].is_dir && !nodes_[dst_idx].children.empty()) return ENOTEMPTY;
        nodes_[to_pidx].children.erase(tit);
    }

    nodes_[from_pidx].children.erase(fit);
    nodes_[to_pidx].children.emplace(to_leaf, moved_idx);
    const int64_t now_ns = current_wall_ns();
    nodes_[from_pidx].mtime_ns = now_ns;
    nodes_[to_pidx].mtime_ns = now_ns;
    archive_dirty_ = true;
    return (open_write_handles_ == 0) ? commit_archive_locked() : 0;
}

int ZipFs::commit_archive_locked() {
    if (!writable_ || !archive_dirty_ || backing_utf8_path_.empty()) return 0;

    struct LiveEntry {
        size_t node_idx = 0;
        std::string zip_name;
    };
    std::vector<LiveEntry> entries;
    auto collect = [&](auto &self, size_t dir_idx, const std::string &prefix) -> void {
        for (const auto &kv : nodes_[dir_idx].children) {
            const size_t cidx = kv.second;
            const std::string rel = prefix.empty() ? kv.first : (prefix + "/" + kv.first);
            if (nodes_[cidx].is_dir) {
                entries.push_back({cidx, rel + "/"});
                self(self, cidx, rel);
            } else {
                entries.push_back({cidx, rel});
            }
        }
    };
    collect(collect, 0u, "");

    static std::atomic<uint64_t> g_tmp_seq{1};
    const uint64_t seq = g_tmp_seq.fetch_add(1ULL, std::memory_order_relaxed);
#ifdef _WIN32
    const unsigned long pid = static_cast<unsigned long>(::GetCurrentProcessId());
#else
    const unsigned long pid = static_cast<unsigned long>(::getpid());
#endif
    const std::string tmp_path = backing_utf8_path_ + ".plyfs-tmp." +
                                 std::to_string(pid) + "." + std::to_string(seq);

    TempFileWriter tw;
    if (!tw.open_new(tmp_path)) return EIO;

    struct WrittenRec {
        size_t node_idx = 0;
        std::string zip_name;
        uint64_t lfh_offset = 0;
        uint64_t comp_size = 0;
        uint64_t uncomp_size = 0;
        uint32_t crc32 = 0;
        uint32_t mode = 0;
        int64_t mtime_ns = 0;
        uint16_t method = 0;
        uint16_t flags = 0;
        uint16_t dos_date = 0;
        uint16_t dos_time = 0;
    };
    std::vector<WrittenRec> cd_recs;
    cd_recs.reserve(entries.size());

    std::vector<uint8_t> copy_buf(65536u);
    uint64_t new_total_uncomp = 0;

    for (const auto &e : entries) {
        const Node &n = nodes_[e.node_idx];
        WrittenRec wr{};
        wr.node_idx = e.node_idx;
        wr.zip_name = e.zip_name;
        wr.lfh_offset = tw.offset;
        wr.mode = n.mode;
        wr.mtime_ns = n.mtime_ns ? n.mtime_ns : current_wall_ns();
        unix_ns_to_dos_datetime(wr.mtime_ns, &wr.dos_date, &wr.dos_time);
        wr.flags = kFlagUtf8;

        std::vector<uint8_t> payload_buf;
        uint64_t passthrough_src_off = 0;
        bool use_passthrough = false;

        if (n.is_dir) {
            wr.method = kMethodStore;
            wr.crc32 = 0;
            wr.comp_size = 0;
            wr.uncomp_size = 0;
        } else if (n.staged) {
            wr.uncomp_size = n.staged_data.size();
            wr.crc32 = n.staged_data.empty()
                ? 0u
                : static_cast<uint32_t>(::crc32(0L, n.staged_data.data(),
                                                static_cast<uInt>(n.staged_data.size())));
            std::vector<uint8_t> deflated;
            if (!n.staged_data.empty() && deflate_raw_buffer(n.staged_data, &deflated) &&
                deflated.size() < n.staged_data.size()) {
                wr.method = kMethodDeflate;
                payload_buf = std::move(deflated);
            } else {
                wr.method = kMethodStore;
                payload_buf = n.staged_data;
            }
            wr.comp_size = payload_buf.size();
        } else {
            // Zero-recompression passthrough of untouched entry directly from existing port_
            uint64_t doff = 0;
            if (ensure_data_offset(e.node_idx, &doff) != 0) {
                tw.abort_and_remove();
                return EIO;
            }
            wr.method = n.method;
            wr.flags = static_cast<uint16_t>((n.flags & ~0x0008u) | kFlagUtf8);
            wr.crc32 = n.crc32;
            wr.comp_size = n.comp_size;
            wr.uncomp_size = n.size;
            passthrough_src_off = doff;
            use_passthrough = true;
        }
        new_total_uncomp += wr.uncomp_size;

        // Build Local File Header (+ 0x5455 UTC mtime extra + optional ZIP64 extra)
        const bool need_z64_sizes = (wr.comp_size >= 0xFFFFFFFFULL || wr.uncomp_size >= 0xFFFFFFFFULL);
        std::vector<uint8_t> extra;
        if (need_z64_sizes) {
            append_u16_le(extra, 0x0001u);
            append_u16_le(extra, 16u);
            append_u64_le(extra, wr.uncomp_size);
            append_u64_le(extra, wr.comp_size);
        }
        const uint32_t unix_sec = static_cast<uint32_t>(
            (wr.mtime_ns > 0) ? (wr.mtime_ns / 1000000000LL) : 0LL);
        append_u16_le(extra, 0x5455u);
        append_u16_le(extra, 5u);
        extra.push_back(0x01u);
        append_u32_le(extra, unix_sec);

        const uint16_t ver_needed = (need_z64_sizes) ? 45u : (wr.method == kMethodZstd ? 63u : 20u);
        std::vector<uint8_t> lfh;
        lfh.reserve(30u + wr.zip_name.size() + extra.size());
        append_u32_le(lfh, kZipLfhSig);
        append_u16_le(lfh, ver_needed);
        append_u16_le(lfh, wr.flags);
        append_u16_le(lfh, wr.method);
        append_u16_le(lfh, wr.dos_time);
        append_u16_le(lfh, wr.dos_date);
        append_u32_le(lfh, wr.crc32);
        append_u32_le(lfh, need_z64_sizes ? 0xFFFFFFFFu : static_cast<uint32_t>(wr.comp_size));
        append_u32_le(lfh, need_z64_sizes ? 0xFFFFFFFFu : static_cast<uint32_t>(wr.uncomp_size));
        append_u16_le(lfh, static_cast<uint16_t>(wr.zip_name.size()));
        append_u16_le(lfh, static_cast<uint16_t>(extra.size()));
        lfh.insert(lfh.end(), wr.zip_name.begin(), wr.zip_name.end());
        lfh.insert(lfh.end(), extra.begin(), extra.end());

        if (!tw.write_all(lfh.data(), lfh.size())) {
            tw.abort_and_remove();
            return EIO;
        }
        if (use_passthrough) {
            uint64_t rem = wr.comp_size;
            uint64_t src_pos = passthrough_src_off;
            while (rem > 0) {
                const size_t chunk = static_cast<size_t>((std::min<uint64_t>)(copy_buf.size(), rem));
                if (!port_->pread(copy_buf.data(), chunk, src_pos) ||
                    !tw.write_all(copy_buf.data(), chunk)) {
                    tw.abort_and_remove();
                    return EIO;
                }
                src_pos += chunk;
                rem -= chunk;
            }
        } else if (!payload_buf.empty()) {
            if (!tw.write_all(payload_buf.data(), payload_buf.size())) {
                tw.abort_and_remove();
                return EIO;
            }
        }
        cd_recs.push_back(std::move(wr));
    }

    // Write Central Directory
    const uint64_t cd_offset = tw.offset;
    for (const auto &wr : cd_recs) {
        const bool need_z64_u = wr.uncomp_size >= 0xFFFFFFFFULL;
        const bool need_z64_c = wr.comp_size >= 0xFFFFFFFFULL;
        const bool need_z64_o = wr.lfh_offset >= 0xFFFFFFFFULL;
        std::vector<uint8_t> extra;
        if (need_z64_u || need_z64_c || need_z64_o) {
            std::vector<uint8_t> z64;
            if (need_z64_u) append_u64_le(z64, wr.uncomp_size);
            if (need_z64_c) append_u64_le(z64, wr.comp_size);
            if (need_z64_o) append_u64_le(z64, wr.lfh_offset);
            append_u16_le(extra, 0x0001u);
            append_u16_le(extra, static_cast<uint16_t>(z64.size()));
            extra.insert(extra.end(), z64.begin(), z64.end());
        }
        const uint32_t unix_sec = static_cast<uint32_t>(
            (wr.mtime_ns > 0) ? (wr.mtime_ns / 1000000000LL) : 0LL);
        append_u16_le(extra, 0x5455u);
        append_u16_le(extra, 5u);
        extra.push_back(0x01u);
        append_u32_le(extra, unix_sec);

        const uint16_t ver_needed = (need_z64_u || need_z64_c || need_z64_o) ? 45u
                                  : (wr.method == kMethodZstd ? 63u : 20u);
        const uint16_t ver_made = static_cast<uint16_t>((3u << 8) | ver_needed); // Unix + version
        const uint32_t ext_attr = (wr.mode << 16) | (nodes_[wr.node_idx].is_dir ? 0x10u : 0u);

        std::vector<uint8_t> cd;
        cd.reserve(46u + wr.zip_name.size() + extra.size());
        append_u32_le(cd, kZipCdSig);
        append_u16_le(cd, ver_made);
        append_u16_le(cd, ver_needed);
        append_u16_le(cd, wr.flags);
        append_u16_le(cd, wr.method);
        append_u16_le(cd, wr.dos_time);
        append_u16_le(cd, wr.dos_date);
        append_u32_le(cd, wr.crc32);
        append_u32_le(cd, need_z64_c ? 0xFFFFFFFFu : static_cast<uint32_t>(wr.comp_size));
        append_u32_le(cd, need_z64_u ? 0xFFFFFFFFu : static_cast<uint32_t>(wr.uncomp_size));
        append_u16_le(cd, static_cast<uint16_t>(wr.zip_name.size()));
        append_u16_le(cd, static_cast<uint16_t>(extra.size()));
        append_u16_le(cd, 0u); // comment len
        append_u16_le(cd, 0u); // disk start
        append_u16_le(cd, 0u); // internal attr
        append_u32_le(cd, ext_attr);
        append_u32_le(cd, need_z64_o ? 0xFFFFFFFFu : static_cast<uint32_t>(wr.lfh_offset));
        cd.insert(cd.end(), wr.zip_name.begin(), wr.zip_name.end());
        cd.insert(cd.end(), extra.begin(), extra.end());

        if (!tw.write_all(cd.data(), cd.size())) {
            tw.abort_and_remove();
            return EIO;
        }
    }
    const uint64_t cd_size = tw.offset - cd_offset;
    const uint64_t n_entries = cd_recs.size();
    const bool need_z64_eocd = (n_entries >= 0xFFFFu || cd_size >= 0xFFFFFFFFULL || cd_offset >= 0xFFFFFFFFULL);

    if (need_z64_eocd) {
        const uint64_t z64_eocd_off = tw.offset;
        std::vector<uint8_t> z64_eocd;
        append_u32_le(z64_eocd, kZip64EocdSig);
        append_u64_le(z64_eocd, 44ULL);
        append_u16_le(z64_eocd, static_cast<uint16_t>((3u << 8) | 45u));
        append_u16_le(z64_eocd, 45u);
        append_u32_le(z64_eocd, 0u);
        append_u32_le(z64_eocd, 0u);
        append_u64_le(z64_eocd, n_entries);
        append_u64_le(z64_eocd, n_entries);
        append_u64_le(z64_eocd, cd_size);
        append_u64_le(z64_eocd, cd_offset);
        if (!tw.write_all(z64_eocd.data(), z64_eocd.size())) {
            tw.abort_and_remove();
            return EIO;
        }
        std::vector<uint8_t> loc;
        append_u32_le(loc, kZip64LocatorSig);
        append_u32_le(loc, 0u);
        append_u64_le(loc, z64_eocd_off);
        append_u32_le(loc, 1u);
        if (!tw.write_all(loc.data(), loc.size())) {
            tw.abort_and_remove();
            return EIO;
        }
    }

    std::vector<uint8_t> eocd;
    append_u32_le(eocd, kZipEocdSig);
    append_u16_le(eocd, 0u);
    append_u16_le(eocd, 0u);
    append_u16_le(eocd, n_entries >= 0xFFFFu ? 0xFFFFu : static_cast<uint16_t>(n_entries));
    append_u16_le(eocd, n_entries >= 0xFFFFu ? 0xFFFFu : static_cast<uint16_t>(n_entries));
    append_u32_le(eocd, cd_size >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<uint32_t>(cd_size));
    append_u32_le(eocd, cd_offset >= 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<uint32_t>(cd_offset));
    append_u16_le(eocd, 0u);
    if (!tw.write_all(eocd.data(), eocd.size()) || !tw.flush_and_close()) {
        tw.abort_and_remove();
        return EIO;
    }

    // Atomically swap sibling temp archive into place
    port_.reset();
    bool replaced = false;
#ifdef _WIN32
    const std::wstring wtmp = utf8_to_wide_zip(tmp_path);
    const std::wstring wdst = utf8_to_wide_zip(backing_utf8_path_);
    for (int attempt = 0; attempt < 6; ++attempt) {
        if (::MoveFileExW(wtmp.c_str(), wdst.c_str(),
                          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
            replaced = true;
            break;
        }
        const DWORD err = ::GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            break;
        }
        ::Sleep(static_cast<DWORD>((attempt + 1) * 15));
    }
    if (!replaced) {
        ::DeleteFileW(wtmp.c_str());
    }
#else
    replaced = (::rename(tmp_path.c_str(), backing_utf8_path_.c_str()) == 0);
    if (!replaced) {
        ::unlink(tmp_path.c_str());
    }
#endif
    port_ = std::make_unique<FileBlockImagePort>(backing_utf8_path_, false);
    if (!replaced || !port_ || !port_->is_open()) {
        return EIO;
    }

    // Refresh node LFH offsets, clear staging buffers & caches
    for (const auto &wr : cd_recs) {
        Node &n = nodes_[wr.node_idx];
        n.lfh_offset = wr.lfh_offset;
        n.comp_size = wr.comp_size;
        n.size = wr.uncomp_size;
        n.crc32 = wr.crc32;
        n.method = wr.method;
        n.flags = wr.flags;
        n.staged = false;
        n.staged_data.clear();
        n.staged_data.shrink_to_fit();
    }
    for (auto &rt : runtime_) {
        std::lock_guard<std::mutex> rlk(rt.mu);
        rt.data_offset_ready = false;
        rt.data_offset = 0;
        rt.deflate_reader.reset();
        rt.zstd_stream.reset();
    }
    {
        std::lock_guard<std::mutex> clk(cache_mu_);
        while (!small_entry_lru_.empty()) {
            if (!small_entry_lru_.pop_lru(
                    [](uint64_t, std::shared_ptr<const std::vector<uint8_t>> &) {})) {
                break;
            }
        }
        small_cache_bytes_ = 0;
    }
    total_uncomp_bytes_ = new_total_uncomp;
    archive_dirty_ = false;
    return 0;
}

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
