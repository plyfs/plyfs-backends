/**
 * @file archive_basic_backend.cpp
 *
 * archive-basic — 纯 MIT 轻量化归档只读后端实现（M1.1）。
 *
 * 特性：
 *   1. 原生纯 MIT ZIP（Store=0 / Deflate=8 via zlib，含 EOCD/ZIP64 与隐式目录）；
 *   2. 原生纯 MIT TAR（USTAR / PAX 扩展头 path+size / GNU LongName 'L' / base-256）；
 *   3. 严格路径与边界防护（过滤 `/abs`、`C:\`、`..`、控制字符，限制长度与条目数）；
 *   4. 可选运行时 `LoadLibraryW(L"libarchive-13.dll")` 回退，找不到绝不硬失败；
 *   5. 全只读语义，所有写/稀疏 COW/快照方法一律返回 EROFS。
 */

#include "archive_basic_backend.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bzlib.h>
#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <limits>
#include <list>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace archive_basic {

namespace {

constexpr size_t kMaxArchivePathChars = 4096;
constexpr size_t kMaxArchivePathDepth = 128;
constexpr size_t kMaxArchiveEntries = 1000000;
constexpr size_t kMaxTarHeaders = 2000000;
constexpr size_t kMaxCentralDirBytes = 64u * 1024u * 1024u;
constexpr size_t kMaxDeflateCacheEntryBytes = 8u * 1024u * 1024u;
constexpr size_t kMaxDeflateCacheTotalBytes = 16u * 1024u * 1024u;
constexpr size_t kMaxZipCompressedEntryCacheBytes = 32u * 1024u * 1024u;
constexpr uint64_t kMemTarThresholdBytes = 64ULL * 1024ULL * 1024ULL;
constexpr uint64_t kSoftWarnCompressedTarBytes = 16ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxLzmaDecoderMemBytes = 64ULL * 1024ULL * 1024ULL;
constexpr uint64_t kEpochDiff100Ns = 116444736000000000ULL;

bool pread_handle_exact(HANDLE file,
                        uint64_t file_size,
                        uint64_t offset,
                        void *buf,
                        size_t size) noexcept {
    if (size == 0) return true;
    if (file == INVALID_HANDLE_VALUE || offset > file_size || size > file_size - offset)
        return false;

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const size_t rem = size - done;
        const DWORD to_read = static_cast<DWORD>(
            std::min<size_t>(rem, static_cast<size_t>(1024u * 1024u)));
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ev) return false;

        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>((cur >> 32) & 0xFFFFFFFFULL);
        ov.hEvent = ev;

        DWORD rd = 0;
        BOOL ok = ReadFile(file, dst + done, to_read, &rd, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                ok = GetOverlappedResult(file, &ov, &rd, TRUE);
            }
        }
        CloseHandle(ev);
        if (!ok || rd == 0) return false;
        done += static_cast<size_t>(rd);
    }
    return true;
}

std::string make_conversion_advice(const char *reason) {
    return std::string(reason) +
        " Recommended random-access conversion commands: "
        "\"mksquashfs <dir> out.squashfs -comp zstd\", "
        "\"mkfs.erofs -zlz4hc out.erofs <dir>\", "
        "\"mkdwarfs -i <dir> -o out.dwarfs\" (Full-GPL), "
        "\"7z a -tzip -mx=0 out.zip <dir>\" (Store ZIP), or "
        "\"tar -cf out.tar -C <dir> .\". "
        "(Indexed random-read support for selected solid archive formats is under active development.)";
}

inline uint16_t rd16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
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

uint64_t unix_sec_to_filetime(int64_t sec) noexcept {
    if (sec <= 0) return 0;
    const uint64_t ticks = (static_cast<uint64_t>(sec) * 10000000ULL) + kEpochDiff100Ns;
    return ticks;
}

uint64_t dos_datetime_to_filetime(uint16_t dos_date, uint16_t dos_time) noexcept {
    if (dos_date == 0 && dos_time == 0) return 0;
    FILETIME local_ft{};
    if (!DosDateTimeToFileTime(dos_date, dos_time, &local_ft))
        return 0;
    FILETIME utc_ft{};
    if (!LocalFileTimeToFileTime(&local_ft, &utc_ft))
        utc_ft = local_ft;
    return (static_cast<uint64_t>(utc_ft.dwHighDateTime) << 32) |
           static_cast<uint64_t>(utc_ft.dwLowDateTime);
}

std::wstring to_lower_ascii_and_unicode(const std::wstring &s) {
    if (s.empty()) return {};
    std::wstring out = s;
    for (wchar_t &c : out) {
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<wchar_t>(c - L'A' + L'a');
        } else if (c >= 0x80) {
            c = static_cast<wchar_t>(std::towlower(static_cast<wint_t>(c)));
        }
    }
    return out;
}

std::wstring decode_with_windows_codepage(const char *bytes, int n, UINT cp) {
    if (!bytes || n <= 0) return {};
    if (cp != CP_UTF8 && cp != CP_ACP && !IsValidCodePage(cp)) return {};
    if (cp == CP_UTF8 || cp == 932 || cp == 936 || cp == 949 || cp == 950 || cp == CP_ACP) {
        const int wlen = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, bytes, n, nullptr, 0);
        if (wlen > 0) {
            std::wstring out(static_cast<size_t>(wlen), L'\0');
            MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, bytes, n, out.data(), wlen);
            return out;
        }
        if (cp == CP_UTF8) return {};
    }
    const int wlen = MultiByteToWideChar(cp, 0, bytes, n, nullptr, 0);
    if (wlen > 0) {
        std::wstring out(static_cast<size_t>(wlen), L'\0');
        MultiByteToWideChar(cp, 0, bytes, n, out.data(), wlen);
        return out;
    }
    return {};
}

std::wstring decode_archive_bytes_to_wide(const char *bytes,
                                          size_t len,
                                          bool force_utf8,
                                          uint32_t fallback_codepage = 0) {
    return archive_basic::decode_entry_name(bytes, len, force_utf8, fallback_codepage);
}

bool is_reserved_windows_segment(const std::wstring &seg) noexcept {
    if (seg.empty()) return true;
    for (wchar_t c : seg) {
        if (static_cast<uint32_t>(c) < 0x20u) return true;
        switch (c) {
        case L'<':
        case L'>':
        case L':':
        case L'"':
        case L'|':
        case L'?':
        case L'*':
            return true;
        default:
            break;
        }
    }
    if (seg != L"." && seg != L".." && (seg.back() == L' ' || seg.back() == L'.')) {
        return true;
    }
    const size_t dot = seg.find(L'.');
    const std::wstring stem = (dot == std::wstring::npos) ? seg : seg.substr(0, dot);
    auto ascii_ieq = [](const std::wstring &a, const wchar_t *b) noexcept {
        size_t i = 0;
        while (i < a.size() && b[i] != L'\0') {
            wchar_t ca = a[i];
            if (ca >= L'a' && ca <= L'z') ca = static_cast<wchar_t>(ca - L'a' + L'A');
            if (ca != b[i]) return false;
            ++i;
        }
        return i == a.size() && b[i] == L'\0';
    };
    static constexpr const wchar_t *kReserved[] = {
        L"CON", L"PRN", L"AUX", L"NUL",
        L"COM1", L"COM2", L"COM3", L"COM4", L"COM5", L"COM6", L"COM7", L"COM8", L"COM9",
        L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9"
    };
    for (const wchar_t *r : kReserved) {
        if (ascii_ieq(stem, r)) return true;
    }
    return false;
}

// 归档内部条目路径严格规范化：拒绝绝对路径、盘符、.. 路径逃逸、控制字符与 Windows 保留名。
// 返回 false 表示恶意/非法路径（应忽略，不能写入索引树）。
// out_is_root=true 表示条目本身为 "." 或 "./"（无需报错也不插入）。
bool sanitize_archive_entry_path(const std::wstring &raw,
                                 std::vector<std::wstring> *segments_out,
                                 bool *trailing_slash_out,
                                 bool *out_is_root) {
    segments_out->clear();
    *trailing_slash_out = false;
    *out_is_root = false;

    if (raw.empty() || raw.size() > kMaxArchivePathChars)
        return false;

    for (wchar_t c : raw) {
        if (static_cast<uint32_t>(c) < 0x20u) return false;
    }

    size_t start = 0;
    // 跳过标准 tar 相对前缀 "./" 或 ".\\"
    while (start + 1 < raw.size() && raw[start] == L'.' &&
           (raw[start + 1] == L'/' || raw[start + 1] == L'\\')) {
        start += 2;
        while (start < raw.size() && (raw[start] == L'/' || raw[start] == L'\\'))
            ++start;
    }

    if (start == 0) {
        // 未剥离 "./" 时，任何前导 "/" 或 "\\" 均视为绝对路径拒绝
        if (raw[0] == L'/' || raw[0] == L'\\')
            return false;
    }
    if (start >= raw.size() || (raw.size() - start == 1 && raw[start] == L'.')) {
        *out_is_root = true;
        return true;
    }

    // 拒绝 Windows 盘符前缀（如 C:\evil 或 C:foo）
    if (raw.size() - start >= 2 &&
        ((raw[start] >= L'A' && raw[start] <= L'Z') ||
         (raw[start] >= L'a' && raw[start] <= L'z')) &&
        raw[start + 1] == L':') {
        return false;
    }

    *trailing_slash_out = (raw.back() == L'/' || raw.back() == L'\\');

    size_t i = start;
    while (i < raw.size()) {
        while (i < raw.size() && (raw[i] == L'/' || raw[i] == L'\\'))
            ++i;
        if (i >= raw.size()) break;
        size_t j = i;
        while (j < raw.size() && raw[j] != L'/' && raw[j] != L'\\')
            ++j;
        const std::wstring seg = raw.substr(i, j - i);
        if (seg == L".." || is_reserved_windows_segment(seg)) {
            segments_out->clear();
            return false;
        }
        if (seg != L".") {
            if (segments_out->size() >= kMaxArchivePathDepth) {
                segments_out->clear();
                return false;
            }
            segments_out->push_back(seg);
        }
        i = j;
    }

    if (segments_out->empty()) {
        *out_is_root = true;
    }
    return true;
}

// 查询路径解析：允许前导 "\" 或 "/"，过滤 "."，遇到 ".."、控制字符或保留名返回 false（EINVAL）。
bool split_query_path(const std::wstring &rel, std::vector<std::wstring> *segments_out) {
    segments_out->clear();
    if (rel.size() > kMaxArchivePathChars) return false;
    for (wchar_t c : rel) {
        if (static_cast<uint32_t>(c) < 0x20u) return false;
    }
    if (rel.size() >= 2 && (rel[0] == L'\\' || rel[0] == L'/') &&
        (rel[1] == L'\\' || rel[1] == L'/')) {
        return false;
    }
    size_t i = 0;
    while (i < rel.size()) {
        while (i < rel.size() && (rel[i] == L'/' || rel[i] == L'\\'))
            ++i;
        if (i >= rel.size()) break;
        size_t j = i;
        while (j < rel.size() && rel[j] != L'/' && rel[j] != L'\\')
            ++j;
        const std::wstring seg = rel.substr(i, j - i);
        if (seg == L".." || is_reserved_windows_segment(seg)) {
            segments_out->clear();
            return false;
        }
        if (i <= 1 && seg.size() >= 2 &&
            ((seg[0] >= L'A' && seg[0] <= L'Z') || (seg[0] >= L'a' && seg[0] <= L'z')) &&
            seg[1] == L':') {
            segments_out->clear();
            return false;
        }
        if (seg != L".") {
            if (segments_out->size() >= kMaxArchivePathDepth) {
                segments_out->clear();
                return false;
            }
            segments_out->push_back(seg);
        }
        i = j;
    }
    return true;
}

enum class NodeKind : uint8_t {
    Zip = 0,
    Tar = 1,
    Libarchive = 2,
};

struct EntryNode {
    std::wstring name;
    bool is_directory = false;
    uint64_t size = 0;
    uint64_t creation_time = 0;
    uint64_t last_access_time = 0;
    uint64_t last_write_time = 0;

    NodeKind kind = NodeKind::Zip;
    // ZIP 元数据
    uint16_t zip_method = 0;
    uint64_t zip_comp_size = 0;
    uint64_t zip_lfh_offset = 0;
    // ZIP LFH 解析后缓存 / TAR 构造时填充
    uint64_t data_offset = 0;
    bool data_offset_valid = false;
    // libarchive 回退原始路径 key（匹配 archive_entry_pathname_w 的归一化路径）
    std::wstring libarchive_match_rel;

    std::vector<size_t> children;
    std::unordered_map<std::wstring, size_t> children_ci;
};

class InflateGuard {
public:
    explicit InflateGuard(z_stream *zs) noexcept : zs_(zs), active_(false) {}
    void activate() noexcept { active_ = true; }
    ~InflateGuard() {
        if (active_ && zs_) inflateEnd(zs_);
    }
    InflateGuard(const InflateGuard &) = delete;
    InflateGuard &operator=(const InflateGuard &) = delete;
private:
    z_stream *zs_;
    bool active_;
};

class Bz2Guard {
public:
    explicit Bz2Guard(bz_stream *bz) noexcept : bz_(bz), active_(false) {}
    void activate() noexcept { active_ = true; }
    void deactivate() noexcept { active_ = false; }
    ~Bz2Guard() {
        if (active_ && bz_) BZ2_bzDecompressEnd(bz_);
    }
    Bz2Guard(const Bz2Guard &) = delete;
    Bz2Guard &operator=(const Bz2Guard &) = delete;
private:
    bz_stream *bz_;
    bool active_;
};

enum class StreamCodec : uint8_t {
    None = 0,
    Gzip = 1,
    Zstd = 2,
    Xz = 3,
    Bzip2 = 4,
    RawDeflate = 5,
};

// O(1) 内存、零临时落盘的有界流式解压读取器（服务压缩 TAR 与超大 ZIP 条目游标）
struct BoundedStreamReader {
    HANDLE file = INVALID_HANDLE_VALUE;
    uint64_t file_size = 0;
    uint64_t base_offset = 0;
    uint64_t stream_size = 0;
    StreamCodec codec = StreamCodec::None;

    uint64_t in_pos = 0;
    uint64_t out_pos = 0;
    bool eof = false;
    bool failed = false;
    bool need_member_reset = false;
    std::string error;

    z_stream zs{};
    bool zs_active = false;
    ZSTD_DStream *zds = nullptr;
    lzma_stream xz = LZMA_STREAM_INIT;
    bool xz_active = false;
    bz_stream bz{};
    bool bz_active = false;

    std::vector<uint8_t> in_chunk;
    ZSTD_inBuffer zin{nullptr, 0, 0};
    std::vector<uint8_t> pending;
    size_t pending_off = 0;

    BoundedStreamReader() = default;
    ~BoundedStreamReader() { cleanup(); }

    BoundedStreamReader(const BoundedStreamReader &) = delete;
    BoundedStreamReader &operator=(const BoundedStreamReader &) = delete;

    bool initialized() const noexcept { return codec != StreamCodec::None && file != INVALID_HANDLE_VALUE; }

    void cleanup() noexcept {
        if (zs_active) {
            inflateEnd(&zs);
            zs_active = false;
        }
        std::memset(&zs, 0, sizeof(zs));
        if (zds) {
            ZSTD_freeDStream(zds);
            zds = nullptr;
        }
        if (xz_active) {
            lzma_end(&xz);
            xz_active = false;
        }
        xz = LZMA_STREAM_INIT;
        if (bz_active) {
            BZ2_bzDecompressEnd(&bz);
            bz_active = false;
        }
        std::memset(&bz, 0, sizeof(bz));
        zin = ZSTD_inBuffer{nullptr, 0, 0};
        pending.clear();
        pending_off = 0;
        need_member_reset = false;
    }

    bool init(HANDLE h, uint64_t fsz, uint64_t base_off, uint64_t comp_len, StreamCodec c) {
        cleanup();
        file = h;
        file_size = fsz;
        base_offset = base_off;
        stream_size = comp_len;
        codec = c;
        return reset();
    }

    bool reset() {
        cleanup();
        in_pos = 0;
        out_pos = 0;
        eof = false;
        failed = false;
        error.clear();
        if (in_chunk.size() != 65536u) in_chunk.resize(65536u);

        switch (codec) {
        case StreamCodec::Gzip:
            if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
                failed = true;
                error = "failed to initialize gzip decoder";
                return false;
            }
            zs_active = true;
            return true;
        case StreamCodec::RawDeflate:
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
                failed = true;
                error = "failed to initialize raw deflate decoder";
                return false;
            }
            zs_active = true;
            return true;
        case StreamCodec::Zstd:
            zds = ZSTD_createDStream();
            if (!zds) {
                failed = true;
                error = "failed to create zstd decoder";
                return false;
            }
            return true;
        case StreamCodec::Xz:
            xz = LZMA_STREAM_INIT;
            if (lzma_stream_decoder(&xz, kMaxLzmaDecoderMemBytes, LZMA_CONCATENATED) != LZMA_OK) {
                failed = true;
                error = "failed to initialize xz decoder";
                return false;
            }
            xz_active = true;
            return true;
        case StreamCodec::Bzip2:
            if (BZ2_bzDecompressInit(&bz, 0, 0) != BZ_OK) {
                failed = true;
                error = "failed to initialize bzip2 decoder";
                return false;
            }
            bz_active = true;
            return true;
        default:
            failed = true;
            error = "unsupported stream codec";
            return false;
        }
    }

    size_t read_some(uint8_t *dst, size_t max_bytes) {
        if (max_bytes == 0) return 0;
        while (pending_off >= pending.size()) {
            if (eof || failed) return 0;
            if (!produce_chunk()) return 0;
        }
        const size_t avail = pending.size() - pending_off;
        const size_t take = std::min(avail, max_bytes);
        if (take > 0) {
            std::memcpy(dst, pending.data() + pending_off, take);
            pending_off += take;
            out_pos += take;
        }
        return take;
    }

    bool read_exact(void *dst, size_t len) {
        uint8_t *p = static_cast<uint8_t *>(dst);
        size_t done = 0;
        while (done < len) {
            const size_t n = read_some(p + done, len - done);
            if (n == 0) return false;
            done += n;
        }
        return true;
    }

    bool skip_exact(uint64_t len) {
        uint64_t rem = len;
        while (rem > 0) {
            if (pending_off < pending.size()) {
                const size_t avail = pending.size() - pending_off;
                const size_t take = static_cast<size_t>(std::min<uint64_t>(avail, rem));
                pending_off += take;
                out_pos += take;
                rem -= take;
                continue;
            }
            if (eof || failed) return false;
            if (!produce_chunk()) return false;
        }
        return true;
    }

private:
    bool refill_in_window(uint8_t **ptr_io, size_t *avail_io, size_t min_want) {
        if (*avail_io >= min_want || in_pos >= stream_size) return true;
        const size_t rem = *avail_io;
        if (rem > 0 && *ptr_io != in_chunk.data()) {
            std::memmove(in_chunk.data(), *ptr_io, rem);
        }
        const size_t take = static_cast<size_t>(
            std::min<uint64_t>(in_chunk.size() - rem, stream_size - in_pos));
        if (take > 0 && !pread_handle_exact(file, file_size, base_offset + in_pos, in_chunk.data() + rem, take)) {
            failed = true;
            error = "failed to read compressed archive stream";
            return false;
        }
        in_pos += take;
        *ptr_io = in_chunk.data();
        *avail_io = rem + take;
        return true;
    }

    bool produce_chunk() {
        pending.clear();
        pending_off = 0;
        uint8_t out_chunk[65536];

        while (!eof && !failed) {
            if (codec == StreamCodec::Gzip || codec == StreamCodec::RawDeflate) {
                if (need_member_reset) {
                    uint8_t *p = zs.next_in;
                    size_t av = zs.avail_in;
                    if (!refill_in_window(&p, &av, 2)) return false;
                    zs.next_in = p;
                    zs.avail_in = static_cast<uInt>(av);
                    if (codec == StreamCodec::Gzip && av >= 2 && p[0] == 0x1Fu && p[1] == 0x8Bu) {
                        if (inflateReset2(&zs, 16 + MAX_WBITS) != Z_OK) {
                            failed = true;
                            error = "failed to reset gzip stream decoder";
                            return false;
                        }
                        need_member_reset = false;
                    } else {
                        eof = true;
                        return false;
                    }
                }
                if (zs.avail_in == 0 && in_pos < stream_size) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(in_chunk.size(), stream_size - in_pos));
                    if (!pread_handle_exact(file, file_size, base_offset + in_pos, in_chunk.data(), take)) {
                        failed = true;
                        error = "failed to read deflate/gzip stream";
                        return false;
                    }
                    in_pos += take;
                    zs.next_in = in_chunk.data();
                    zs.avail_in = static_cast<uInt>(take);
                }
                zs.next_out = out_chunk;
                zs.avail_out = static_cast<uInt>(sizeof(out_chunk));
                const int rc = inflate(&zs, Z_NO_FLUSH);
                const size_t produced = sizeof(out_chunk) - zs.avail_out;
                if (produced > 0) pending.assign(out_chunk, out_chunk + produced);
                if (rc == Z_STREAM_END) {
                    if (codec == StreamCodec::Gzip && (zs.avail_in > 0 || in_pos < stream_size)) {
                        need_member_reset = true;
                        if (produced == 0) continue;
                    } else {
                        eof = true;
                    }
                    return produced > 0;
                }
                if (rc != Z_OK && rc != Z_BUF_ERROR) {
                    failed = true;
                    error = "malformed gzip/deflate stream";
                    return false;
                }
                if (produced > 0) return true;
                if (zs.avail_in == 0 && in_pos >= stream_size) {
                    failed = true;
                    error = "truncated gzip/deflate stream";
                    return false;
                }
            } else if (codec == StreamCodec::Zstd) {
                if (zin.pos >= zin.size && in_pos < stream_size) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(in_chunk.size(), stream_size - in_pos));
                    if (!pread_handle_exact(file, file_size, base_offset + in_pos, in_chunk.data(), take)) {
                        failed = true;
                        error = "failed to read zstd stream";
                        return false;
                    }
                    in_pos += take;
                    zin = ZSTD_inBuffer{in_chunk.data(), take, 0};
                }
                ZSTD_outBuffer zout{out_chunk, sizeof(out_chunk), 0};
                const size_t rc = ZSTD_decompressStream(zds, &zout, &zin);
                if (ZSTD_isError(rc)) {
                    failed = true;
                    error = "malformed zstd stream";
                    return false;
                }
                if (zout.pos > 0) pending.assign(out_chunk, out_chunk + zout.pos);
                if (rc == 0 && zin.pos >= zin.size && in_pos >= stream_size) {
                    eof = true;
                    return zout.pos > 0;
                }
                if (zout.pos > 0) return true;
                if (zin.pos >= zin.size && in_pos >= stream_size) {
                    failed = true;
                    error = "truncated zstd stream";
                    return false;
                }
            } else if (codec == StreamCodec::Xz) {
                if (xz.avail_in == 0 && in_pos < stream_size) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(in_chunk.size(), stream_size - in_pos));
                    if (!pread_handle_exact(file, file_size, base_offset + in_pos, in_chunk.data(), take)) {
                        failed = true;
                        error = "failed to read xz stream";
                        return false;
                    }
                    in_pos += take;
                    xz.next_in = in_chunk.data();
                    xz.avail_in = take;
                }
                const lzma_action action =
                    (in_pos >= stream_size && xz.avail_in == 0) ? LZMA_FINISH : LZMA_RUN;
                xz.next_out = out_chunk;
                xz.avail_out = sizeof(out_chunk);
                const lzma_ret rc = lzma_code(&xz, action);
                const size_t produced = sizeof(out_chunk) - xz.avail_out;
                if (produced > 0) pending.assign(out_chunk, out_chunk + produced);
                if (rc == LZMA_STREAM_END) {
                    eof = true;
                    return produced > 0;
                }
                if (rc != LZMA_OK && rc != LZMA_BUF_ERROR) {
                    failed = true;
                    error = "malformed xz stream";
                    return false;
                }
                if (produced > 0) return true;
                if (xz.avail_in == 0 && in_pos >= stream_size && action == LZMA_FINISH) {
                    failed = true;
                    error = "truncated xz stream";
                    return false;
                }
            } else if (codec == StreamCodec::Bzip2) {
                if (need_member_reset) {
                    uint8_t *p = reinterpret_cast<uint8_t *>(bz.next_in);
                    size_t av = bz.avail_in;
                    if (!refill_in_window(&p, &av, 3)) return false;
                    if (av >= 3 && p[0] == 'B' && p[1] == 'Z' && p[2] == 'h') {
                        BZ2_bzDecompressEnd(&bz);
                        bz_active = false;
                        std::memset(&bz, 0, sizeof(bz));
                        if (BZ2_bzDecompressInit(&bz, 0, 0) != BZ_OK) {
                            failed = true;
                            error = "failed to reinitialize bzip2 decoder";
                            return false;
                        }
                        bz_active = true;
                        bz.next_in = reinterpret_cast<char *>(p);
                        bz.avail_in = static_cast<unsigned int>(av);
                        need_member_reset = false;
                    } else {
                        eof = true;
                        return false;
                    }
                }
                if (bz.avail_in == 0 && in_pos < stream_size) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(in_chunk.size(), stream_size - in_pos));
                    if (!pread_handle_exact(file, file_size, base_offset + in_pos, in_chunk.data(), take)) {
                        failed = true;
                        error = "failed to read bzip2 stream";
                        return false;
                    }
                    in_pos += take;
                    bz.next_in = reinterpret_cast<char *>(in_chunk.data());
                    bz.avail_in = static_cast<unsigned int>(take);
                }
                bz.next_out = reinterpret_cast<char *>(out_chunk);
                bz.avail_out = static_cast<unsigned int>(sizeof(out_chunk));
                const int rc = BZ2_bzDecompress(&bz);
                const size_t produced = sizeof(out_chunk) - bz.avail_out;
                if (produced > 0) pending.assign(out_chunk, out_chunk + produced);
                if (rc == BZ_STREAM_END) {
                    if (bz.avail_in > 0 || in_pos < stream_size) {
                        need_member_reset = true;
                        if (produced == 0) continue;
                    } else {
                        eof = true;
                    }
                    return produced > 0;
                }
                if (rc != BZ_OK) {
                    failed = true;
                    error = "malformed bzip2 stream";
                    return false;
                }
                if (produced > 0) return true;
                if (bz.avail_in == 0 && in_pos >= stream_size) {
                    failed = true;
                    error = "truncated bzip2 stream";
                    return false;
                }
            }
        }
        return false;
    }
};

} // namespace

std::wstring decode_entry_name(const char *bytes,
                               size_t len,
                               bool force_utf8,
                               uint32_t fallback_codepage) {
    if (!bytes || len == 0) return {};
    const int n = static_cast<int>(std::min<size_t>(len, static_cast<size_t>(INT_MAX)));
    (void)force_utf8;

    std::wstring utf8_out = decode_with_windows_codepage(bytes, n, CP_UTF8);
    if (!utf8_out.empty()) return utf8_out;

    const UINT cp = (fallback_codepage != 0) ? static_cast<UINT>(fallback_codepage) : CP_ACP;
    std::wstring cp_out = decode_with_windows_codepage(bytes, n, cp);
    if (!cp_out.empty()) return cp_out;

    if (cp != CP_ACP) {
        return decode_with_windows_codepage(bytes, n, CP_ACP);
    }
    return {};
}

struct ArchiveBasicBackend::Impl {
    // 底层文件句柄（原生 ZIP/TAR 使用 OVERLAPPED 无锁并发预读）
    HANDLE file = INVALID_HANDLE_VALUE;
    uint64_t file_size = 0;
    uint64_t root_mtime_ft = 0;

    bool loaded = false;
    bool streaming_mode = false;
    std::string engine;
    std::string error;
    std::string advisory_note;

    enum class TarReadMode : uint8_t {
        Disk = 0,
        MemoryBuffer = 1,
        CompressedStream = 2,
    };

    std::vector<uint8_t> mem_tar;
    TarReadMode tar_mode = TarReadMode::Disk;
    StreamCodec tar_comp_codec = StreamCodec::None;
    BoundedStreamReader tar_cursor;

    static constexpr size_t kMaxStreamCursorPool = 4;
    struct StreamCursorSlot {
        size_t node_idx = SIZE_MAX;
        std::unique_ptr<BoundedStreamReader> reader;
    };
    std::list<StreamCursorSlot> zip_cursors;
    std::list<StreamCursorSlot> tar_cursors;

    std::vector<EntryNode> nodes; // nodes[0] 为根 "/"

    // 解压内存 LRU（仅用于 <= 8 MiB ZIP Deflate/BZip2/Zstd 与流式 TAR 小条目）
    struct CacheItem {
        size_t node_idx = 0;
        std::vector<uint8_t> data;
    };
    std::list<CacheItem> deflate_lru;
    std::unordered_map<size_t, std::list<CacheItem>::iterator> deflate_map;
    size_t deflate_cache_bytes = 0;

    // 已打开的 FileHandle 记录（句柄值为 node_idx；关闭时清理句柄表校验）
    struct OpenHandle {
        size_t node_idx = 0;
    };
    std::unordered_map<FileHandle, std::unique_ptr<OpenHandle>> open_handles;

    // 互斥锁：保护 LFH 惰性解析、deflate LRU 缓存、open_handles、流式游标与可选 libarchive 访问
    mutable std::mutex mu;
    mutable std::mutex advisory_mu;
    bool advisory_emitted = false;

    // 可选 libarchive-13.dll 运行时回退函数指针表（不链接不强依赖）
    HMODULE la_dll = nullptr;
    struct archive_opaque;
    struct archive_entry_opaque;
    typedef archive_opaque *(*PFN_archive_read_new)(void);
    typedef int (*PFN_archive_read_support_filter_all)(archive_opaque *);
    typedef int (*PFN_archive_read_support_format_all)(archive_opaque *);
    typedef int (*PFN_archive_read_open_filename_w)(archive_opaque *, const wchar_t *, size_t);
    typedef int (*PFN_archive_read_next_header)(archive_opaque *, archive_entry_opaque **);
    typedef int (*PFN_archive_read_data)(archive_opaque *, void *, size_t);
    typedef int (*PFN_archive_read_close)(archive_opaque *);
    typedef int (*PFN_archive_read_free)(archive_opaque *);
    typedef const wchar_t *(*PFN_archive_entry_pathname_w)(archive_entry_opaque *);
    typedef int64_t (*PFN_archive_entry_size)(archive_entry_opaque *);
    typedef int (*PFN_archive_entry_filetype)(archive_entry_opaque *);
    typedef int64_t (*PFN_archive_entry_mtime)(archive_entry_opaque *);

    PFN_archive_read_new fp_new = nullptr;
    PFN_archive_read_support_filter_all fp_filter_all = nullptr;
    PFN_archive_read_support_format_all fp_format_all = nullptr;
    PFN_archive_read_open_filename_w fp_open_w = nullptr;
    PFN_archive_read_next_header fp_next_hdr = nullptr;
    PFN_archive_read_data fp_read_data = nullptr;
    PFN_archive_read_close fp_close = nullptr;
    PFN_archive_read_free fp_free = nullptr;
    PFN_archive_entry_pathname_w fp_pathname_w = nullptr;
    PFN_archive_entry_size fp_size = nullptr;
    PFN_archive_entry_filetype fp_filetype = nullptr;
    PFN_archive_entry_mtime fp_mtime = nullptr;

    struct LaCursorSlot {
        size_t node_idx = SIZE_MAX;
        archive_opaque *a = nullptr;
        uint64_t pos = 0;
    };
    std::list<LaCursorSlot> la_cursors;

    void close_la_cursor(LaCursorSlot &slot) {
        if (slot.a) {
            if (fp_close) fp_close(slot.a);
            if (fp_free) fp_free(slot.a);
            slot.a = nullptr;
        }
        slot.pos = 0;
    }

    ~Impl() {
        for (auto &slot : la_cursors) {
            close_la_cursor(slot);
        }
        la_cursors.clear();
        for (auto &slot : tar_cursors) {
            if (slot.reader) slot.reader->cleanup();
        }
        tar_cursors.clear();
        for (auto &slot : zip_cursors) {
            if (slot.reader) slot.reader->cleanup();
        }
        zip_cursors.clear();
        tar_cursor.cleanup();
        mem_tar.clear();
        open_handles.clear();
        deflate_map.clear();
        deflate_lru.clear();
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            file = INVALID_HANDLE_VALUE;
        }
        if (la_dll) {
            FreeLibrary(la_dll);
            la_dll = nullptr;
        }
    }

    void emit_advisory_once(const std::string &msg) {
        std::lock_guard<std::mutex> lk(advisory_mu);
        if (advisory_emitted) return;
        advisory_emitted = true;
        advisory_note = msg;
        std::fprintf(stderr, "[ArchiveBasic] %s\n", msg.c_str());
    }

    void cache_small_plain_locked(size_t node_idx, std::vector<uint8_t> &&plain) {
        if (deflate_map.find(node_idx) != deflate_map.end() ||
            plain.size() > kMaxDeflateCacheTotalBytes) {
            return;
        }
        while (deflate_cache_bytes + plain.size() > kMaxDeflateCacheTotalBytes &&
               !deflate_lru.empty()) {
            const auto &back = deflate_lru.back();
            deflate_cache_bytes -= back.data.size();
            deflate_map.erase(back.node_idx);
            deflate_lru.pop_back();
        }
        deflate_cache_bytes += plain.size();
        deflate_lru.push_front(CacheItem{node_idx, std::move(plain)});
        deflate_map[node_idx] = deflate_lru.begin();
    }

    void reset_tree() {
        nodes.clear();
        EntryNode root;
        root.is_directory = true;
        root.last_write_time = root_mtime_ft;
        root.last_access_time = root_mtime_ft;
        root.creation_time = root_mtime_ft;
        nodes.push_back(std::move(root));
    }

    // 线程安全 OVERLAPPED 并发随机预读
    bool pread_exact(uint64_t offset, void *buf, size_t size) const noexcept {
        return pread_handle_exact(file, file_size, offset, buf, size);
    }

    // 向索引树添加或更新节点（含自动合成缺失的隐式父目录）
    bool insert_node(const std::vector<std::wstring> &segs,
                     bool is_dir,
                     uint64_t size,
                     uint64_t mtime_ft,
                     NodeKind kind,
                     uint16_t zip_method,
                     uint64_t zip_comp_size,
                     uint64_t zip_lfh_offset,
                     uint64_t data_offset,
                     bool data_offset_valid,
                     const std::wstring &libarchive_rel) {
        if (segs.empty()) return true;
        if (nodes.size() >= kMaxArchiveEntries) return false;

        size_t cur = 0;
        for (size_t i = 0; i + 1 < segs.size(); ++i) {
            const std::wstring key = to_lower_ascii_and_unicode(segs[i]);
            auto it = nodes[cur].children_ci.find(key);
            if (it == nodes[cur].children_ci.end()) {
                if (nodes.size() >= kMaxArchiveEntries) return false;
                EntryNode dir;
                dir.name = segs[i];
                dir.is_directory = true;
                dir.kind = kind;
                dir.last_write_time = mtime_ft ? mtime_ft : root_mtime_ft;
                dir.last_access_time = dir.last_write_time;
                dir.creation_time = dir.last_write_time;
                const size_t idx = nodes.size();
                nodes.push_back(std::move(dir));
                nodes[cur].children.push_back(idx);
                nodes[cur].children_ci[key] = idx;
                cur = idx;
            } else {
                cur = it->second;
                if (!nodes[cur].is_directory) {
                    // 极罕见：目录名被早前同名文件占据 → 提升为目录以保证子节点可枚举
                    nodes[cur].is_directory = true;
                    nodes[cur].size = 0;
                }
            }
        }

        const std::wstring &leaf = segs.back();
        const std::wstring key = to_lower_ascii_and_unicode(leaf);
        auto it = nodes[cur].children_ci.find(key);
        if (it == nodes[cur].children_ci.end()) {
            EntryNode n;
            n.name = leaf;
            n.is_directory = is_dir;
            n.size = is_dir ? 0 : size;
            n.last_write_time = mtime_ft ? mtime_ft : root_mtime_ft;
            n.last_access_time = n.last_write_time;
            n.creation_time = n.last_write_time;
            n.kind = kind;
            n.zip_method = zip_method;
            n.zip_comp_size = zip_comp_size;
            n.zip_lfh_offset = zip_lfh_offset;
            n.data_offset = data_offset;
            n.data_offset_valid = data_offset_valid;
            n.libarchive_match_rel = libarchive_rel;
            const size_t idx = nodes.size();
            nodes.push_back(std::move(n));
            nodes[cur].children.push_back(idx);
            nodes[cur].children_ci[key] = idx;
        } else {
            EntryNode &existing = nodes[it->second];
            // 归档里同一路径后覆盖前（不覆盖已存在的子目录集合）
            if (existing.is_directory && is_dir) {
                if (mtime_ft) {
                    existing.last_write_time = mtime_ft;
                    existing.last_access_time = mtime_ft;
                    existing.creation_time = mtime_ft;
                }
            } else if (!existing.is_directory && !is_dir) {
                existing.size = size;
                existing.last_write_time = mtime_ft ? mtime_ft : root_mtime_ft;
                existing.last_access_time = existing.last_write_time;
                existing.creation_time = existing.last_write_time;
                existing.kind = kind;
                existing.zip_method = zip_method;
                existing.zip_comp_size = zip_comp_size;
                existing.zip_lfh_offset = zip_lfh_offset;
                existing.data_offset = data_offset;
                existing.data_offset_valid = data_offset_valid;
                existing.libarchive_match_rel = libarchive_rel;
            }
        }
        return true;
    }

    int resolve_node(const std::wstring &rel_wpath, size_t *idx_out) const {
        std::vector<std::wstring> segs;
        if (!split_query_path(rel_wpath, &segs)) return EINVAL;
        size_t cur = 0;
        for (const auto &seg : segs) {
            if (!nodes[cur].is_directory) return ENOENT;
            const std::wstring key = to_lower_ascii_and_unicode(seg);
            auto it = nodes[cur].children_ci.find(key);
            if (it == nodes[cur].children_ci.end()) return ENOENT;
            cur = it->second;
        }
        *idx_out = cur;
        return 0;
    }

    // ------------------------------------------------------------------
    // ZIP 原生解析
    // ------------------------------------------------------------------
    bool try_open_zip() {
        if (file_size < 22) return false;

        const size_t tail_len = static_cast<size_t>(
            std::min<uint64_t>(file_size, 65536ULL + 22ULL));
        const uint64_t tail_off = file_size - tail_len;
        std::vector<uint8_t> tail(tail_len);
        if (!pread_exact(tail_off, tail.data(), tail.size())) return false;

        size_t eocd_pos = SIZE_MAX;
        for (size_t pos = tail_len - 22; ; --pos) {
            if (rd32_le(tail.data() + pos) == 0x06054b50u) {
                const uint16_t clen = rd16_le(tail.data() + pos + 20);
                if (pos + 22 + clen == tail_len) {
                    eocd_pos = pos;
                    break;
                }
            }
            if (pos == 0) break;
        }
        if (eocd_pos == SIZE_MAX) return false;

        const uint8_t *eocd = tail.data() + eocd_pos;
        const uint16_t disk_no = rd16_le(eocd + 4);
        const uint16_t cd_disk = rd16_le(eocd + 6);
        if ((disk_no != 0 && disk_no != 0xFFFFu) || (cd_disk != 0 && cd_disk != 0xFFFFu)) {
            error = "archive-basic does not support multi-volume ZIP";
            return false;
        }

        uint64_t total_entries = rd16_le(eocd + 10);
        uint64_t cd_size = rd32_le(eocd + 12);
        uint64_t cd_offset = rd32_le(eocd + 16);

        const bool need_zip64 =
            (rd16_le(eocd + 4) == 0xFFFFu || rd16_le(eocd + 6) == 0xFFFFu ||
             rd16_le(eocd + 8) == 0xFFFFu || total_entries == 0xFFFFu ||
             cd_size == 0xFFFFFFFFULL || cd_offset == 0xFFFFFFFFULL);

        if (need_zip64) {
            if (eocd_pos < 20) return false;
            const uint8_t *loc = eocd - 20;
            if (rd32_le(loc) != 0x07064b50u) return false;
            const uint64_t z64_off = rd64_le(loc + 8);
            if (z64_off > file_size || file_size - z64_off < 56) return false;
            uint8_t z64[56]{};
            if (!pread_exact(z64_off, z64, sizeof(z64))) return false;
            if (rd32_le(z64) != 0x06064b50u) return false;
            total_entries = rd64_le(z64 + 32);
            cd_size = rd64_le(z64 + 40);
            cd_offset = rd64_le(z64 + 48);
        }

        if (cd_size > kMaxCentralDirBytes || cd_offset > file_size || cd_size > file_size - cd_offset) {
            error = "ZIP central directory exceeds file bounds";
            return false;
        }

        std::vector<uint8_t> cd(static_cast<size_t>(cd_size));
        if (!cd.empty() && !pread_exact(cd_offset, cd.data(), cd.size())) {
            error = "failed to read ZIP central directory";
            return false;
        }

        reset_tree();
        size_t pos = 0;
        uint64_t parsed_count = 0;
        while (pos < cd.size()) {
            if (cd.size() - pos < 46 || rd32_le(cd.data() + pos) != 0x02014b50u) {
                error = "malformed ZIP central directory record";
                return false;
            }
            const uint8_t *rec = cd.data() + pos;
            const uint16_t flags = rd16_le(rec + 8);
            const uint16_t method = rd16_le(rec + 10);
            const uint16_t mod_time = rd16_le(rec + 12);
            const uint16_t mod_date = rd16_le(rec + 14);
            uint64_t comp_size = rd32_le(rec + 20);
            uint64_t uncomp_size = rd32_le(rec + 24);
            const uint16_t name_len = rd16_le(rec + 28);
            const uint16_t extra_len = rd16_le(rec + 30);
            const uint16_t comment_len = rd16_le(rec + 32);
            const uint32_t ext_attr = rd32_le(rec + 38);
            uint64_t lfh_offset = rd32_le(rec + 42);

            const size_t total_rec = 46u + name_len + extra_len + comment_len;
            if (total_rec > cd.size() - pos) {
                error = "truncated ZIP central directory record";
                return false;
            }

            // 解析 ZIP64 extra field (tag 0x0001) 与 Info-ZIP Unicode Path (tag 0x7075)
            const char *name_ptr = reinterpret_cast<const char *>(rec + 46);
            const uint8_t *extra = rec + 46 + name_len;
            std::string unicode_utf8;
            size_t ep = 0;
            while (ep + 4 <= extra_len) {
                const uint16_t tag = rd16_le(extra + ep);
                const uint16_t sz = rd16_le(extra + ep + 2);
                ep += 4;
                if (sz > extra_len - ep) break;
                if (tag == 0x0001u) {
                    size_t zp = 0;
                    if (uncomp_size == 0xFFFFFFFFULL && zp + 8 <= sz) {
                        uncomp_size = rd64_le(extra + ep + zp);
                        zp += 8;
                    }
                    if (comp_size == 0xFFFFFFFFULL && zp + 8 <= sz) {
                        comp_size = rd64_le(extra + ep + zp);
                        zp += 8;
                    }
                    if (lfh_offset == 0xFFFFFFFFULL && zp + 8 <= sz) {
                        lfh_offset = rd64_le(extra + ep + zp);
                        zp += 8;
                    }
                } else if (tag == 0x7075u && sz >= 5) {
                    const uint8_t version = extra[ep];
                    const uint32_t expected_crc = rd32_le(extra + ep + 1);
                    const uint32_t actual_crc = static_cast<uint32_t>(
                        crc32(0L, reinterpret_cast<const Bytef *>(name_ptr), static_cast<uInt>(name_len)));
                    if (version == 1 && expected_crc == actual_crc && sz > 5) {
                        unicode_utf8.assign(reinterpret_cast<const char *>(extra + ep + 5), sz - 5);
                    }
                }
                ep += sz;
            }

            if (lfh_offset >= file_size) {
                error = "ZIP local header offset out of bounds";
                return false;
            }

            const bool utf8_flag = (flags & 0x0800u) != 0;
            const std::wstring wname = !unicode_utf8.empty()
                ? decode_archive_bytes_to_wide(unicode_utf8.data(), unicode_utf8.size(), true)
                : decode_archive_bytes_to_wide(name_ptr, name_len, utf8_flag);
            std::vector<std::wstring> segs;
            bool trailing_slash = false;
            bool is_root = false;
            if (sanitize_archive_entry_path(wname, &segs, &trailing_slash, &is_root) && !is_root) {
                const bool is_dir = trailing_slash || ((ext_attr & 0x10u) != 0);
                const uint64_t ft = dos_datetime_to_filetime(mod_date, mod_time);
                if (!insert_node(segs, is_dir, is_dir ? 0 : uncomp_size, ft,
                                 NodeKind::Zip, method, comp_size, lfh_offset,
                                 0, false, L"")) {
                    error = "ZIP entry count limit exceeded";
                    return false;
                }
            }

            pos += total_rec;
            ++parsed_count;
            if (parsed_count > kMaxArchiveEntries) {
                error = "ZIP entry count limit exceeded";
                return false;
            }
        }
        (void)total_entries;

        engine = "zip";
        loaded = true;
        error.clear();
        return true;
    }

    int ensure_zip_data_offset(EntryNode &node) {
        if (node.data_offset_valid) return 0;
        uint8_t lfh[30]{};
        if (!pread_exact(node.zip_lfh_offset, lfh, sizeof(lfh)) ||
            rd32_le(lfh) != 0x04034b50u) {
            return EIO;
        }
        const uint16_t nlen = rd16_le(lfh + 26);
        const uint16_t elen = rd16_le(lfh + 28);
        const uint64_t hdr_bytes = 30ULL + nlen + elen;
        if (node.zip_lfh_offset > file_size || hdr_bytes > file_size - node.zip_lfh_offset)
            return EIO;
        const uint64_t doff = node.zip_lfh_offset + hdr_bytes;
        if (node.zip_comp_size > file_size - doff)
            return EIO;
        node.data_offset = doff;
        node.data_offset_valid = true;
        return 0;
    }

    int read_zip_node(size_t node_idx, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
        uint64_t data_offset = 0;
        uint16_t method = 0;
        uint64_t file_sz = 0;
        uint64_t comp_sz = 0;

        {
            std::lock_guard<std::mutex> lk(mu);
            EntryNode &node = nodes[node_idx];
            if (node.is_directory) return EISDIR;
            if (offset >= node.size || size == 0) {
                *bytes_read = 0;
                return 0;
            }
            const int rc = ensure_zip_data_offset(node);
            if (rc != 0) return rc;

            data_offset = node.data_offset;
            method = node.zip_method;
            file_sz = node.size;
            comp_sz = node.zip_comp_size;

            // 命中 LRU 解压缓存（Store 无缓存直接 OVERLAPPED；Deflate/BZip2/Zstd <= 8 MiB 入缓存）
            if (method == 8 || method == 12 || method == 93) {
                auto it = deflate_map.find(node_idx);
                if (it != deflate_map.end()) {
                    deflate_lru.splice(deflate_lru.begin(), deflate_lru, it->second);
                    const auto &cached = it->second->data;
                    const size_t avail = cached.size() > offset
                        ? static_cast<size_t>(std::min<uint64_t>(cached.size() - offset, size))
                        : 0;
                    if (avail > 0) std::memcpy(buf, cached.data() + offset, avail);
                    *bytes_read = avail;
                    return 0;
                }
            }
        }

        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(size, file_sz - offset));
        if (want == 0) {
            *bytes_read = 0;
            return 0;
        }

        if (method == 0) {
            // Store：校验压缩负载范围再无锁 OVERLAPPED 预读
            if (offset > comp_sz) {
                *bytes_read = 0;
                return 0;
            }
            const size_t store_want = static_cast<size_t>(std::min<uint64_t>(want, comp_sz - offset));
            if (store_want > 0 && !pread_exact(data_offset + offset, buf, store_want))
                return EIO;
            *bytes_read = store_want;
            return 0;
        }

        if (method != 8 && method != 12 && method != 93) {
            return ENOTSUP;
        }

        // Deflate(8) / BZip2(12) / Zstd(93) 小/中文件（<= 8 MiB）：一次性解压并存入有界 LRU 缓存
        if (file_sz <= kMaxDeflateCacheEntryBytes && comp_sz <= kMaxZipCompressedEntryCacheBytes) {
            std::vector<uint8_t> comp(static_cast<size_t>(comp_sz));
            if (!comp.empty() && !pread_exact(data_offset, comp.data(), comp.size()))
                return EIO;

            std::vector<uint8_t> plain(static_cast<size_t>(file_sz));
            if (file_sz > 0) {
                if (method == 8) {
                    z_stream zs{};
                    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK)
                        return EIO;
                    InflateGuard guard(&zs);
                    guard.activate();

                    zs.next_in = comp.empty() ? nullptr : comp.data();
                    zs.avail_in = static_cast<uInt>(comp.size());
                    zs.next_out = plain.data();
                    zs.avail_out = static_cast<uInt>(plain.size());
                    const int zrc = inflate(&zs, Z_FINISH);
                    if ((zrc != Z_STREAM_END && zrc != Z_OK) ||
                        zs.total_out != static_cast<uLong>(file_sz)) {
                        return EIO;
                    }
                } else if (method == 12) {
                    bz_stream bz{};
                    if (BZ2_bzDecompressInit(&bz, 0, 0) != BZ_OK)
                        return EIO;
                    Bz2Guard guard(&bz);
                    guard.activate();

                    bz.next_in = comp.empty() ? nullptr : reinterpret_cast<char *>(comp.data());
                    bz.avail_in = static_cast<unsigned int>(comp.size());
                    bz.next_out = reinterpret_cast<char *>(plain.data());
                    bz.avail_out = static_cast<unsigned int>(plain.size());
                    const int brc = BZ2_bzDecompress(&bz);
                    const uint64_t total_out = (static_cast<uint64_t>(bz.total_out_hi32) << 32) |
                                               static_cast<uint64_t>(bz.total_out_lo32);
                    if ((brc != BZ_STREAM_END && brc != BZ_OK) || total_out != file_sz) {
                        return EIO;
                    }
                } else { // method == 93 (Zstd)
                    const size_t zrc = ZSTD_decompress(
                        plain.data(), plain.size(),
                        comp.empty() ? nullptr : comp.data(), comp.size());
                    if (ZSTD_isError(zrc) || zrc != plain.size()) {
                        return EIO;
                    }
                }
            }

            std::memcpy(buf, plain.data() + offset, want);
            *bytes_read = want;

            // 插入或更新有界 LRU 缓存
            std::lock_guard<std::mutex> lk(mu);
            cache_small_plain_locked(node_idx, std::move(plain));
            return 0;
        }

        // 大文件（> 8 MiB）：使用 O(1) 内存零落盘游标流式解压，无硬性体积上限
        StreamCodec zcodec = StreamCodec::None;
        if (method == 8) zcodec = StreamCodec::RawDeflate;
        else if (method == 12) zcodec = StreamCodec::Bzip2;
        else zcodec = StreamCodec::Zstd;

        std::lock_guard<std::mutex> lk(mu);
        auto it = zip_cursors.end();
        for (auto cur = zip_cursors.begin(); cur != zip_cursors.end(); ++cur) {
            if (cur->node_idx == node_idx) {
                it = cur;
                break;
            }
        }
        if (it == zip_cursors.end()) {
            if (zip_cursors.size() >= kMaxStreamCursorPool) {
                if (zip_cursors.back().reader) zip_cursors.back().reader->cleanup();
                zip_cursors.pop_back();
            }
            zip_cursors.push_front(StreamCursorSlot{node_idx, std::make_unique<BoundedStreamReader>()});
            it = zip_cursors.begin();
        } else {
            zip_cursors.splice(zip_cursors.begin(), zip_cursors, it);
        }
        BoundedStreamReader &cur_reader = *it->reader;

        const bool ready = (cur_reader.initialized() && cur_reader.codec == zcodec && !cur_reader.failed);
        const bool backward_seek = (ready && offset < cur_reader.out_pos);
        if (!ready || backward_seek) {
            if (backward_seek || offset >= 16ULL * 1024ULL * 1024ULL) {
                emit_advisory_once(make_conversion_advice(
                    "Large compressed ZIP entry (> 8 MiB) uses O(1)-memory streaming decompression; random/backward seeks replay from entry start (no temp disk used)."));
            }
            if (!cur_reader.init(file, file_size, data_offset, comp_sz, zcodec)) {
                cur_reader.cleanup();
                zip_cursors.erase(it);
                return EIO;
            }
        }

        if (offset > cur_reader.out_pos) {
            if (offset - cur_reader.out_pos >= 16ULL * 1024ULL * 1024ULL) {
                emit_advisory_once(make_conversion_advice(
                    "Large compressed ZIP entry (> 8 MiB) is decompressing sequentially to requested offset using bounded memory."));
            }
            if (!cur_reader.skip_exact(offset - cur_reader.out_pos)) {
                return EIO;
            }
        }

        size_t copied = 0;
        uint8_t *dst = static_cast<uint8_t *>(buf);
        while (copied < want) {
            const size_t n = cur_reader.read_some(dst + copied, want - copied);
            if (n == 0) break;
            copied += n;
        }

        if (cur_reader.failed || (copied == 0 && want > 0)) return EIO;
        *bytes_read = copied;
        return 0;
    }

    // ------------------------------------------------------------------
    // TAR 原生解析（非压缩 USTAR / PAX / GNU LongName）
    // ------------------------------------------------------------------
    static bool is_zero_block(const uint8_t *blk) noexcept {
        for (size_t i = 0; i < 512; ++i) {
            if (blk[i] != 0) return false;
        }
        return true;
    }

    static bool parse_tar_octal_or_base256(const uint8_t *p, size_t len, uint64_t *out) noexcept {
        if (len > 0 && (p[0] & 0x80u) != 0) {
            // GNU base-256（仅接受正值；负数视非法）
            if ((p[0] & 0x40u) != 0) return false;
            uint64_t val = p[0] & 0x3Fu;
            for (size_t i = 1; i < len; ++i) {
                if (val > (UINT64_MAX >> 8)) return false;
                val = (val << 8) | p[i];
            }
            *out = val;
            return true;
        }
        size_t i = 0;
        while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
        uint64_t val = 0;
        bool any = false;
        while (i < len && p[i] >= '0' && p[i] <= '7') {
            any = true;
            const uint64_t digit = static_cast<uint64_t>(p[i] - '0');
            if (val > (UINT64_MAX - digit) / 8ULL) return false;
            val = (val << 3) | digit;
            ++i;
        }
        *out = any ? val : 0;
        return true;
    }

    static bool check_tar_checksum(const uint8_t *hdr) noexcept {
        uint64_t stored = 0;
        if (!parse_tar_octal_or_base256(hdr + 148, 8, &stored)) return false;
        uint64_t usum = 0;
        int64_t ssum = 0;
        for (size_t i = 0; i < 512; ++i) {
            const uint8_t b = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : hdr[i];
            usum += b;
            ssum += static_cast<int8_t>(b);
        }
        return stored == usum || static_cast<int64_t>(stored) == ssum;
    }

    static void parse_pax_records(const std::string &payload,
                                  std::string *pax_path,
                                  bool *has_pax_size,
                                  uint64_t *pax_size) {
        size_t pos = 0;
        while (pos < payload.size()) {
            const size_t sp = payload.find(' ', pos);
            if (sp == std::string::npos) break;
            size_t rec_len = 0;
            bool len_ok = (sp > pos);
            for (size_t i = pos; i < sp; ++i) {
                if (payload[i] < '0' || payload[i] > '9') {
                    len_ok = false;
                    break;
                }
                const size_t d = static_cast<size_t>(payload[i] - '0');
                if (rec_len > (payload.size() - d) / 10u) {
                    len_ok = false;
                    break;
                }
                rec_len = rec_len * 10u + d;
            }
            if (!len_ok || rec_len < (sp - pos + 2) || pos + rec_len > payload.size())
                break;
            std::string kv = payload.substr(sp + 1, pos + rec_len - (sp + 1));
            if (!kv.empty() && kv.back() == '\n') kv.pop_back();
            const size_t eq = kv.find('=');
            if (eq != std::string::npos) {
                const std::string k = kv.substr(0, eq);
                const std::string v = kv.substr(eq + 1);
                if (k == "path") {
                    *pax_path = v;
                } else if (k == "size") {
                    uint64_t parsed = 0;
                    bool num_ok = !v.empty();
                    for (char c : v) {
                        if (c < '0' || c > '9' || parsed > (UINT64_MAX - 9) / 10) {
                            num_ok = false;
                            break;
                        }
                        parsed = parsed * 10 + static_cast<uint64_t>(c - '0');
                    }
                    if (num_ok) {
                        *has_pax_size = true;
                        *pax_size = parsed;
                    }
                }
            }
            pos += rec_len;
        }
    }

    bool parse_tar_source(bool is_compressed, StreamCodec codec, const char *engine_label) {
        mem_tar.clear();
        streaming_mode = false;
        tar_mode = TarReadMode::Disk;
        tar_comp_codec = codec;

        bool collect_mem = false;
        if (is_compressed) {
            if (!tar_cursor.init(file, file_size, 0, file_size, codec)) {
                error = tar_cursor.error.empty() ? "failed to initialize compressed TAR stream" : tar_cursor.error;
                return false;
            }
            collect_mem = true;
        } else {
            if (file_size < 512) return false;
        }

        uint64_t pos = 0;
        auto read_src = [&](void *dst, size_t len) -> bool {
            if (!is_compressed) {
                if (len > file_size - pos) return false;
                return pread_exact(pos, dst, len);
            }
            return tar_cursor.read_exact(dst, len);
        };
        auto skip_src = [&](uint64_t len) -> bool {
            if (!is_compressed) {
                return len <= file_size - pos;
            }
            return tar_cursor.skip_exact(len);
        };

        auto fail_tar = [&](const char *msg) {
            error = msg;
            reset_tree();
            mem_tar.clear();
            mem_tar.shrink_to_fit();
            tar_mode = TarReadMode::Disk;
            streaming_mode = false;
            return false;
        };

        uint8_t first[512]{};
        if (!read_src(first, 512)) {
            if (is_compressed && !tar_cursor.error.empty()) {
                return fail_tar(tar_cursor.error.c_str());
            }
            return false;
        }
        if (is_zero_block(first) || !check_tar_checksum(first)) {
            if (is_compressed) {
                return fail_tar("decompressed stream is not a valid TAR archive");
            }
            return false;
        }

        reset_tree();
        auto append_mem = [&](const void *src, size_t len) {
            if (!collect_mem || len == 0) return;
            if (mem_tar.size() > kMemTarThresholdBytes ||
                len > kMemTarThresholdBytes - mem_tar.size()) {
                collect_mem = false;
                mem_tar.clear();
                mem_tar.shrink_to_fit();
                return;
            }
            const uint8_t *p = static_cast<const uint8_t *>(src);
            mem_tar.insert(mem_tar.end(), p, p + len);
        };

        size_t header_count = 0;
        std::string next_gnu_longname;
        std::string next_pax_path;
        bool next_has_pax_size = false;
        uint64_t next_pax_size = 0;
        bool have_prefetched_first = true;

        while (true) {
            uint8_t hdr[512]{};
            if (have_prefetched_first) {
                std::memcpy(hdr, first, 512);
                have_prefetched_first = false;
            } else {
                if (!is_compressed && pos + 512 > file_size) break;
                if (!read_src(hdr, 512)) {
                    if (is_compressed && !tar_cursor.failed && tar_cursor.eof && header_count > 0) {
                        break;
                    }
                    return fail_tar(is_compressed && !tar_cursor.error.empty()
                                        ? tar_cursor.error.c_str()
                                        : "failed to read TAR header");
                }
            }
            if (++header_count > kMaxTarHeaders) {
                return fail_tar("TAR header count limit exceeded");
            }
            append_mem(hdr, 512);
            pos += 512;

            if (is_zero_block(hdr)) {
                break; // 正常 tar 结束标记
            }
            if (!check_tar_checksum(hdr)) {
                return fail_tar("malformed TAR header checksum");
            }

            uint64_t entry_size = 0;
            if (!parse_tar_octal_or_base256(hdr + 124, 12, &entry_size)) {
                return fail_tar("invalid TAR entry size");
            }
            if (next_has_pax_size) {
                entry_size = next_pax_size;
            }

            uint64_t mtime_sec = 0;
            parse_tar_octal_or_base256(hdr + 136, 12, &mtime_sec);
            const char typeflag = static_cast<char>(hdr[156]);

            const uint64_t padded = (entry_size > UINT64_MAX - 511ULL)
                ? UINT64_MAX
                : ((entry_size + 511ULL) & ~511ULL);
            if (padded == UINT64_MAX || (!is_compressed && (entry_size > file_size - pos || padded > file_size - pos))) {
                return fail_tar("TAR entry payload exceeds archive size");
            }

            if (typeflag == 'L' || typeflag == 'x' || typeflag == 'g' || typeflag == 'K') {
                if (padded <= 64u * 1024u) {
                    std::vector<uint8_t> meta_blk(static_cast<size_t>(padded), 0);
                    if (padded > 0 && !read_src(meta_blk.data(), meta_blk.size())) {
                        return fail_tar("failed to read TAR metadata payload");
                    }
                    append_mem(meta_blk.data(), meta_blk.size());
                    std::string meta(reinterpret_cast<const char *>(meta_blk.data()),
                                     static_cast<size_t>(entry_size));
                    if (typeflag == 'L') {
                        while (!meta.empty() && meta.back() == '\0') meta.pop_back();
                        next_gnu_longname = std::move(meta);
                    } else if (typeflag == 'x') {
                        parse_pax_records(meta, &next_pax_path, &next_has_pax_size, &next_pax_size);
                    }
                } else if (padded > 0) {
                    if (collect_mem && padded <= kMemTarThresholdBytes - mem_tar.size()) {
                        const size_t old_sz = mem_tar.size();
                        mem_tar.resize(old_sz + static_cast<size_t>(padded));
                        if (!read_src(mem_tar.data() + old_sz, static_cast<size_t>(padded))) {
                            return fail_tar("failed to read TAR extended metadata");
                        }
                    } else {
                        collect_mem = false;
                        mem_tar.clear();
                        mem_tar.shrink_to_fit();
                        if (!skip_src(padded)) {
                            return fail_tar("failed to skip TAR extended metadata");
                        }
                    }
                }
                pos += padded;
                continue;
            }

            std::string raw_name;
            if (!next_pax_path.empty()) {
                raw_name = std::move(next_pax_path);
            } else if (!next_gnu_longname.empty()) {
                raw_name = std::move(next_gnu_longname);
            } else {
                const size_t nlen = strnlen(reinterpret_cast<const char *>(hdr), 100);
                std::string base(reinterpret_cast<const char *>(hdr), nlen);
                if (std::memcmp(hdr + 257, "ustar", 5) == 0 && hdr[345] != '\0') {
                    const size_t plen = strnlen(reinterpret_cast<const char *>(hdr + 345), 155);
                    if (plen > 0) {
                        raw_name.assign(reinterpret_cast<const char *>(hdr + 345), plen);
                        if (raw_name.back() != '/' && !base.empty())
                            raw_name.push_back('/');
                        raw_name.append(base);
                    } else {
                        raw_name = std::move(base);
                    }
                } else {
                    raw_name = std::move(base);
                }
            }

            next_gnu_longname.clear();
            next_pax_path.clear();
            next_has_pax_size = false;
            next_pax_size = 0;

            const bool is_dir = (typeflag == '5');
            const bool is_reg = (typeflag == '0' || typeflag == '\0');
            if (is_dir || is_reg) {
                const std::wstring wname = decode_archive_bytes_to_wide(raw_name.data(), raw_name.size(), false);
                std::vector<std::wstring> segs;
                bool trailing_slash = false;
                bool is_root = false;
                if (sanitize_archive_entry_path(wname, &segs, &trailing_slash, &is_root) && !is_root) {
                    const bool actual_dir = is_dir || trailing_slash;
                    const uint64_t ft = unix_sec_to_filetime(static_cast<int64_t>(mtime_sec));
                    if (!insert_node(segs, actual_dir, actual_dir ? 0 : entry_size, ft,
                                     NodeKind::Tar, 0, entry_size, 0,
                                     pos, !actual_dir, L"")) {
                        return fail_tar("TAR entry count limit exceeded");
                    }
                }
            }

            if (padded > 0) {
                if (is_compressed && collect_mem && padded <= kMemTarThresholdBytes - mem_tar.size()) {
                    const size_t old_sz = mem_tar.size();
                    mem_tar.resize(old_sz + static_cast<size_t>(padded));
                    if (!read_src(mem_tar.data() + old_sz, static_cast<size_t>(padded))) {
                        return fail_tar(!tar_cursor.error.empty()
                                            ? tar_cursor.error.c_str()
                                            : "TAR entry payload is truncated");
                    }
                } else {
                    if (collect_mem) {
                        collect_mem = false;
                        mem_tar.clear();
                        mem_tar.shrink_to_fit();
                    }
                    if (!skip_src(padded)) {
                        return fail_tar(is_compressed && !tar_cursor.error.empty()
                                            ? tar_cursor.error.c_str()
                                            : "TAR entry payload is truncated");
                    }
                }
            }
            pos += padded;
        }

        if (is_compressed) {
            if (collect_mem) {
                tar_mode = TarReadMode::MemoryBuffer;
                streaming_mode = false;
                tar_cursor.cleanup();
                if (mem_tar.size() >= kSoftWarnCompressedTarBytes) {
                    emit_advisory_once(make_conversion_advice(
                        "Compressed solid TAR loaded into bounded memory (> 16 MiB); large solid archives incur initial decompression overhead."));
                }
            } else {
                tar_mode = TarReadMode::CompressedStream;
                streaming_mode = true;
                tar_cursor.reset();
                emit_advisory_once(make_conversion_advice(
                    "Large solid compressed TAR (> 64 MiB) switched to O(1)-memory zero-disk streaming mode: sequential reads are smooth, while random/backward seeks must replay the compressed stream."));
            }
        } else {
            tar_mode = TarReadMode::Disk;
            streaming_mode = false;
        }

        engine = engine_label;
        loaded = true;
        error.clear();
        return true;
    }

    bool try_open_tar() {
        return parse_tar_source(false, StreamCodec::None, "tar");
    }

    bool try_open_compressed_tar() {
        if (file_size < 3) return false;
        uint8_t magic[6]{};
        const size_t magic_len = static_cast<size_t>(std::min<uint64_t>(file_size, sizeof(magic)));
        if (!pread_exact(0, magic, magic_len)) return false;

        StreamCodec codec = StreamCodec::None;
        const char *label = nullptr;
        if (magic_len >= 2 && magic[0] == 0x1Fu && magic[1] == 0x8Bu) {
            codec = StreamCodec::Gzip;
            label = "tar.gz";
        } else if (magic_len >= 4 && magic[0] == 0x28u && magic[1] == 0xB5u &&
                   magic[2] == 0x2Fu && magic[3] == 0xFDu) {
            codec = StreamCodec::Zstd;
            label = "tar.zst";
        } else if (magic_len >= 6 && std::memcmp(magic, "\xFD\x37\x7A\x58\x5A\x00", 6) == 0) {
            codec = StreamCodec::Xz;
            label = "tar.xz";
        } else if (magic_len >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h') {
            codec = StreamCodec::Bzip2;
            label = "tar.bz2";
        }
        if (codec == StreamCodec::None) return false;

        return parse_tar_source(true, codec, label);
    }

    bool seek_reader_locked(BoundedStreamReader &reader, uint64_t target, bool advise_backward) {
        if (!reader.initialized() || reader.codec != tar_comp_codec || reader.failed) {
            if (!reader.init(file, file_size, 0, file_size, tar_comp_codec))
                return false;
        }
        if (target < reader.out_pos) {
            if (advise_backward) {
                emit_advisory_once(make_conversion_advice(
                    "Backward seek inside large solid compressed TAR replays from stream start using bounded memory."));
            }
            if (!reader.reset()) return false;
        }
        if (target > reader.out_pos) {
            if (!reader.skip_exact(target - reader.out_pos))
                return false;
        }
        return true;
    }

    bool seek_tar_cursor_locked(uint64_t target, bool advise_backward) {
        return seek_reader_locked(tar_cursor, target, advise_backward);
    }

    int read_tar_node(size_t node_idx, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
        uint64_t data_offset = 0;
        uint64_t file_sz = 0;
        {
            const EntryNode &node = nodes[node_idx];
            if (node.is_directory) return EISDIR;
            if (!node.data_offset_valid) return EIO;
            if (offset >= node.size || size == 0) {
                *bytes_read = 0;
                return 0;
            }
            data_offset = node.data_offset;
            file_sz = node.size;
        }

        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(size, file_sz - offset));

        if (tar_mode == TarReadMode::Disk) {
            if (!pread_exact(data_offset + offset, buf, want))
                return EIO;
            *bytes_read = want;
            return 0;
        }

        if (tar_mode == TarReadMode::MemoryBuffer) {
            if (data_offset > mem_tar.size() || offset > mem_tar.size() - data_offset ||
                want > mem_tar.size() - data_offset - offset) {
                return EIO;
            }
            std::memcpy(buf, mem_tar.data() + data_offset + offset, want);
            *bytes_read = want;
            return 0;
        }

        // TarReadMode::CompressedStream：O(1) 内存流式游标 + 小条目有界 LRU 缓存
        std::lock_guard<std::mutex> lk(mu);
        if (file_sz <= kMaxDeflateCacheEntryBytes) {
            auto it = deflate_map.find(node_idx);
            if (it != deflate_map.end()) {
                deflate_lru.splice(deflate_lru.begin(), deflate_lru, it->second);
                const auto &cached = it->second->data;
                const size_t avail = cached.size() > offset
                    ? static_cast<size_t>(std::min<uint64_t>(cached.size() - offset, size))
                    : 0;
                if (avail > 0) std::memcpy(buf, cached.data() + offset, avail);
                *bytes_read = avail;
                return 0;
            }
            if (!seek_tar_cursor_locked(data_offset, false))
                return EIO;
            std::vector<uint8_t> plain(static_cast<size_t>(file_sz));
            if (!plain.empty() && !tar_cursor.read_exact(plain.data(), plain.size()))
                return EIO;
            const size_t avail = plain.size() > offset
                ? static_cast<size_t>(std::min<uint64_t>(plain.size() - offset, size))
                : 0;
            if (avail > 0) std::memcpy(buf, plain.data() + offset, avail);
            cache_small_plain_locked(node_idx, std::move(plain));
            *bytes_read = avail;
            return 0;
        }

        const uint64_t target = data_offset + offset;
        auto it = tar_cursors.end();
        for (auto cur = tar_cursors.begin(); cur != tar_cursors.end(); ++cur) {
            if (cur->node_idx == node_idx) {
                it = cur;
                break;
            }
        }
        if (it == tar_cursors.end()) {
            if (tar_cursors.size() >= kMaxStreamCursorPool) {
                if (tar_cursors.back().reader) tar_cursors.back().reader->cleanup();
                tar_cursors.pop_back();
            }
            tar_cursors.push_front(StreamCursorSlot{node_idx, std::make_unique<BoundedStreamReader>()});
            it = tar_cursors.begin();
        } else {
            tar_cursors.splice(tar_cursors.begin(), tar_cursors, it);
        }
        BoundedStreamReader &cur_reader = *it->reader;
        if (!seek_reader_locked(cur_reader, target, true))
            return EIO;

        size_t copied = 0;
        uint8_t *dst = static_cast<uint8_t *>(buf);
        while (copied < want) {
            const size_t n = cur_reader.read_some(dst + copied, want - copied);
            if (n == 0) break;
            copied += n;
        }
        if (cur_reader.failed || (copied == 0 && want > 0))
            return EIO;
        *bytes_read = copied;
        return 0;
    }

    // ------------------------------------------------------------------
    // 可选运行时 libarchive-13.dll 回退（按需动态 LoadLibraryW，不静态依赖）
    // ------------------------------------------------------------------
    bool load_optional_libarchive() {
        if (la_dll) return true;
        la_dll = LoadLibraryW(L"libarchive-13.dll");
        if (!la_dll) {
            error = make_conversion_advice(
                "archive-basic natively supports ZIP, TAR, and compressed TAR (.tar.gz/.tar.zst/.tar.xz/.tar.bz2); optional runtime fallback libarchive-13.dll was not found.");
            return false;
        }
#define BIND_LA(member, sym, type) do { \
    member = reinterpret_cast<type>(GetProcAddress(la_dll, sym)); \
    if (!member) { \
        FreeLibrary(la_dll); \
        la_dll = nullptr; \
        error = std::string("libarchive-13.dll missing symbol: ") + sym; \
        return false; \
    } \
} while (0)
        BIND_LA(fp_new, "archive_read_new", PFN_archive_read_new);
        BIND_LA(fp_filter_all, "archive_read_support_filter_all", PFN_archive_read_support_filter_all);
        BIND_LA(fp_format_all, "archive_read_support_format_all", PFN_archive_read_support_format_all);
        BIND_LA(fp_open_w, "archive_read_open_filename_w", PFN_archive_read_open_filename_w);
        BIND_LA(fp_next_hdr, "archive_read_next_header", PFN_archive_read_next_header);
        BIND_LA(fp_read_data, "archive_read_data", PFN_archive_read_data);
        BIND_LA(fp_close, "archive_read_close", PFN_archive_read_close);
        BIND_LA(fp_free, "archive_read_free", PFN_archive_read_free);
        BIND_LA(fp_pathname_w, "archive_entry_pathname_w", PFN_archive_entry_pathname_w);
        BIND_LA(fp_size, "archive_entry_size", PFN_archive_entry_size);
        BIND_LA(fp_filetype, "archive_entry_filetype", PFN_archive_entry_filetype);
        BIND_LA(fp_mtime, "archive_entry_mtime", PFN_archive_entry_mtime);
#undef BIND_LA
        return true;
    }

    static std::wstring join_segments_rel(const std::vector<std::wstring> &segs) {
        std::wstring out;
        for (size_t i = 0; i < segs.size(); ++i) {
            if (i > 0) out.push_back(L'/');
            out.append(segs[i]);
        }
        return out;
    }

    bool try_open_libarchive_fallback(const std::wstring &archive_path) {
        if (!load_optional_libarchive())
            return false;

        archive_opaque *a = fp_new();
        if (!a) return false;
        fp_filter_all(a);
        fp_format_all(a);
        if (fp_open_w(a, archive_path.c_str(), 10240) != 0) {
            fp_free(a);
            error = "failed to open archive via runtime libarchive-13.dll";
            return false;
        }

        reset_tree();
        archive_entry_opaque *entry = nullptr;
        int hdr_rc = 0;
        bool saw_any = false;
        while ((hdr_rc = fp_next_hdr(a, &entry)) == 0) {
            saw_any = true;
            if (!entry) continue;
            const wchar_t *wname = fp_pathname_w(entry);
            if (!wname) continue;

            std::vector<std::wstring> segs;
            bool trailing_slash = false;
            bool is_root = false;
            if (!sanitize_archive_entry_path(wname, &segs, &trailing_slash, &is_root) || is_root)
                continue;

            const int ft = fp_filetype(entry);
            const int64_t esz = fp_size(entry);
            const int64_t mtime_sec = fp_mtime(entry);
            // POSIX S_IFDIR == 0040000 (0x4000)
            const bool is_dir = trailing_slash || ((ft & 0170000) == 0040000);
            const uint64_t mtime_ft = unix_sec_to_filetime(mtime_sec);
            const std::wstring rel = join_segments_rel(segs);

            if (!insert_node(segs, is_dir, (esz > 0 && !is_dir) ? static_cast<uint64_t>(esz) : 0,
                             mtime_ft, NodeKind::Libarchive, 0, 0, 0, 0, false, rel)) {
                fp_close(a);
                fp_free(a);
                error = "archive entry count limit exceeded";
                return false;
            }
        }

        fp_close(a);
        fp_free(a);
        if (hdr_rc != 1 || !saw_any) { // 1 == ARCHIVE_EOF
            error = "failed to open archive via runtime libarchive-13.dll";
            reset_tree();
            return false;
        }
        engine = "libarchive-runtime";
        loaded = true;
        error.clear();
        emit_advisory_once(make_conversion_advice(
            "Opened via optional runtime libarchive sequential fallback; random access in solid archives (7z/RAR) may be slow."));
        return true;
    }

    int read_libarchive_node(const std::wstring &archive_path,
                             size_t node_idx,
                             void *buf,
                             size_t size,
                             uint64_t offset,
                             size_t *bytes_read) {
        std::lock_guard<std::mutex> lk(mu);
        if (!la_dll || !fp_new) return ENOTSUP;
        const EntryNode &node = nodes[node_idx];
        if (node.is_directory) return EISDIR;
        if (offset >= node.size || size == 0) {
            *bytes_read = 0;
            return 0;
        }

        // 多条目 libarchive 游标池（LRU 最多 4 槽）：顺序续读直接复用流位置，避免每次重开重扫
        auto it = la_cursors.end();
        for (auto cur = la_cursors.begin(); cur != la_cursors.end(); ++cur) {
            if (cur->node_idx == node_idx) {
                it = cur;
                break;
            }
        }
        if (it != la_cursors.end()) {
            if (!it->a || offset < it->pos) {
                close_la_cursor(*it);
                la_cursors.erase(it);
                it = la_cursors.end();
            } else {
                la_cursors.splice(la_cursors.begin(), la_cursors, it);
            }
        }

        if (it == la_cursors.end()) {
            archive_opaque *a = fp_new();
            if (!a) return EIO;
            fp_filter_all(a);
            fp_format_all(a);
            if (fp_open_w(a, archive_path.c_str(), 10240) != 0) {
                fp_free(a);
                return EIO;
            }

            archive_entry_opaque *entry = nullptr;
            bool found = false;
            const std::wstring target_rel = to_lower_ascii_and_unicode(node.libarchive_match_rel);
            while (fp_next_hdr(a, &entry) == 0) {
                if (!entry) continue;
                const wchar_t *wname = fp_pathname_w(entry);
                if (!wname) continue;
                std::vector<std::wstring> segs;
                bool ts = false;
                bool ir = false;
                if (sanitize_archive_entry_path(wname, &segs, &ts, &ir) && !ir &&
                    to_lower_ascii_and_unicode(join_segments_rel(segs)) == target_rel) {
                    found = true;
                    break;
                }
            }

            if (!found) {
                fp_close(a);
                fp_free(a);
                return ENOENT;
            }

            if (la_cursors.size() >= kMaxStreamCursorPool) {
                close_la_cursor(la_cursors.back());
                la_cursors.pop_back();
            }
            la_cursors.push_front(LaCursorSlot{node_idx, a, 0});
            it = la_cursors.begin();
        }

        archive_opaque *a = it->a;
        if (offset > it->pos) {
            std::vector<char> skip(65536);
            uint64_t rem = offset - it->pos;
            while (rem > 0) {
                const size_t chunk = static_cast<size_t>(
                    std::min<uint64_t>(rem, skip.size()));
                const int r = fp_read_data(a, skip.data(), chunk);
                if (r < 0) {
                    close_la_cursor(*it);
                    la_cursors.erase(it);
                    return EIO;
                }
                if (r == 0) break;
                rem -= static_cast<uint64_t>(r);
                it->pos += static_cast<uint64_t>(r);
            }
        }

        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(size, std::min<uint64_t>(node.size - offset, 1024ULL * 1024ULL)));
        size_t total = 0;
        uint8_t *dst = static_cast<uint8_t *>(buf);
        while (total < want) {
            const int r = fp_read_data(a, dst + total, want - total);
            if (r < 0) {
                close_la_cursor(*it);
                la_cursors.erase(it);
                return EIO;
            }
            if (r == 0) break;
            total += static_cast<size_t>(r);
            it->pos += static_cast<uint64_t>(r);
        }

        if (it->pos >= node.size) {
            close_la_cursor(*it);
            la_cursors.erase(it);
        }
        *bytes_read = total;
        return 0;
    }
};

ArchiveBasicBackend::ArchiveBasicBackend(const std::wstring &archive_path)
    : archive_path_(archive_path), impl_(std::make_unique<Impl>()) {
    if (archive_path_.empty()) {
        impl_->error = "empty archive path";
        return;
    }

    impl_->file = CreateFileW(
        archive_path_.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        nullptr);
    if (impl_->file == INVALID_HANDLE_VALUE) {
        impl_->error = "failed to open archive file";
        return;
    }

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(impl_->file, &fsz) || fsz.QuadPart < 0) {
        impl_->error = "failed to query archive size";
        return;
    }
    impl_->file_size = static_cast<uint64_t>(fsz.QuadPart);

    FILETIME mft{};
    if (GetFileTime(impl_->file, nullptr, nullptr, &mft)) {
        impl_->root_mtime_ft =
            (static_cast<uint64_t>(mft.dwHighDateTime) << 32) |
            static_cast<uint64_t>(mft.dwLowDateTime);
    }

    if (impl_->try_open_zip()) return;
    const std::string zip_err = impl_->error;
    impl_->error.clear();

    if (impl_->try_open_tar()) return;
    const std::string tar_err = impl_->error;
    impl_->error.clear();

    if (impl_->try_open_compressed_tar()) return;
    const std::string ctar_err = impl_->error;
    if (!ctar_err.empty()) {
        impl_->error = ctar_err;
        return;
    }
    impl_->error.clear();

    if (impl_->try_open_libarchive_fallback(archive_path_)) return;
    const std::string fallback_err = impl_->error;

    uint8_t hdr[7]{};
    const size_t hlen = static_cast<size_t>(std::min<uint64_t>(impl_->file_size, sizeof(hdr)));
    const bool is_solid_7z_or_rar =
        (hlen >= 6 && impl_->pread_exact(0, hdr, hlen) &&
         (std::memcmp(hdr, "\x37\x7A\xBC\xAF\x27\x1C", 6) == 0 ||
          std::memcmp(hdr, "Rar!\x1A\x07", 6) == 0));

    if (is_solid_7z_or_rar) {
        impl_->error = make_conversion_advice(
            "Solid 7z/RAR archive could not be opened (optional runtime libarchive-13.dll unavailable or failed).");
    } else if (!ctar_err.empty()) {
        impl_->error = ctar_err;
    } else if (!fallback_err.empty()) {
        impl_->error = fallback_err;
    } else {
        impl_->error = !zip_err.empty() ? zip_err : (!tar_err.empty() ? tar_err : "unsupported archive format");
    }
}

ArchiveBasicBackend::~ArchiveBasicBackend() = default;

bool ArchiveBasicBackend::is_loaded() const noexcept {
    return impl_ && impl_->loaded;
}

bool ArchiveBasicBackend::is_streaming_mode() const noexcept {
    return impl_ && impl_->streaming_mode;
}

const std::string &ArchiveBasicBackend::engine_name() const noexcept {
    static const std::string kEmpty;
    return impl_ ? impl_->engine : kEmpty;
}

const std::string &ArchiveBasicBackend::last_error() const noexcept {
    static const std::string kEmpty;
    return impl_ ? impl_->error : kEmpty;
}

std::string ArchiveBasicBackend::advisory_note() const {
    if (!impl_) return {};
    std::lock_guard<std::mutex> lk(impl_->advisory_mu);
    return impl_->advisory_note;
}

size_t ArchiveBasicBackend::entry_count() const noexcept {
    if (!impl_ || !impl_->loaded || impl_->nodes.empty()) return 0;
    return impl_->nodes.size() - 1;
}

int ArchiveBasicBackend::stat(const std::wstring &path, FileStat *out) {
    if (!impl_ || !impl_->loaded || !out) return EIO;
    size_t idx = 0;
    const int rc = impl_->resolve_node(path, &idx);
    if (rc != 0) return rc;

    const EntryNode &n = impl_->nodes[idx];
    std::memset(out, 0, sizeof(*out));
    out->is_directory = n.is_directory;
    out->file_size = n.is_directory ? 0 : n.size;
    out->alloc_size = n.is_directory ? 0 : ((n.size + 4095ULL) & ~4095ULL);
    out->attributes = n.is_directory
        ? (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)
        : (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
    out->creation_time = n.creation_time;
    out->last_access_time = n.last_access_time;
    out->last_write_time = n.last_write_time;
    out->index_number = static_cast<uint64_t>(idx) + 1ULL;
    return 0;
}

int ArchiveBasicBackend::open(const std::wstring &path, FileHandle *out, bool writeable) {
    if (writeable) return EROFS;
    if (!impl_ || !impl_->loaded || !out) return EIO;
    size_t idx = 0;
    const int rc = impl_->resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (impl_->nodes[idx].is_directory) return EISDIR;

    auto h = std::make_unique<Impl::OpenHandle>();
    h->node_idx = idx;
    FileHandle ptr = static_cast<FileHandle>(h.get());
    std::lock_guard<std::mutex> lk(impl_->mu);
    impl_->open_handles[ptr] = std::move(h);
    *out = ptr;
    return 0;
}

int ArchiveBasicBackend::create(const std::wstring &, uint32_t, FileHandle *) { return EROFS; }

int ArchiveBasicBackend::read(FileHandle fh, void *buf, size_t size,
                              uint64_t offset, size_t *bytes_read) {
    if (!impl_ || !impl_->loaded || !fh || !bytes_read) return EIO;
    if (size > 0 && !buf) return EINVAL;

    size_t node_idx = 0;
    NodeKind kind = NodeKind::Zip;
    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        auto it = impl_->open_handles.find(fh);
        if (it == impl_->open_handles.end()) return EBADF;
        node_idx = it->second->node_idx;
        if (node_idx >= impl_->nodes.size()) return EBADF;
        kind = impl_->nodes[node_idx].kind;
    }

    if (kind == NodeKind::Zip) {
        return impl_->read_zip_node(node_idx, buf, size, offset, bytes_read);
    }
    if (kind == NodeKind::Tar) {
        return impl_->read_tar_node(node_idx, buf, size, offset, bytes_read);
    }
    return impl_->read_libarchive_node(archive_path_, node_idx, buf, size, offset, bytes_read);
}

int ArchiveBasicBackend::write(FileHandle, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int ArchiveBasicBackend::close(FileHandle fh) {
    if (!impl_ || !fh) return EBADF;
    std::lock_guard<std::mutex> lk(impl_->mu);
    auto it = impl_->open_handles.find(fh);
    if (it == impl_->open_handles.end()) return EBADF;
    impl_->open_handles.erase(it);
    return 0;
}

int ArchiveBasicBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!impl_ || !impl_->loaded || !out) return EIO;
    size_t idx = 0;
    const int rc = impl_->resolve_node(path, &idx);
    if (rc != 0) return rc;
    if (!impl_->nodes[idx].is_directory) return ENOTDIR;

    out->clear();
    const auto &children = impl_->nodes[idx].children;
    out->reserve(children.size());
    for (size_t cidx : children) {
        const EntryNode &c = impl_->nodes[cidx];
        DirEntry de;
        de.name = c.name;
        de.file_size = c.is_directory ? 0 : c.size;
        de.attributes = c.is_directory
            ? (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)
            : (FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
        de.creation_time = c.creation_time;
        de.last_access_time = c.last_access_time;
        de.last_write_time = c.last_write_time;
        out->push_back(std::move(de));
    }
    return 0;
}

int ArchiveBasicBackend::mkdir(const std::wstring &) { return EROFS; }
int ArchiveBasicBackend::unlink(const std::wstring &) { return EROFS; }
int ArchiveBasicBackend::rmdir(const std::wstring &) { return EROFS; }
int ArchiveBasicBackend::rename(const std::wstring &, const std::wstring &) { return EROFS; }
int ArchiveBasicBackend::create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) { return EROFS; }
int ArchiveBasicBackend::query_block(const std::wstring &, uint64_t, bool *) { return EROFS; }
int ArchiveBasicBackend::mark_block(const std::wstring &, uint64_t) { return EROFS; }
int ArchiveBasicBackend::snapshot(const std::wstring &, const std::wstring &) { return EROFS; }
int ArchiveBasicBackend::rollback(const std::wstring &, const std::wstring &) { return EROFS; }

} // namespace archive_basic
