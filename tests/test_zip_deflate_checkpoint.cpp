/**
 * @file test_zip_deflate_checkpoint.cpp
 *
 * v0.3.5 Phase 2 end-to-end verification (cross-platform Win32 + POSIX):
 *   1. DeflateCheckpointReader random/backward seek + compressed byte savings
 *   2. Pure-MIT ZipFs: Store, Deflate, Zstd, ZIP64, Info-ZIP 0x7075, symlinks, ZipSlip, encryption
 *   3. HttpRangeBlockImagePort 3-tier cache (None / Sparse / Full), If-Range & 4KiB fingerprint
 *      invalidation, HTTP 200 fail-closed vs fallback download, LRU budget eviction, hole punching,
 *      adaptive block sizing, and partial remote HTTP ZIP mounting
 */

#include "backends/common/block_image_port.h"
#include "backends/common/deflate_checkpoint.h"
#include "backends/common/http_range_port.h"
#include "backends/common/partition_container.h"
#include "backends/zip/zip_fs.h"

#include <zlib.h>
#ifdef PLYFS_HAVE_ZSTD_HEADER
#include <zstd.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

struct TestStats {
    int checks = 0;
    int failures = 0;
    void check(const char *label, bool cond) {
        ++checks;
        if (!cond) {
            ++failures;
            std::fprintf(stderr, "  [FAIL] %s\n", label);
        }
    }
};

inline void wr16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void wr64_le(uint8_t *p, uint64_t v) noexcept {
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

std::string make_temp_dir_utf8() {
#ifdef _WIN32
    wchar_t tmp[MAX_PATH]{};
    const DWORD n = GetTempPathW(MAX_PATH, tmp);
    std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(tmp, n) : L".\\";
    static std::atomic<uint64_t> seq{1};
    const std::wstring dir = base + L"plyfs_zip_test_" + std::to_wstring(GetCurrentProcessId()) +
                             L"_" + std::to_wstring(seq.fetch_add(1));
    CreateDirectoryW(dir.c_str(), nullptr);
    const int ulen = WideCharToMultiByte(CP_UTF8, 0, dir.data(), static_cast<int>(dir.size()),
                                         nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, dir.data(), static_cast<int>(dir.size()),
                        out.data(), ulen, nullptr, nullptr);
    return out;
#else
    char tmpl[] = "/tmp/plyfs_zip_test_XXXXXX";
    char *created = ::mkdtemp(tmpl);
    return created ? std::string(created) : std::string("/tmp");
#endif
}

std::wstring utf8_to_wide_test(const std::string &s) {
#ifdef _WIN32
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
#else
    return std::wstring(s.begin(), s.end());
#endif
}

void remove_tree_utf8(const std::string &path) {
    if (path.empty()) return;
#ifdef _WIN32
    const std::wstring wp = utf8_to_wide_test(path);
    WIN32_FIND_DATAW ffd{};
    HANDLE h = FindFirstFileW((wp + L"\\*").c_str(), &ffd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name(ffd.cFileName);
            if (name == L"." || name == L"..") continue;
            const std::wstring child = wp + L"\\" + name;
            if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                const int ulen = WideCharToMultiByte(CP_UTF8, 0, child.data(),
                                                     static_cast<int>(child.size()), nullptr, 0, nullptr, nullptr);
                std::string cu8(static_cast<size_t>(ulen), '\0');
                WideCharToMultiByte(CP_UTF8, 0, child.data(), static_cast<int>(child.size()),
                                    cu8.data(), ulen, nullptr, nullptr);
                remove_tree_utf8(cu8);
            } else {
                DeleteFileW(child.c_str());
            }
        } while (FindNextFileW(h, &ffd));
        FindClose(h);
    }
    RemoveDirectoryW(wp.c_str());
#else
    DIR *d = ::opendir(path.c_str());
    if (d) {
        struct dirent *ent = nullptr;
        while ((ent = ::readdir(d)) != nullptr) {
            const std::string name(ent->d_name);
            if (name == "." || name == "..") continue;
            const std::string child = path + "/" + name;
            struct stat st{};
            if (::lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                remove_tree_utf8(child);
            } else {
                ::unlink(child.c_str());
            }
        }
        ::closedir(d);
    }
    ::rmdir(path.c_str());
#endif
}

std::string join_path(const std::string &dir, const std::string &name) {
#ifdef _WIN32
    return dir + "\\" + name;
#else
    return dir + "/" + name;
#endif
}

bool write_dummy_file(const std::string &path, size_t bytes, uint8_t fill) {
    FILE *f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    std::vector<uint8_t> buf(bytes, fill);
    const bool ok = bytes == 0 || std::fwrite(buf.data(), 1, buf.size(), f) == buf.size();
    std::fclose(f);
    return ok;
}

bool set_file_mtime_offset_sec(const std::string &path, int64_t delta_sec) {
#ifdef _WIN32
    const std::wstring wp = utf8_to_wide_test(path);
    HANDLE h = CreateFileW(wp.c_str(), FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    const int64_t diff = delta_sec * 10000000LL;
    uli.QuadPart = static_cast<uint64_t>(static_cast<int64_t>(uli.QuadPart) + diff);
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    const BOOL ok = SetFileTime(h, nullptr, nullptr, &ft);
    CloseHandle(h);
    return ok != FALSE;
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return false;
    struct timeval tv[2]{};
    tv[0].tv_sec = st.st_mtime + static_cast<time_t>(delta_sec);
    tv[1].tv_sec = st.st_mtime + static_cast<time_t>(delta_sec);
    return ::utimes(path.c_str(), tv) == 0;
#endif
}

bool file_exists_utf8(const std::string &path) {
#ifdef _WIN32
    return GetFileAttributesW(utf8_to_wide_test(path).c_str()) != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0;
#endif
}

class VecBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    explicit VecBlockImagePort(std::vector<uint8_t> data) : data_(std::move(data)) {}

    bool is_open() const noexcept override { return true; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return data_.size(); }
    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (size == 0) return true;
        if (!buf || offset > data_.size() || size > data_.size() - offset) return false;
        std::memcpy(buf, data_.data() + offset, size);
        return true;
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    std::vector<uint8_t> data_;
};

class CountingBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    explicit CountingBlockImagePort(std::unique_ptr<unionfs_backends::BlockImagePort> inner)
        : inner_(std::move(inner)) {}

    bool is_open() const noexcept override { return inner_ && inner_->is_open(); }
    bool is_readonly() const noexcept override { return !inner_ || inner_->is_readonly(); }
    uint64_t size() const noexcept override { return inner_ ? inner_->size() : 0; }
    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (!inner_ || !inner_->pread(buf, size, offset)) return false;
        bytes_read_.fetch_add(size, std::memory_order_relaxed);
        return true;
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    uint64_t reset_counter() { return bytes_read_.exchange(0, std::memory_order_relaxed); }
    uint64_t counter() const { return bytes_read_.load(std::memory_order_relaxed); }

private:
    std::unique_ptr<unionfs_backends::BlockImagePort> inner_;
    std::atomic<uint64_t> bytes_read_{0};
};

std::vector<uint8_t> make_compressible_pattern(size_t size) {
    std::vector<uint8_t> data(size);
    // Mix short PRNG literals (~2-3 bytes avg match/literal per Deflate token)
    // with repeating phrases so 6 MiB yields many natural Deflate blocks (~100-300 KiB each).
    uint32_t rng = 0x13579BDFu;
    size_t i = 0;
    while (i < size) {
        const size_t rem = size - i;
        if (((i >> 6) & 1u) == 0u) {
            static constexpr char kTag[] = "{\"id\":12345,\"kind\":\"plyfs_chunk\",\"ok\":true}\n";
            const size_t n = std::min<size_t>(sizeof(kTag) - 1u, rem);
            std::memcpy(data.data() + i, kTag, n);
            i += n;
        } else {
            const size_t n = std::min<size_t>(48u, rem);
            for (size_t j = 0; j < n; ++j) {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                data[i + j] = static_cast<uint8_t>((rng >> 16) & 0xFFu);
            }
            i += n;
        }
    }
    return data;
}

std::vector<uint8_t> compress_raw_deflate(const uint8_t *src, size_t len) {
    z_stream zs{};
    if (::deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return {};
    std::vector<uint8_t> out(len + 1024u);
    zs.next_in = const_cast<Bytef *>(src);
    zs.avail_in = static_cast<uInt>(len);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = ::deflate(&zs, Z_FINISH);
    const size_t comp_len = zs.total_out;
    ::deflateEnd(&zs);
    if (rc != Z_STREAM_END) return {};
    out.resize(comp_len);
    return out;
}

uint32_t crc32_bytes(const uint8_t *data, size_t len) noexcept {
    return static_cast<uint32_t>(::crc32(0L, data, static_cast<uInt>(len)));
}

struct ZipBuildEntry {
    std::string raw_name;
    std::vector<uint8_t> uncomp;
    std::vector<uint8_t> comp;
    uint16_t method = 0;
    uint16_t flags = 0x0800u;
    uint32_t crc = 0;
    uint32_t ext_attr = (0100644u << 16);
    std::vector<uint8_t> cd_extra;
    std::vector<uint8_t> lfh_extra;
    bool force_zip64 = false;
    uint64_t lfh_offset = 0;
};

class ZipArchiveBuilder {
public:
    void add_store(const std::string &name,
                   const std::vector<uint8_t> &data,
                   uint32_t unix_mode = 0100644u,
                   bool utf8 = true) {
        ZipBuildEntry e;
        e.raw_name = name;
        e.uncomp = data;
        e.comp = data;
        e.method = 0;
        e.flags = utf8 ? 0x0800u : 0u;
        e.crc = crc32_bytes(data.data(), data.size());
        e.ext_attr = (unix_mode << 16);
        entries_.push_back(std::move(e));
    }

    void add_deflate(const std::string &name,
                     const std::vector<uint8_t> &data,
                     bool force_zip64 = false) {
        ZipBuildEntry e;
        e.raw_name = name;
        e.uncomp = data;
        e.comp = compress_raw_deflate(data.data(), data.size());
        e.method = 8;
        e.flags = 0x0800u;
        e.crc = crc32_bytes(data.data(), data.size());
        e.ext_attr = (0100644u << 16);
        e.force_zip64 = force_zip64;
        entries_.push_back(std::move(e));
    }

#ifdef PLYFS_HAVE_ZSTD_HEADER
    void add_zstd(const std::string &name, const std::vector<uint8_t> &data) {
        const size_t bound = ZSTD_compressBound(data.size());
        std::vector<uint8_t> zbuf(bound);
        const size_t zsz = ZSTD_compress(zbuf.data(), zbuf.size(), data.data(), data.size(), 3);
        if (ZSTD_isError(zsz)) return;
        zbuf.resize(zsz);
        ZipBuildEntry e;
        e.raw_name = name;
        e.uncomp = data;
        e.comp = std::move(zbuf);
        e.method = 93;
        e.flags = 0x0800u;
        e.crc = crc32_bytes(data.data(), data.size());
        e.ext_attr = (0100644u << 16);
        entries_.push_back(std::move(e));
    }
#endif

    void add_infozip_unicode(const std::string &legacy_name,
                             const std::string &utf8_name,
                             const std::vector<uint8_t> &data) {
        ZipBuildEntry e;
        e.raw_name = legacy_name;
        e.uncomp = data;
        e.comp = data;
        e.method = 0;
        e.flags = 0u;
        e.crc = crc32_bytes(data.data(), data.size());
        e.ext_attr = (0100644u << 16);
        const uint32_t name_crc = crc32_bytes(
            reinterpret_cast<const uint8_t *>(legacy_name.data()), legacy_name.size());
        std::vector<uint8_t> ex(4u + 1u + 4u + utf8_name.size());
        wr16_le(ex.data(), 0x7075u);
        wr16_le(ex.data() + 2, static_cast<uint16_t>(5u + utf8_name.size()));
        ex[4] = 1u;
        wr32_le(ex.data() + 5, name_crc);
        std::memcpy(ex.data() + 9, utf8_name.data(), utf8_name.size());
        e.cd_extra = std::move(ex);
        entries_.push_back(std::move(e));
    }

    void add_encrypted_dummy(const std::string &name, const std::vector<uint8_t> &data) {
        ZipBuildEntry e;
        e.raw_name = name;
        e.uncomp = data;
        e.comp = data;
        e.method = 0;
        e.flags = 0x0801u;
        e.crc = crc32_bytes(data.data(), data.size());
        e.ext_attr = (0100644u << 16);
        entries_.push_back(std::move(e));
    }

    std::vector<uint8_t> build() {
        std::vector<uint8_t> img;
        for (auto &e : entries_) {
            e.lfh_offset = img.size();
            std::vector<uint8_t> lfh_ex = e.lfh_extra;
            std::vector<uint8_t> cd_ex = e.cd_extra;

            uint32_t lfh_comp32 = static_cast<uint32_t>(e.comp.size());
            uint32_t lfh_unc32 = static_cast<uint32_t>(e.uncomp.size());
            uint32_t cd_off32 = static_cast<uint32_t>(e.lfh_offset);

            if (e.force_zip64) {
                lfh_comp32 = 0xFFFFFFFFu;
                lfh_unc32 = 0xFFFFFFFFu;
                cd_off32 = 0xFFFFFFFFu;
                const size_t base_lfh = lfh_ex.size();
                lfh_ex.resize(base_lfh + 20u);
                wr16_le(lfh_ex.data() + base_lfh, 0x0001u);
                wr16_le(lfh_ex.data() + base_lfh + 2, 16u);
                wr64_le(lfh_ex.data() + base_lfh + 4, e.uncomp.size());
                wr64_le(lfh_ex.data() + base_lfh + 12, e.comp.size());

                const size_t base_cd = cd_ex.size();
                cd_ex.resize(base_cd + 28u);
                wr16_le(cd_ex.data() + base_cd, 0x0001u);
                wr16_le(cd_ex.data() + base_cd + 2, 24u);
                wr64_le(cd_ex.data() + base_cd + 4, e.uncomp.size());
                wr64_le(cd_ex.data() + base_cd + 12, e.comp.size());
                wr64_le(cd_ex.data() + base_cd + 20, e.lfh_offset);
            }
            e.cd_extra = std::move(cd_ex);

            std::vector<uint8_t> lfh(30u, 0);
            wr32_le(lfh.data() + 0, 0x04034b50u);
            wr16_le(lfh.data() + 4, e.force_zip64 ? 45u : 20u);
            wr16_le(lfh.data() + 6, e.flags);
            wr16_le(lfh.data() + 8, e.method);
            wr16_le(lfh.data() + 10, 0x5000u);
            wr16_le(lfh.data() + 12, 0x5821u);
            wr32_le(lfh.data() + 14, e.crc);
            wr32_le(lfh.data() + 18, lfh_comp32);
            wr32_le(lfh.data() + 22, lfh_unc32);
            wr16_le(lfh.data() + 26, static_cast<uint16_t>(e.raw_name.size()));
            wr16_le(lfh.data() + 28, static_cast<uint16_t>(lfh_ex.size()));
            img.insert(img.end(), lfh.begin(), lfh.end());
            img.insert(img.end(), e.raw_name.begin(), e.raw_name.end());
            img.insert(img.end(), lfh_ex.begin(), lfh_ex.end());
            img.insert(img.end(), e.comp.begin(), e.comp.end());
            (void)cd_off32;
        }

        const uint64_t cd_start = img.size();
        for (const auto &e : entries_) {
            const uint32_t c32 = e.force_zip64 ? 0xFFFFFFFFu : static_cast<uint32_t>(e.comp.size());
            const uint32_t u32 = e.force_zip64 ? 0xFFFFFFFFu : static_cast<uint32_t>(e.uncomp.size());
            const uint32_t o32 = e.force_zip64 ? 0xFFFFFFFFu : static_cast<uint32_t>(e.lfh_offset);

            std::vector<uint8_t> cd(46u, 0);
            wr32_le(cd.data() + 0, 0x02014b50u);
            wr16_le(cd.data() + 4, (3u << 8) | 45u); // made by UNIX
            wr16_le(cd.data() + 6, e.force_zip64 ? 45u : 20u);
            wr16_le(cd.data() + 8, e.flags);
            wr16_le(cd.data() + 10, e.method);
            wr16_le(cd.data() + 12, 0x5000u);
            wr16_le(cd.data() + 14, 0x5821u);
            wr32_le(cd.data() + 16, e.crc);
            wr32_le(cd.data() + 20, c32);
            wr32_le(cd.data() + 24, u32);
            wr16_le(cd.data() + 28, static_cast<uint16_t>(e.raw_name.size()));
            wr16_le(cd.data() + 30, static_cast<uint16_t>(e.cd_extra.size()));
            wr32_le(cd.data() + 38, e.ext_attr);
            wr32_le(cd.data() + 42, o32);
            img.insert(img.end(), cd.begin(), cd.end());
            img.insert(img.end(), e.raw_name.begin(), e.raw_name.end());
            img.insert(img.end(), e.cd_extra.begin(), e.cd_extra.end());
        }
        const uint64_t cd_size = img.size() - cd_start;

        std::vector<uint8_t> eocd(22u, 0);
        wr32_le(eocd.data() + 0, 0x06054b50u);
        wr16_le(eocd.data() + 8, static_cast<uint16_t>(entries_.size()));
        wr16_le(eocd.data() + 10, static_cast<uint16_t>(entries_.size()));
        wr32_le(eocd.data() + 12, static_cast<uint32_t>(cd_size));
        wr32_le(eocd.data() + 16, static_cast<uint32_t>(cd_start));
        img.insert(img.end(), eocd.begin(), eocd.end());
        return img;
    }

private:
    std::vector<ZipBuildEntry> entries_;
};

#ifdef _WIN32
using SockHandle = SOCKET;
constexpr SockHandle kInvalidSock = INVALID_SOCKET;
void close_sock(SockHandle s) { ::closesocket(s); }
#else
using SockHandle = int;
constexpr SockHandle kInvalidSock = -1;
void close_sock(SockHandle s) { ::close(s); }
#endif

struct RouteState {
    std::mutex mu;
    std::vector<uint8_t> data;
    std::string etag;
    std::string last_modified;
    bool support_range = true;
    uint32_t probe_delay_ms = 0;
    std::atomic<uint64_t> get_requests{0};
    std::atomic<uint64_t> bytes_sent{0};
};

class LoopbackHttpServer {
public:
    LoopbackHttpServer() {
#ifdef _WIN32
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
#else
        std::signal(SIGPIPE, SIG_IGN);
#endif
        listen_sock_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int on = 1;
        ::setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&on), sizeof(on));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        ::bind(listen_sock_, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
        socklen_t alen = sizeof(addr);
        ::getsockname(listen_sock_, reinterpret_cast<sockaddr *>(&addr), &alen);
        port_ = ::ntohs(addr.sin_port);
        ::listen(listen_sock_, 64);

        running_ = true;
        accept_th_ = std::thread(&LoopbackHttpServer::accept_loop, this);
    }

    ~LoopbackHttpServer() {
        stop();
#ifdef _WIN32
        WSACleanup();
#endif
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (listen_sock_ != kInvalidSock) {
#ifndef _WIN32
            ::shutdown(listen_sock_, SHUT_RDWR);
#endif
            close_sock(listen_sock_);
            listen_sock_ = kInvalidSock;
        }
        if (accept_th_.joinable()) accept_th_.join();
        std::lock_guard<std::mutex> lk(threads_mu_);
        for (auto &t : worker_threads_) {
            if (t.joinable()) t.join();
        }
        worker_threads_.clear();
    }

    uint16_t port() const noexcept { return port_; }
    std::wstring base_url_w() const {
        return L"http://127.0.0.1:" + std::to_wstring(port_);
    }
    std::string base_url_u8() const {
        return "http://127.0.0.1:" + std::to_string(port_);
    }

    std::shared_ptr<RouteState> add_route(const std::string &path,
                                          std::vector<uint8_t> data,
                                          const std::string &etag = "",
                                          bool support_range = true,
                                          uint32_t probe_delay_ms = 0) {
        auto rs = std::make_shared<RouteState>();
        rs->data = std::move(data);
        rs->etag = etag;
        rs->support_range = support_range;
        rs->probe_delay_ms = probe_delay_ms;
        std::lock_guard<std::mutex> lk(routes_mu_);
        routes_[path] = rs;
        return rs;
    }

private:
    void accept_loop() {
        while (running_) {
#ifndef _WIN32
            pollfd pfd{};
            pfd.fd = listen_sock_;
            pfd.events = POLLIN;
            const int prc = ::poll(&pfd, 1, 50);
            if (prc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (prc == 0) continue;
#endif
            sockaddr_in cli{};
            socklen_t clen = sizeof(cli);
            SockHandle cs = ::accept(listen_sock_, reinterpret_cast<sockaddr *>(&cli), &clen);
            if (cs == kInvalidSock) break;
            std::lock_guard<std::mutex> lk(threads_mu_);
            worker_threads_.emplace_back(&LoopbackHttpServer::handle_client, this, cs);
        }
    }

    static std::string to_lower_copy(std::string s) {
        for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    }

    void handle_client(SockHandle cs) {
        std::string req;
        char buf[4096];
        while (req.find("\r\n\r\n") == std::string::npos) {
            const int n = static_cast<int>(::recv(cs, buf, sizeof(buf), 0));
            if (n <= 0) {
                close_sock(cs);
                return;
            }
            req.append(buf, static_cast<size_t>(n));
            if (req.size() > 65536u) {
                close_sock(cs);
                return;
            }
        }
        const size_t eol = req.find("\r\n");
        const std::string first_line = req.substr(0, eol);
        const size_t sp1 = first_line.find(' ');
        const size_t sp2 = (sp1 != std::string::npos) ? first_line.find(' ', sp1 + 1) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            close_sock(cs);
            return;
        }
        const std::string method = first_line.substr(0, sp1);
        const std::string path = first_line.substr(sp1 + 1, sp2 - (sp1 + 1));

        std::string range_hdr;
        std::string if_range_hdr;
        size_t pos = eol + 2;
        while (pos < req.size()) {
            const size_t le = req.find("\r\n", pos);
            if (le == std::string::npos || le == pos) break;
            const std::string line = req.substr(pos, le - pos);
            pos = le + 2;
            const size_t colon = line.find(':');
            if (colon == std::string::npos) continue;
            const std::string k = to_lower_copy(line.substr(0, colon));
            std::string v = line.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            if (k == "range") range_hdr = v;
            else if (k == "if-range") if_range_hdr = v;
        }

        std::shared_ptr<RouteState> rs;
        {
            std::lock_guard<std::mutex> lk(routes_mu_);
            auto it = routes_.find(path);
            if (it != routes_.end()) rs = it->second;
        }

        if (!rs) {
            const std::string nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            ::send(cs, nf.data(), static_cast<int>(nf.size()), 0);
            close_sock(cs);
            return;
        }

        std::vector<uint8_t> data;
        std::string etag;
        std::string lm;
        bool support_range = true;
        uint32_t delay_ms = 0;
        {
            std::lock_guard<std::mutex> lk(rs->mu);
            data = rs->data;
            etag = rs->etag;
            lm = rs->last_modified;
            support_range = rs->support_range;
            delay_ms = rs->probe_delay_ms;
        }

        if (delay_ms > 0 && (method == "HEAD" || range_hdr == "bytes=0-0")) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }

        auto send_all = [&](const char *ptr, size_t len) -> bool {
            size_t off = 0;
            while (off < len) {
                const size_t chunk = std::min<size_t>(65536u, len - off);
                const int sent = static_cast<int>(::send(cs, ptr + off, static_cast<int>(chunk), 0));
                if (sent <= 0) return false;
                off += static_cast<size_t>(sent);
                rs->bytes_sent.fetch_add(static_cast<uint64_t>(sent), std::memory_order_relaxed);
            }
            return true;
        };

        std::string hdrs;
        if (method == "HEAD") {
            hdrs = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(data.size()) + "\r\n";
            hdrs += std::string("Accept-Ranges: ") + (support_range ? "bytes" : "none") + "\r\n";
            if (!etag.empty()) hdrs += "ETag: " + etag + "\r\n";
            if (!lm.empty()) hdrs += "Last-Modified: " + lm + "\r\n";
            hdrs += "Connection: close\r\n\r\n";
            send_all(hdrs.data(), hdrs.size());
            close_sock(cs);
            return;
        }

        rs->get_requests.fetch_add(1, std::memory_order_relaxed);

        bool send_full = !support_range || range_hdr.empty();
        if (!send_full && !if_range_hdr.empty() && !etag.empty() && if_range_hdr != etag) {
            send_full = true;
        }

        if (!send_full && range_hdr.rfind("bytes=", 0) == 0) {
            const std::string spec = range_hdr.substr(6);
            const size_t dash = spec.find('-');
            if (dash != std::string::npos) {
                const uint64_t start = std::strtoull(spec.substr(0, dash).c_str(), nullptr, 10);
                uint64_t end = (dash + 1 < spec.size())
                    ? std::strtoull(spec.substr(dash + 1).c_str(), nullptr, 10)
                    : (data.empty() ? 0 : data.size() - 1);
                if (!data.empty() && start < data.size()) {
                    if (end >= data.size()) end = data.size() - 1;
                    if (start <= end) {
                        const uint64_t plen = end - start + 1;
                        hdrs = "HTTP/1.1 206 Partial Content\r\nContent-Length: " +
                               std::to_string(plen) + "\r\nContent-Range: bytes " +
                               std::to_string(start) + "-" + std::to_string(end) + "/" +
                               std::to_string(data.size()) + "\r\nAccept-Ranges: bytes\r\n";
                        if (!etag.empty()) hdrs += "ETag: " + etag + "\r\n";
                        hdrs += "Connection: close\r\n\r\n";
                        if (send_all(hdrs.data(), hdrs.size())) {
                            send_all(reinterpret_cast<const char *>(data.data() + start),
                                     static_cast<size_t>(plen));
                        }
                        close_sock(cs);
                        return;
                    }
                }
            }
            const std::string rnf = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(rnf.data(), rnf.size());
            close_sock(cs);
            return;
        }

        hdrs = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(data.size()) + "\r\n";
        hdrs += std::string("Accept-Ranges: ") + (support_range ? "bytes" : "none") + "\r\n";
        if (!etag.empty()) hdrs += "ETag: " + etag + "\r\n";
        hdrs += "Connection: close\r\n\r\n";
        if (send_all(hdrs.data(), hdrs.size()) && !data.empty()) {
            send_all(reinterpret_cast<const char *>(data.data()), data.size());
        }
        close_sock(cs);
    }

    SockHandle listen_sock_ = kInvalidSock;
    uint16_t port_ = 0;
    std::atomic<bool> running_{false};
    std::thread accept_th_;
    std::mutex routes_mu_;
    std::unordered_map<std::string, std::shared_ptr<RouteState>> routes_;
    std::mutex threads_mu_;
    std::vector<std::thread> worker_threads_;
};

void test_deflate_checkpoint(TestStats &st) {
    const size_t kSize = 6u * 1024u * 1024u;
    const auto raw = make_compressible_pattern(kSize);
    const auto comp = compress_raw_deflate(raw.data(), raw.size());
    st.check("DeflateCheckpoint compressed test payload generated", !comp.empty() && comp.size() < raw.size());

    auto mem_port = std::make_unique<VecBlockImagePort>(comp);
    CountingBlockImagePort cport(std::move(mem_port));

    unionfs_backends::DeflateCheckpointOptions opts;
    opts.checkpoint_span = 512u * 1024u;
    opts.io_chunk_size = 8192u;
    unionfs_backends::DeflateCheckpointReader reader(&cport, 0, comp.size(), raw.size(), opts);

    // 1. Read near tail to populate checkpoints
    std::vector<uint8_t> tail(4096u);
    size_t nr = 0;
    const uint64_t tail_off = kSize - 4096u;
    st.check("DeflateCheckpoint tail read succeeds",
             reader.read(tail.data(), tail.size(), tail_off, &nr) &&
             nr == tail.size() &&
             std::memcmp(tail.data(), raw.data() + tail_off, tail.size()) == 0);
    st.check("DeflateCheckpoint recorded checkpoints", reader.checkpoint_count() >= 4u);

    // 2. Backward seek to 3 MiB + unaligned offset -> must use checkpoint, not re-scan from 0
    cport.reset_counter();
    const uint64_t mid_off = 3u * 1024u * 1024u + 123u;
    std::vector<uint8_t> mid(16384u);
    nr = 0;
    const bool mid_ok = reader.read(mid.data(), mid.size(), mid_off, &nr);
    const uint64_t mid_comp_read = cport.reset_counter();
    st.check("DeflateCheckpoint backward seek to 3 MiB exact",
             mid_ok && nr == mid.size() &&
             std::memcmp(mid.data(), raw.data() + mid_off, mid.size()) == 0);
    st.check("DeflateCheckpoint seek saved compressed I/O vs full stream",
             mid_comp_read < (comp.size() / 2u));

    // 3. Another backward/random seek to 4.5 MiB + odd byte alignment
    const uint64_t off45 = 4u * 1024u * 1024u + 512u * 1024u + 777u;
    std::vector<uint8_t> s45(8192u);
    nr = 0;
    st.check("DeflateCheckpoint random seek 4.5 MiB exact",
             reader.read(s45.data(), s45.size(), off45, &nr) &&
             nr == s45.size() &&
             std::memcmp(s45.data(), raw.data() + off45, s45.size()) == 0);

    // 4. Sequential continuation
    std::vector<uint8_t> cont(4096u);
    nr = 0;
    st.check("DeflateCheckpoint sequential continuation exact",
             reader.read(cont.data(), cont.size(), off45 + s45.size(), &nr) &&
             nr == cont.size() &&
             std::memcmp(cont.data(), raw.data() + off45 + s45.size(), cont.size()) == 0);
}

void test_zip_fs_features(TestStats &st) {
    ZipArchiveBuilder zb;
    const std::string hello_s = "Hello Pure-MIT ZipFs!";
    const std::vector<uint8_t> hello_b(hello_s.begin(), hello_s.end());
    zb.add_store("dir/hello.txt", hello_b);

    const auto big_raw = make_compressible_pattern(2u * 1024u * 1024u + 512u * 1024u);
    zb.add_deflate("large_deflate.bin", big_raw, false);
    const auto small_raw = make_compressible_pattern(32u * 1024u);
    zb.add_deflate("small_deflate.bin", small_raw, false);
    zb.add_deflate("z64_entry.bin", small_raw, true);

#ifdef PLYFS_HAVE_ZSTD_HEADER
    const auto zstd_raw = make_compressible_pattern(128u * 1024u);
    zb.add_zstd("zstd_entry.bin", zstd_raw);
#endif

    const std::string sym_tgt = "../hello.txt";
    zb.add_store("dir/link.txt", std::vector<uint8_t>(sym_tgt.begin(), sym_tgt.end()), 0120777u);
    const std::string u_txt = "utf8_0x7075_payload";
    zb.add_infozip_unicode("legacy_??.txt", "uni/中文目录.txt",
                           std::vector<uint8_t>(u_txt.begin(), u_txt.end()));
    zb.add_encrypted_dummy("secret.enc", hello_b);
    zb.add_store("../../escape.txt", hello_b);

    const auto zip_bytes = zb.build();
    auto port = std::make_unique<VecBlockImagePort>(zip_bytes);
    st.check("ZipFs::probe_port returns true",
             unionfs_backends::zip_backend::ZipFs::probe_port(*port));

    unionfs_backends::zip_backend::ZipFs zfs(std::move(port));
    st.check("ZipFs loaded cleanly", zfs.is_loaded());

    // Store read
    void *fh = nullptr;
    std::vector<char> rbuf(128);
    size_t nr = 0;
    st.check("ZipFs Store file read",
             zfs.open("/dir/hello.txt", false, &fh) == 0 &&
             zfs.read(fh, rbuf.data(), rbuf.size(), 0, &nr) == 0 &&
             std::string(rbuf.data(), nr) == hello_s);
    if (fh) { zfs.close(fh); fh = nullptr; }

    // Symlink
    plyfs::PosixStat pst{};
    std::string link_tgt;
    st.check("ZipFs symlink stat & readlink",
             zfs.stat("/dir/link.txt", &pst) == 0 && pst.is_symlink &&
             zfs.readlink("/dir/link.txt", &link_tgt) == 0 && link_tgt == sym_tgt);

    // Info-ZIP 0x7075 UTF-8 path
    nr = 0;
    st.check("ZipFs Info-ZIP 0x7075 UTF-8 entry",
             zfs.open("/uni/中文目录.txt", false, &fh) == 0 &&
             zfs.read(fh, rbuf.data(), rbuf.size(), 0, &nr) == 0 &&
             std::string(rbuf.data(), nr) == u_txt);
    if (fh) { zfs.close(fh); fh = nullptr; }

    // Large Deflate checkpoint random read
    std::vector<uint8_t> big_part(8192u);
    const uint64_t tail_off = big_raw.size() - 8192u;
    st.check("ZipFs large Deflate tail + middle random read",
             zfs.open("/large_deflate.bin", false, &fh) == 0 &&
             zfs.read(fh, big_part.data(), big_part.size(), tail_off, &nr) == 0 &&
             nr == big_part.size() &&
             std::memcmp(big_part.data(), big_raw.data() + tail_off, big_part.size()) == 0 &&
             zfs.read(fh, big_part.data(), big_part.size(), 1048576ULL + 333ULL, &nr) == 0 &&
             nr == big_part.size() &&
             std::memcmp(big_part.data(), big_raw.data() + 1048576ULL + 333ULL, big_part.size()) == 0);
    if (fh) { zfs.close(fh); fh = nullptr; }

    // ZIP64 entry
    std::vector<uint8_t> z64(small_raw.size());
    st.check("ZipFs ZIP64 entry exact",
             zfs.open("/z64_entry.bin", false, &fh) == 0 &&
             zfs.read(fh, z64.data(), z64.size(), 0, &nr) == 0 &&
             nr == small_raw.size() && z64 == small_raw);
    if (fh) { zfs.close(fh); fh = nullptr; }

#ifdef PLYFS_HAVE_ZSTD_HEADER
    std::vector<uint8_t> zs_out(zstd_raw.size());
    st.check("ZipFs Zstd (method 93) entry exact",
             zfs.open("/zstd_entry.bin", false, &fh) == 0 &&
             zfs.read(fh, zs_out.data(), zs_out.size(), 0, &nr) == 0 &&
             nr == zstd_raw.size() && zs_out == zstd_raw);
    if (fh) { zfs.close(fh); fh = nullptr; }
#endif

    // Encrypted -> EACCES at open (or read)
    st.check("ZipFs encrypted entry rejected with EACCES",
             zfs.open("/secret.enc", false, &fh) == EACCES);

    // ZipSlip rejected + EROFS
    std::vector<plyfs::PosixDirEntry> root_entries;
    st.check("ZipFs ZipSlip rejected and writes return EROFS",
             zfs.stat("/escape.txt", &pst) == ENOENT &&
             zfs.readdir("/", &root_entries) == 0 &&
             zfs.mkdir("/x", 0755) == EROFS &&
             zfs.unlink("/dir/hello.txt") == EROFS &&
             zfs.open("/dir/hello.txt", true, &fh) == EROFS);
}

void test_http_range_3tier_and_zip(TestStats &st) {
    const std::string tdir = make_temp_dir_utf8();
    LoopbackHttpServer srv;
    const std::wstring base_w = srv.base_url_w();

    // Multi-MiB remote ZIP
    ZipArchiveBuilder zb_big;
    const auto filler = make_compressible_pattern(3u * 1024u * 1024u);
    zb_big.add_store("huge_blob.bin", filler);
    const std::string manifest_s = "{\"ok\":true,\"version\":2}";
    zb_big.add_store("meta/manifest.json",
                     std::vector<uint8_t>(manifest_s.begin(), manifest_s.end()));
    const auto big_zip = zb_big.build();

    auto r_big = srv.add_route("/big.zip", big_zip, "\"big-v1\"", true, 0);

    // 1. HttpCacheMode::None -> zero disk files & repeated read hits server
    {
        unionfs_backends::HttpRangeOptions opts;
        opts.cache_mode = unionfs_backends::HttpCacheMode::None;
        opts.cache_dir = utf8_to_wide_test(join_path(tdir, "should_not_exist"));
        auto hp = std::make_unique<unionfs_backends::HttpRangeBlockImagePort>(
            base_w + L"/big.zip", opts);
        st.check("HTTP Cache=None opens", hp->is_open() && hp->effective_cache_path().empty());

        std::vector<uint8_t> b1(64), b2(64);
        const uint64_t off = big_zip.size() - 64u;
        st.check("HTTP Cache=None first pread ok", hp->pread(b1.data(), b1.size(), off));
        const uint64_t rr1 = hp->stats().range_requests;
        st.check("HTTP Cache=None second pread ok", hp->pread(b2.data(), b2.size(), off));
        const auto st2 = hp->stats();
        st.check("HTTP Cache=None bypasses L1/L2 on repeat read",
                 b1 == b2 && st2.l1_cache_hits == 0 && st2.l2_cache_hits == 0 &&
                 st2.range_requests > rr1 &&
                 !file_exists_utf8(join_path(tdir, "should_not_exist")));
    }

    // 2. HttpCacheMode::Sparse + partial HTTP ZIP mount via open_posix_image_fs
    const std::string sparse_dir = join_path(tdir, "sparse_dir");
    {
        r_big->bytes_sent.store(0);
        unionfs_backends::HttpRangeOptions opts;
        opts.cache_mode = unionfs_backends::HttpCacheMode::Sparse;
        opts.cache_dir = utf8_to_wide_test(sparse_dir);
        opts.block_size = 65536u;
        opts.readahead_blocks = 0u;

        std::string err;
        auto hp = unionfs_backends::open_block_container(
            base_w + L"/big.zip", true, &err, &opts);
        std::unique_ptr<unionfs_backends::zip_backend::ZipFs> fs;
        if (hp && hp->is_open() && unionfs_backends::zip_backend::ZipFs::probe_port(*hp)) {
            fs = std::make_unique<unionfs_backends::zip_backend::ZipFs>(std::move(hp));
        }
        void *fh = nullptr;
        char jbuf[128]{};
        size_t nr = 0;
        const bool ok = fs && fs->is_loaded() &&
                        fs->open("/meta/manifest.json", false, &fh) == 0 &&
                        fs->read(fh, jbuf, sizeof(jbuf), 0, &nr) == 0 &&
                        std::string(jbuf, nr) == manifest_s;
        if (fs && fh) fs->close(fh);
        const uint64_t sent = r_big->bytes_sent.load();
        st.check("HTTP Sparse ZIP partial mount exact & transferred << 3 MiB ZIP",
                 ok && sent < 384u * 1024u && big_zip.size() > 3u * 1024u * 1024u);
    }

    // 3. Reopen Sparse cache preserves UFSHTTP2 cache & hole punching test
    {
        unionfs_backends::HttpRangeOptions opts;
        opts.cache_mode = unionfs_backends::HttpCacheMode::Sparse;
        opts.cache_dir = utf8_to_wide_test(sparse_dir);
        opts.block_size = 65536u;
        opts.readahead_blocks = 0u;
        std::wstring eff;
        {
            unionfs_backends::HttpRangeBlockImagePort hp2(base_w + L"/big.zip", opts);
            eff = hp2.effective_cache_path();
            std::vector<uint8_t> tail(64);
            const uint64_t before_gets = r_big->get_requests.load();
            const bool rd_ok = hp2.is_open() && !eff.empty() &&
                               hp2.pread(tail.data(), tail.size(), big_zip.size() - 64u);
            const uint64_t after_gets = r_big->get_requests.load();
            const auto st2 = hp2.stats();
            st.check("HTTP Sparse cache reused from L2 without extra Range GET",
                     rd_ok && after_gets == before_gets && st2.l2_cache_hits >= 1u);
        }

        // punch_sparse_hole smoke check after cache handle is closed
        const bool punched = unionfs_backends::HttpRangeBlockImagePort::punch_sparse_hole(eff, 0, 65536u);
#ifdef _WIN32
        st.check("Win32 FSCTL_SET_ZERO_DATA punch_sparse_hole succeeds", punched);
#else
        (void)punched;
#endif
    }

    // 4. Mid-read If-Range / ETag change detection
    {
        std::vector<uint8_t> mdata(256u * 1024u, 0x11u);
        auto r_mut = srv.add_route("/mutable.bin", mdata, "\"v1\"", true, 0);
        unionfs_backends::HttpRangeOptions opts;
        opts.block_size = 65536u;
        opts.readahead_blocks = 0u;
        unionfs_backends::HttpRangeBlockImagePort hp(base_w + L"/mutable.bin", opts);
        std::vector<uint8_t> tmp(512u);
        st.check("HTTP mutable initial block 0 read succeeds",
                 hp.is_open() && hp.pread(tmp.data(), tmp.size(), 0));
        {
            std::lock_guard<std::mutex> lk(r_mut->mu);
            std::fill(r_mut->data.begin(), r_mut->data.end(), 0x22u);
            r_mut->etag = "\"v2\"";
        }
        const bool blk2_ok = hp.pread(tmp.data(), tmp.size(), 2u * 65536u);
        st.check("HTTP If-Range detects remote ETag change",
                 !blk2_ok && hp.stats().remote_changed_detected);
    }

    // 5. No-ETag same-size overwrite detected via 4 KiB head+tail fingerprint
    {
        std::vector<uint8_t> ndata(128u * 1024u, 0x33u);
        auto r_noetag = srv.add_route("/no_etag.bin", ndata, "", true, 0);
        const std::wstring fp_cache = utf8_to_wide_test(join_path(tdir, "no_etag.img"));

        unionfs_backends::HttpRangeOptions opts;
        opts.block_size = 65536u;
        opts.readahead_blocks = 0u;
        opts.sparse_cache_path = fp_cache;
        {
            unionfs_backends::HttpRangeBlockImagePort hp1(base_w + L"/no_etag.bin", opts);
            std::vector<uint8_t> tmp(1024u);
            st.check("HTTP fingerprint first open & read ok",
                     hp1.is_open() && hp1.content_fingerprint() != 0 &&
                     hp1.pread(tmp.data(), tmp.size(), 0) && tmp[16] == 0x33u);
        }
        {
            std::lock_guard<std::mutex> lk(r_noetag->mu);
            r_noetag->data[16] = 0x77u; // same 128 KiB size, no ETag
        }
        {
            unionfs_backends::HttpRangeBlockImagePort hp2(base_w + L"/no_etag.bin", opts);
            std::vector<uint8_t> tmp(1024u);
            const bool ok2 = hp2.is_open() && hp2.pread(tmp.data(), tmp.size(), 0);
            st.check("HTTP 4KiB fingerprint invalidates stale no-ETag cache",
                     ok2 && hp2.stats().remote_changed_detected && tmp[16] == 0x77u);
        }
    }

    // 6. Range-unsupported HTTP 200 fail-closed vs fallback_download / Cache=Full
    {
        ZipArchiveBuilder zb_nr;
        const std::string nr_msg = "non_range_http_200_zip_ok";
        zb_nr.add_store("hello.txt", std::vector<uint8_t>(nr_msg.begin(), nr_msg.end()));
        const auto nr_zip = zb_nr.build();
        auto r_nr = srv.add_route("/no_range.zip", nr_zip, "\"nr-1\"", false, 0);

        unionfs_backends::HttpRangeOptions opts_fail;
        opts_fail.fallback_download = false;
        unionfs_backends::HttpRangeBlockImagePort hp_fail(base_w + L"/no_range.zip", opts_fail);
        st.check("HTTP 200 no-Range fails closed by default with clear error",
                 !hp_fail.is_open() && !hp_fail.stats().range_supported && !hp_fail.last_error().empty());

        const std::string full_dir = join_path(tdir, "full_dir");
        unionfs_backends::HttpRangeOptions opts_fb;
        opts_fb.cache_mode = unionfs_backends::HttpCacheMode::Full;
        opts_fb.cache_dir = utf8_to_wide_test(full_dir);
        opts_fb.fallback_download = true;
        {
            std::string err;
            auto hp = unionfs_backends::open_block_container(
                base_w + L"/no_range.zip", true, &err, &opts_fb);
            std::unique_ptr<unionfs_backends::zip_backend::ZipFs> fs;
            if (hp && hp->is_open() && unionfs_backends::zip_backend::ZipFs::probe_port(*hp)) {
                fs = std::make_unique<unionfs_backends::zip_backend::ZipFs>(std::move(hp));
            }
            void *fh = nullptr;
            char buf[64]{};
            size_t nr = 0;
            const bool ok = fs && fs->is_loaded() &&
                            fs->open("/hello.txt", false, &fh) == 0 &&
                            fs->read(fh, buf, sizeof(buf), 0, &nr) == 0 &&
                            std::string(buf, nr) == nr_msg;
            if (fs && fh) fs->close(fh);
            st.check("HTTP Cache=Full downloads non-Range 200 ZIP cleanly", ok);
        }
        // Check direct Full port stats + reuse without re-downloading
        const uint64_t gets_before_reuse = r_nr->get_requests.load();
        unionfs_backends::HttpRangeBlockImagePort hp_reuse(base_w + L"/no_range.zip", opts_fb);
        const auto st_reuse = hp_reuse.stats();
        std::vector<uint8_t> head(4);
        st.check("HTTP Cache=Full reuses existing validated local cache with 0 extra GET",
                 hp_reuse.is_open() && st_reuse.full_download_used &&
                 st_reuse.range_requests == 0 &&
                 r_nr->get_requests.load() == gets_before_reuse &&
                 hp_reuse.pread(head.data(), 4, 0) &&
                 head[0] == 0x50 && head[1] == 0x4B);
    }

    // 7. LRU budget eviction
    {
        const std::string bdir = join_path(tdir, "budget_dir");
#ifdef _WIN32
        CreateDirectoryW(utf8_to_wide_test(bdir).c_str(), nullptr);
#else
        ::mkdir(bdir.c_str(), 0755);
#endif
        const std::string f_old = join_path(bdir, "a_old.img");
        const std::string f_mid = join_path(bdir, "b_mid.img");
        const std::string f_new = join_path(bdir, "c_keep.img");
        write_dummy_file(f_old, 8192u, 1);
        write_dummy_file(f_old + ".bmp", 64u, 1);
        write_dummy_file(f_mid, 8192u, 2);
        write_dummy_file(f_mid + ".bmp", 64u, 2);
        write_dummy_file(f_new, 8192u, 3);
        set_file_mtime_offset_sec(f_old, -300);
        set_file_mtime_offset_sec(f_mid, -120);
        set_file_mtime_offset_sec(f_new, -10);

        const uint64_t freed = unionfs_backends::HttpRangeBlockImagePort::evict_cache_dir_to_budget(
            utf8_to_wide_test(bdir), 10000u, utf8_to_wide_test(f_new));
        st.check("evict_cache_dir_to_budget evicts oldest while preserving keep_path",
                 freed >= 16384u && !file_exists_utf8(f_old) && !file_exists_utf8(f_old + ".bmp") &&
                 !file_exists_utf8(f_mid) && file_exists_utf8(f_new));
    }

    // 8. Adaptive block size under simulated slow RTT
    {
        srv.add_route("/slow.bin", std::vector<uint8_t>(512u * 1024u, 0x55u), "\"slow\"", true, 120u);
        unionfs_backends::HttpRangeOptions opts;
        opts.adaptive_block_size = true;
        opts.block_size = 65536u;
        opts.slow_rtt_warn_ms = 50u;
        opts.readahead_blocks = 0u;
        unionfs_backends::HttpRangeBlockImagePort hp(base_w + L"/slow.bin", opts);
        const auto hs = hp.stats();
        st.check("HTTP adaptive_block_size scales up block_size on high RTT",
                 hp.is_open() && hs.slow_network_detected && hs.probe_rtt_ms >= 50u &&
                 hs.effective_block_size >= 256u * 1024u);
    }

    srv.stop();
    remove_tree_utf8(tdir);
}

} // namespace

int main() {
    TestStats st;
    test_deflate_checkpoint(st);
    test_zip_fs_features(st);
    test_http_range_3tier_and_zip(st);

    std::printf("test_zip_deflate_checkpoint: %d checks, %d failures\n", st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
