/**
 * @file test_fa15_11_linux_backends.cpp
 *
 * FA15.11 Linux 端纯 MIT 容器链与文件系统引擎端到端验证：
 *   1. 纯 MIT WIM Uncompressed + XPRESS Plain + XPRESS Huffman 解码（零 Windows / ntdll 依赖）
 *   2. POSIX HttpRangeBlockImagePort（回环 HTTP/1.1 Range 服务端、L1/L2 POSIX 稀疏缓存、离线降级）
 *   3. 压缩 QCOW2 (zlib) -> ISO9660、压缩 UDIF DMG (zlib) -> GPT -> APFS、UDF、ASAR、Ext2、exFAT、EROFS、F2FS 挂载读取与 EROFS 拒绝
 */

#include "apfs/apfs_fs.h"
#include "asar/asar_fs.h"
#include "common/block_image_port.h"
#include "common/dmg_container.h"
#include "common/http_range_port.h"
#include "common/partition_container.h"
#include "common/posix_image_factory.h"
#include "erofs/erofs_fs.h"
#include "exfat/exfat_fs.h"
#include "ext2/ext2_fs.h"
#include "f2fs/f2fs_fs.h"
#include "iso/iso9660_fs.h"
#include "udf/udf_fs.h"
#include "wim/wim_fs.h"

#include <vfsbridge/posix_backend_adapter.h>

#ifdef FASTFS_HAS_ZLIB
#include <zlib.h>
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

#define CHECK(msg, cond)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            ++g_failures;                                                      \
            std::fprintf(stderr, "  [FAIL] %s\n", (msg));                      \
        }                                                                      \
    } while (0)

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
inline void wr16_be(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr64_be(uint8_t *p, uint64_t v) noexcept {
    wr32_be(p, static_cast<uint32_t>(v >> 32));
    wr32_be(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

std::string base64_encode(const uint8_t *data, size_t len) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t tri = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTbl[(tri >> 18) & 0x3Fu]);
        out.push_back(kTbl[(tri >> 12) & 0x3Fu]);
        out.push_back((i + 1 < len) ? kTbl[(tri >> 6) & 0x3Fu] : '=');
        out.push_back((i + 2 < len) ? kTbl[tri & 0x3Fu] : '=');
    }
    return out;
}

std::string make_temp_dir() {
    std::string base = "/tmp/fa15_11_bk_" + std::to_string(::getpid());
    ::mkdir(base.c_str(), 0700);
    return base;
}

bool write_file_bytes(const std::string &path, const std::vector<uint8_t> &bytes) {
    FILE *fp = std::fopen(path.c_str(), "wb");
    if (!fp) return false;
    const bool ok = bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

// =========================================================================
// Minimal ISO 9660 Builder
// =========================================================================
std::vector<uint8_t> build_iso_image(const std::string &filename, const std::string &content) {
    constexpr uint32_t kSec = 2048u;
    std::vector<uint8_t> iso(24u * kSec, 0);
    uint8_t *pvd = iso.data() + 16u * kSec;
    pvd[0] = 1u;
    std::memcpy(pvd + 1u, "CD001", 5u);
    pvd[6] = 1u;
    std::memset(pvd + 8u, ' ', 32u);
    std::memset(pvd + 40u, ' ', 32u);
    wr32_le(pvd + 80u, 24u);
    wr32_be(pvd + 84u, 24u);
    wr16_le(pvd + 120u, 1u); wr16_be(pvd + 122u, 1u);
    wr16_le(pvd + 124u, 1u); wr16_be(pvd + 126u, 1u);
    wr16_le(pvd + 128u, kSec); wr16_be(pvd + 130u, kSec);

    auto write_dr = [](uint8_t *dst, const std::string &name, uint32_t lba, uint32_t sz, uint8_t flags) -> uint8_t {
        const uint8_t nlen = static_cast<uint8_t>(name.size());
        uint8_t rlen = static_cast<uint8_t>(33u + nlen);
        if ((rlen & 1u) != 0) ++rlen;
        dst[0] = rlen;
        wr32_le(dst + 2u, lba); wr32_be(dst + 6u, lba);
        wr32_le(dst + 10u, sz); wr32_be(dst + 14u, sz);
        dst[25u] = flags;
        wr16_le(dst + 28u, 1u); wr16_be(dst + 30u, 1u);
        dst[32u] = nlen;
        std::memcpy(dst + 33u, name.data(), nlen);
        return rlen;
    };

    uint8_t *root_dir = iso.data() + 18u * kSec;
    size_t dpos = 0;
    dpos += write_dr(root_dir + dpos, "\x00", 18u, kSec, 2u);
    dpos += write_dr(root_dir + dpos, "\x01", 18u, kSec, 2u);
    std::string iso_name = filename + ";1";
    for (char &c : iso_name) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    dpos += write_dr(root_dir + dpos, iso_name, 19u, static_cast<uint32_t>(content.size()), 0u);
    write_dr(pvd + 156u, "\x00", 18u, kSec, 2u);
    iso[17u * kSec] = 255u;
    std::memcpy(iso.data() + 17u * kSec + 1u, "CD001", 5u);
    iso[17u * kSec + 6u] = 1u;
    std::memcpy(iso.data() + 19u * kSec, content.data(), content.size());
    return iso;
}

// =========================================================================
// Minimal WIM Builder with pure-MIT XPRESS (Plain & Huffman) + Uncompressed
// =========================================================================
std::array<uint8_t, 20> sha1_simple(const uint8_t *data, size_t len) {
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0u);
    const uint64_t bitlen = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bitlen >> (i * 8)) & 0xFFu));

    auto rotl = [](uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); };
    for (size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t w[80]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            const uint32_t tmp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    std::array<uint8_t, 20> out{};
    wr32_be(out.data(), h0); wr32_be(out.data() + 4, h1); wr32_be(out.data() + 8, h2);
    wr32_be(out.data() + 12, h3); wr32_be(out.data() + 16, h4);
    return out;
}

std::vector<uint8_t> encode_xpress_plain_test(const std::string &plain) {
    // 16B: "ABCDABCDABCDABCD" -> 4 literals + match(offset=4, len=12) => 11B < 16B
    std::vector<uint8_t> out;
    if (plain.size() == 16u) {
        out.resize(4u + 4u + 2u + 1u, 0);
        wr32_le(out.data(), 0x08000000u);
        std::memcpy(out.data() + 4u, plain.data(), 4u);
        // offset = 4 => (4 - 1) << 3 = 24; length - 3 = 12 - 3 = 9 => 7 + nibble(2)
        wr16_le(out.data() + 8u, 24u | 7u);
        out[10u] = 2u;
    }
    return out;
}

std::vector<uint8_t> encode_xpress_huff_test(const std::string &plain) {
    // Canonical 2-bit codes: 'A'(65)->00, 'B'(66)->01, 'C'(67)->10, EOS(256)->11
    // Kraft sum = 4 * 2^(15-2) = 32768
    std::vector<uint8_t> out(256u, 0u);
    out[65u / 2u] |= (65u % 2u == 0) ? 0x02u : 0x20u;
    out[66u / 2u] |= (66u % 2u == 0) ? 0x02u : 0x20u;
    out[67u / 2u] |= (67u % 2u == 0) ? 0x02u : 0x20u;
    out[256u / 2u] |= 0x02u; // sym 256 -> low nibble = 2

    uint64_t bit_acc = 0;
    int bit_cnt = 0;
    std::vector<uint16_t> words;
    auto push2 = [&](uint32_t sym_code) {
        bit_acc = (bit_acc << 2) | (sym_code & 3u);
        bit_cnt += 2;
        if (bit_cnt >= 16) {
            words.push_back(static_cast<uint16_t>((bit_acc >> (bit_cnt - 16)) & 0xFFFFu));
            bit_cnt -= 16;
        }
    };
    for (unsigned char ch : plain) {
        push2(static_cast<uint32_t>(ch - 'A'));
    }
    push2(3u); // EOS (256)
    if (bit_cnt > 0) {
        words.push_back(static_cast<uint16_t>((bit_acc << (16 - bit_cnt)) & 0xFFFFu));
    }
    while (words.size() < 2u) words.push_back(0u);
    for (uint16_t w : words) {
        out.push_back(static_cast<uint8_t>(w & 0xFFu));
        out.push_back(static_cast<uint8_t>((w >> 8) & 0xFFu));
    }
    return out;
}

std::vector<uint8_t> build_test_wim(const std::string &fname,
                                    const std::vector<uint8_t> &raw_data,
                                    const std::vector<uint8_t> &chunk_payload,
                                    bool xpress_flag) {
    const uint32_t hdr_sz = 208u;
    const uint64_t c_sz = chunk_payload.size();

    auto append_u16 = [](std::vector<uint8_t> &v, uint16_t x) {
        uint8_t b[2]; wr16_le(b, x); v.insert(v.end(), b, b + 2);
    };
    auto append_utf16le = [&](std::vector<uint8_t> &v, const std::string &s) {
        for (char c : s) append_u16(v, static_cast<uint8_t>(c));
    };

    const std::array<uint8_t, 20> data_sha = sha1_simple(raw_data.data(), raw_data.size());

    // Build child file direntry (SHA-1 at offset 64, fname_len at offset 100)
    std::vector<uint8_t> child;
    const size_t name_bytes = fname.size() * 2u;
    const size_t child_raw_sz = 102u + name_bytes + 2u;
    const size_t child_aligned_sz = (child_raw_sz + 7u) & ~size_t(7u);
    child.assign(child_aligned_sz, 0);
    wr64_le(child.data() + 0u, child_aligned_sz);
    wr32_le(child.data() + 8u, 0x20u); // FILE_ATTRIBUTE_ARCHIVE
    std::memcpy(child.data() + 64u, data_sha.data(), 20u);
    wr16_le(child.data() + 100u, static_cast<uint16_t>(name_bytes));
    std::vector<uint8_t> utf16_name;
    append_utf16le(utf16_name, fname);
    std::memcpy(child.data() + 102u, utf16_name.data(), utf16_name.size());

    // End-of-directory terminator (8B zero)
    std::vector<uint8_t> subdir = child;
    subdir.resize(subdir.size() + 8u, 0);

    // Security block (minimal empty security table = 8B header, aligned 8)
    std::vector<uint8_t> meta(8u, 0);
    wr32_le(meta.data(), 8u); // security table total length = 8B

    // Root direntry at offset 8 (subdir_offset at offset 16)
    const size_t root_off = meta.size();
    const size_t root_raw_sz = 102u + 2u;
    const size_t root_aligned = (root_raw_sz + 7u) & ~size_t(7u);
    const uint64_t subdir_off = root_off + root_aligned + 8u;
    meta.resize(root_off + root_aligned + 8u, 0);
    wr64_le(meta.data() + root_off, root_aligned);
    wr32_le(meta.data() + root_off + 8u, 0x10u); // DIRECTORY
    wr64_le(meta.data() + root_off + 16u, subdir_off);
    meta.insert(meta.end(), subdir.begin(), subdir.end());

    const uint64_t data_pos = hdr_sz;
    const uint64_t meta_pos = data_pos + c_sz;
    const uint64_t lookup_pos = meta_pos + meta.size();

    // Lookup table entries (2 * 50B = 100B): [0]=data resource, [1]=metadata resource
    std::array<uint8_t, 100> ltable{};
    wr64_le(ltable.data() + 0u, c_sz);
    ltable[7u] = xpress_flag ? 0x04u : 0x00u; // kResFlagCompressed
    wr64_le(ltable.data() + 8u, data_pos);
    wr64_le(ltable.data() + 16u, raw_data.size());
    wr16_le(ltable.data() + 24u, 1u);
    wr32_le(ltable.data() + 26u, 1u);
    std::memcpy(ltable.data() + 30u, data_sha.data(), 20u);

    wr64_le(ltable.data() + 50u, meta.size());
    ltable[57u] = 0x02u; // kResFlagMetadata
    wr64_le(ltable.data() + 58u, meta_pos);
    wr64_le(ltable.data() + 66u, meta.size());
    wr16_le(ltable.data() + 74u, 1u);
    wr32_le(ltable.data() + 76u, 1u);

    std::vector<uint8_t> wim(static_cast<size_t>(lookup_pos + ltable.size()), 0);
    std::memcpy(wim.data(), "MSWIM\0\0\0", 8u);
    wr32_le(wim.data() + 8u, hdr_sz);
    wr32_le(wim.data() + 12u, 0x010D00u);
    wr32_le(wim.data() + 16u, xpress_flag ? (0x00000002u | 0x00020000u) : 0u);
    wr32_le(wim.data() + 20u, 32768u);
    wr16_le(wim.data() + 40u, 1u);
    wr16_le(wim.data() + 42u, 1u);
    wr32_le(wim.data() + 44u, 1u);

    // Lookup Table ResHdr @ 48 (24B)
    wr64_le(wim.data() + 48u, ltable.size());
    wr64_le(wim.data() + 56u, lookup_pos);
    wr64_le(wim.data() + 64u, ltable.size());

    // Boot Metadata ResHdr @ 96 (24B)
    wr64_le(wim.data() + 96u, meta.size());
    wim[103u] = 0x02u; // kResFlagMetadata
    wr64_le(wim.data() + 104u, meta_pos);
    wr64_le(wim.data() + 112u, meta.size());

    std::memcpy(wim.data() + data_pos, chunk_payload.data(), chunk_payload.size());
    std::memcpy(wim.data() + meta_pos, meta.data(), meta.size());
    std::memcpy(wim.data() + lookup_pos, ltable.data(), ltable.size());
    return wim;
}

void test_wim_posix() {
    const std::string tdir = make_temp_dir();

    // 1. Plain XPRESS
    const std::string pat_plain = "ABCDABCDABCDABCD";
    const std::vector<uint8_t> raw_plain(pat_plain.begin(), pat_plain.end());
    const auto chunk_plain = encode_xpress_plain_test(pat_plain);
    const auto wim_plain = build_test_wim("plain.txt", raw_plain, chunk_plain, true);
    const std::string p_plain = tdir + "/xpress_plain.wim";
    CHECK("write xpress plain wim", write_file_bytes(p_plain, wim_plain));
    {
        std::string fmt, err;
        auto fs = unionfs_backends::open_posix_image_fs(p_plain, "", true, &fmt, &err);
        CHECK("open_posix_image_fs wim plain", fs != nullptr && fmt == "wim");
        if (fs) {
            void *fh = nullptr;
            CHECK("open plain.txt in wim", fs->open("plain.txt", false, &fh) == 0 && fh != nullptr);
            if (fh) {
                char buf[32]{};
                size_t got = 0;
                CHECK("read pure-MIT XPRESS Plain on Linux matches",
                      fs->read(fh, buf, sizeof(buf), 0, &got) == 0 &&
                      std::string(buf, got) == pat_plain);
                fs->close(fh);
            }
        }
    }

    // 2. XPRESS Huffman (1200B -> ~558B < 1200B)
    std::string pat_huff;
    for (int i = 0; i < 400; ++i) pat_huff += "ABC";
    const std::vector<uint8_t> raw_huff(pat_huff.begin(), pat_huff.end());
    const auto chunk_huff = encode_xpress_huff_test(pat_huff);
    const auto wim_huff = build_test_wim("huff.txt", raw_huff, chunk_huff, true);
    const std::string p_huff = tdir + "/xpress_huff.wim";
    CHECK("write xpress huff wim", write_file_bytes(p_huff, wim_huff));
    {
        std::string fmt, err;
        auto fs = unionfs_backends::open_posix_image_fs(p_huff, "", true, &fmt, &err);
        CHECK("open_posix_image_fs wim huff", fs != nullptr && fmt == "wim");
        if (fs) {
            void *fh = nullptr;
            CHECK("open huff.txt in wim", fs->open("huff.txt", false, &fh) == 0 && fh != nullptr);
            if (fh) {
                std::string got_str(pat_huff.size(), '\0');
                size_t got = 0;
                CHECK("read pure-MIT XPRESS Huffman on Linux matches",
                      fs->read(fh, got_str.data(), got_str.size(), 0, &got) == 0 &&
                      got == pat_huff.size() && got_str == pat_huff);
                fs->close(fh);
            }
        }
    }
    ::unlink(p_plain.c_str());
    ::unlink(p_huff.c_str());
}

// =========================================================================
// Test 2: POSIX Loopback HTTP Range Server + L2 Sparse Cache + Offline
// =========================================================================
class LoopbackHttpRangeServer {
public:
    explicit LoopbackHttpRangeServer(std::vector<uint8_t> payload)
        : payload_(std::move(payload)) {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0 &&
            ::listen(listen_fd_, 16) == 0) {
            socklen_t sl = sizeof(addr);
            ::getsockname(listen_fd_, reinterpret_cast<sockaddr *>(&addr), &sl);
            port_ = ntohs(addr.sin_port);
            th_ = std::thread(&LoopbackHttpRangeServer::run, this);
        }
    }
    ~LoopbackHttpRangeServer() { stop(); }
    void stop() {
        if (!stop_.exchange(true)) {
            if (listen_fd_ >= 0) {
                ::shutdown(listen_fd_, SHUT_RDWR);
                ::close(listen_fd_);
                listen_fd_ = -1;
            }
            if (th_.joinable()) th_.join();
        }
    }
    uint16_t port() const noexcept { return port_; }

private:
    void run() {
        while (!stop_.load()) {
            const int cfd = ::accept(listen_fd_, nullptr, nullptr);
            if (cfd < 0) break;
            std::thread([this, cfd]() {
                char buf[4096]{};
                const ssize_t n = ::recv(cfd, buf, sizeof(buf) - 1, 0);
                if (n > 0) {
                    const std::string req(buf, static_cast<size_t>(n));
                    const bool is_head = (req.rfind("HEAD ", 0) == 0);
                    const size_t rp = req.find("Range: bytes=");
                    if (is_head) {
                        const std::string hdr =
                            "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(payload_.size()) +
                            "\r\nAccept-Ranges: bytes\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                        ::send(cfd, hdr.data(), hdr.size(), 0);
                    } else if (rp != std::string::npos) {
                        uint64_t a = 0, b = payload_.size() - 1;
                        std::sscanf(req.c_str() + rp, "Range: bytes=%llu-%llu",
                                    reinterpret_cast<unsigned long long *>(&a),
                                    reinterpret_cast<unsigned long long *>(&b));
                        if (b >= payload_.size()) b = payload_.size() - 1;
                        const size_t len = static_cast<size_t>(b - a + 1);
                        const std::string hdr =
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes " +
                            std::to_string(a) + "-" + std::to_string(b) + "/" +
                            std::to_string(payload_.size()) + "\r\nContent-Length: " +
                            std::to_string(len) + "\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                        ::send(cfd, hdr.data(), hdr.size(), 0);
                        ::send(cfd, reinterpret_cast<const char *>(payload_.data() + a), len, 0);
                    } else {
                        const std::string hdr =
                            "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(payload_.size()) +
                            "\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                        ::send(cfd, hdr.data(), hdr.size(), 0);
                        ::send(cfd, reinterpret_cast<const char *>(payload_.data()), payload_.size(), 0);
                    }
                }
                ::close(cfd);
            }).detach();
        }
    }

    std::vector<uint8_t> payload_;
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread th_;
};

void test_http_range_posix() {
    const std::string msg = "Remote HTTP Range ISO on Linux plyfs_backends!\n";
    const auto iso = build_iso_image("remote.txt", msg);
    LoopbackHttpRangeServer srv(iso);
    CHECK("loopback HTTP server bound", srv.port() != 0);

    const std::string tdir = make_temp_dir();
    const std::string cache_path = tdir + "/remote_iso.cache";
    const std::string url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/disk.iso";
    const std::wstring wurl(url.begin(), url.end());
    const std::wstring wcache(cache_path.begin(), cache_path.end());

    unionfs_backends::HttpRangeOptions opts;
    opts.block_size = 4096u;
    opts.sparse_cache_path = wcache;
    opts.proxy_url = L"direct";
    {
        unionfs_backends::HttpRangeBlockImagePort hport(wurl, opts);
        CHECK("HttpRangeBlockImagePort open on Linux", hport.is_open() && hport.size() == iso.size());
        std::vector<uint8_t> rd(iso.size(), 0);
        CHECK("HttpRange pread full remote ISO", hport.pread(rd.data(), rd.size(), 0) && rd == iso);
        CHECK("L2 sparse cache becomes complete", hport.is_l2_complete());
    }

    // Stop HTTP server -> reopen in offline degraded readonly mode!
    srv.stop();
    opts.allow_offline_cache_fallback = true;
    {
        unionfs_backends::HttpRangeBlockImagePort hport_off(wurl, opts);
        CHECK("HttpRange offline fallback opens when complete",
              hport_off.is_open() && hport_off.is_offline_mode());
        std::vector<uint8_t> head(5, 0);
        CHECK("HttpRange offline pread reads CD001",
              hport_off.pread(head.data(), 5, 16ULL * 2048ULL + 1ULL) &&
              std::memcmp(head.data(), "CD001", 5) == 0);
    }
    ::unlink(cache_path.c_str());
    ::unlink((cache_path + ".bmp").c_str());
}

// =========================================================================
// Test 3: QCOW2(zlib)->ISO, UDIF DMG(zlib)->GPT->APFS, Ext2, exFAT, ASAR
// =========================================================================
void test_nested_containers_and_filesystems() {
    const std::string tdir = make_temp_dir();

    // 1. Ext2 + exFAT formatted images opened via open_posix_image_fs
    {
        const std::string ext2_path = tdir + "/fs.ext2";
        const std::wstring w_ext2(ext2_path.begin(), ext2_path.end());
        CHECK("Ext2Fs::format_image on Linux",
              ext2_backend::Ext2Fs::format_image(w_ext2, 2ULL * 1024ULL * 1024ULL, "linux_ext2"));
        std::string fmt, err;
        auto fs_rw = unionfs_backends::open_posix_image_fs(ext2_path, "ext2", false, &fmt, &err);
        CHECK("open ext2 rw", fs_rw != nullptr && !fs_rw->is_readonly());
        if (fs_rw) {
            void *fh = nullptr;
            size_t wr = 0;
            CHECK("ext2 create+write on Linux",
                  fs_rw->create("hello_linux.txt", 0100644u, &fh) == 0 &&
                  fs_rw->write(fh, "EXT2_OK", 7u, 0, &wr) == 0 && wr == 7u &&
                  fs_rw->close(fh) == 0);
        }
        auto fs_ro = unionfs_backends::open_posix_image_fs(ext2_path, "", true, &fmt, &err);
        CHECK("auto-probe ext2", fs_ro != nullptr && fmt == "ext2");
        if (fs_ro) {
            void *fh = nullptr;
            char buf[16]{};
            size_t rd = 0;
            CHECK("ext2 readback matches",
                  fs_ro->open("hello_linux.txt", false, &fh) == 0 &&
                  fs_ro->read(fh, buf, sizeof(buf), 0, &rd) == 0 &&
                  std::string(buf, rd) == "EXT2_OK" && fs_ro->close(fh) == 0);
        }
        ::unlink(ext2_path.c_str());
    }

    {
        const std::string exfat_path = tdir + "/fs.exfat";
        const std::wstring w_ex(exfat_path.begin(), exfat_path.end());
        CHECK("ExfatFs::format_image on Linux",
              exfat_backend::ExfatFs::format_image(w_ex, 4ULL * 1024ULL * 1024ULL, "LNX_EXFAT"));
        std::string fmt, err;
        auto fs_ro = unionfs_backends::open_posix_image_fs(exfat_path, "", true, &fmt, &err);
        CHECK("auto-probe exfat on Linux", fs_ro != nullptr && fmt == "exfat");
        ::unlink(exfat_path.c_str());
    }

    // 2. ASAR on Linux
    {
        const std::string hdr_json = "{\"files\":{\"hi.txt\":{\"size\":9,\"offset\":\"0\"}}}";
        std::string padded = hdr_json;
        while ((padded.size() % 4u) != 0) padded.push_back('\0');
        std::vector<uint8_t> asar(16u + padded.size() + 9u, 0);
        wr32_le(asar.data() + 0u, 4u);
        wr32_le(asar.data() + 4u, static_cast<uint32_t>(8u + padded.size()));
        wr32_le(asar.data() + 8u, static_cast<uint32_t>(4u + padded.size()));
        wr32_le(asar.data() + 12u, static_cast<uint32_t>(hdr_json.size()));
        std::memcpy(asar.data() + 16u, padded.data(), padded.size());
        std::memcpy(asar.data() + 16u + padded.size(), "ASAR_LNX!", 9u);

        const std::string asar_path = tdir + "/app.asar";
        CHECK("write asar file", write_file_bytes(asar_path, asar));
        std::string fmt, err;
        auto fs = unionfs_backends::open_posix_image_fs(asar_path, "", true, &fmt, &err);
        CHECK("open_posix_image_fs auto asar", fs != nullptr && fmt == "asar");
        if (fs) {
            void *fh = nullptr;
            char buf[16]{};
            size_t got = 0;
            CHECK("read hi.txt from asar",
                  fs->open("hi.txt", false, &fh) == 0 &&
                  fs->read(fh, buf, sizeof(buf), 0, &got) == 0 &&
                  std::string(buf, got) == "ASAR_LNX!" && fs->close(fh) == 0);
            CHECK("asar mkdir returns EROFS", fs->mkdir("evil", 0755) == EROFS);
        }
        ::unlink(asar_path.c_str());
    }

#ifdef FASTFS_HAS_ZLIB
    // 3. UDIF DMG (zlib + raw) -> GPT -> APFS on Linux
    {
        constexpr uint32_t kBlk = 4096u;
        constexpr uint64_t kNumBlks = 10u;
        std::vector<uint8_t> apfs(kBlk * kNumBlks, 0);
        auto stamp = [&](uint64_t idx) {
            wr64_le(apfs.data() + idx * kBlk, 0);
            wr64_le(apfs.data() + idx * kBlk, apfs_backend::apfs_fletcher64(apfs.data() + idx * kBlk, kBlk));
        };
        wr32_le(apfs.data() + 32u, 0x4253584Eu);
        wr32_le(apfs.data() + 36u, kBlk);
        wr64_le(apfs.data() + 40u, kNumBlks);
        wr64_le(apfs.data() + 160u, 1u);
        wr64_le(apfs.data() + 168u, 100u);
        stamp(0);
        wr64_le(apfs.data() + 1u * kBlk + 48u, 2u);
        stamp(1);
        {
            uint8_t *b = apfs.data() + 2u * kBlk;
            wr16_le(b + 32u, 0x0007u); wr16_le(b + 34u, 1u); wr16_le(b + 38u, 4u);
            wr16_le(b + 58u, 16u); wr64_le(b + 60u, 100u);
            wr64_le(b + kBlk - 40u - 8u, 3u);
            stamp(2);
        }
        {
            uint8_t *b = apfs.data() + 3u * kBlk;
            wr32_le(b + 32u, 0x42535041u); wr64_le(b + 48u, 4u); wr64_le(b + 56u, 200u);
            std::memcpy(b + 704u, "LinuxAPFS", 10u);
            stamp(3);
        }
        wr64_le(apfs.data() + 4u * kBlk + 48u, 5u);
        stamp(4);
        {
            uint8_t *b = apfs.data() + 5u * kBlk;
            wr16_le(b + 32u, 0x0007u); wr16_le(b + 34u, 1u); wr16_le(b + 38u, 4u);
            wr16_le(b + 58u, 16u); wr64_le(b + 60u, 200u);
            wr64_le(b + kBlk - 40u - 8u, 6u);
            stamp(5);
        }
        const std::string hello = "APFS_VIA_DMG_ON_LINUX!";
        std::memcpy(apfs.data() + 7u * kBlk, hello.data(), hello.size());
        {
            // Minimal FS B-Tree: root dir inode (2), dir_rec "hello.txt"->10, inode 10, extent 10->blk 7
            uint8_t *b = apfs.data() + 6u * kBlk;
            struct KV { std::vector<uint8_t> k, v; };
            std::vector<KV> recs;
            {
                KV r; r.k.resize(8); wr64_le(r.k.data(), (3ULL << 60) | 2u);
                r.v.assign(92, 0); wr16_le(r.v.data() + 80, 0040555u);
                recs.push_back(std::move(r));
            }
            {
                KV r; r.k.assign(12 + 10, 0); wr64_le(r.k.data(), (9ULL << 60) | 2u);
                wr32_le(r.k.data() + 8, 10u); std::memcpy(r.k.data() + 12, "hello.txt", 10u);
                r.v.assign(18, 0); wr64_le(r.v.data(), 10u); wr16_le(r.v.data() + 16, 8u);
                recs.push_back(std::move(r));
            }
            {
                KV r; r.k.resize(8); wr64_le(r.k.data(), (3ULL << 60) | 10u);
                r.v.assign(108, 0); wr16_le(r.v.data() + 80, 0100444u);
                wr16_le(r.v.data() + 92, 1u); wr16_le(r.v.data() + 94, 12u);
                r.v[96] = 8u; wr16_le(r.v.data() + 98, 8u); wr64_le(r.v.data() + 100, hello.size());
                recs.push_back(std::move(r));
            }
            {
                KV r; r.k.resize(16); wr64_le(r.k.data(), (8ULL << 60) | 10u);
                r.v.assign(16, 0); wr64_le(r.v.data(), kBlk); wr64_le(r.v.data() + 8, 7u);
                recs.push_back(std::move(r));
            }
            const uint16_t nk = static_cast<uint16_t>(recs.size());
            const uint16_t tl = static_cast<uint16_t>(nk * 8u);
            wr16_le(b + 32, 0x0003u); wr16_le(b + 34, nk); wr16_le(b + 38, tl);
            size_t kc = 0, vc = 0;
            for (size_t i = 0; i < nk; ++i) {
                vc += recs[i].v.size();
                wr16_le(b + 56 + i * 8, static_cast<uint16_t>(kc));
                wr16_le(b + 56 + i * 8 + 2, static_cast<uint16_t>(recs[i].k.size()));
                wr16_le(b + 56 + i * 8 + 4, static_cast<uint16_t>(vc));
                wr16_le(b + 56 + i * 8 + 6, static_cast<uint16_t>(recs[i].v.size()));
                std::memcpy(b + 56 + tl + kc, recs[i].k.data(), recs[i].k.size());
                std::memcpy(b + kBlk - 40 - vc, recs[i].v.data(), recs[i].v.size());
                kc += recs[i].k.size();
            }
            stamp(6);
        }

        // Wrap GPT (140 sectors)
        const uint32_t total_secs = 140u;
        std::vector<uint8_t> disk(total_secs * 512u, 0);
        disk[446u + 4u] = 0xEEu; wr32_le(disk.data() + 454u, 1u); wr32_le(disk.data() + 458u, total_secs - 1u);
        disk[510u] = 0x55u; disk[511u] = 0xAAu;
        std::memcpy(disk.data() + 34u * 512u, apfs.data(), apfs.size());
        uint8_t *pe = disk.data() + 2u * 512u;
        pe[0] = 0xEF; pe[1] = 0x57; pe[16] = 0x11;
        wr64_le(pe + 32u, 34u); wr64_le(pe + 40u, 34u + apfs.size() / 512u - 1u);
        const uint32_t pcrc = crc32_ieee(pe, 128u * 128u);
        uint8_t *gh = disk.data() + 512u;
        std::memcpy(gh, "EFI PART", 8u); wr32_le(gh + 8u, 0x00010000u); wr32_le(gh + 12u, 92u);
        wr64_le(gh + 24u, 1u); wr64_le(gh + 32u, total_secs - 1u);
        wr64_le(gh + 40u, 34u); wr64_le(gh + 48u, total_secs - 2u);
        wr64_le(gh + 72u, 2u); wr32_le(gh + 80u, 128u); wr32_le(gh + 84u, 128u);
        wr32_le(gh + 88u, pcrc); wr32_le(gh + 16u, crc32_ieee(gh, 92u));

        // Wrap UDIF DMG with ZLIB chunk
        std::vector<uint8_t> dmg;
        uLongf zb = compressBound(static_cast<uLong>(disk.size()));
        std::vector<uint8_t> zout(zb);
        compress2(zout.data(), &zb, disk.data(), static_cast<uLong>(disk.size()), Z_BEST_COMPRESSION);
        dmg.insert(dmg.end(), zout.begin(), zout.begin() + zb);

        std::vector<uint8_t> mish(204u + 2u * 40u, 0);
        std::memcpy(mish.data(), "mish", 4u); wr32_be(mish.data() + 4u, 1u);
        wr64_be(mish.data() + 16u, total_secs); wr32_be(mish.data() + 200u, 2u);
        wr32_be(mish.data() + 204u, 0x80000005u);
        wr64_be(mish.data() + 220u, total_secs); wr64_be(mish.data() + 236u, zb);
        wr32_be(mish.data() + 244u, 0xFFFFFFFFu); wr64_be(mish.data() + 252u, total_secs);

        const std::string xml =
            "<plist><dict><key>blkx</key><array><dict><key>Name</key><string>APFS</string>"
            "<key>Data</key><data>" + base64_encode(mish.data(), mish.size()) + "</data></dict>"
            "</array></dict></plist>";
        const uint64_t xoff = dmg.size();
        dmg.insert(dmg.end(), xml.begin(), xml.end());
        std::vector<uint8_t> koly(512u, 0);
        std::memcpy(koly.data(), "koly", 4u); wr32_be(koly.data() + 4u, 4u); wr32_be(koly.data() + 8u, 512u);
        wr64_be(koly.data() + 216u, xoff); wr64_be(koly.data() + 224u, xml.size());
        wr64_be(koly.data() + 492u, total_secs);
        dmg.insert(dmg.end(), koly.begin(), koly.end());

        const std::string dmg_path = tdir + "/test_macos.dmg";
        CHECK("write compressed dmg", write_file_bytes(dmg_path, dmg));
        std::string fmt, err;
        auto fs = unionfs_backends::open_posix_image_fs(dmg_path + "#part=1", "", true, &fmt, &err);
        CHECK("open DMG->GPT->APFS on Linux", fs != nullptr && fmt == "apfs");
        if (fs) {
            void *fh = nullptr;
            char buf[64]{};
            size_t got = 0;
            CHECK("read hello.txt inside DMG+APFS on Linux",
                  fs->open("hello.txt", false, &fh) == 0 &&
                  fs->read(fh, buf, sizeof(buf), 0, &got) == 0 &&
                  std::string(buf, got) == hello && fs->close(fh) == 0);
        }
        ::unlink(dmg_path.c_str());
    }
#endif
    ::rmdir(tdir.c_str());
}

} // namespace

int main() {
    std::printf("[FA15.11] Running Linux plyfs_backends verification...\n");
    test_wim_posix();
    test_http_range_posix();
    test_nested_containers_and_filesystems();
    std::printf("[FA15.11] checks=%d, failures=%d\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
