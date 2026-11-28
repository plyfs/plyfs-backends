/**
 * @file git_shared_cache.h
 *
 * FG-N6 / AS-2 节点级共享对象缓存协议（FGOC v1）、纯 C++ SHA-1/SHA-256 与 fail-open 客户端。
 *
 * 设计要点（docs/FastGit/FastGit-shared-object-cache-design.md）：
 *   1. 只缓存 Git blob 字节（SHA-1 内容寻址），绝不缓存路径或 tree/commit；
 *   2. L2 永远是可选加速层：守护进程未启动、崩溃、满盘、篡改或超时均静默回退 L0，绝不阻断挂载；
 *   3. 零第三方依赖（仅 Win32 kernel32/advapi32，不引入 bcrypt），兼容 C++17 / C++20 (-Wall -Wextra -Wpedantic)。
 *
 * 许可证：MIT。
 */

#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace gitfs {

// ------------------------------------------------------------------
// FGOC v1 线协议常量与编码工具
// ------------------------------------------------------------------

inline constexpr char kFgocMagic[4] = {'F', 'G', 'O', 'C'};
inline constexpr uint32_t kFgocVersion = 1u;
inline constexpr size_t kFgocHeaderBytes = 24u;
inline constexpr size_t kFgocMaxBodyBytes = 64u * 1024u * 1024u;
inline constexpr size_t kFgocStatReplyBytes = 80u;

enum class FgocOp : uint32_t {
    Get = 1,
    Put = 2,
    Stat = 3,
    Ping = 4,
    Shutdown = 5,
    Sweep = 6,
};

enum class FgocStatus : uint32_t {
    Ok = 0,
    NotFound = 1,
    IoError = 2,
    BadRequest = 3,
    NoSpace = 4,
    QuotaExceeded = 5,
};

struct FgocHeader {
    uint32_t version = kFgocVersion;
    uint32_t code = 0; // 请求为 FgocOp，响应为 FgocStatus
    uint32_t body_len = 0;
    uint64_t request_id = 0;
};

struct FgocStatReply {
    uint64_t total_bytes = 0;
    uint64_t repo_bytes = 0;
    uint64_t quota_bytes = 0;
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t puts = 0;
    uint64_t put_dedup = 0;
    uint64_t corrupt_evictions = 0;
    uint64_t lru_evictions = 0;
    uint32_t file_count = 0;
    uint32_t repo_file_count = 0;
};

inline void fgoc_put_u32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

inline uint32_t fgoc_get_u32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void fgoc_put_u64(uint8_t *p, uint64_t v) {
    fgoc_put_u32(p, static_cast<uint32_t>(v & 0xffffffffull));
    fgoc_put_u32(p + 4, static_cast<uint32_t>((v >> 32) & 0xffffffffull));
}

inline uint64_t fgoc_get_u64(const uint8_t *p) {
    return static_cast<uint64_t>(fgoc_get_u32(p)) |
           (static_cast<uint64_t>(fgoc_get_u32(p + 4)) << 32);
}

inline void fgoc_encode_header(const FgocHeader &h, uint8_t out[kFgocHeaderBytes]) {
    std::memcpy(out, kFgocMagic, 4);
    fgoc_put_u32(out + 4, h.version);
    fgoc_put_u32(out + 8, h.code);
    fgoc_put_u32(out + 12, h.body_len);
    fgoc_put_u64(out + 16, h.request_id);
}

inline bool fgoc_decode_header(const uint8_t in[kFgocHeaderBytes], FgocHeader *out) {
    if (std::memcmp(in, kFgocMagic, 4) != 0) return false;
    out->version = fgoc_get_u32(in + 4);
    out->code = fgoc_get_u32(in + 8);
    out->body_len = fgoc_get_u32(in + 12);
    out->request_id = fgoc_get_u64(in + 16);
    return out->version == kFgocVersion && out->body_len <= kFgocMaxBodyBytes;
}

inline void fgoc_encode_stat_reply(const FgocStatReply &st, uint8_t out[kFgocStatReplyBytes]) {
    fgoc_put_u64(out + 0, st.total_bytes);
    fgoc_put_u64(out + 8, st.repo_bytes);
    fgoc_put_u64(out + 16, st.quota_bytes);
    fgoc_put_u64(out + 24, st.hits);
    fgoc_put_u64(out + 32, st.misses);
    fgoc_put_u64(out + 40, st.puts);
    fgoc_put_u64(out + 48, st.put_dedup);
    fgoc_put_u64(out + 56, st.corrupt_evictions);
    fgoc_put_u64(out + 64, st.lru_evictions);
    fgoc_put_u32(out + 72, st.file_count);
    fgoc_put_u32(out + 76, st.repo_file_count);
}

inline bool fgoc_decode_stat_reply(const uint8_t *in, size_t len, FgocStatReply *out) {
    if (len < kFgocStatReplyBytes) return false;
    out->total_bytes = fgoc_get_u64(in + 0);
    out->repo_bytes = fgoc_get_u64(in + 8);
    out->quota_bytes = fgoc_get_u64(in + 16);
    out->hits = fgoc_get_u64(in + 24);
    out->misses = fgoc_get_u64(in + 32);
    out->puts = fgoc_get_u64(in + 40);
    out->put_dedup = fgoc_get_u64(in + 48);
    out->corrupt_evictions = fgoc_get_u64(in + 56);
    out->lru_evictions = fgoc_get_u64(in + 64);
    out->file_count = fgoc_get_u32(in + 72);
    out->repo_file_count = fgoc_get_u32(in + 76);
    return true;
}

inline bool fgoc_write_exact(HANDLE h, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(
            (len - off) > (4u * 1024u * 1024u) ? (4u * 1024u * 1024u) : (len - off));
        DWORD wr = 0;
        if (!WriteFile(h, data + off, chunk, &wr, nullptr) || wr == 0)
            return false;
        off += wr;
    }
    return true;
}

inline bool fgoc_read_exact(HANDLE h, uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(
            (len - off) > (4u * 1024u * 1024u) ? (4u * 1024u * 1024u) : (len - off));
        DWORD rd = 0;
        if (!ReadFile(h, data + off, chunk, &rd, nullptr) || rd == 0)
            return false;
        off += rd;
    }
    return true;
}

// ------------------------------------------------------------------
// 纯 C++ FIPS 180-4 SHA-1 / SHA-256（免外部密码库链接）
// ------------------------------------------------------------------

namespace detail {

inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

inline std::string bytes_to_hex_lower(const uint8_t *b, size_t n) {
    static const char kHex[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(kHex[(b[i] >> 4) & 0xfu]);
        s.push_back(kHex[b[i] & 0xfu]);
    }
    return s;
}

class Sha1Hasher {
public:
    void update(const uint8_t *data, size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ull;
        size_t i = 0;
        if (buf_len_ > 0) {
            while (i < len && buf_len_ < 64u) {
                buf_[buf_len_++] = data[i++];
            }
            if (buf_len_ == 64u) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
        while (i + 64u <= len) {
            compress(data + i);
            i += 64u;
        }
        while (i < len) {
            buf_[buf_len_++] = data[i++];
        }
    }

    std::string finish_hex() {
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {
            while (buf_len_ < 64u) buf_[buf_len_++] = 0;
            compress(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56u) buf_[buf_len_++] = 0;
        for (int s = 56; s >= 0; s -= 8) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> s) & 0xffu);
        }
        compress(buf_);
        uint8_t digest[20];
        for (int i = 0; i < 5; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
        return bytes_to_hex_lower(digest, 20);
    }

private:
    uint32_t h_[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t buf_[64]{};
    size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;

    void compress(const uint8_t *blk) {
        uint32_t w[80]{};
        for (int t = 0; t < 16; ++t) {
            w[t] = (static_cast<uint32_t>(blk[t * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(blk[t * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[t * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[t * 4 + 3]);
        }
        for (int t = 16; t < 80; ++t) {
            w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1u);
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4];
        for (int t = 0; t < 80; ++t) {
            uint32_t f = 0, k = 0;
            if (t < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (t < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (t < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const uint32_t tmp = rotl32(a, 5u) + f + e + k + w[t];
            e = d;
            d = c;
            c = rotl32(b, 30u);
            b = a;
            a = tmp;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
    }
};

class Sha256Hasher {
public:
    void update(const uint8_t *data, size_t len) {
        total_bits_ += static_cast<uint64_t>(len) * 8ull;
        size_t i = 0;
        if (buf_len_ > 0) {
            while (i < len && buf_len_ < 64u) {
                buf_[buf_len_++] = data[i++];
            }
            if (buf_len_ == 64u) {
                compress(buf_);
                buf_len_ = 0;
            }
        }
        while (i + 64u <= len) {
            compress(data + i);
            i += 64u;
        }
        while (i < len) {
            buf_[buf_len_++] = data[i++];
        }
    }

    std::string finish_hex() {
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {
            while (buf_len_ < 64u) buf_[buf_len_++] = 0;
            compress(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56u) buf_[buf_len_++] = 0;
        for (int s = 56; s >= 0; s -= 8) {
            buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> s) & 0xffu);
        }
        compress(buf_);
        uint8_t digest[32];
        for (int i = 0; i < 8; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
        return bytes_to_hex_lower(digest, 32);
    }

private:
    uint32_t h_[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf_[64]{};
    size_t buf_len_ = 0;
    uint64_t total_bits_ = 0;

    void compress(const uint8_t *blk) {
        static const uint32_t kK[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64]{};
        for (int t = 0; t < 16; ++t) {
            w[t] = (static_cast<uint32_t>(blk[t * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(blk[t * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[t * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[t * 4 + 3]);
        }
        for (int t = 16; t < 64; ++t) {
            const uint32_t s0 = rotr32(w[t - 15], 7u) ^ rotr32(w[t - 15], 18u) ^ (w[t - 15] >> 3);
            const uint32_t s1 = rotr32(w[t - 2], 17u) ^ rotr32(w[t - 2], 19u) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
        for (int t = 0; t < 64; ++t) {
            const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + kK[t] + w[t];
            const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += hh;
    }
};

} // namespace detail

inline std::string fgoc_sha1_git_blob(const uint8_t *data, size_t len) {
    const std::string hdr = "blob " + std::to_string(len) + '\0';
    detail::Sha1Hasher h;
    h.update(reinterpret_cast<const uint8_t *>(hdr.data()), hdr.size());
    if (len > 0 && data) h.update(data, len);
    return h.finish_hex();
}

inline std::string fgoc_sha256_hex(const uint8_t *data, size_t len) {
    detail::Sha256Hasher h;
    if (len > 0 && data) h.update(data, len);
    return h.finish_hex();
}

inline bool fgoc_is_valid_sha40(const std::string &s) {
    if (s.size() != 40) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

inline bool fgoc_is_valid_repo_key(const std::string &s) {
    if (s.size() < 16 || s.size() > 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

// ------------------------------------------------------------------
// 身份（当前用户 SID / 管道名 / repo_key）
// ------------------------------------------------------------------

inline std::wstring fgoc_current_user_sid_string() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return L"";
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        CloseHandle(tok);
        return L"";
    }
    std::vector<uint8_t> buf(needed);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
        CloseHandle(tok);
        return L"";
    }
    CloseHandle(tok);
    const auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.data());
    LPWSTR sid_str = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sid_str) || !sid_str)
        return L"";
    std::wstring res(sid_str);
    LocalFree(sid_str);
    return res;
}

inline std::wstring fgoc_default_pipe_name() {
    wchar_t env_buf[512]{};
    const DWORD n = GetEnvironmentVariableW(L"FASTGIT_OBJECT_CACHE_PIPE", env_buf, 512);
    if (n > 0 && n < 512) {
        std::wstring p(env_buf, n);
        if (p.rfind(L"\\\\.\\pipe\\", 0) == 0)
            return p;
    }
    const std::wstring sid_w = fgoc_current_user_sid_string();
    std::string sid_u8;
    if (!sid_w.empty()) {
        const int sz = WideCharToMultiByte(CP_UTF8, 0, sid_w.data(), static_cast<int>(sid_w.size()),
                                           nullptr, 0, nullptr, nullptr);
        if (sz > 0) {
            sid_u8.resize(static_cast<size_t>(sz));
            WideCharToMultiByte(CP_UTF8, 0, sid_w.data(), static_cast<int>(sid_w.size()),
                                &sid_u8[0], sz, nullptr, nullptr);
        }
    } else {
        sid_u8 = "default";
    }
    const std::string digest = fgoc_sha256_hex(
        reinterpret_cast<const uint8_t *>(sid_u8.data()), sid_u8.size());
    std::wstring wdigest;
    wdigest.reserve(16);
    for (size_t i = 0; i < 16 && i < digest.size(); ++i)
        wdigest.push_back(static_cast<wchar_t>(digest[i]));
    return L"\\\\.\\pipe\\fastgit-cache-" + wdigest;
}

inline std::string fgoc_compute_repo_key(const std::wstring &dir_path) {
    if (dir_path.empty()) return "";
    DWORD need = GetFullPathNameW(dir_path.c_str(), 0, nullptr, nullptr);
    std::wstring norm;
    if (need > 0) {
        std::wstring buf(need, L'\0');
        DWORD got = GetFullPathNameW(dir_path.c_str(), need, &buf[0], nullptr);
        if (got > 0 && got < need) {
            buf.resize(got);
            norm = std::move(buf);
        }
    }
    if (norm.empty()) norm = dir_path;
    for (wchar_t &c : norm) if (c == L'/') c = L'\\';
    if (norm.rfind(L"\\\\?\\", 0) == 0 && norm.size() >= 6)
        norm.erase(0, 4);
    while (norm.size() > 3 && norm.back() == L'\\') norm.pop_back();
    if (norm.size() >= 2 && norm[1] == L':') {
        if (norm[0] >= L'a' && norm[0] <= L'z')
            norm[0] = static_cast<wchar_t>(norm[0] - L'a' + L'A');
    }
    for (size_t i = 2; i < norm.size(); ++i) {
        if (norm[i] >= L'A' && norm[i] <= L'Z')
            norm[i] = static_cast<wchar_t>(norm[i] - L'A' + L'a');
    }

    uint64_t vol_serial = 0;
    uint64_t file_id_hi = 0;
    uint64_t file_id_lo = 0;
    uint64_t cre_time = 0;
    HANDLE h = CreateFileW(norm.c_str(), 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION bfi{};
        if (GetFileInformationByHandle(h, &bfi)) {
            vol_serial = bfi.dwVolumeSerialNumber;
            file_id_hi = bfi.nFileIndexHigh;
            file_id_lo = bfi.nFileIndexLow;
            cre_time = (static_cast<uint64_t>(bfi.ftCreationTime.dwHighDateTime) << 32) |
                       bfi.ftCreationTime.dwLowDateTime;
        }
        CloseHandle(h);
    }

    std::string u8;
    const int n = WideCharToMultiByte(CP_UTF8, 0, norm.data(), static_cast<int>(norm.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n > 0) {
        u8.resize(static_cast<size_t>(n));
        WideCharToMultiByte(CP_UTF8, 0, norm.data(), static_cast<int>(norm.size()),
                            &u8[0], n, nullptr, nullptr);
    }
    detail::Sha256Hasher hasher;
    hasher.update(reinterpret_cast<const uint8_t *>(u8.data()), u8.size());
    uint8_t gen[32]{};
    fgoc_put_u64(gen + 0, vol_serial);
    fgoc_put_u64(gen + 8, file_id_hi);
    fgoc_put_u64(gen + 16, file_id_lo);
    fgoc_put_u64(gen + 24, cre_time);
    hasher.update(gen, sizeof(gen));
    return hasher.finish_hex().substr(0, 32);
}

// ------------------------------------------------------------------
// FgocClient（进程内只读 L2 缓存客户端：fail-open + 熔断）
// ------------------------------------------------------------------

enum class FgocGetOutcome { Hit, Miss, Error };

class FgocClient {
public:
    explicit FgocClient(std::wstring pipe_override = L"")
        : pipe_name_(pipe_override.empty() ? fgoc_default_pipe_name() : std::move(pipe_override)) {
        wchar_t buf[64]{};
        DWORD n = GetEnvironmentVariableW(L"FASTGIT_OBJECT_CACHE", buf, 64);
        if (n > 0 && n < 64 && wcscmp(buf, L"0") == 0) {
            configured_enabled_ = false;
            enabled_.store(false, std::memory_order_relaxed);
            return;
        }
        n = GetEnvironmentVariableW(L"FASTGIT_OBJECT_CACHE_VERIFY_SHA", buf, 64);
        if (n > 0 && n < 64 && wcscmp(buf, L"0") == 0)
            verify_sha_ = false;

        n = GetEnvironmentVariableW(L"FASTGIT_OBJECT_CACHE_MAX_BLOB_MB", buf, 64);
        if (n > 0 && n < 64) {
            wchar_t *endp = nullptr;
            unsigned long mb = wcstoul(buf, &endp, 10);
            if (endp != buf && *endp == L'\0') {
                if (mb == 0) {
                    configured_enabled_ = false;
                    enabled_.store(false, std::memory_order_relaxed);
                    return;
                }
                max_blob_bytes_ = static_cast<size_t>(mb) * 1024u * 1024u;
            }
        }
    }

    bool probe() {
        if (!configured_enabled_) {
            enabled_.store(false, std::memory_order_relaxed);
            return false;
        }
        if (!WaitNamedPipeW(pipe_name_.c_str(), 15)) {
            enabled_.store(false, std::memory_order_relaxed);
            return false;
        }
        uint32_t ver = 0;
        if (!ping(&ver) || ver != kFgocVersion) {
            enabled_.store(false, std::memory_order_relaxed);
            return false;
        }
        enabled_.store(true, std::memory_order_relaxed);
        return true;
    }

    bool is_enabled() const { return enabled_.load(std::memory_order_relaxed); }
    const std::wstring &pipe_name() const { return pipe_name_; }
    size_t max_blob_bytes() const { return max_blob_bytes_; }

    bool ping(uint32_t *server_version = nullptr) {
        std::vector<uint8_t> resp;
        FgocStatus st = FgocStatus::IoError;
        if (!roundtrip(FgocOp::Ping, nullptr, 0, &st, &resp, 50))
            return false;
        if (st != FgocStatus::Ok || resp.size() < 4)
            return false;
        if (server_version) *server_version = fgoc_get_u32(resp.data());
        return true;
    }

    bool stat(const std::string &repo_key, FgocStatReply *out) {
        if (!out) return false;
        if (repo_key.size() > 255) return false;
        std::vector<uint8_t> req(1 + repo_key.size());
        req[0] = static_cast<uint8_t>(repo_key.size());
        if (!repo_key.empty()) std::memcpy(req.data() + 1, repo_key.data(), repo_key.size());
        std::vector<uint8_t> resp;
        FgocStatus st = FgocStatus::IoError;
        if (!roundtrip(FgocOp::Stat, req.data(), req.size(), &st, &resp, 500))
            return false;
        return st == FgocStatus::Ok && fgoc_decode_stat_reply(resp.data(), resp.size(), out);
    }

    bool shutdown_server() {
        std::vector<uint8_t> resp;
        FgocStatus st = FgocStatus::IoError;
        return roundtrip(FgocOp::Shutdown, nullptr, 0, &st, &resp, 1000) && st == FgocStatus::Ok;
    }

    FgocGetOutcome get(const std::string &repo_key, const std::string &sha,
                       std::vector<uint8_t> *out) {
        if (!enabled_.load(std::memory_order_relaxed) || !fgoc_is_valid_repo_key(repo_key) ||
            !fgoc_is_valid_sha40(sha)) {
            return FgocGetOutcome::Miss;
        }
        if (circuit_is_open()) return FgocGetOutcome::Miss;

        std::vector<uint8_t> req;
        req.reserve(2 + repo_key.size() + sha.size());
        req.push_back(static_cast<uint8_t>(repo_key.size()));
        req.insert(req.end(), repo_key.begin(), repo_key.end());
        req.push_back(static_cast<uint8_t>(sha.size()));
        req.insert(req.end(), sha.begin(), sha.end());

        std::vector<uint8_t> resp;
        FgocStatus st = FgocStatus::IoError;
        if (!roundtrip(FgocOp::Get, req.data(), req.size(), &st, &resp, 100)) {
            record_error();
            return FgocGetOutcome::Error;
        }
        record_success();
        if (st == FgocStatus::Ok) {
            if (resp.size() > max_blob_bytes_) return FgocGetOutcome::Miss;
            if (verify_sha_ && fgoc_sha1_git_blob(resp.data(), resp.size()) != sha)
                return FgocGetOutcome::Miss;
            if (out) *out = std::move(resp);
            return FgocGetOutcome::Hit;
        }
        if (st == FgocStatus::IoError) {
            record_error();
            return FgocGetOutcome::Error;
        }
        return FgocGetOutcome::Miss;
    }

    bool put(const std::string &repo_key, const std::string &sha,
             const uint8_t *data, size_t len) {
        if (!enabled_.load(std::memory_order_relaxed) || !fgoc_is_valid_repo_key(repo_key) ||
            !fgoc_is_valid_sha40(sha) || len > max_blob_bytes_) {
            return false;
        }
        if (circuit_is_open()) return false;

        std::vector<uint8_t> req;
        req.reserve(2 + repo_key.size() + sha.size() + len);
        req.push_back(static_cast<uint8_t>(repo_key.size()));
        req.insert(req.end(), repo_key.begin(), repo_key.end());
        req.push_back(static_cast<uint8_t>(sha.size()));
        req.insert(req.end(), sha.begin(), sha.end());
        if (len > 0 && data)
            req.insert(req.end(), data, data + len);

        std::vector<uint8_t> resp;
        FgocStatus st = FgocStatus::IoError;
        if (!roundtrip(FgocOp::Put, req.data(), req.size(), &st, &resp, 150)) {
            record_error();
            return false;
        }
        record_success();
        return st == FgocStatus::Ok;
    }

    uint32_t consecutive_errors() const {
        std::lock_guard<std::mutex> lk(mu_);
        return consecutive_errors_;
    }

    bool is_circuit_open() const { return circuit_is_open(); }

private:
    static constexpr uint32_t kCircuitThreshold = 5u;
    static constexpr uint64_t kCircuitTtlMs = 30000ull;

    std::wstring pipe_name_;
    bool configured_enabled_ = true;
    bool verify_sha_ = true;
    size_t max_blob_bytes_ = 16u * 1024u * 1024u;
    std::atomic<bool> enabled_{false};
    std::atomic<uint64_t> next_req_id_{1};

    mutable std::mutex mu_;
    uint32_t consecutive_errors_ = 0;
    uint64_t circuit_open_until_ms_ = 0;

    bool circuit_is_open() const {
        std::lock_guard<std::mutex> lk(mu_);
        if (circuit_open_until_ms_ == 0) return false;
        return GetTickCount64() < circuit_open_until_ms_;
    }

    void record_success() {
        std::lock_guard<std::mutex> lk(mu_);
        consecutive_errors_ = 0;
        circuit_open_until_ms_ = 0;
    }

    void record_error() {
        std::lock_guard<std::mutex> lk(mu_);
        ++consecutive_errors_;
        if (consecutive_errors_ >= kCircuitThreshold) {
            circuit_open_until_ms_ = GetTickCount64() + kCircuitTtlMs;
        }
    }

    bool roundtrip(FgocOp op, const uint8_t *body, size_t body_len,
                   FgocStatus *status_out, std::vector<uint8_t> *resp_out,
                   DWORD wait_ms) {
        if (body_len > kFgocMaxBodyBytes) return false;
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 2; ++attempt) {
            h = CreateFileW(pipe_name_.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                            OPEN_EXISTING, 0, nullptr);
            if (h != INVALID_HANDLE_VALUE) break;
            const DWORD gle = GetLastError();
            if (gle == ERROR_PIPE_BUSY && WaitNamedPipeW(pipe_name_.c_str(), wait_ms))
                continue;
            return false;
        }
        if (h == INVALID_HANDLE_VALUE) return false;

        DWORD mode = PIPE_READMODE_BYTE;
        SetNamedPipeHandleState(h, &mode, nullptr, nullptr);

        const uint64_t rid = next_req_id_.fetch_add(1, std::memory_order_relaxed);
        FgocHeader req_h{};
        req_h.version = kFgocVersion;
        req_h.code = static_cast<uint32_t>(op);
        req_h.body_len = static_cast<uint32_t>(body_len);
        req_h.request_id = rid;

        uint8_t hdr_bytes[kFgocHeaderBytes]{};
        fgoc_encode_header(req_h, hdr_bytes);

        bool ok = fgoc_write_exact(h, hdr_bytes, kFgocHeaderBytes);
        if (ok && body_len > 0 && body)
            ok = fgoc_write_exact(h, body, body_len);

        uint8_t resp_hdr_bytes[kFgocHeaderBytes]{};
        FgocHeader resp_h{};
        if (ok) ok = fgoc_read_exact(h, resp_hdr_bytes, kFgocHeaderBytes);
        if (ok) ok = fgoc_decode_header(resp_hdr_bytes, &resp_h) && resp_h.request_id == rid;
        if (ok && resp_h.body_len > 0) {
            resp_out->resize(resp_h.body_len);
            ok = fgoc_read_exact(h, resp_out->data(), resp_h.body_len);
        } else if (ok) {
            resp_out->clear();
        }
        CloseHandle(h);
        if (!ok) return false;
        if (status_out) *status_out = static_cast<FgocStatus>(resp_h.code);
        return true;
    }
};

} // namespace gitfs
