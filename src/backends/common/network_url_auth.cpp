#include "network_url_auth.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

namespace unionfs_backends {

namespace {

bool starts_with_icase_w(const std::wstring &s, const wchar_t *prefix) noexcept {
    size_t i = 0;
    while (prefix[i] != L'\0') {
        if (i >= s.size()) return false;
        wchar_t a = s[i];
        wchar_t b = prefix[i];
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
        if (a != b) return false;
        ++i;
    }
    return true;
}

bool starts_with_icase_u8(const std::string &s, const char *prefix) noexcept {
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (i >= s.size()) return false;
        unsigned char a = static_cast<unsigned char>(s[i]);
        unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) return false;
        ++i;
    }
    return true;
}

std::string wstring_to_utf8_simple(const std::wstring &ws) {
    std::string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) {
        const uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

std::wstring utf8_to_wstring_simple(const std::string &s) {
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x80u) {
            out.push_back(static_cast<wchar_t>(c));
            ++i;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            uint32_t cp = ((c & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            uint32_t cp = ((c & 0x0Fu) << 12) |
                          ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                          (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            out.push_back(static_cast<wchar_t>(cp));
            i += 3;
        } else {
            out.push_back(static_cast<wchar_t>(c));
            ++i;
        }
    }
    return out;
}

std::string to_hex_lower(const uint8_t *data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xFu]);
        out.push_back(kHex[data[i] & 0xFu]);
    }
    return out;
}

std::string get_env_str(const char *name) {
#ifdef _WIN32
    if (!name || name[0] == '\0') return {};
    std::wstring wname;
    for (const char *p = name; *p; ++p) {
        wname.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    }
    const DWORD needed = ::GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
    if (needed > 1) {
        std::wstring wval(needed, L'\0');
        const DWORD got = ::GetEnvironmentVariableW(wname.c_str(), &wval[0], needed);
        if (got > 0 && got < needed) {
            wval.resize(got);
            const int ulen = ::WideCharToMultiByte(
                CP_UTF8, 0, wval.c_str(), static_cast<int>(wval.size()),
                nullptr, 0, nullptr, nullptr);
            if (ulen > 0) {
                std::string out(static_cast<size_t>(ulen), '\0');
                ::WideCharToMultiByte(
                    CP_UTF8, 0, wval.c_str(), static_cast<int>(wval.size()),
                    &out[0], ulen, nullptr, nullptr);
                return out;
            }
        }
    }
#endif
    const char *v = std::getenv(name);
    return (v && v[0] != '\0') ? std::string(v) : std::string();
}

std::string percent_decode(const std::string &s) {
    auto hexval = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hexval(s[i + 1]);
            int lo = hexval(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string uri_encode_aws(const std::string &s, bool encode_slash) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        const bool unreserved =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' ||
            (!encode_slash && c == '/');
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xFu]);
            out.push_back(kHex[c & 0xFu]);
        }
    }
    return out;
}

std::string current_utc_amz_date() {
    std::time_t now = std::time(nullptr);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d%02d%02dT%02d%02d%02dZ",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return buf;
}

struct ParsedHttpParts {
    std::string scheme;
    std::string host_header; // host or host:port (omitting default 80/443)
    std::string path;        // starts with '/'
    std::string query;       // without '?'
};

bool parse_http_parts(const std::string &url, ParsedHttpParts *out) {
    if (!out) return false;
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) return false;
    out->scheme = url.substr(0, scheme_end);
    for (char &c : out->scheme) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    size_t host_start = scheme_end + 3;
    size_t path_start = url.find('/', host_start);
    size_t q_start = url.find('?', host_start);
    size_t auth_end = std::min(path_start, q_start);
    std::string authority = (auth_end == std::string::npos)
        ? url.substr(host_start)
        : url.substr(host_start, auth_end - host_start);
    if (authority.empty()) return false;

    // Strip default :80 / :443 for AWS canonical host header compatibility
    if (out->scheme == "http" && authority.size() > 3 &&
        authority.compare(authority.size() - 3, 3, ":80") == 0) {
        authority.resize(authority.size() - 3);
    } else if (out->scheme == "https" && authority.size() > 4 &&
               authority.compare(authority.size() - 4, 4, ":443") == 0) {
        authority.resize(authority.size() - 4);
    }
    for (char &c : authority) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    out->host_header = authority;

    if (path_start == std::string::npos || (q_start != std::string::npos && q_start < path_start)) {
        out->path = "/";
    } else if (q_start == std::string::npos) {
        out->path = url.substr(path_start);
    } else {
        out->path = url.substr(path_start, q_start - path_start);
    }
    if (q_start != std::string::npos) {
        out->query = url.substr(q_start + 1);
    } else {
        out->query.clear();
    }
    return true;
}

std::string canonicalize_query_aws(const std::string &raw_query) {
    if (raw_query.empty()) return {};
    std::vector<std::pair<std::string, std::string>> pairs;
    size_t pos = 0;
    while (pos <= raw_query.size()) {
        size_t amp = raw_query.find('&', pos);
        std::string item = (amp == std::string::npos)
            ? raw_query.substr(pos)
            : raw_query.substr(pos, amp - pos);
        if (!item.empty()) {
            size_t eq = item.find('=');
            std::string k = (eq == std::string::npos) ? item : item.substr(0, eq);
            std::string v = (eq == std::string::npos) ? std::string() : item.substr(eq + 1);
            pairs.emplace_back(uri_encode_aws(percent_decode(k), true),
                               uri_encode_aws(percent_decode(v), true));
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    std::sort(pairs.begin(), pairs.end());
    std::string out;
    for (size_t i = 0; i < pairs.size(); ++i) {
        if (i > 0) out.push_back('&');
        out += pairs[i].first;
        out.push_back('=');
        out += pairs[i].second;
    }
    return out;
}

std::vector<std::pair<std::string, std::string>> parse_query_kv(const std::string &raw_query) {
    std::vector<std::pair<std::string, std::string>> out;
    size_t pos = 0;
    while (pos <= raw_query.size()) {
        size_t amp = raw_query.find('&', pos);
        std::string item = (amp == std::string::npos)
            ? raw_query.substr(pos)
            : raw_query.substr(pos, amp - pos);
        if (!item.empty()) {
            size_t eq = item.find('=');
            std::string k = (eq == std::string::npos) ? item : item.substr(0, eq);
            std::string v = (eq == std::string::npos) ? std::string() : item.substr(eq + 1);
            out.emplace_back(percent_decode(k), percent_decode(v));
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return out;
}

bool has_header_icase(const std::vector<std::pair<std::string, std::string>> &hdrs,
                      const char *name) {
    for (const auto &kv : hdrs) {
        if (kv.first.size() == std::strlen(name)) {
            bool eq = true;
            for (size_t i = 0; i < kv.first.size(); ++i) {
                char a = kv.first[i];
                char b = name[i];
                if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
                if (a != b) { eq = false; break; }
            }
            if (eq) return true;
        }
    }
    return false;
}

} // namespace

bool is_webdav_url(const std::wstring &path) noexcept {
    return starts_with_icase_w(path, L"webdav://") ||
           starts_with_icase_w(path, L"webdavs://") ||
           starts_with_icase_w(path, L"dav://") ||
           starts_with_icase_w(path, L"davs://");
}

bool is_webdav_url_utf8(const std::string &path) noexcept {
    return starts_with_icase_u8(path, "webdav://") ||
           starts_with_icase_u8(path, "webdavs://") ||
           starts_with_icase_u8(path, "dav://") ||
           starts_with_icase_u8(path, "davs://");
}

bool is_s3_url(const std::wstring &path) noexcept {
    return starts_with_icase_w(path, L"s3://");
}

bool is_s3_url_utf8(const std::string &path) noexcept {
    return starts_with_icase_u8(path, "s3://");
}

bool is_ftp_url(const std::wstring &path) noexcept {
    return starts_with_icase_w(path, L"ftp://") ||
           starts_with_icase_w(path, L"ftps://");
}

bool is_ftp_url_utf8(const std::string &path) noexcept {
    return starts_with_icase_u8(path, "ftp://") ||
           starts_with_icase_u8(path, "ftps://");
}

bool is_remote_network_url(const std::wstring &path) noexcept {
    return is_http_url(path) || is_webdav_url(path) || is_s3_url(path) || is_ftp_url(path);
}

bool is_remote_network_url_utf8(const std::string &path) noexcept {
    return starts_with_icase_u8(path, "http://") ||
           starts_with_icase_u8(path, "https://") ||
           is_webdav_url_utf8(path) ||
           is_s3_url_utf8(path) ||
           is_ftp_url_utf8(path);
}

// ---------------------------------------------------------------------------
// Self-contained RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 + Base64
// ---------------------------------------------------------------------------

std::array<uint8_t, 32> sha256_bytes(const void *data, size_t len) noexcept {
    static constexpr uint32_t kRound[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    auto rotr = [](uint32_t x, uint32_t n) noexcept -> uint32_t {
        return (x >> n) | (x << (32u - n));
    };
    auto compress = [&](const uint8_t blk[64]) noexcept {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
                   (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + kRound[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0;
    while (off + 64u <= len) {
        compress(p + off);
        off += 64u;
    }
    uint8_t tail[128]{};
    const size_t rem = len - off;
    if (rem > 0 && p) std::memcpy(tail, p + off, rem);
    tail[rem] = 0x80u;
    const size_t pad_blocks = (rem + 1u + 8u <= 64u) ? 1u : 2u;
    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t len_off = pad_blocks * 64u - 8u;
    for (int i = 0; i < 8; ++i) {
        tail[len_off + static_cast<size_t>(i)] = static_cast<uint8_t>((bit_len >> ((7 - i) * 8)) & 0xFFu);
    }
    for (size_t b = 0; b < pad_blocks; ++b) {
        compress(tail + b * 64u);
    }

    std::array<uint8_t, 32> digest{};
    for (int i = 0; i < 8; ++i) {
        digest[static_cast<size_t>(i * 4)]     = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 1)] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 2)] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 3)] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
    return digest;
}

std::string sha256_hex(const std::string &data) {
    const auto d = sha256_bytes(data.data(), data.size());
    return to_hex_lower(d.data(), d.size());
}

std::array<uint8_t, 32> hmac_sha256(const void *key, size_t key_len,
                                    const void *data, size_t data_len) noexcept {
    uint8_t k_block[64]{};
    if (key_len > 64u) {
        const auto hk = sha256_bytes(key, key_len);
        std::memcpy(k_block, hk.data(), 32u);
    } else if (key_len > 0 && key) {
        std::memcpy(k_block, key, key_len);
    }
    std::vector<uint8_t> inner(64u + data_len);
    for (size_t i = 0; i < 64u; ++i) inner[i] = static_cast<uint8_t>(k_block[i] ^ 0x36u);
    if (data_len > 0 && data) std::memcpy(inner.data() + 64u, data, data_len);
    const auto inner_hash = sha256_bytes(inner.data(), inner.size());

    uint8_t outer[64u + 32u];
    for (size_t i = 0; i < 64u; ++i) outer[i] = static_cast<uint8_t>(k_block[i] ^ 0x5Cu);
    std::memcpy(outer + 64u, inner_hash.data(), 32u);
    return sha256_bytes(outer, sizeof(outer));
}

std::string base64_encode(const std::string &raw) {
    static const char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((raw.size() + 2u) / 3u) * 4u);
    size_t i = 0;
    while (i + 3u <= raw.size()) {
        uint32_t v = (static_cast<uint32_t>(static_cast<unsigned char>(raw[i])) << 16) |
                     (static_cast<uint32_t>(static_cast<unsigned char>(raw[i + 1])) << 8) |
                     static_cast<uint32_t>(static_cast<unsigned char>(raw[i + 2]));
        out.push_back(kTbl[(v >> 18) & 0x3Fu]);
        out.push_back(kTbl[(v >> 12) & 0x3Fu]);
        out.push_back(kTbl[(v >> 6) & 0x3Fu]);
        out.push_back(kTbl[v & 0x3Fu]);
        i += 3u;
    }
    const size_t rem = raw.size() - i;
    if (rem == 1u) {
        uint32_t v = static_cast<uint32_t>(static_cast<unsigned char>(raw[i])) << 16;
        out.push_back(kTbl[(v >> 18) & 0x3Fu]);
        out.push_back(kTbl[(v >> 12) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2u) {
        uint32_t v = (static_cast<uint32_t>(static_cast<unsigned char>(raw[i])) << 16) |
                     (static_cast<uint32_t>(static_cast<unsigned char>(raw[i + 1])) << 8);
        out.push_back(kTbl[(v >> 18) & 0x3Fu]);
        out.push_back(kTbl[(v >> 12) & 0x3Fu]);
        out.push_back(kTbl[(v >> 6) & 0x3Fu]);
        out.push_back('=');
    }
    return out;
}

// ---------------------------------------------------------------------------
// AWS Signature Version 4
// ---------------------------------------------------------------------------

std::vector<std::pair<std::string, std::string>> sign_aws_sigv4_request(
    const std::string &method,
    const std::string &http_url,
    const S3SigV4Config &cfg,
    const std::string &payload_sha256) {
    std::vector<std::pair<std::string, std::string>> result;
    if (cfg.access_key.empty() || cfg.secret_key.empty()) return result;

    ParsedHttpParts parts{};
    if (!parse_http_parts(http_url, &parts)) return result;

    const std::string amz_date = cfg.override_amz_date.empty()
        ? current_utc_amz_date()
        : cfg.override_amz_date;
    const std::string date_stamp = amz_date.size() >= 8 ? amz_date.substr(0, 8) : amz_date;
    const std::string region = cfg.region.empty() ? std::string("us-east-1") : cfg.region;
    const std::string service = cfg.service.empty() ? std::string("s3") : cfg.service;

    const std::string canonical_uri = uri_encode_aws(percent_decode(parts.path), false);
    const std::string canonical_query = canonicalize_query_aws(parts.query);

    std::vector<std::pair<std::string, std::string>> canonical_hdrs;
    canonical_hdrs.emplace_back("host", parts.host_header);
    canonical_hdrs.emplace_back("x-amz-content-sha256", payload_sha256);
    canonical_hdrs.emplace_back("x-amz-date", amz_date);
    if (!cfg.session_token.empty()) {
        canonical_hdrs.emplace_back("x-amz-security-token", cfg.session_token);
    }
    std::sort(canonical_hdrs.begin(), canonical_hdrs.end());

    std::string canonical_headers_str;
    std::string signed_headers_str;
    for (size_t i = 0; i < canonical_hdrs.size(); ++i) {
        canonical_headers_str += canonical_hdrs[i].first + ":" + canonical_hdrs[i].second + "\n";
        if (i > 0) signed_headers_str.push_back(';');
        signed_headers_str += canonical_hdrs[i].first;
    }

    const std::string canonical_request =
        method + "\n" +
        canonical_uri + "\n" +
        canonical_query + "\n" +
        canonical_headers_str + "\n" +
        signed_headers_str + "\n" +
        payload_sha256;

    const std::string scope = date_stamp + "/" + region + "/" + service + "/aws4_request";
    const std::string string_to_sign =
        "AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n" + sha256_hex(canonical_request);

    const std::string k_secret = "AWS4" + cfg.secret_key;
    const auto k_date = hmac_sha256(k_secret.data(), k_secret.size(), date_stamp.data(), date_stamp.size());
    const auto k_region = hmac_sha256(k_date.data(), k_date.size(), region.data(), region.size());
    const auto k_service = hmac_sha256(k_region.data(), k_region.size(), service.data(), service.size());
    const auto k_signing = hmac_sha256(k_service.data(), k_service.size(), "aws4_request", 12u);
    const auto sig_bytes = hmac_sha256(k_signing.data(), k_signing.size(),
                                       string_to_sign.data(), string_to_sign.size());
    const std::string signature = to_hex_lower(sig_bytes.data(), sig_bytes.size());

    const std::string auth =
        "AWS4-HMAC-SHA256 Credential=" + cfg.access_key + "/" + scope +
        ", SignedHeaders=" + signed_headers_str +
        ", Signature=" + signature;

    result.emplace_back("x-amz-date", amz_date);
    result.emplace_back("x-amz-content-sha256", payload_sha256);
    if (!cfg.session_token.empty()) {
        result.emplace_back("x-amz-security-token", cfg.session_token);
    }
    result.emplace_back("Authorization", auth);
    return result;
}

// ---------------------------------------------------------------------------
// Unified HTTP / WebDAV / S3 Resolver
// ---------------------------------------------------------------------------

bool resolve_http_family_url(const std::wstring &spec,
                             std::wstring *http_url_out,
                             HttpRangeOptions *opts_inout,
                             std::string *error_out) {
    if (!http_url_out || !opts_inout) return false;
    const std::string u8 = wstring_to_utf8_simple(spec);

    // 1. S3 URL: s3://bucket/key[?endpoint=...&region=...&access_key=...&secret_key=...&path_style=1]
    if (is_s3_url_utf8(u8)) {
        const std::string rest = u8.substr(5); // after "s3://"
        const size_t qpos = rest.find('?');
        const std::string path_part = (qpos == std::string::npos) ? rest : rest.substr(0, qpos);
        const std::string query_part = (qpos == std::string::npos) ? std::string() : rest.substr(qpos + 1);

        const size_t slash = path_part.find('/');
        if (slash == std::string::npos || slash == 0 || slash + 1 >= path_part.size()) {
            if (error_out) *error_out = "invalid s3:// URL (expected s3://<bucket>/<key>)";
            return false;
        }
        const std::string bucket = path_part.substr(0, slash);
        const std::string key = path_part.substr(slash + 1);

        S3SigV4Config cfg;
        cfg.access_key = get_env_str("AWS_ACCESS_KEY_ID");
        cfg.secret_key = get_env_str("AWS_SECRET_ACCESS_KEY");
        cfg.session_token = get_env_str("AWS_SESSION_TOKEN");
        cfg.region = get_env_str("AWS_REGION");
        if (cfg.region.empty()) cfg.region = get_env_str("AWS_DEFAULT_REGION");
        if (cfg.region.empty()) cfg.region = "us-east-1";

        std::string endpoint = get_env_str("PLYFS_S3_ENDPOINT");
        if (endpoint.empty()) endpoint = get_env_str("AWS_ENDPOINT_URL_S3");
        if (endpoint.empty()) endpoint = get_env_str("AWS_ENDPOINT_URL");

        bool path_style = !endpoint.empty();
        const std::string ps_env = get_env_str("PLYFS_S3_PATH_STYLE");
        if (ps_env == "1" || ps_env == "true") path_style = true;
        else if (ps_env == "0" || ps_env == "false") path_style = false;

        std::string passthrough_query;
        for (const auto &kv : parse_query_kv(query_part)) {
            if (kv.first == "endpoint") {
                endpoint = kv.second;
                path_style = true;
            } else if (kv.first == "region") {
                cfg.region = kv.second;
            } else if (kv.first == "access_key") {
                cfg.access_key = kv.second;
            } else if (kv.first == "secret_key") {
                cfg.secret_key = kv.second;
            } else if (kv.first == "session_token") {
                cfg.session_token = kv.second;
            } else if (kv.first == "path_style") {
                path_style = (kv.second == "1" || kv.second == "true");
            } else {
                if (!passthrough_query.empty()) passthrough_query.push_back('&');
                passthrough_query += uri_encode_aws(kv.first, true) + "=" + uri_encode_aws(kv.second, true);
            }
        }

        std::string resolved;
        if (!endpoint.empty()) {
            while (!endpoint.empty() && endpoint.back() == '/') endpoint.pop_back();
            if (!starts_with_icase_u8(endpoint, "http://") && !starts_with_icase_u8(endpoint, "https://")) {
                endpoint = "https://" + endpoint;
            }
            if (path_style) {
                resolved = endpoint + "/" + bucket + "/" + key;
            } else {
                const size_t sep = endpoint.find("://");
                resolved = endpoint.substr(0, sep + 3) + bucket + "." + endpoint.substr(sep + 3) + "/" + key;
            }
        } else {
            resolved = "https://" + bucket + ".s3." + cfg.region + ".amazonaws.com/" + key;
        }
        if (!passthrough_query.empty()) {
            resolved += "?" + passthrough_query;
        }

        if (!cfg.access_key.empty() && !cfg.secret_key.empty()) {
            opts_inout->request_signer = [cfg](const std::string &method, const std::string &url_u8) {
                return sign_aws_sigv4_request(method, url_u8, cfg);
            };
        }
        *http_url_out = utf8_to_wstring_simple(resolved);
        return true;
    }

    // 2. WebDAV URLs: dav(s):// / webdav(s):// -> http(s):// + optional Basic/Bearer auth
    std::string normalized = u8;
    bool is_dav = false;
    if (starts_with_icase_u8(normalized, "webdavs://")) {
        normalized = "https://" + normalized.substr(10);
        is_dav = true;
    } else if (starts_with_icase_u8(normalized, "webdav://")) {
        normalized = "http://" + normalized.substr(9);
        is_dav = true;
    } else if (starts_with_icase_u8(normalized, "davs://")) {
        normalized = "https://" + normalized.substr(7);
        is_dav = true;
    } else if (starts_with_icase_u8(normalized, "dav://")) {
        normalized = "http://" + normalized.substr(6);
        is_dav = true;
    } else if (!starts_with_icase_u8(normalized, "http://") &&
               !starts_with_icase_u8(normalized, "https://")) {
        if (error_out) *error_out = "unsupported HTTP-family URL scheme";
        return false;
    }

    // Extract optional user:pass@ authority and convert to Authorization: Basic header
    const size_t scheme_end = normalized.find("://");
    const size_t auth_start = scheme_end + 3;
    const size_t slash = normalized.find('/', auth_start);
    const size_t at = normalized.find('@', auth_start);
    if (at != std::string::npos && (slash == std::string::npos || at < slash)) {
        const std::string userinfo = normalized.substr(auth_start, at - auth_start);
        const size_t colon = userinfo.find(':');
        const std::string decoded_creds = (colon == std::string::npos)
            ? percent_decode(userinfo) + ":"
            : percent_decode(userinfo.substr(0, colon)) + ":" + percent_decode(userinfo.substr(colon + 1));
        if (!has_header_icase(opts_inout->custom_headers, "Authorization")) {
            opts_inout->custom_headers.emplace_back("Authorization", "Basic " + base64_encode(decoded_creds));
        }
        normalized.erase(auth_start, (at + 1) - auth_start);
    } else if (is_dav && !has_header_icase(opts_inout->custom_headers, "Authorization")) {
        const std::string tok = get_env_str("PLYFS_WEBDAV_TOKEN");
        if (!tok.empty()) {
            opts_inout->custom_headers.emplace_back("Authorization", "Bearer " + tok);
        } else {
            const std::string user = get_env_str("PLYFS_WEBDAV_USER");
            const std::string pass = get_env_str("PLYFS_WEBDAV_PASS");
            if (!user.empty()) {
                opts_inout->custom_headers.emplace_back(
                    "Authorization", "Basic " + base64_encode(user + ":" + pass));
            }
        }
    }

    *http_url_out = utf8_to_wstring_simple(normalized);
    return true;
}

} // namespace unionfs_backends
