#include "encrypted_container.h"
#include "io_diagnostics.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <cstring>
#include <limits>
#include <map>
#include <utility>

namespace unionfs_backends {

namespace {
constexpr uint64_t kMaxPbkdf2Iterations = 20000000ULL;
constexpr int kMaxLuksJsonDepth = 32;
constexpr size_t kMaxLuksJsonNodes = 4096u;
constexpr uint64_t kMaxCryptoReadChunkBytes = 4ULL * 1024ULL * 1024ULL;
} // namespace

// ----------------------------------------------------------------------------
// SecureKeyBuffer（内存清零由 SecureZeroMemory 保证不被编译器优化消除）
// ----------------------------------------------------------------------------

SecureKeyBuffer::SecureKeyBuffer(size_t len) : buf_(len, 0) {}

SecureKeyBuffer::SecureKeyBuffer(const uint8_t *data, size_t len) {
    assign(data, len);
}

SecureKeyBuffer::SecureKeyBuffer(const std::string &utf8_secret) {
    assign(utf8_secret);
}

SecureKeyBuffer::~SecureKeyBuffer() {
    clear();
}

SecureKeyBuffer::SecureKeyBuffer(SecureKeyBuffer &&other) noexcept
    : buf_(std::move(other.buf_)) {
    other.clear();
}

SecureKeyBuffer &SecureKeyBuffer::operator=(SecureKeyBuffer &&other) noexcept {
    if (this != &other) {
        clear();
        buf_ = std::move(other.buf_);
        other.clear();
    }
    return *this;
}

void SecureKeyBuffer::assign(const uint8_t *data, size_t len) {
    clear();
    if (data && len > 0) {
        buf_.assign(data, data + len);
    }
}

void SecureKeyBuffer::assign(const std::string &utf8_secret) {
    clear();
    if (!utf8_secret.empty()) {
        const auto *p = reinterpret_cast<const uint8_t *>(utf8_secret.data());
        buf_.assign(p, p + utf8_secret.size());
    }
}

void SecureKeyBuffer::clear() noexcept {
    if (!buf_.empty()) {
        SecureZeroMemory(buf_.data(), buf_.size());
        buf_.clear();
        buf_.shrink_to_fit();
    }
}

namespace {

inline uint16_t rd16_be(const uint8_t *p) noexcept {
    return (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
}

inline uint32_t rd32_be(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t rd64_be(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(rd32_be(p)) << 32) | static_cast<uint64_t>(rd32_be(p + 4));
}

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
    return static_cast<uint64_t>(rd32_le(p)) | (static_cast<uint64_t>(rd32_le(p + 4)) << 32);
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

bool cng_hash(LPCWSTR alg_id, const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD obj_len = 0, hash_len = 0, cb = 0;
    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, 0) != 0) return false;
    bool ok = false;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) == 0 &&
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH,
                          reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0) == 0 &&
        hash_len == out_len) {
        std::vector<uint8_t> obj(obj_len);
        if (BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0) {
            if ((len == 0 || BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) &&
                BCryptFinishHash(hash, out, hash_len, 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(hash);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool cng_pbkdf2(LPCWSTR alg_id,
                const uint8_t *pass, size_t pass_len,
                const uint8_t *salt, size_t salt_len,
                uint64_t iterations,
                uint8_t *out, size_t out_len) {
    if (iterations == 0 || !out || out_len == 0) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
        return false;
    const NTSTATUS st = BCryptDeriveKeyPBKDF2(
        alg,
        const_cast<PUCHAR>(pass), static_cast<ULONG>(pass_len),
        const_cast<PUCHAR>(salt), static_cast<ULONG>(salt_len),
        iterations,
        out, static_cast<ULONG>(out_len),
        0);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st == 0;
}

void gf128_mul_x_le(uint8_t t[16]) noexcept {
    uint8_t carry = 0;
    for (int i = 0; i < 16; ++i) {
        const uint8_t next_carry = (t[i] >> 7) & 1u;
        t[i] = static_cast<uint8_t>((t[i] << 1) | carry);
        carry = next_carry;
    }
    if (carry != 0) {
        t[0] ^= 0x87u;
    }
}

void af_diffuse(const uint8_t *src, uint8_t *dst, size_t len, bool use_sha512) {
    const size_t hash_sz = use_sha512 ? 64u : 32u;
    const size_t blocks = (len + hash_sz - 1u) / hash_sz;
    for (size_t i = 0; i < blocks; ++i) {
        const size_t take = std::min(hash_sz, len - i * hash_sz);
        std::vector<uint8_t> in(4u + take);
        in[0] = static_cast<uint8_t>((i >> 24) & 0xFFu);
        in[1] = static_cast<uint8_t>((i >> 16) & 0xFFu);
        in[2] = static_cast<uint8_t>((i >> 8) & 0xFFu);
        in[3] = static_cast<uint8_t>(i & 0xFFu);
        std::memcpy(in.data() + 4u, src + i * hash_sz, take);
        uint8_t dig[64]{};
        if (use_sha512) crypto::sha512(in.data(), in.size(), dig);
        else crypto::sha256(in.data(), in.size(), dig);
        std::memcpy(dst + i * hash_sz, dig, take);
    }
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

const std::array<int, 256> &base64_decode_table() noexcept {
    static const std::array<int, 256> kTbl = []() {
        std::array<int, 256> t{};
        t.fill(-1);
        for (int i = 0; i < 26; ++i) {
            t[static_cast<size_t>('A' + i)] = i;
            t[static_cast<size_t>('a' + i)] = 26 + i;
        }
        for (int i = 0; i < 10; ++i) {
            t[static_cast<size_t>('0' + i)] = 52 + i;
        }
        t[static_cast<size_t>('+')] = 62;
        t[static_cast<size_t>('/')] = 63;
        return t;
    }();
    return kTbl;
}

bool base64_decode(const std::string &in, std::vector<uint8_t> *out) {
    if (!out) return false;
    out->clear();
    const auto &tbl = base64_decode_table();
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : in) {
        if (std::isspace(c) || c == '=') continue;
        const int d = tbl[c];
        if (d == -1) return false;
        val = (val << 6) + static_cast<uint32_t>(d);
        valb += 6;
        if (valb >= 0) {
            out->push_back(static_cast<uint8_t>((val >> valb) & 0xFFu));
            valb -= 8;
        }
    }
    return true;
}

bool parse_u64_strict_str(const std::string &s, uint64_t *out) {
    if (s.empty() || !out) return false;
    uint64_t acc = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (acc > (ULLONG_MAX - d) / 10ull) return false;
        acc = acc * 10ull + d;
    }
    *out = acc;
    return true;
}

// 轻量严格 JSON 解析（供 LUKS2 JSON header 使用，含递归深度与节点总数硬熔断）
struct LuksJsonVal {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    uint64_t num_val = 0;
    std::string str_val;
    std::vector<LuksJsonVal> arr_val;
    std::map<std::string, LuksJsonVal> obj_val;
};

class LuksJsonParser {
public:
    explicit LuksJsonParser(const std::string &src) : s_(src) {}
    bool parse(LuksJsonVal *out) {
        skip_ws();
        if (!parse_val(out, 0)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    void skip_ws() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }
    bool parse_val(LuksJsonVal *out, int depth) {
        if (depth > kMaxLuksJsonDepth || ++node_count_ > kMaxLuksJsonNodes) {
            return false;
        }
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '{') return parse_obj(out, depth);
        if (c == '[') return parse_arr(out, depth);
        if (c == '\"') { out->type = LuksJsonVal::Type::String; return parse_str(&out->str_val); }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) { pos_ += 4; out->type = LuksJsonVal::Type::Bool; return true; }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) { pos_ += 5; out->type = LuksJsonVal::Type::Bool; return true; }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) { pos_ += 4; out->type = LuksJsonVal::Type::Null; return true; }
        if (c >= '0' && c <= '9') {
            uint64_t v = 0;
            const size_t st = pos_;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                const uint64_t d = static_cast<uint64_t>(s_[pos_] - '0');
                if (v > (ULLONG_MAX - d) / 10ull) return false;
                v = v * 10ull + d;
                ++pos_;
            }
            if (pos_ == st) return false;
            out->type = LuksJsonVal::Type::Number;
            out->num_val = v;
            return true;
        }
        return false;
    }
    bool parse_str(std::string *out) {
        if (pos_ >= s_.size() || s_[pos_] != '\"') return false;
        ++pos_;
        out->clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '\"') return true;
            if (c != '\\') { out->push_back(c); continue; }
            if (pos_ >= s_.size()) return false;
            const char e = s_[pos_++];
            switch (e) {
            case '\"': out->push_back('\"'); break;
            case '\\': out->push_back('\\'); break;
            case '/': out->push_back('/'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            default: out->push_back(e); break;
            }
        }
        return false;
    }
    bool parse_arr(LuksJsonVal *out, int depth) {
        if (depth >= kMaxLuksJsonDepth) return false;
        ++pos_;
        out->type = LuksJsonVal::Type::Array;
        out->arr_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        for (;;) {
            LuksJsonVal el;
            if (!parse_val(&el, depth + 1)) return false;
            out->arr_val.push_back(std::move(el));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }
    bool parse_obj(LuksJsonVal *out, int depth) {
        if (depth >= kMaxLuksJsonDepth) return false;
        ++pos_;
        out->type = LuksJsonVal::Type::Object;
        out->obj_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_str(&key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            LuksJsonVal v;
            if (!parse_val(&v, depth + 1)) return false;
            out->obj_val[std::move(key)] = std::move(v);
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') { ++pos_; return true; }
            if (s_[pos_] != ',') return false;
            ++pos_;
        }
    }
    const std::string &s_;
    size_t pos_ = 0;
    size_t node_count_ = 0;
};

} // namespace

// ----------------------------------------------------------------------------
// crypto 工具函数实现（Windows CNG bcrypt.dll，纯 MIT）
// ----------------------------------------------------------------------------

namespace crypto {

bool sha256(const uint8_t *data, size_t len, uint8_t out32[32]) {
    return cng_hash(BCRYPT_SHA256_ALGORITHM, data, len, out32, 32u);
}

bool sha512(const uint8_t *data, size_t len, uint8_t out64[64]) {
    return cng_hash(BCRYPT_SHA512_ALGORITHM, data, len, out64, 64u);
}

bool pbkdf2_hmac_sha256(const uint8_t *passphrase, size_t pass_len,
                        const uint8_t *salt, size_t salt_len,
                        uint64_t iterations,
                        uint8_t *out, size_t out_len) {
    return cng_pbkdf2(BCRYPT_SHA256_ALGORITHM, passphrase, pass_len, salt, salt_len, iterations, out, out_len);
}

bool pbkdf2_hmac_sha512(const uint8_t *passphrase, size_t pass_len,
                        const uint8_t *salt, size_t salt_len,
                        uint64_t iterations,
                        uint8_t *out, size_t out_len) {
    return cng_pbkdf2(BCRYPT_SHA512_ALGORITHM, passphrase, pass_len, salt, salt_len, iterations, out, out_len);
}

bool aes_xts_256_crypt(const uint8_t key64[64],
                       bool encrypt,
                       uint64_t initial_tweak,
                       uint32_t sector_size,
                       const uint8_t *in,
                       uint8_t *out,
                       size_t len) {
    if (!key64 || !in || !out || sector_size < 16u || (sector_size % 16u) != 0 || (len % 16u) != 0)
        return false;
    if (len == 0) return true;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_ECB)),
                          static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_ECB)), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    BCRYPT_KEY_HANDLE k1 = nullptr, k2 = nullptr;
    if (BCryptGenerateSymmetricKey(alg, &k1, nullptr, 0, const_cast<PUCHAR>(key64), 32u, 0) != 0 ||
        BCryptGenerateSymmetricKey(alg, &k2, nullptr, 0, const_cast<PUCHAR>(key64 + 32u), 32u, 0) != 0) {
        if (k1) BCryptDestroyKey(k1);
        if (k2) BCryptDestroyKey(k2);
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    bool ok = true;
    size_t done = 0;
    uint64_t sector_idx = initial_tweak;
    while (done < len) {
        uint8_t tweak[16]{};
        for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>((sector_idx >> (b * 8)) & 0xFFu);
        ULONG res_len = 0;
        if (BCryptEncrypt(k2, tweak, 16u, nullptr, nullptr, 0, tweak, 16u, &res_len, 0) != 0 || res_len != 16u) {
            ok = false;
            break;
        }

        const size_t sec_bytes = std::min<size_t>(sector_size, len - done);
        for (size_t off = 0; off < sec_bytes; off += 16u) {
            uint8_t blk[16];
            for (int j = 0; j < 16; ++j) blk[j] = in[done + off + j] ^ tweak[j];
            const NTSTATUS st = encrypt
                ? BCryptEncrypt(k1, blk, 16u, nullptr, nullptr, 0, blk, 16u, &res_len, 0)
                : BCryptDecrypt(k1, blk, 16u, nullptr, nullptr, 0, blk, 16u, &res_len, 0);
            if (st != 0 || res_len != 16u) {
                ok = false;
                break;
            }
            for (int j = 0; j < 16; ++j) out[done + off + j] = blk[j] ^ tweak[j];
            gf128_mul_x_le(tweak);
        }
        if (!ok) break;
        done += sec_bytes;
        ++sector_idx;
    }

    BCryptDestroyKey(k1);
    BCryptDestroyKey(k2);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool aes_cbc_crypt(const uint8_t *key, size_t key_len,
                   const uint8_t iv16[16],
                   bool encrypt,
                   const uint8_t *in,
                   uint8_t *out,
                   size_t len) {
    if (!key || (key_len != 16u && key_len != 32u) || !iv16 || !in || !out || (len % 16u) != 0)
        return false;
    if (len == 0) return true;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_CBC)),
                          static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_CBC)), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    BCRYPT_KEY_HANDLE hkey = nullptr;
    if (BCryptGenerateSymmetricKey(alg, &hkey, nullptr, 0,
                                   const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }

    uint8_t iv[16];
    std::memcpy(iv, iv16, 16u);
    ULONG res_len = 0;
    const NTSTATUS st = encrypt
        ? BCryptEncrypt(hkey, const_cast<PUCHAR>(in), static_cast<ULONG>(len), nullptr, iv, 16u,
                        out, static_cast<ULONG>(len), &res_len, 0)
        : BCryptDecrypt(hkey, const_cast<PUCHAR>(in), static_cast<ULONG>(len), nullptr, iv, 16u,
                        out, static_cast<ULONG>(len), &res_len, 0);
    BCryptDestroyKey(hkey);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st == 0 && res_len == len;
}

bool aes_ccm_encrypt(const uint8_t *key, size_t key_len,
                     const uint8_t *nonce, size_t nonce_len,
                     const uint8_t *plain, size_t plain_len,
                     std::vector<uint8_t> *cipher_out,
                     uint8_t tag16[16]) {
    if (!key || (key_len != 16u && key_len != 32u) || !nonce || !cipher_out || !tag16)
        return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_CCM)),
                          static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_CCM)), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    BCRYPT_KEY_HANDLE hkey = nullptr;
    if (BCryptGenerateSymmetricKey(alg, &hkey, nullptr, 0,
                                   const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth{};
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = const_cast<PUCHAR>(nonce);
    auth.cbNonce = static_cast<ULONG>(nonce_len);
    auth.pbTag = tag16;
    auth.cbTag = 16u;

    cipher_out->assign(plain_len, 0);
    ULONG out_len = 0;
    const NTSTATUS st = BCryptEncrypt(
        hkey,
        const_cast<PUCHAR>(plain), static_cast<ULONG>(plain_len),
        &auth, nullptr, 0,
        cipher_out->empty() ? nullptr : cipher_out->data(), static_cast<ULONG>(plain_len),
        &out_len, 0);
    BCryptDestroyKey(hkey);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0 || out_len != plain_len) {
        cipher_out->clear();
        return false;
    }
    return true;
}

bool aes_ccm_decrypt(const uint8_t *key, size_t key_len,
                     const uint8_t *nonce, size_t nonce_len,
                     const uint8_t *cipher, size_t cipher_len,
                     const uint8_t tag16[16],
                     std::vector<uint8_t> *plain_out) {
    if (!key || (key_len != 16u && key_len != 32u) || !nonce || !tag16 || !plain_out)
        return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return false;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_CCM)),
                          static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_CCM)), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    BCRYPT_KEY_HANDLE hkey = nullptr;
    if (BCryptGenerateSymmetricKey(alg, &hkey, nullptr, 0,
                                   const_cast<PUCHAR>(key), static_cast<ULONG>(key_len), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth{};
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = const_cast<PUCHAR>(nonce);
    auth.cbNonce = static_cast<ULONG>(nonce_len);
    auth.pbTag = const_cast<PUCHAR>(tag16);
    auth.cbTag = 16u;

    plain_out->assign(cipher_len, 0);
    ULONG out_len = 0;
    const NTSTATUS st = BCryptDecrypt(
        hkey,
        const_cast<PUCHAR>(cipher), static_cast<ULONG>(cipher_len),
        &auth, nullptr, 0,
        plain_out->empty() ? nullptr : plain_out->data(), static_cast<ULONG>(cipher_len),
        &out_len, 0);
    BCryptDestroyKey(hkey);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0 || out_len != cipher_len) {
        if (!plain_out->empty()) SecureZeroMemory(plain_out->data(), plain_out->size());
        plain_out->clear();
        return false;
    }
    return true;
}

bool af_split(const uint8_t *master_key, size_t key_len,
              uint32_t stripes, bool use_sha512,
              const uint8_t *random_stripes,
              std::vector<uint8_t> *split_out) {
    if (!master_key || key_len == 0 || stripes < 1u || !split_out) return false;
    if (stripes > 1u && !random_stripes) return false;
    split_out->assign(key_len * stripes, 0);
    std::vector<uint8_t> buf(key_len, 0);
    for (uint32_t i = 0; i + 1u < stripes; ++i) {
        const uint8_t *rnd = random_stripes + static_cast<size_t>(i) * key_len;
        std::memcpy(split_out->data() + static_cast<size_t>(i) * key_len, rnd, key_len);
        for (size_t j = 0; j < key_len; ++j) buf[j] ^= rnd[j];
        std::vector<uint8_t> next(key_len);
        af_diffuse(buf.data(), next.data(), key_len, use_sha512);
        buf.swap(next);
    }
    uint8_t *last = split_out->data() + static_cast<size_t>(stripes - 1u) * key_len;
    for (size_t j = 0; j < key_len; ++j) last[j] = buf[j] ^ master_key[j];
    SecureZeroMemory(buf.data(), buf.size());
    return true;
}

bool af_merge(const uint8_t *split_data, size_t key_len,
              uint32_t stripes, bool use_sha512,
              std::vector<uint8_t> *master_out) {
    if (!split_data || key_len == 0 || stripes < 1u || !master_out) return false;
    master_out->assign(key_len, 0);
    std::vector<uint8_t> buf(key_len, 0);
    for (uint32_t i = 0; i + 1u < stripes; ++i) {
        const uint8_t *st = split_data + static_cast<size_t>(i) * key_len;
        for (size_t j = 0; j < key_len; ++j) buf[j] ^= st[j];
        std::vector<uint8_t> next(key_len);
        af_diffuse(buf.data(), next.data(), key_len, use_sha512);
        buf.swap(next);
    }
    const uint8_t *last = split_data + static_cast<size_t>(stripes - 1u) * key_len;
    for (size_t j = 0; j < key_len; ++j) (*master_out)[j] = buf[j] ^ last[j];
    SecureZeroMemory(buf.data(), buf.size());
    return true;
}

} // namespace crypto

// ============================================================================
// 1. Luks2BlockImagePort
// ============================================================================

bool Luks2BlockImagePort::is_luks2(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 4096u) return false;
    uint8_t bin[512]{};
    if (!inner->pread(bin, sizeof(bin), 0)) return false;
    static constexpr uint8_t kMagic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
    if (std::memcmp(bin, kMagic, 6) != 0) return false;
    if (rd16_be(bin + 6) != 2u) return false;
    const uint64_t hdr_size = rd64_be(bin + 8);
    if (hdr_size < 4096u || hdr_size > 4194304u || hdr_size > inner->size()) return false;

    std::vector<uint8_t> full_hdr(static_cast<size_t>(hdr_size));
    if (!inner->pread(full_hdr.data(), full_hdr.size(), 0)) return false;
    uint8_t stored_csum[64]{};
    std::memcpy(stored_csum, full_hdr.data() + 0x1C0u, 64u);
    std::memset(full_hdr.data() + 0x1C0u, 0, 64u);

    const char *alg = reinterpret_cast<const char *>(bin + 72);
    if (std::strncmp(alg, "sha256", 6) == 0) {
        uint8_t actual[32]{};
        return crypto::sha256(full_hdr.data(), full_hdr.size(), actual) &&
               std::memcmp(actual, stored_csum, 32u) == 0;
    }
    if (std::strncmp(alg, "sha512", 6) == 0) {
        uint8_t actual[64]{};
        return crypto::sha512(full_hdr.data(), full_hdr.size(), actual) &&
               std::memcmp(actual, stored_csum, 64u) == 0;
    }
    return false;
}

Luks2BlockImagePort::Luks2BlockImagePort(std::unique_ptr<BlockImagePort> inner,
                                         const SecureKeyBuffer &passphrase,
                                         std::string *error_out)
    : inner_(std::move(inner)) {
    if (!is_luks2(inner_.get())) {
        if (error_out) *error_out = "无效 LUKS2 头或校验和错误";
        return;
    }
    uint8_t bin[512]{};
    if (!inner_->pread(bin, sizeof(bin), 0)) return;
    const uint64_t hdr_size = rd64_be(bin + 8);
    uuid_.assign(reinterpret_cast<const char *>(bin + 168),
                 strnlen(reinterpret_cast<const char *>(bin + 168), 40u));

    std::vector<uint8_t> json_area(static_cast<size_t>(hdr_size - 4096u));
    if (!inner_->pread(json_area.data(), json_area.size(), 4096u)) {
        if (error_out) *error_out = "读取 LUKS2 JSON 元数据失败";
        return;
    }
    const size_t zlen = strnlen(reinterpret_cast<const char *>(json_area.data()), json_area.size());
    const std::string json_text(reinterpret_cast<const char *>(json_area.data()), zlen);
    LuksJsonVal root;
    LuksJsonParser parser(json_text);
    if (!parser.parse(&root) || root.type != LuksJsonVal::Type::Object) {
        if (error_out) *error_out = "LUKS2 JSON 元数据损坏";
        return;
    }

    auto it_seg_map = root.obj_val.find("segments");
    auto it_ks_map = root.obj_val.find("keyslots");
    auto it_dg_map = root.obj_val.find("digests");
    if (it_seg_map == root.obj_val.end() || it_ks_map == root.obj_val.end() ||
        it_dg_map == root.obj_val.end() ||
        it_seg_map->second.obj_val.empty() || it_ks_map->second.obj_val.empty()) {
        if (error_out) *error_out = "LUKS2 JSON 缺少 segments/keyslots/digests";
        return;
    }

    // 解析第一个 crypt segment ("0")
    const auto &seg_entry = it_seg_map->second.obj_val.begin()->second;
    if (seg_entry.type != LuksJsonVal::Type::Object) return;
    auto s_off = seg_entry.obj_val.find("offset");
    auto s_sz = seg_entry.obj_val.find("size");
    auto s_sec = seg_entry.obj_val.find("sector_size");
    if (s_off == seg_entry.obj_val.end() || !parse_u64_strict_str(s_off->second.str_val, &payload_offset_) ||
        payload_offset_ >= inner_->size()) {
        if (error_out) *error_out = "LUKS2 segment offset 非法";
        return;
    }
    if (s_sec != seg_entry.obj_val.end() && s_sec->second.type == LuksJsonVal::Type::Number) {
        sector_size_ = static_cast<uint32_t>(s_sec->second.num_val);
    }
    if (sector_size_ != 512u && sector_size_ != 4096u) {
        if (error_out) *error_out = "LUKS2 不支持的 sector_size";
        return;
    }
    if (s_sz != seg_entry.obj_val.end() && s_sz->second.str_val == "dynamic") {
        payload_size_ = inner_->size() - payload_offset_;
    } else if (s_sz != seg_entry.obj_val.end() &&
               parse_u64_strict_str(s_sz->second.str_val, &payload_size_)) {
        if (payload_size_ > inner_->size() - payload_offset_) {
            if (error_out) *error_out = "LUKS2 segment size 超出容器边界";
            return;
        }
    } else {
        payload_size_ = inner_->size() - payload_offset_;
    }
    if (auto s_tw = seg_entry.obj_val.find("iv_tweak"); s_tw != seg_entry.obj_val.end()) {
        parse_u64_strict_str(s_tw->second.str_val, &initial_iv_tweak_);
    }

    // 尝试每个 luks2 keyslot 并对比 digest
    for (const auto &ks_kv : it_ks_map->second.obj_val) {
        const auto &ks = ks_kv.second;
        if (ks.type != LuksJsonVal::Type::Object) continue;
        auto k_type = ks.obj_val.find("type");
        auto k_sz = ks.obj_val.find("key_size");
        auto k_area = ks.obj_val.find("area");
        auto k_kdf = ks.obj_val.find("kdf");
        auto k_af = ks.obj_val.find("af");
        if (k_type == ks.obj_val.end() || k_type->second.str_val != "luks2" ||
            k_sz == ks.obj_val.end() || k_area == ks.obj_val.end() ||
            k_kdf == ks.obj_val.end() || k_af == ks.obj_val.end()) {
            continue;
        }
        const size_t key_len = static_cast<size_t>(k_sz->second.num_val);
        if (key_len != 64u) continue; // AES-256-XTS 64B

        auto get_str = [](const LuksJsonVal &obj, const char *k, std::string *out) -> bool {
            if (obj.type != LuksJsonVal::Type::Object) return false;
            auto it = obj.obj_val.find(k);
            if (it == obj.obj_val.end() || it->second.type != LuksJsonVal::Type::String) return false;
            *out = it->second.str_val;
            return true;
        };
        auto get_num = [](const LuksJsonVal &obj, const char *k, uint64_t *out) -> bool {
            if (obj.type != LuksJsonVal::Type::Object) return false;
            auto it = obj.obj_val.find(k);
            if (it == obj.obj_val.end() || it->second.type != LuksJsonVal::Type::Number) return false;
            *out = it->second.num_val;
            return true;
        };

        std::string area_off_s, area_sz_s;
        uint64_t area_off = 0, area_sz = 0;
        if (!get_str(k_area->second, "offset", &area_off_s) ||
            !get_str(k_area->second, "size", &area_sz_s) ||
            !parse_u64_strict_str(area_off_s, &area_off) ||
            !parse_u64_strict_str(area_sz_s, &area_sz)) {
            continue;
        }
        std::string kdf_type, kdf_hash, kdf_salt_s;
        uint64_t kdf_iters = 0;
        if (!get_str(k_kdf->second, "type", &kdf_type) || kdf_type != "pbkdf2" ||
            !get_str(k_kdf->second, "hash", &kdf_hash) ||
            !get_num(k_kdf->second, "iterations", &kdf_iters) ||
            kdf_iters == 0 || kdf_iters > kMaxPbkdf2Iterations ||
            !get_str(k_kdf->second, "salt", &kdf_salt_s)) {
            continue;
        }
        std::vector<uint8_t> kdf_salt;
        if (!base64_decode(kdf_salt_s, &kdf_salt)) continue;

        uint64_t stripes_u64 = 0;
        std::string af_hash;
        if (!get_num(k_af->second, "stripes", &stripes_u64) || stripes_u64 == 0 ||
            stripes_u64 > 65536ull || !get_str(k_af->second, "hash", &af_hash)) {
            continue;
        }
        const uint32_t stripes = static_cast<uint32_t>(stripes_u64);
        const bool af_sha512 = (af_hash == "sha512");
        uint64_t need_bytes_u64 = 0;
        uint64_t area_end = 0;
        if (!safe_mul_u64(key_len, stripes, &need_bytes_u64) ||
            need_bytes_u64 > area_sz || need_bytes_u64 > (16ull << 20) ||
            !safe_add_u64(area_off, need_bytes_u64, &area_end) ||
            area_end > inner_->size()) {
            continue;
        }
        const size_t need_bytes = static_cast<size_t>(need_bytes_u64);

        SecureKeyBuffer slot_key(key_len);
        const bool kdf_ok = (kdf_hash == "sha512")
            ? crypto::pbkdf2_hmac_sha512(passphrase.data(), passphrase.size(),
                                         kdf_salt.data(), kdf_salt.size(),
                                         kdf_iters, slot_key.data(), slot_key.size())
            : crypto::pbkdf2_hmac_sha256(passphrase.data(), passphrase.size(),
                                         kdf_salt.data(), kdf_salt.size(),
                                         kdf_iters, slot_key.data(), slot_key.size());
        if (!kdf_ok) continue;

        std::vector<uint8_t> enc_split(need_bytes);
        if (!inner_->pread(enc_split.data(), enc_split.size(), area_off)) continue;
        std::vector<uint8_t> dec_split(need_bytes);
        if (!crypto::aes_xts_256_crypt(slot_key.data(), false, 0, sector_size_,
                                       enc_split.data(), dec_split.data(), dec_split.size())) {
            continue;
        }
        std::vector<uint8_t> candidate_mk;
        if (!crypto::af_merge(dec_split.data(), key_len, stripes, af_sha512, &candidate_mk)) continue;
        SecureZeroMemory(dec_split.data(), dec_split.size());

        // 用 digests[] PBKDF2 校验 candidate_mk 是否匹配
        bool digest_match = false;
        for (const auto &dg_kv : it_dg_map->second.obj_val) {
            std::string dg_type, dg_hash, dg_salt_s, dg_exp_s;
            uint64_t dg_iters = 0;
            if (!get_str(dg_kv.second, "type", &dg_type) || dg_type != "pbkdf2" ||
                !get_str(dg_kv.second, "hash", &dg_hash) ||
                !get_num(dg_kv.second, "iterations", &dg_iters) ||
                dg_iters == 0 || dg_iters > kMaxPbkdf2Iterations ||
                !get_str(dg_kv.second, "salt", &dg_salt_s) ||
                !get_str(dg_kv.second, "digest", &dg_exp_s)) {
                continue;
            }
            std::vector<uint8_t> dg_salt, dg_expect;
            if (!base64_decode(dg_salt_s, &dg_salt) ||
                !base64_decode(dg_exp_s, &dg_expect) || dg_expect.empty()) {
                continue;
            }
            std::vector<uint8_t> actual(dg_expect.size());
            const bool dok = (dg_hash == "sha512")
                ? crypto::pbkdf2_hmac_sha512(candidate_mk.data(), candidate_mk.size(),
                                             dg_salt.data(), dg_salt.size(),
                                             dg_iters, actual.data(), actual.size())
                : crypto::pbkdf2_hmac_sha256(candidate_mk.data(), candidate_mk.size(),
                                             dg_salt.data(), dg_salt.size(),
                                             dg_iters, actual.data(), actual.size());
            if (dok && actual == dg_expect) {
                digest_match = true;
                break;
            }
        }
        if (digest_match) {
            master_key_.assign(candidate_mk.data(), candidate_mk.size());
            SecureZeroMemory(candidate_mk.data(), candidate_mk.size());
            unlocked_ = true;
            return;
        }
        SecureZeroMemory(candidate_mk.data(), candidate_mk.size());
    }

    if (error_out) *error_out = "LUKS2 密钥验证失败（口令错误或无可用 keyslot）";
}

bool Luks2BlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (!buf || offset > payload_size_ || size > payload_size_ - offset) return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lk(mu_);

    const uint64_t sectors_per_chunk = std::max<uint64_t>(1ull, kMaxCryptoReadChunkBytes / sector_size_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const size_t remain = size - done;
        const uint64_t sec_start = cur / sector_size_;
        const uint64_t sec_end_all = (cur + remain - 1u) / sector_size_;
        const uint64_t num_secs = std::min<uint64_t>(sectors_per_chunk, sec_end_all - sec_start + 1u);
        uint64_t sec_bytes_u64 = 0, byte_off = 0, disk_off = 0, disk_end = 0;
        if (!safe_mul_u64(sec_start, sector_size_, &byte_off) ||
            !safe_add_u64(payload_offset_, byte_off, &disk_off) ||
            !safe_mul_u64(num_secs, sector_size_, &sec_bytes_u64) ||
            !safe_add_u64(disk_off, sec_bytes_u64, &disk_end) ||
            disk_end > inner_->size()) {
            return false;
        }
        const size_t total_sec_bytes = static_cast<size_t>(sec_bytes_u64);
        std::vector<uint8_t> enc(total_sec_bytes), plain(total_sec_bytes);
        if (!inner_->pread(enc.data(), enc.size(), disk_off) ||
            !crypto::aes_xts_256_crypt(master_key_.data(), false,
                                       initial_iv_tweak_ + sec_start, sector_size_,
                                       enc.data(), plain.data(), plain.size())) {
            SecureZeroMemory(plain.data(), plain.size());
            return false;
        }
        const size_t intra = static_cast<size_t>(cur - byte_off);
        const size_t take = std::min<size_t>(remain, total_sec_bytes - intra);
        std::memcpy(dst + done, plain.data() + intra, take);
        SecureZeroMemory(plain.data(), plain.size());
        done += take;
    }
    io_tracker.commit(size);
    return true;
}

// ============================================================================
// 2. VeraCryptBlockImagePort
// ============================================================================

VeraCryptBlockImagePort::VeraCryptBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                                                 const SecureKeyBuffer &passphrase,
                                                 const VeraCryptOptions &opts,
                                                 std::string *error_out)
    : inner_(std::move(inner)) {
    if (!inner_ || !inner_->is_open() || inner_->size() < 512u) {
        if (error_out) *error_out = "VeraCrypt 容器未打开或尺寸过小";
        return;
    }
    uint8_t raw_hdr[512]{};
    if (!inner_->pread(raw_hdr, sizeof(raw_hdr), 0)) return;

    const uint8_t *salt = raw_hdr;
    const uint8_t *enc_body = raw_hdr + 64u;
    uint64_t iterations = opts.iterations_override;
    if (iterations == 0) {
        iterations = (opts.pim == 0) ? 500000ull : (15000ull + static_cast<uint64_t>(opts.pim) * 1000ull);
    }
    if (iterations == 0 || iterations > kMaxPbkdf2Iterations) {
        if (error_out) *error_out = "VeraCrypt PBKDF2 iterations 超限";
        return;
    }

    SecureKeyBuffer hdr_key(64u);
    const bool use_sha256 = (opts.hash == "sha256");
    const bool kdf_ok = use_sha256
        ? crypto::pbkdf2_hmac_sha256(passphrase.data(), passphrase.size(),
                                     salt, 64u, iterations, hdr_key.data(), hdr_key.size())
        : crypto::pbkdf2_hmac_sha512(passphrase.data(), passphrase.size(),
                                     salt, 64u, iterations, hdr_key.data(), hdr_key.size());
    if (!kdf_ok) return;

    uint8_t dec[448]{};
    if (!crypto::aes_xts_256_crypt(hdr_key.data(), false, 0, 512u, enc_body, dec, sizeof(dec))) {
        return;
    }

    const uint16_t hdr_ver = rd16_be(dec + 4);
    const uint32_t key_crc = rd32_be(dec + 8);
    const uint32_t meta_crc = rd32_be(dec + 188);
    if (std::memcmp(dec, "VERA", 4) != 0 || hdr_ver < 5u ||
        crc32_ieee(dec + 192u, 256u) != key_crc ||
        crc32_ieee(dec, 188u) != meta_crc) {
        SecureZeroMemory(dec, sizeof(dec));
        if (error_out) *error_out = "VeraCrypt 卷头解密失败（口令/PIM/Hash 不匹配或校验失败）";
        return;
    }

    encrypted_area_start_ = rd64_be(dec + 36);
    encrypted_area_size_ = rd64_be(dec + 44);
    sector_size_ = rd32_be(dec + 56);
    if (sector_size_ != 512u && sector_size_ != 4096u) sector_size_ = 512u;
    if (encrypted_area_start_ > inner_->size() ||
        encrypted_area_size_ == 0 ||
        encrypted_area_size_ > inner_->size() - encrypted_area_start_) {
        SecureZeroMemory(dec, sizeof(dec));
        if (error_out) *error_out = "VeraCrypt 加密区边界越界";
        return;
    }

    master_key_.assign(dec + 192u, 64u);
    SecureZeroMemory(dec, sizeof(dec));
    unlocked_ = true;
}

bool VeraCryptBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (!buf || offset > encrypted_area_size_ || size > encrypted_area_size_ - offset) return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lk(mu_);

    const uint64_t sectors_per_chunk = std::max<uint64_t>(1ull, kMaxCryptoReadChunkBytes / sector_size_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const size_t remain = size - done;
        const uint64_t sec_start = cur / sector_size_;
        const uint64_t sec_end_all = (cur + remain - 1u) / sector_size_;
        const uint64_t num_secs = std::min<uint64_t>(sectors_per_chunk, sec_end_all - sec_start + 1u);
        uint64_t byte_off = 0, disk_off = 0, sec_bytes_u64 = 0, disk_end = 0;
        if (!safe_mul_u64(sec_start, sector_size_, &byte_off) ||
            !safe_add_u64(encrypted_area_start_, byte_off, &disk_off) ||
            !safe_mul_u64(num_secs, sector_size_, &sec_bytes_u64) ||
            !safe_add_u64(disk_off, sec_bytes_u64, &disk_end) ||
            disk_end > inner_->size()) {
            return false;
        }
        const uint64_t abs_sector_tweak = disk_off / sector_size_;
        const size_t total_sec_bytes = static_cast<size_t>(sec_bytes_u64);

        std::vector<uint8_t> enc(total_sec_bytes), plain(total_sec_bytes);
        if (!inner_->pread(enc.data(), enc.size(), disk_off) ||
            !crypto::aes_xts_256_crypt(master_key_.data(), false,
                                       abs_sector_tweak, sector_size_,
                                       enc.data(), plain.data(), plain.size())) {
            SecureZeroMemory(plain.data(), plain.size());
            return false;
        }

        const size_t intra = static_cast<size_t>(cur - byte_off);
        const size_t take = std::min<size_t>(remain, total_sec_bytes - intra);
        std::memcpy(dst + done, plain.data() + intra, take);
        SecureZeroMemory(plain.data(), plain.size());
        done += take;
    }
    io_tracker.commit(size);
    return true;
}

// ============================================================================
// 3. BitLockerBlockImagePort
// ============================================================================

bool BitLockerBlockImagePort::is_bitlocker(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 512u) return false;
    uint8_t boot[512]{};
    if (!inner->pread(boot, sizeof(boot), 0)) return false;
    if (std::memcmp(boot + 3, "-FVE-FS-", 8) != 0) return false;
    const uint64_t meta_off = rd64_le(boot + 0xB0u);
    uint64_t meta_min_end = 0;
    if (meta_off < 512u || !safe_add_u64(meta_off, 64u, &meta_min_end) ||
        meta_min_end > inner->size()) {
        return false;
    }
    uint8_t sig[8]{};
    return inner->pread(sig, sizeof(sig), meta_off) && std::memcmp(sig, "-FVE-FS-", 8) == 0;
}

BitLockerBlockImagePort::BitLockerBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                                                 const SecureKeyBuffer &recovery_or_passphrase,
                                                 std::string *error_out)
    : inner_(std::move(inner)) {
    if (!is_bitlocker(inner_.get())) {
        if (error_out) *error_out = "无效 BitLocker (-FVE-FS-) 卷";
        return;
    }
    uint8_t boot[512]{};
    if (!inner_->pread(boot, sizeof(boot), 0)) return;
    sector_size_ = rd16_le(boot + 0x0Bu);
    if (sector_size_ != 512u && sector_size_ != 4096u) sector_size_ = 512u;
    const uint64_t meta_off = rd64_le(boot + 0xB0u);

    uint8_t hdr[64]{};
    if (!inner_->pread(hdr, sizeof(hdr), meta_off)) return;
    const uint32_t meta_size = rd32_le(hdr + 8);
    const uint16_t ver = rd16_le(hdr + 12);
    volume_size_ = rd64_le(hdr + 24);
    payload_offset_ = rd64_le(hdr + 32);
    uint64_t meta_end = 0;
    if (ver == 0 || meta_size < 64u || meta_size > 1048576u ||
        !safe_add_u64(meta_off, meta_size, &meta_end) ||
        meta_end > inner_->size() ||
        payload_offset_ > inner_->size() ||
        volume_size_ == 0 || volume_size_ > inner_->size() - payload_offset_) {
        if (error_out) *error_out = "BitLocker FVE 元数据块越界";
        return;
    }

    std::vector<uint8_t> meta(meta_size);
    if (!inner_->pread(meta.data(), meta.size(), meta_off)) return;

    // 导出恢复密码/口令派生的 KDF key (SHA-256)
    uint8_t derived_key[32]{};
    if (!crypto::sha256(recovery_or_passphrase.data(), recovery_or_passphrase.size(), derived_key)) return;

    // 解析 FVE Dataset Entries (从偏移 64 起):
    // [u16 entry_size][u16 entry_type][u16 value_type][u16 cipher][payload...]
    //   entry_type == 0x0002 (VMK CCM blob: 12B nonce + 16B tag + 32B enc_vmk)
    //   entry_type == 0x0003 (FVEK CCM blob: 12B nonce + 16B tag + 64B enc_fvek)
    std::vector<std::vector<uint8_t>> vmk_candidates;
    std::vector<std::pair<uint16_t, std::vector<uint8_t>>> fvek_blobs;

    size_t pos = 64u;
    while (pos + 8u <= meta.size()) {
        const uint16_t esz = rd16_le(meta.data() + pos);
        const uint16_t etype = rd16_le(meta.data() + pos + 2u);
        const uint16_t cipher = rd16_le(meta.data() + pos + 6u);
        if (esz < 8u || pos + esz > meta.size()) break;
        const size_t body_len = esz - 8u;
        const uint8_t *body = meta.data() + pos + 8u;

        if (etype == 0x0002u && body_len == 12u + 16u + 32u) {
            std::vector<uint8_t> vmk;
            if (crypto::aes_ccm_decrypt(derived_key, 32u,
                                        body, 12u,
                                        body + 28u, 32u,
                                        body + 12u, &vmk)) {
                vmk_candidates.push_back(std::move(vmk));
            }
        } else if (etype == 0x0003u && body_len >= 12u + 16u + 32u) {
            fvek_blobs.emplace_back(cipher, std::vector<uint8_t>(body, body + body_len));
        }
        pos += esz;
    }
    SecureZeroMemory(derived_key, sizeof(derived_key));

    for (const auto &vmk : vmk_candidates) {
        for (const auto &fb : fvek_blobs) {
            const uint8_t *body = fb.second.data();
            const size_t clen = fb.second.size() - 28u;
            std::vector<uint8_t> fvek_plain;
            if (crypto::aes_ccm_decrypt(vmk.data(), vmk.size(),
                                        body, 12u,
                                        body + 28u, clen,
                                        body + 12u, &fvek_plain)) {
                fvek_cipher_ = fb.first;
                fvek_.assign(fvek_plain.data(), fvek_plain.size());
                SecureZeroMemory(fvek_plain.data(), fvek_plain.size());
                unlocked_ = (fvek_cipher_ == 0x8004u && fvek_.size() == 64u) ||
                            (fvek_cipher_ == 0x8003u && fvek_.size() == 32u);
                if (unlocked_) return;
            }
        }
    }

    if (error_out) *error_out = "BitLocker VMK/FVEK 解密认证失败";
}

bool BitLockerBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (!buf || offset > volume_size_ || size > volume_size_ - offset) return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lk(mu_);

    const uint64_t sectors_per_chunk = std::max<uint64_t>(1ull, kMaxCryptoReadChunkBytes / sector_size_);
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const size_t remain = size - done;
        const uint64_t sec_start = cur / sector_size_;
        const uint64_t sec_end_all = (cur + remain - 1u) / sector_size_;
        const uint64_t num_secs = std::min<uint64_t>(sectors_per_chunk, sec_end_all - sec_start + 1u);
        uint64_t byte_off = 0, disk_off = 0, sec_bytes_u64 = 0, disk_end = 0;
        if (!safe_mul_u64(sec_start, sector_size_, &byte_off) ||
            !safe_add_u64(payload_offset_, byte_off, &disk_off) ||
            !safe_mul_u64(num_secs, sector_size_, &sec_bytes_u64) ||
            !safe_add_u64(disk_off, sec_bytes_u64, &disk_end) ||
            disk_end > inner_->size()) {
            return false;
        }
        const size_t total_sec_bytes = static_cast<size_t>(sec_bytes_u64);
        std::vector<uint8_t> enc(total_sec_bytes), plain(total_sec_bytes);
        if (!inner_->pread(enc.data(), enc.size(), disk_off)) return false;

        bool dec_ok = false;
        if (fvek_cipher_ == 0x8004u) {
            dec_ok = crypto::aes_xts_256_crypt(fvek_.data(), false, sec_start, sector_size_,
                                               enc.data(), plain.data(), plain.size());
        } else if (fvek_cipher_ == 0x8003u) {
            dec_ok = true;
            for (uint64_t i = 0; i < num_secs; ++i) {
                uint8_t iv[16]{};
                const uint64_t sidx = sec_start + i;
                for (int b = 0; b < 8; ++b) iv[b] = static_cast<uint8_t>((sidx >> (b * 8)) & 0xFFu);
                if (!crypto::aes_cbc_crypt(fvek_.data(), 32u, iv, false,
                                           enc.data() + i * sector_size_,
                                           plain.data() + i * sector_size_, sector_size_)) {
                    dec_ok = false;
                    break;
                }
            }
        }
        if (!dec_ok) {
            SecureZeroMemory(plain.data(), plain.size());
            return false;
        }

        const size_t intra = static_cast<size_t>(cur - byte_off);
        const size_t take = std::min<size_t>(remain, total_sec_bytes - intra);
        std::memcpy(dst + done, plain.data() + intra, take);
        SecureZeroMemory(plain.data(), plain.size());
        done += take;
    }
    io_tracker.commit(size);
    return true;
}

} // namespace unionfs_backends
