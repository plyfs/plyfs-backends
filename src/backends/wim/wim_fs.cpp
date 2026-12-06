#include "wim_fs.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cctype>
#include <dirent.h>
#include <sys/stat.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <set>

namespace wim_backend {
namespace {

constexpr uint32_t kWimFlagCompressed = 0x00000002u;
constexpr uint32_t kWimFlagSpanned = 0x00000008u;
constexpr uint32_t kWimFlagCompressXpress = 0x00020000u;
constexpr uint32_t kWimFlagCompressLzx = 0x00040000u;
constexpr uint32_t kWimFlagCompressLzms = 0x00080000u;
constexpr uint8_t kResFlagMetadata = 0x02u;
constexpr uint8_t kResFlagCompressed = 0x04u;
constexpr uint8_t kResFlagSolid = 0x10u;
constexpr uint32_t kAttrDirectory = 0x00000010u;
constexpr size_t kChunkCacheMaxBytes = 64u * 1024u * 1024u;
constexpr int kMaxTreeDepth = 128;
constexpr size_t kMaxWimNodes = 250000u;
constexpr uint16_t kMaxWimParts = 1024u;

#ifdef _WIN32
#ifndef COMPRESSION_FORMAT_XPRESS
#define COMPRESSION_FORMAT_XPRESS 0x0003
#endif
#ifndef COMPRESSION_FORMAT_XPRESS_HUFF
#define COMPRESSION_FORMAT_XPRESS_HUFF 0x0004
#endif

constexpr ULONG kCompressAlgorithmLzms = 5u;
constexpr ULONG kCompressRaw = (1u << 29);
constexpr ULONG kCompressInfoBlockSize = 1u;

struct NtdllCompressApi {
    using PFN_RtlGetCompressionWorkSpaceSize = LONG(NTAPI *)(USHORT, PULONG, PULONG);
    using PFN_RtlDecompressBufferEx = LONG(NTAPI *)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);

    HMODULE ntdll = nullptr;
    PFN_RtlGetCompressionWorkSpaceSize get_ws = nullptr;
    PFN_RtlDecompressBufferEx decompress_ex = nullptr;
    bool loaded = false;

    static const NtdllCompressApi &get() {
        static NtdllCompressApi api;
        return api;
    }

private:
    NtdllCompressApi() {
        ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll)
            ntdll = LoadLibraryW(L"ntdll.dll");
        if (!ntdll)
            return;
        get_ws = reinterpret_cast<PFN_RtlGetCompressionWorkSpaceSize>(
            GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize"));
        decompress_ex = reinterpret_cast<PFN_RtlDecompressBufferEx>(
            GetProcAddress(ntdll, "RtlDecompressBufferEx"));
        loaded = (get_ws != nullptr && decompress_ex != nullptr);
    }
};

struct CabinetCompressApi {
    using PFN_CreateDecompressor = BOOL(WINAPI *)(ULONG, PVOID, PVOID *);
    using PFN_SetDecompressorInformation = BOOL(WINAPI *)(PVOID, ULONG, LPCVOID, SIZE_T);
    using PFN_Decompress = BOOL(WINAPI *)(PVOID, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
    using PFN_CloseDecompressor = BOOL(WINAPI *)(PVOID);

    HMODULE cabinet = nullptr;
    PFN_CreateDecompressor create_decompressor = nullptr;
    PFN_SetDecompressorInformation set_info = nullptr;
    PFN_Decompress decompress = nullptr;
    PFN_CloseDecompressor close_decompressor = nullptr;
    bool loaded = false;

    static const CabinetCompressApi &get() {
        static CabinetCompressApi api;
        return api;
    }

private:
    CabinetCompressApi() {
        cabinet = LoadLibraryW(L"cabinet.dll");
        if (!cabinet)
            return;
        create_decompressor = reinterpret_cast<PFN_CreateDecompressor>(
            GetProcAddress(cabinet, "CreateDecompressor"));
        set_info = reinterpret_cast<PFN_SetDecompressorInformation>(
            GetProcAddress(cabinet, "SetDecompressorInformation"));
        decompress = reinterpret_cast<PFN_Decompress>(
            GetProcAddress(cabinet, "Decompress"));
        close_decompressor = reinterpret_cast<PFN_CloseDecompressor>(
            GetProcAddress(cabinet, "CloseDecompressor"));
        loaded = (create_decompressor != nullptr &&
                  decompress != nullptr &&
                  close_decompressor != nullptr);
    }
};
#endif // _WIN32

uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rd64(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(rd32(p)) |
           (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

WimResource parse_reshdr_base(const uint8_t *p24) noexcept {
    WimResource r{};
    uint64_t comp = 0;
    for (int i = 0; i < 7; ++i)
        comp |= static_cast<uint64_t>(p24[i]) << (8 * i);
    r.comp_size = comp;
    r.flags = p24[7];
    r.offset = rd64(p24 + 8);
    r.orig_size = rd64(p24 + 16);
    r.part_number = 1u;
    return r;
}

int64_t filetime_to_unix_ns(uint64_t ft) noexcept {
    constexpr uint64_t kEpochDiff = 116444736000000000ULL;
    if (ft < kEpochDiff)
        return 0;
    return static_cast<int64_t>((ft - kEpochDiff) * 100ULL);
}

void append_utf8_cp(uint32_t cp, std::string *out) {
    if (cp < 0x80u) {
        out->push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::string utf16le_to_utf8(const uint8_t *p, size_t bytes_len) {
    if (!p || bytes_len < 2u)
        return {};
    std::string out;
    const size_t chars = bytes_len / 2u;
    out.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        const uint16_t u1 = rd16(p + i * 2u);
        if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 1u < chars) {
            const uint16_t u2 = rd16(p + (i + 1u) * 2u);
            if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                const uint32_t cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                append_utf8_cp(cp, &out);
                ++i;
                continue;
            }
        }
        append_utf8_cp(u1, &out);
    }
    return out;
}

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty())
        return {};
    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = b0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
#ifdef _WIN32
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<wchar_t>(cp));
        } else {
            const uint32_t u = cp - 0x10000u;
            out.push_back(static_cast<wchar_t>(0xD800u + (u >> 10)));
            out.push_back(static_cast<wchar_t>(0xDC00u + (u & 0x3FFu)));
        }
#else
        out.push_back(static_cast<wchar_t>(cp));
#endif
        i += adv;
    }
    return out;
}

bool valid_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (char c : name) {
        if (c == '/' || c == '\\' || c == '\0')
            return false;
    }
    return true;
}

bool is_all_zero_sha1(const uint8_t *p20) noexcept {
    for (int i = 0; i < 20; ++i) {
        if (p20[i] != 0)
            return false;
    }
    return true;
}

bool decompress_lzms_chunk(const uint8_t *in,
                           size_t in_len,
                           size_t expected_uncomp,
                           uint32_t block_size_hint,
                           std::vector<uint8_t> *out) {
    out->assign(expected_uncomp, 0);
    if (expected_uncomp == 0)
        return true;
#ifdef _WIN32
    const auto &api = CabinetCompressApi::get();
    if (!api.loaded)
        return false;

    auto try_once = [&](bool with_block_hint) -> bool {
        PVOID h = nullptr;
        if (!api.create_decompressor(kCompressAlgorithmLzms | kCompressRaw, nullptr, &h) || !h)
            return false;
        if (with_block_hint && block_size_hint > 0 && api.set_info) {
            const size_t target = std::max<size_t>(
                65536u, std::min<size_t>(std::max<size_t>(block_size_hint, expected_uncomp),
                                         64u * 1024u * 1024u));
            ULONG bs = 65536u;
            while (bs < target && bs < (64u * 1024u * 1024u))
                bs <<= 1u;
            api.set_info(h, kCompressInfoBlockSize, &bs, sizeof(bs));
        }
        SIZE_T actual = 0;
        const BOOL ok = api.decompress(h, in, in_len, out->data(), out->size(), &actual);
        api.close_decompressor(h);
        return ok != FALSE && actual == expected_uncomp;
    };

    if (block_size_hint > 0) {
        if (try_once(true))
            return true;
    }
    return try_once(false);
#else
    (void)in;
    (void)in_len;
    (void)block_size_hint;
    return false;
#endif
}

// ================================================================
//  纯 MIT MS-XCA XPRESS Plain & XPRESS Huffman 解码器（跨平台零 ntdll 依赖）
// ================================================================

bool decode_xpress_plain_chunk(const uint8_t *in,
                               size_t in_len,
                               size_t expected_uncomp,
                               std::vector<uint8_t> *out) {
    out->assign(expected_uncomp, 0);
    if (expected_uncomp == 0)
        return in_len == 0;
    size_t in_pos = 0;
    size_t out_pos = 0;
    uint32_t flags = 0;
    int flag_bits = 0;
    size_t nibble_pos = 0;
    bool has_nibble = false;

    while (out_pos < expected_uncomp) {
        if (flag_bits == 0) {
            if (in_pos + 4u > in_len) return false;
            flags = rd32(in + in_pos);
            in_pos += 4u;
            flag_bits = 32;
        }
        const bool is_match = (flags & 0x80000000u) != 0;
        flags <<= 1;
        --flag_bits;

        if (!is_match) {
            if (in_pos >= in_len) return false;
            (*out)[out_pos++] = in[in_pos++];
            continue;
        }

        if (in_pos + 2u > in_len) return false;
        const uint16_t indicator = rd16(in + in_pos);
        in_pos += 2u;
        const size_t offset = static_cast<size_t>(indicator >> 3) + 1u;
        size_t length = static_cast<size_t>(indicator & 7u);
        if (length == 7u) {
            uint8_t nib = 0;
            if (!has_nibble) {
                if (in_pos >= in_len) return false;
                nibble_pos = in_pos++;
                nib = in[nibble_pos] & 0x0Fu;
                has_nibble = true;
            } else {
                nib = (in[nibble_pos] >> 4) & 0x0Fu;
                has_nibble = false;
            }
            if (nib == 15u) {
                if (in_pos >= in_len) return false;
                const uint8_t b = in[in_pos++];
                if (b == 255u) {
                    if (in_pos + 2u > in_len) return false;
                    const uint16_t l16 = rd16(in + in_pos);
                    in_pos += 2u;
                    if (l16 == 0) {
                        if (in_pos + 4u > in_len) return false;
                        length = rd32(in + in_pos);
                        in_pos += 4u;
                    } else {
                        length = l16;
                    }
                    if (length < 22u) return false;
                } else {
                    length = 7u + 15u + b;
                }
            } else {
                length = 7u + nib;
            }
        }
        length += 3u;
        if (offset == 0 || offset > out_pos || out_pos + length > expected_uncomp)
            return false;
        for (size_t k = 0; k < length; ++k) {
            (*out)[out_pos + k] = (*out)[out_pos + k - offset];
        }
        out_pos += length;
    }
    return out_pos == expected_uncomp;
}

bool decode_xpress_huff_chunk(const uint8_t *in,
                              size_t in_len,
                              size_t expected_uncomp,
                              std::vector<uint8_t> *out) {
    out->assign(expected_uncomp, 0);
    if (expected_uncomp == 0)
        return true;
    if (!in || in_len < 258u)
        return false;

    uint8_t lens[512]{};
    uint32_t bl_count[16]{};
    uint32_t kraft_sum = 0;
    for (size_t i = 0; i < 256u; ++i) {
        const uint8_t l0 = in[i] & 0x0Fu;
        const uint8_t l1 = (in[i] >> 4) & 0x0Fu;
        lens[2u * i] = l0;
        lens[2u * i + 1u] = l1;
        if (l0 > 0) {
            ++bl_count[l0];
            kraft_sum += (1u << (15u - l0));
        }
        if (l1 > 0) {
            ++bl_count[l1];
            kraft_sum += (1u << (15u - l1));
        }
    }
    // 严格要求完整的 canonical Huffman 树（至少 2 个符号且 Kraft 和 == 2^15）
    if (kraft_sum != (1u << 15))
        return false;

    uint32_t next_code[16]{};
    uint32_t code = 0;
    for (int bits = 1; bits <= 15; ++bits) {
        code = (code + bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }

    std::vector<uint16_t> table(1u << 15, 0xFFFFu);
    for (uint32_t sym = 0; sym < 512u; ++sym) {
        const uint8_t l = lens[sym];
        if (l == 0) continue;
        const uint32_t c = next_code[l]++;
        const uint32_t span = 1u << (15u - l);
        const uint32_t start = c << (15u - l);
        if (start + span > table.size()) return false;
        const uint16_t entry = static_cast<uint16_t>((static_cast<uint16_t>(l) << 10) | sym);
        for (uint32_t j = 0; j < span; ++j) {
            table[start + j] = entry;
        }
    }

    size_t in_pos = 256u;
    uint32_t bit_buf = 0;
    int bit_cnt = 0;
    if (in_pos + 2u > in_len) return false;
    bit_buf = static_cast<uint32_t>(rd16(in + in_pos)) << 16;
    in_pos += 2u;
    bit_cnt = 16;
    if (in_pos + 2u <= in_len) {
        bit_buf |= static_cast<uint32_t>(rd16(in + in_pos));
        in_pos += 2u;
        bit_cnt = 32;
    }

    auto consume_bits = [&](int n) -> bool {
        if (n < 0 || n > bit_cnt) return false;
        bit_buf <<= n;
        bit_cnt -= n;
        if (bit_cnt < 16 && in_pos + 2u <= in_len) {
            const uint32_t w = rd16(in + in_pos);
            in_pos += 2u;
            bit_buf |= (w << (16 - bit_cnt));
            bit_cnt += 16;
        }
        return true;
    };

    size_t out_pos = 0;
    while (out_pos < expected_uncomp) {
        const uint16_t entry = table[bit_buf >> 17];
        if (entry == 0xFFFFu) return false;
        const int sym_len = entry >> 10;
        const uint32_t sym = entry & 0x3FFu;
        if (!consume_bits(sym_len)) return false;

        if (sym < 256u) {
            (*out)[out_pos++] = static_cast<uint8_t>(sym);
            continue;
        }
        if (sym == 256u)
            break;

        uint32_t length = (sym - 256u) & 0x0Fu;
        const int off_bits = static_cast<int>((sym - 256u) >> 4);
        if (length == 15u) {
            if (in_pos >= in_len) return false;
            const uint8_t b = in[in_pos++];
            if (b == 255u) {
                if (in_pos + 2u > in_len) return false;
                const uint16_t l16 = rd16(in + in_pos);
                in_pos += 2u;
                if (l16 == 0) {
                    if (in_pos + 4u > in_len) return false;
                    length = rd32(in + in_pos);
                    in_pos += 4u;
                } else {
                    length = l16;
                }
            } else {
                length = 15u + b;
            }
        }
        length += 3u;

        if (off_bits > bit_cnt) return false;
        const uint32_t extra = (off_bits == 0) ? 0u : (bit_buf >> (32 - off_bits));
        if (!consume_bits(off_bits)) return false;
        const size_t offset = (size_t(1u) << off_bits) + extra;

        if (offset == 0 || offset > out_pos || out_pos + length > expected_uncomp)
            return false;
        for (size_t k = 0; k < length; ++k) {
            (*out)[out_pos + k] = (*out)[out_pos + k - offset];
        }
        out_pos += length;
    }
    return out_pos == expected_uncomp;
}

// ================================================================
//  纯 MIT LZX 32 KiB 窗口块解码器（用于 WIM LZX 分块）
// ================================================================

class LzxBitReader {
public:
    LzxBitReader(const uint8_t *data, size_t len) : data_(data), len_(len) {}

    bool ensure(int nbits) noexcept {
        if (nbits < 0 || nbits > 16)
            return false;
        while (bits_ < nbits) {
            if (bits_ > 16 || pos_ + 2u > len_)
                return false;
            const uint32_t w = static_cast<uint32_t>(data_[pos_]) |
                               (static_cast<uint32_t>(data_[pos_ + 1]) << 8);
            pos_ += 2u;
            buf_ |= (w << (32 - 16 - bits_));
            bits_ += 16;
        }
        return true;
    }

    uint32_t peek(int nbits) noexcept {
        if (nbits == 0) return 0;
        return buf_ >> (32 - nbits);
    }

    void drop(int nbits) noexcept {
        buf_ <<= nbits;
        bits_ -= nbits;
    }

    bool read_bits(int nbits, uint32_t *out) noexcept {
        if (nbits == 0) {
            *out = 0;
            return true;
        }
        if (!ensure(nbits))
            return false;
        *out = peek(nbits);
        drop(nbits);
        return true;
    }

    bool align_to_16() noexcept {
        if (bits_ == 0) {
            if (pos_ + 2u > len_) return false;
            pos_ += 2u; // LZX 已在 16-bit 边界时补 16 位空字
            return true;
        }
        if (bits_ > 16)
            pos_ -= 2u; // 退回未消费的多余整 16-bit 预取字
        buf_ = 0;
        bits_ = 0;
        return true;
    }

    bool read_raw_bytes(void *dst, size_t n) noexcept {
        if (pos_ + n > len_)
            return false;
        if (n > 0)
            std::memcpy(dst, data_ + pos_, n);
        pos_ += n;
        return true;
    }

private:
    const uint8_t *data_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
    uint32_t buf_ = 0;
    int bits_ = 0;
};

struct LzxHuffTable {
    static constexpr int kMaxTableBits = 12;
    std::vector<uint16_t> fast;
    std::vector<uint8_t> lens;

    bool build(const uint8_t *code_lens, int nsyms) {
        lens.assign(code_lens, code_lens + nsyms);
        int bl_count[17] = {};
        int max_len = 0;
        for (int i = 0; i < nsyms; ++i) {
            if (code_lens[i] > 16) return false;
            if (code_lens[i] > 0) {
                ++bl_count[code_lens[i]];
                max_len = std::max(max_len, static_cast<int>(code_lens[i]));
            }
        }
        if (max_len == 0) {
            fast.assign(1u << kMaxTableBits, 0xFFFFu);
            slow_syms_.clear();
            return true;
        }

        uint32_t next_code[17] = {};
        uint32_t code = 0;
        for (int bits = 1; bits <= 16; ++bits) {
            code = (code + static_cast<uint32_t>(bl_count[bits - 1])) << 1;
            if (code + static_cast<uint32_t>(bl_count[bits]) > (1u << bits))
                return false;
            next_code[bits] = code;
        }

        fast.assign(1u << kMaxTableBits, 0xFFFFu);
        std::vector<SlowSym> slow;

        for (int s = 0; s < nsyms; ++s) {
            const uint8_t l = code_lens[s];
            if (l == 0) continue;
            const uint32_t c = next_code[l]++;
            if (l <= kMaxTableBits) {
                const uint32_t shift = static_cast<uint32_t>(kMaxTableBits - l);
                const uint32_t fill = 1u << shift;
                const uint32_t base = c << shift;
                for (uint32_t k = 0; k < fill; ++k) {
                    if (base + k < fast.size())
                        fast[base + k] = static_cast<uint16_t>((static_cast<uint32_t>(l) << 11) | s);
                }
            } else {
                slow.push_back(SlowSym{c, l, static_cast<uint16_t>(s)});
            }
        }
        slow_syms_ = std::move(slow);
        return true;
    }

    bool decode(LzxBitReader &br, uint16_t *sym_out) const noexcept {
        if (!br.ensure(kMaxTableBits)) {
            for (const auto &ss : slow_syms_) {
                if (br.ensure(ss.len) && br.peek(ss.len) == ss.code) {
                    br.drop(ss.len);
                    *sym_out = ss.sym;
                    return true;
                }
            }
            for (size_t s = 0; s < lens.size(); ++s) {
                const uint8_t l = lens[s];
                if (l > 0 && l <= kMaxTableBits && br.ensure(l)) {
                    const uint16_t idx = static_cast<uint16_t>(br.peek(l) << (kMaxTableBits - l));
                    const uint16_t v = fast[idx];
                    if (v != 0xFFFFu && (v >> 11) == l && (v & 0x7FFu) == s) {
                        br.drop(l);
                        *sym_out = static_cast<uint16_t>(s);
                        return true;
                    }
                }
            }
            return false;
        }
        const uint16_t v = fast[br.peek(kMaxTableBits)];
        if (v != 0xFFFFu) {
            br.drop(v >> 11);
            *sym_out = v & 0x7FFu;
            return true;
        }
        for (const auto &ss : slow_syms_) {
            if (br.ensure(ss.len) && br.peek(ss.len) == ss.code) {
                br.drop(ss.len);
                *sym_out = ss.sym;
                return true;
            }
        }
        return false;
    }

private:
    struct SlowSym {
        uint32_t code;
        uint8_t len;
        uint16_t sym;
    };
    std::vector<SlowSym> slow_syms_;
};

bool read_lzx_tree_lengths(LzxBitReader &br, uint8_t *lens, int start, int end, int total_syms) {
    uint8_t pre_lens[20] = {};
    for (int i = 0; i < 20; ++i) {
        uint32_t v = 0;
        if (!br.read_bits(4, &v)) return false;
        pre_lens[i] = static_cast<uint8_t>(v);
    }
    LzxHuffTable pre;
    if (!pre.build(pre_lens, 20))
        return false;

    int i = start;
    while (i < end) {
        uint16_t s = 0;
        if (!pre.decode(br, &s) || s > 19u) return false;
        if (s == 17) {
            uint32_t run = 0;
            if (!br.read_bits(4, &run)) return false;
            run += 4;
            if (i + static_cast<int>(run) > total_syms) return false;
            for (uint32_t k = 0; k < run; ++k) lens[i++] = 0;
        } else if (s == 18) {
            uint32_t run = 0;
            if (!br.read_bits(5, &run)) return false;
            run += 20;
            if (i + static_cast<int>(run) > total_syms) return false;
            for (uint32_t k = 0; k < run; ++k) lens[i++] = 0;
        } else if (s == 19) {
            uint32_t run = 0;
            if (!br.read_bits(1, &run)) return false;
            run += 4;
            uint16_t s2 = 0;
            if (!pre.decode(br, &s2) || s2 > 16u) return false;
            const int d = (static_cast<int>(lens[i]) - static_cast<int>(s2) + 17) % 17;
            if (i + static_cast<int>(run) > total_syms) return false;
            for (uint32_t k = 0; k < run; ++k) lens[i++] = static_cast<uint8_t>(d);
        } else if (s > 16u) {
            return false;
        } else {
            const int d = (static_cast<int>(lens[i]) - static_cast<int>(s) + 17) % 17;
            lens[i++] = static_cast<uint8_t>(d);
        }
    }
    return true;
}

bool decode_lzx_chunk(const uint8_t *in, size_t in_len,
                      size_t expected_out,
                      uint32_t chunk_size_hint,
                      std::vector<uint8_t> *out) {
    out->assign(expected_out, 0);
    if (expected_out == 0)
        return true;

    // 32 KiB LZX window -> 30 position slots
    static const uint32_t kExtraBits[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    static const uint32_t kPosBase[30] = {
        0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
        256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576
    };
    constexpr int kMainSyms = 256 + 8 * 30; // 496

    LzxBitReader br(in, in_len);
    uint32_t r0 = 1, r1 = 1, r2 = 1;
    std::vector<uint8_t> main_lens(kMainSyms, 0);
    std::vector<uint8_t> len_lens(249, 0);
    size_t out_pos = 0;

    while (out_pos < expected_out) {
        uint32_t btype = 0, is_default_sz = 0;
        if (!br.read_bits(3, &btype) || !br.read_bits(1, &is_default_sz))
            return false;
        size_t block_size = 0;
        if (is_default_sz) {
            block_size = 32768u;
        } else if (chunk_size_hint > 32768u) {
            uint32_t hi = 0, lo = 0;
            if (!br.read_bits(8, &hi) || !br.read_bits(16, &lo))
                return false;
            block_size = (static_cast<size_t>(hi) << 16) | lo;
        } else {
            uint32_t lo = 0;
            if (!br.read_bits(16, &lo))
                return false;
            block_size = lo;
        }
        if (block_size == 0 || block_size > 64u * 1024u * 1024u)
            return false;
        const size_t block_end = std::min<size_t>(expected_out, out_pos + block_size);

        if (btype == 3u) {
            if (out_pos + block_size > expected_out)
                return false;
            if (!br.align_to_16()) return false;
            uint8_t rbuf[12] = {};
            if (!br.read_raw_bytes(rbuf, sizeof(rbuf))) return false;
            r0 = rd32(rbuf + 0);
            r1 = rd32(rbuf + 4);
            r2 = rd32(rbuf + 8);
            if (!br.read_raw_bytes(out->data() + out_pos, block_size)) return false;
            if (block_size & 1u) {
                uint8_t pad = 0;
                if (!br.read_raw_bytes(&pad, 1u)) return false;
            }
            out_pos += block_size;
            continue;
        }

        if (btype != 1u && btype != 2u)
            return false;

        LzxHuffTable aligned_tree;
        if (btype == 2u) {
            uint8_t alens[8] = {};
            for (int i = 0; i < 8; ++i) {
                uint32_t v = 0;
                if (!br.read_bits(3, &v)) return false;
                alens[i] = static_cast<uint8_t>(v);
            }
            if (!aligned_tree.build(alens, 8)) return false;
        }

        if (!read_lzx_tree_lengths(br, main_lens.data(), 0, 256, kMainSyms) ||
            !read_lzx_tree_lengths(br, main_lens.data(), 256, kMainSyms, kMainSyms) ||
            !read_lzx_tree_lengths(br, len_lens.data(), 0, 249, 249))
            return false;

        LzxHuffTable main_tree, len_tree;
        if (!main_tree.build(main_lens.data(), kMainSyms) ||
            !len_tree.build(len_lens.data(), 249))
            return false;

        while (out_pos < block_end) {
            uint16_t sym = 0;
            if (!main_tree.decode(br, &sym))
                return false;
            if (sym < 256u) {
                (*out)[out_pos++] = static_cast<uint8_t>(sym);
                continue;
            }
            const int mhdr = sym - 256;
            const int len_hdr = mhdr & 7;
            const int pos_slot = mhdr >> 3;
            if (pos_slot >= 30)
                return false;
            size_t mlen = (len_hdr == 7) ? 9u : static_cast<size_t>(2 + len_hdr);
            if (len_hdr == 7) {
                uint16_t extra_len = 0;
                if (!len_tree.decode(br, &extra_len)) return false;
                mlen += extra_len;
            }
            if (out_pos + mlen > block_end)
                return false;

            uint32_t moff = 0;
            if (pos_slot == 0) {
                moff = r0;
            } else if (pos_slot == 1) {
                moff = r1;
                r1 = r0;
                r0 = moff;
            } else if (pos_slot == 2) {
                moff = r2;
                r2 = r0;
                r0 = moff;
            } else {
                const uint32_t fbits = kExtraBits[pos_slot];
                uint32_t vbits = 0;
                if (btype == 2u && fbits >= 3u) {
                    if (fbits > 3u && !br.read_bits(static_cast<int>(fbits - 3u), &vbits))
                        return false;
                    uint16_t abits = 0;
                    if (!aligned_tree.decode(br, &abits)) return false;
                    moff = kPosBase[pos_slot] - 2u + (vbits << 3) + abits;
                } else {
                    if (fbits > 0 && !br.read_bits(static_cast<int>(fbits), &vbits))
                        return false;
                    moff = kPosBase[pos_slot] - 2u + vbits;
                }
                r2 = r1;
                r1 = r0;
                r0 = moff;
            }
            if (moff == 0 || moff > out_pos)
                return false;
            for (size_t k = 0; k < mlen; ++k)
                (*out)[out_pos + k] = (*out)[out_pos + k - moff];
            out_pos += mlen;
        }
    }
    return true;
}

struct PendingSolidMember {
    std::array<uint8_t, 20> sha1{};
    uint64_t logical_offset = 0;
    uint64_t orig_size = 0;
};

} // namespace

void WimFs::strip_image_suffix(const std::wstring &spec,
                               std::wstring *base_path_out,
                               uint32_t *image_index_out) {
    if (base_path_out) *base_path_out = spec;
    if (image_index_out) *image_index_out = 1u;
    const size_t pos = spec.rfind(L"#img=");
    if (pos == std::wstring::npos || pos + 5 >= spec.size())
        return;
    const std::wstring num_s = spec.substr(pos + 5);
    wchar_t *endp = nullptr;
    const unsigned long v = std::wcstoul(num_s.c_str(), &endp, 10);
    if (endp != num_s.c_str() && *endp == L'\0' && v > 0) {
        if (base_path_out) *base_path_out = spec.substr(0, pos);
        if (image_index_out) *image_index_out = static_cast<uint32_t>(v);
    }
}

WimFs::WimFs(std::unique_ptr<unionfs_backends::BlockImagePort> port,
             uint32_t image_index_1based)
    : image_index_(image_index_1based == 0 ? 1u : image_index_1based) {
    if (!port || !port->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port.get()))
        root_utf8_ = fport->utf8_path();
    if (!assemble_parts(std::move(port)))
        return;
    if (load_wim())
        loaded_ = true;
}

WimFs::WimFs(std::vector<std::unique_ptr<unionfs_backends::BlockImagePort>> part_ports,
             uint32_t image_index_1based)
    : image_index_(image_index_1based == 0 ? 1u : image_index_1based) {
    if (part_ports.empty())
        return;
    uint8_t ref_guid[16] = {};
    uint16_t ref_total = 0;
    bool have_ref = false;
    for (auto &pp : part_ports) {
        if (!pp || !pp->is_open() || pp->size() < 208ULL)
            return;
        uint8_t hdr[208] = {};
        if (!pp->pread(hdr, sizeof(hdr), 0))
            return;
        if (std::memcmp(hdr, "MSWIM\0\0\0", 8) != 0 || rd32(hdr + 8) < 208u)
            return;
        uint16_t pno = rd16(hdr + 40);
        uint16_t tparts = rd16(hdr + 42);
        if (tparts == 0u) tparts = 1u;
        if (pno == 0u) pno = 1u;
        if (tparts > kMaxWimParts || pno > tparts)
            return;
        if (!have_ref) {
            std::memcpy(ref_guid, hdr + 24, 16);
            ref_total = tparts;
            parts_.resize(static_cast<size_t>(ref_total) + 1u);
            have_ref = true;
        } else {
            if (tparts != ref_total || std::memcmp(ref_guid, hdr + 24, 16) != 0)
                return;
        }
        if (parts_[pno] != nullptr)
            return;
        if (pno == 1u) {
            if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(pp.get()))
                root_utf8_ = fport->utf8_path();
        }
        parts_[pno] = std::move(pp);
    }
    if (!have_ref)
        return;
    for (uint16_t p = 1u; p <= ref_total; ++p) {
        if (!parts_[p])
            return;
    }
    total_parts_ = ref_total;
    if (load_wim())
        loaded_ = true;
}

unionfs_backends::BlockImagePort *WimFs::port_for_part(uint16_t part_no) const noexcept {
    if (part_no == 0u || part_no >= parts_.size())
        return nullptr;
    return parts_[part_no].get();
}

bool WimFs::assemble_parts(std::unique_ptr<unionfs_backends::BlockImagePort> initial_port) {
    if (!initial_port || !initial_port->is_open() || initial_port->size() < 208ULL)
        return false;
    uint8_t hdr[208] = {};
    if (!initial_port->pread(hdr, sizeof(hdr), 0))
        return false;
    if (std::memcmp(hdr, "MSWIM\0\0\0", 8) != 0 || rd32(hdr + 8) < 208u)
        return false;

    uint16_t pno = rd16(hdr + 40);
    uint16_t tparts = rd16(hdr + 42);
    if (tparts == 0u) tparts = 1u;
    if (pno == 0u) pno = 1u;
    if (tparts > kMaxWimParts || pno > tparts)
        return false;

    total_parts_ = tparts;
    parts_.resize(static_cast<size_t>(tparts) + 1u);
    parts_[pno] = std::move(initial_port);

    if (tparts == 1u)
        return true;

    if (root_utf8_.empty())
        return false;
    const std::wstring wpath = utf8_to_wide(root_utf8_);
    if (wpath.empty())
        return false;
    const size_t slash = wpath.find_last_of(L"\\/");
    const std::wstring dir = (slash == std::wstring::npos) ? L"." : wpath.substr(0, slash);
    const std::wstring pattern = dir + L"\\*.swm";

    uint8_t ref_guid[16] = {};
    std::memcpy(ref_guid, hdr + 24, 16);

#ifdef _WIN32
    WIN32_FIND_DATAW fd{};
    HANDLE hfind = FindFirstFileW(pattern.c_str(), &fd);
    if (hfind != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            const std::wstring full = dir + L"\\" + fd.cFileName;
            auto cand = std::make_unique<unionfs_backends::FileBlockImagePort>(full, true);
            if (!cand->is_open() || cand->size() < 208ULL)
                continue;
            uint8_t chdr[208] = {};
            if (!cand->pread(chdr, sizeof(chdr), 0))
                continue;
            if (std::memcmp(chdr, "MSWIM\0\0\0", 8) != 0 || rd32(chdr + 8) < 208u)
                continue;
            if (std::memcmp(chdr + 24, ref_guid, 16) != 0)
                continue;
            const uint16_t cpno = rd16(chdr + 40);
            const uint16_t ctparts = rd16(chdr + 42);
            if (ctparts != tparts || cpno == 0u || cpno > tparts)
                continue;
            if (parts_[cpno] == nullptr)
                parts_[cpno] = std::move(cand);
        } while (FindNextFileW(hfind, &fd));
        FindClose(hfind);
    }
#else
    (void)pattern;
    const size_t slash8 = root_utf8_.find_last_of("/\\");
    const std::string dir8 = (slash8 == std::string::npos) ? "." : root_utf8_.substr(0, slash8);
    if (DIR *dp = ::opendir(dir8.c_str())) {
        while (struct dirent *ent = ::readdir(dp)) {
            const std::string ename(ent->d_name);
            if (ename.size() < 4u) continue;
            std::string ext = ename.substr(ename.size() - 4u);
            for (char &c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (ext != ".swm") continue;
            const std::string full8 = dir8 + "/" + ename;
            struct stat st{};
            if (::stat(full8.c_str(), &st) != 0 || S_ISDIR(st.st_mode)) continue;
            auto cand = std::make_unique<unionfs_backends::FileBlockImagePort>(full8, true);
            if (!cand->is_open() || cand->size() < 208ULL) continue;
            uint8_t chdr[208] = {};
            if (!cand->pread(chdr, sizeof(chdr), 0)) continue;
            if (std::memcmp(chdr, "MSWIM\0\0\0", 8) != 0 || rd32(chdr + 8) < 208u) continue;
            if (std::memcmp(chdr + 24, ref_guid, 16) != 0) continue;
            const uint16_t cpno = rd16(chdr + 40);
            const uint16_t ctparts = rd16(chdr + 42);
            if (ctparts != tparts || cpno == 0u || cpno > tparts) continue;
            if (parts_[cpno] == nullptr) parts_[cpno] = std::move(cand);
        }
        ::closedir(dp);
    }
#endif

    for (uint16_t p = 1u; p <= tparts; ++p) {
        if (!parts_[p])
            return false;
    }
    return true;
}

bool WimFs::probe_port(unionfs_backends::BlockImagePort &port) {
    if (!port.is_open() || port.size() < 208ULL)
        return false;
    uint8_t hdr[208] = {};
    if (!port.pread(hdr, sizeof(hdr), 0))
        return false;
    if (std::memcmp(hdr, "MSWIM\0\0\0", 8) != 0)
        return false;
    return rd32(hdr + 8) >= 208u;
}

bool WimFs::decompress_chunk_by_kind(CompressionKind kind,
                                     uint32_t chunk_size_hint,
                                     const std::vector<uint8_t> &comp,
                                     size_t expected_uncomp,
                                     std::vector<uint8_t> *out) const {
    if (comp.size() == expected_uncomp) {
        *out = comp;
        return true;
    }
    if (kind == CompressionKind::None)
        return false;
    if (kind == CompressionKind::Lzx)
        return decode_lzx_chunk(comp.data(), comp.size(), expected_uncomp, chunk_size_hint, out);
    if (kind == CompressionKind::Lzms)
        return decompress_lzms_chunk(comp.data(), comp.size(), expected_uncomp, chunk_size_hint, out);

    // CompressionKind::Xpress：优先纯 MIT 跨平台 XPRESS Huffman / Plain 解码器（零 ntdll 依赖）
    if (decode_xpress_huff_chunk(comp.data(), comp.size(), expected_uncomp, out))
        return true;
    if (decode_xpress_plain_chunk(comp.data(), comp.size(), expected_uncomp, out))
        return true;

#ifdef _WIN32
    const auto &api = NtdllCompressApi::get();
    if (!api.loaded)
        return false;

    out->resize(expected_uncomp);
    for (USHORT fmt : {static_cast<USHORT>(COMPRESSION_FORMAT_XPRESS_HUFF),
                       static_cast<USHORT>(COMPRESSION_FORMAT_XPRESS)}) {
        ULONG ws_comp = 0, ws_decomp = 0;
        if (api.get_ws(fmt, &ws_comp, &ws_decomp) != 0)
            continue;
        std::vector<uint8_t> ws(ws_decomp > 0 ? ws_decomp : 4096u);
        ULONG final_sz = 0;
        const LONG status = api.decompress_ex(
            fmt,
            out->data(), static_cast<ULONG>(out->size()),
            const_cast<PUCHAR>(comp.data()), static_cast<ULONG>(comp.size()),
            &final_sz, ws.data());
        if (status == 0 && final_sz == expected_uncomp)
            return true;
    }
#endif
    return false;
}

bool WimFs::decompress_chunk(const std::vector<uint8_t> &comp,
                             size_t expected_uncomp,
                             std::vector<uint8_t> *out) const {
    return decompress_chunk_by_kind(compression_, chunk_size_, comp, expected_uncomp, out);
}

bool WimFs::read_solid_member_range(const WimResource &res,
                                    uint64_t offset,
                                    void *buf,
                                    size_t len) const {
    if (res.solid_pack_idx >= solid_packs_.size())
        return false;
    const WimSolidPack &pack = solid_packs_[res.solid_pack_idx];
    auto *port = port_for_part(pack.part_number);
    if (!port)
        return false;
    if (res.solid_intra_offset > pack.uncomp_size ||
        res.orig_size > pack.uncomp_size - res.solid_intra_offset)
        return false;
    if (pack.chunk_size == 0 || pack.chunk_rel_offsets.size() < 2u)
        return false;

    CompressionKind pack_kind = CompressionKind::None;
    switch (pack.comp_type) {
        case 0u: pack_kind = CompressionKind::None; break;
        case 1u: pack_kind = CompressionKind::Xpress; break;
        case 2u: pack_kind = CompressionKind::Lzx; break;
        case 3u: pack_kind = CompressionKind::Lzms; break;
        default: return false;
    }

    const uint64_t csz = pack.chunk_size;
    const uint64_t num_chunks = pack.chunk_rel_offsets.size() - 1u;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;

    while (done < len) {
        const uint64_t pack_cur = res.solid_intra_offset + offset + done;
        const uint64_t ci64 = pack_cur / csz;
        if (ci64 >= num_chunks)
            return false;
        const uint32_t ci = static_cast<uint32_t>(ci64);
        const size_t intra = static_cast<size_t>(pack_cur % csz);
        const size_t exp_uncomp = static_cast<size_t>(
            std::min<uint64_t>(csz, pack.uncomp_size - ci64 * csz));
        const size_t want_from_chunk = std::min<size_t>(len - done, exp_uncomp - intra);

        const ChunkCacheKey ck{pack.file_offset, ci, pack.part_number, 1u};
        bool hit = false;
        {
            std::lock_guard<std::mutex> clk(cache_mu_);
            auto it = chunk_map_.find(ck);
            if (it != chunk_map_.end()) {
                chunk_lru_.splice(chunk_lru_.begin(), chunk_lru_, it->second);
                const auto &cv = it->second->data;
                if (intra + want_from_chunk > cv.size())
                    return false;
                std::memcpy(dst + done, cv.data() + intra, want_from_chunk);
                hit = true;
            }
        }
        if (!hit) {
            const uint64_t rel_start = pack.chunk_rel_offsets[ci];
            const uint64_t rel_end = pack.chunk_rel_offsets[ci + 1u];
            if (rel_end < rel_start)
                return false;
            const uint64_t c_len64 = rel_end - rel_start;
            if (c_len64 > exp_uncomp || pack.chunks_data_offset + rel_end > port->size())
                return false;
            const size_t c_len = static_cast<size_t>(c_len64);
            std::vector<uint8_t> comp_buf(c_len);
            if (c_len > 0 && !port->pread(comp_buf.data(), c_len, pack.chunks_data_offset + rel_start))
                return false;

            std::vector<uint8_t> uncomp_buf;
            if (!decompress_chunk_by_kind(pack_kind, pack.chunk_size, comp_buf, exp_uncomp, &uncomp_buf))
                return false;
            if (intra + want_from_chunk > uncomp_buf.size())
                return false;
            std::memcpy(dst + done, uncomp_buf.data() + intra, want_from_chunk);

            std::lock_guard<std::mutex> clk(cache_mu_);
            if (chunk_map_.find(ck) == chunk_map_.end() &&
                uncomp_buf.size() <= kChunkCacheMaxBytes) {
                while (chunk_cache_bytes_ + uncomp_buf.size() > kChunkCacheMaxBytes &&
                       !chunk_lru_.empty()) {
                    chunk_cache_bytes_ -= chunk_lru_.back().data.size();
                    chunk_map_.erase(chunk_lru_.back().key);
                    chunk_lru_.pop_back();
                }
                chunk_cache_bytes_ += uncomp_buf.size();
                chunk_lru_.push_front(CachedChunk{ck, std::move(uncomp_buf)});
                chunk_map_[ck] = chunk_lru_.begin();
            }
        }
        done += want_from_chunk;
    }
    return true;
}

bool WimFs::read_resource_range(const WimResource &res,
                                uint64_t offset,
                                void *buf,
                                size_t len) const {
    if (len == 0)
        return true;
    if (offset > res.orig_size || len > res.orig_size - offset)
        return false;
    if (res.is_solid_member)
        return read_solid_member_range(res, offset, buf, len);

    auto *port = port_for_part(res.part_number);
    if (!port)
        return false;
    if (res.offset > port->size() || res.comp_size > port->size() - res.offset)
        return false;

    const bool is_comp = (res.flags & kResFlagCompressed) != 0 &&
                         compression_ != CompressionKind::None;
    if (!is_comp) {
        if (res.orig_size > res.comp_size)
            return false;
        return port->pread(buf, len, res.offset + offset);
    }

    const uint64_t csz = chunk_size_;
    if (csz == 0)
        return false;
    const uint64_t num_chunks =
        (res.orig_size / csz) + ((res.orig_size % csz) != 0 ? 1ULL : 0ULL);
    if (num_chunks == 0 || num_chunks > 8ULL * 1024ULL * 1024ULL)
        return false;
    const size_t entry_w = (res.orig_size < (1ULL << 32)) ? 4u : 8u;
    const uint64_t table_bytes = (num_chunks - 1ULL) * entry_w;
    if (table_bytes > res.comp_size || table_bytes > 64ULL * 1024ULL * 1024ULL)
        return false;

    constexpr size_t kChunkTableCacheMaxBytes = 16ULL * 1024ULL * 1024ULL;
    std::shared_ptr<const std::vector<uint8_t>> ctable;
    auto ensure_chunk_table = [&]() -> bool {
        if (table_bytes == 0 || ctable)
            return true;
        const ChunkTableKey tk{res.offset, res.part_number};
        {
            std::lock_guard<std::mutex> clk(cache_mu_);
            auto it = ctable_map_.find(tk);
            if (it != ctable_map_.end()) {
                ctable_lru_.splice(ctable_lru_.begin(), ctable_lru_, it->second);
                ctable = it->second->data;
                return true;
            }
        }
        auto fresh = std::make_shared<std::vector<uint8_t>>(static_cast<size_t>(table_bytes));
        if (!port->pread(fresh->data(), fresh->size(), res.offset))
            return false;
        ctable = fresh;
        if (fresh->size() <= kChunkTableCacheMaxBytes) {
            std::lock_guard<std::mutex> clk(cache_mu_);
            if (ctable_map_.find(tk) == ctable_map_.end()) {
                while (ctable_cache_bytes_ + fresh->size() > kChunkTableCacheMaxBytes &&
                       !ctable_lru_.empty()) {
                    ctable_cache_bytes_ -= ctable_lru_.back().data->size();
                    ctable_map_.erase(ctable_lru_.back().key);
                    ctable_lru_.pop_back();
                }
                ctable_cache_bytes_ += fresh->size();
                ctable_lru_.push_front(CachedChunkTable{tk, ctable});
                ctable_map_[tk] = ctable_lru_.begin();
            }
        }
        return true;
    };

    auto chunk_end_rel = [&](uint64_t ci) -> uint64_t {
        if (ci + 1ULL >= num_chunks)
            return res.comp_size - table_bytes;
        const uint8_t *ep = ctable->data() + static_cast<size_t>(ci) * entry_w;
        return (entry_w == 4u) ? rd32(ep) : rd64(ep);
    };

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const uint64_t cur = offset + done;
        const uint32_t ci = static_cast<uint32_t>(cur / csz);
        const size_t intra = static_cast<size_t>(cur % csz);
        const size_t exp_uncomp = static_cast<size_t>(
            std::min<uint64_t>(csz, res.orig_size - static_cast<uint64_t>(ci) * csz));
        const size_t want_from_chunk = std::min<size_t>(len - done, exp_uncomp - intra);

        const ChunkCacheKey ck{res.offset, ci, res.part_number, 0u};
        bool hit = false;
        {
            std::lock_guard<std::mutex> clk(cache_mu_);
            auto it = chunk_map_.find(ck);
            if (it != chunk_map_.end()) {
                chunk_lru_.splice(chunk_lru_.begin(), chunk_lru_, it->second);
                const auto &cv = it->second->data;
                if (intra + want_from_chunk > cv.size())
                    return false;
                std::memcpy(dst + done, cv.data() + intra, want_from_chunk);
                hit = true;
            }
        }
        if (!hit) {
            if (!ensure_chunk_table())
                return false;
            const uint64_t rel_start = (ci == 0) ? 0ULL : chunk_end_rel(ci - 1u);
            const uint64_t rel_end = chunk_end_rel(ci);
            if (rel_end < rel_start || rel_end > res.comp_size - table_bytes)
                return false;
            const size_t c_len = static_cast<size_t>(rel_end - rel_start);
            if (c_len > exp_uncomp)
                return false;
            std::vector<uint8_t> comp_buf(c_len);
            if (c_len > 0 &&
                !port->pread(comp_buf.data(), c_len, res.offset + table_bytes + rel_start))
                return false;

            std::vector<uint8_t> uncomp_buf;
            if (!decompress_chunk(comp_buf, exp_uncomp, &uncomp_buf))
                return false;
            if (intra + want_from_chunk > uncomp_buf.size())
                return false;
            std::memcpy(dst + done, uncomp_buf.data() + intra, want_from_chunk);

            std::lock_guard<std::mutex> clk(cache_mu_);
            if (chunk_map_.find(ck) == chunk_map_.end() &&
                uncomp_buf.size() <= kChunkCacheMaxBytes) {
                while (chunk_cache_bytes_ + uncomp_buf.size() > kChunkCacheMaxBytes &&
                       !chunk_lru_.empty()) {
                    chunk_cache_bytes_ -= chunk_lru_.back().data.size();
                    chunk_map_.erase(chunk_lru_.back().key);
                    chunk_lru_.pop_back();
                }
                chunk_cache_bytes_ += uncomp_buf.size();
                chunk_lru_.push_front(CachedChunk{ck, std::move(uncomp_buf)});
                chunk_map_[ck] = chunk_lru_.begin();
            }
        }
        done += want_from_chunk;
    }
    return true;
}

bool WimFs::load_wim() {
    auto *main_port = port_for_part(1u);
    if (!main_port || main_port->size() < 208ULL)
        return false;
    uint8_t hdr[208] = {};
    if (!main_port->pread(hdr, sizeof(hdr), 0))
        return false;
    if (std::memcmp(hdr, "MSWIM\0\0\0", 8) != 0)
        return false;
    const uint32_t cb_size = rd32(hdr + 8);
    const uint32_t flags = rd32(hdr + 16);
    const uint32_t csz = rd32(hdr + 20);
    image_count_ = rd32(hdr + 44);

    if (cb_size < 208u || image_count_ == 0u || image_index_ > image_count_)
        return false;
    if ((flags & kWimFlagSpanned) == 0 && total_parts_ > 1u)
        return false;

    if (flags & kWimFlagCompressed) {
        if (flags & kWimFlagCompressXpress)
            compression_ = CompressionKind::Xpress;
        else if (flags & kWimFlagCompressLzx)
            compression_ = CompressionKind::Lzx;
        else if (flags & kWimFlagCompressLzms)
            compression_ = CompressionKind::Lzms;
        else
            return false;
        const uint32_t default_csz = (compression_ == CompressionKind::Lzms) ? 131072u : 32768u;
        chunk_size_ = (csz >= 4096u && csz <= 64u * 1024u * 1024u) ? csz : default_csz;
    } else {
        compression_ = CompressionKind::None;
    }

    std::vector<WimResource> metadata_resources;
    std::set<std::pair<uint16_t, uint64_t>> seen_metadata_locs;
    std::vector<PendingSolidMember> pending_solid_members;
    streams_by_hash_.clear();
    solid_packs_.clear();

    for (uint16_t p = 1u; p <= total_parts_; ++p) {
        auto *part_port = port_for_part(p);
        if (!part_port || part_port->size() < 208ULL)
            return false;
        uint8_t phdr[208] = {};
        if (!part_port->pread(phdr, sizeof(phdr), 0))
            return false;
        WimResource offset_table_res = parse_reshdr_base(phdr + 48);
        offset_table_res.part_number = p;
        if (offset_table_res.orig_size == 0)
            continue;
        if ((offset_table_res.orig_size % 50u) != 0u ||
            offset_table_res.orig_size > 128ULL * 1024ULL * 1024ULL)
            return false;

        std::vector<uint8_t> lookup_bytes(static_cast<size_t>(offset_table_res.orig_size));
        if (!read_resource_range(offset_table_res, 0, lookup_bytes.data(), lookup_bytes.size()))
            return false;

        for (size_t pos = 0; pos + 50u <= lookup_bytes.size(); pos += 50u) {
            const uint8_t *ent = lookup_bytes.data() + pos;
            WimResource res = parse_reshdr_base(ent);
            uint16_t ent_part = rd16(ent + 24);
            if (ent_part == 0u) {
                if (total_parts_ == 1u)
                    ent_part = 1u;
                else
                    return false;
            }
            if (ent_part > total_parts_)
                return false;
            res.part_number = ent_part;

            if (res.flags & kResFlagMetadata) {
                const auto key = std::make_pair(ent_part, res.offset);
                if (seen_metadata_locs.insert(key).second)
                    metadata_resources.push_back(res);
            } else if (res.flags & kResFlagSolid) {
                if (is_all_zero_sha1(ent + 30)) {
                    if (res.orig_size != 0) {
                        WimSolidPack sp{};
                        sp.part_number = ent_part;
                        sp.file_offset = res.offset;
                        sp.comp_size = res.comp_size;
                        solid_packs_.push_back(std::move(sp));
                    }
                } else {
                    PendingSolidMember pm{};
                    std::memcpy(pm.sha1.data(), ent + 30, 20);
                    pm.logical_offset = res.offset;
                    pm.orig_size = res.comp_size;
                    pending_solid_members.push_back(pm);
                }
            } else {
                HashKey key{};
                std::memcpy(key.sha1.data(), ent + 30, 20);
                streams_by_hash_.emplace(key, res);
            }
        }
    }

    if (!solid_packs_.empty()) {
        std::sort(solid_packs_.begin(), solid_packs_.end(),
                  [](const WimSolidPack &a, const WimSolidPack &b) {
                      if (a.part_number != b.part_number)
                          return a.part_number < b.part_number;
                      return a.file_offset < b.file_offset;
                  });
        uint64_t logical_cursor = 0;
        for (auto &sp : solid_packs_) {
            auto *sp_port = port_for_part(sp.part_number);
            if (!sp_port || sp.comp_size < 16ULL ||
                sp.file_offset > sp_port->size() ||
                sp.comp_size > sp_port->size() - sp.file_offset)
                return false;
            uint8_t ah[16] = {};
            if (!sp_port->pread(ah, sizeof(ah), sp.file_offset))
                return false;
            sp.uncomp_size = rd64(ah + 0);
            sp.chunk_size = rd32(ah + 8);
            sp.comp_type = rd32(ah + 12);
            if (sp.uncomp_size == 0 ||
                sp.chunk_size < 4096u || sp.chunk_size > 64u * 1024u * 1024u ||
                sp.comp_type > 3u)
                return false;

            const uint64_t nchunks =
                (sp.uncomp_size / sp.chunk_size) + ((sp.uncomp_size % sp.chunk_size) != 0 ? 1ULL : 0ULL);
            if (nchunks == 0 || nchunks > 8ULL * 1024ULL * 1024ULL)
                return false;
            const size_t ew = (sp.uncomp_size < (1ULL << 32)) ? 4u : 8u;
            const uint64_t table_bytes = nchunks * ew;
            if (table_bytes > 64ULL * 1024ULL * 1024ULL ||
                16ULL + table_bytes > sp.comp_size)
                return false;

            std::vector<uint8_t> ctable(static_cast<size_t>(table_bytes));
            if (!sp_port->pread(ctable.data(), ctable.size(), sp.file_offset + 16ULL))
                return false;

            sp.chunk_rel_offsets.resize(static_cast<size_t>(nchunks) + 1u, 0);
            const uint64_t max_payload = sp.comp_size - 16ULL - table_bytes;
            uint64_t rel_acc = 0;
            for (uint64_t i = 0; i < nchunks; ++i) {
                const uint8_t *ep = ctable.data() + static_cast<size_t>(i) * ew;
                const uint64_t c_len = (ew == 4u) ? rd32(ep) : rd64(ep);
                const uint64_t exp_uncomp = std::min<uint64_t>(
                    sp.chunk_size, sp.uncomp_size - i * sp.chunk_size);
                if (c_len > exp_uncomp || c_len > max_payload - rel_acc)
                    return false;
                rel_acc += c_len;
                sp.chunk_rel_offsets[static_cast<size_t>(i) + 1u] = rel_acc;
            }
            sp.chunks_data_offset = sp.file_offset + 16ULL + table_bytes;
            sp.logical_base = logical_cursor;
            if (logical_cursor > std::numeric_limits<uint64_t>::max() - sp.uncomp_size)
                return false;
            logical_cursor += sp.uncomp_size;
        }

        for (const auto &pm : pending_solid_members) {
            auto it = std::upper_bound(
                solid_packs_.begin(), solid_packs_.end(), pm.logical_offset,
                [](uint64_t off, const WimSolidPack &p) { return off < p.logical_base; });
            if (it == solid_packs_.begin())
                return false;
            --it;
            const uint64_t intra = pm.logical_offset - it->logical_base;
            if (intra > it->uncomp_size || pm.orig_size > it->uncomp_size - intra)
                return false;

            WimResource mr{};
            mr.part_number = it->part_number;
            mr.offset = it->file_offset;
            mr.comp_size = pm.orig_size;
            mr.orig_size = pm.orig_size;
            mr.flags = kResFlagSolid;
            mr.is_solid_member = true;
            mr.solid_pack_idx = static_cast<uint32_t>(it - solid_packs_.begin());
            mr.solid_intra_offset = intra;

            HashKey key{};
            key.sha1 = pm.sha1;
            streams_by_hash_.emplace(key, mr);
        }
    } else if (!pending_solid_members.empty()) {
        return false;
    }

    if (image_index_ > metadata_resources.size())
        return false;
    const WimResource &meta_res = metadata_resources[image_index_ - 1u];
    if (meta_res.orig_size < 16u || meta_res.orig_size > 128ULL * 1024ULL * 1024ULL)
        return false;

    std::vector<uint8_t> meta(static_cast<size_t>(meta_res.orig_size));
    if (!read_resource_range(meta_res, 0, meta.data(), meta.size()))
        return false;

    const uint32_t sec_total_len = rd32(meta.data());
    const uint64_t root_dir_off = (sec_total_len == 0)
                                      ? 8ULL
                                      : ((static_cast<uint64_t>(sec_total_len) + 7ULL) & ~7ULL);
    if (root_dir_off + 16ULL > meta.size())
        return false;

    nodes_.clear();
    WimNode root_node{};
    root_node.ino = 1u;
    root_node.is_dir = true;
    root_node.mode = 0040555u;
    nodes_.push_back(std::move(root_node));

    std::set<uint64_t> active_dirs;
    const uint64_t first_len = rd64(meta.data() + root_dir_off);
    if (first_len >= 102u && root_dir_off + first_len <= meta.size()) {
        const uint16_t fn_len = rd16(meta.data() + root_dir_off + 100);
        const uint32_t attrs = rd32(meta.data() + root_dir_off + 8);
        const uint64_t sub_off = rd64(meta.data() + root_dir_off + 16);
        if (fn_len == 0 && (attrs & kAttrDirectory)) {
            nodes_[0].ctime_ns = filetime_to_unix_ns(rd64(meta.data() + root_dir_off + 40));
            nodes_[0].atime_ns = filetime_to_unix_ns(rd64(meta.data() + root_dir_off + 48));
            nodes_[0].mtime_ns = filetime_to_unix_ns(rd64(meta.data() + root_dir_off + 56));
            if (sub_off == 0)
                return true;
            return parse_directory_tree(meta, sub_off, 0, 0, &active_dirs);
        }
    }
    return parse_directory_tree(meta, root_dir_off, 0, 0, &active_dirs);
}

bool WimFs::parse_directory_tree(const std::vector<uint8_t> &meta,
                                 uint64_t dir_offset,
                                 size_t parent_idx,
                                 int depth,
                                 std::set<uint64_t> *active_dirs) {
    if (depth > kMaxTreeDepth || nodes_.size() >= kMaxWimNodes)
        return false;
    if (dir_offset == 0)
        return true;
    if (dir_offset >= meta.size())
        return false;
    if (active_dirs && !active_dirs->insert(dir_offset).second)
        return false;

    auto cleanup_active = [&]() {
        if (active_dirs)
            active_dirs->erase(dir_offset);
    };

    size_t pos = static_cast<size_t>(dir_offset);
    while (pos + 8u <= meta.size()) {
        if (nodes_.size() >= kMaxWimNodes) {
            cleanup_active();
            return false;
        }
        const uint64_t entry_len = rd64(meta.data() + pos);
        if (entry_len == 0)
            break;
        if (entry_len < 102u || (entry_len & 7u) != 0 || entry_len > meta.size() - pos) {
            cleanup_active();
            return false;
        }

        const uint8_t *de = meta.data() + pos;
        const uint32_t attrs = rd32(de + 8);
        const uint64_t sub_off = rd64(de + 16);
        const int64_t ctime = filetime_to_unix_ns(rd64(de + 40));
        const int64_t atime = filetime_to_unix_ns(rd64(de + 48));
        const int64_t mtime = filetime_to_unix_ns(rd64(de + 56));
        const uint16_t streams = rd16(de + 96);
        const uint16_t fname_len = rd16(de + 100);
        if (102ULL + fname_len > entry_len) {
            cleanup_active();
            return false;
        }

        std::string name = utf16le_to_utf8(de + 102, fname_len);

        HashKey primary_key{};
        std::memcpy(primary_key.sha1.data(), de + 64, 20);
        bool have_hash = !is_all_zero_sha1(primary_key.sha1.data());

        pos += static_cast<size_t>(entry_len);
        for (uint16_t s = 0; s < streams; ++s) {
            if (pos + 8u > meta.size()) {
                cleanup_active();
                return false;
            }
            const uint64_t slen = rd64(meta.data() + pos);
            if (slen < 8u || slen > meta.size() - pos) {
                cleanup_active();
                return false;
            }
            const uint8_t *se = meta.data() + pos;
            if (!have_hash && slen >= 40u && rd16(se + 36) == 0u && !is_all_zero_sha1(se + 16)) {
                std::memcpy(primary_key.sha1.data(), se + 16, 20);
                have_hash = true;
            }
            pos += static_cast<size_t>(slen);
        }

        if (valid_entry_name(name)) {
            WimNode child{};
            child.ino = nodes_.size() + 1u;
            child.ctime_ns = ctime;
            child.atime_ns = atime;
            child.mtime_ns = mtime;

            if (attrs & kAttrDirectory) {
                child.is_dir = true;
                child.mode = 0040555u;
                const size_t child_idx = nodes_.size();
                nodes_.push_back(std::move(child));
                nodes_[parent_idx].children.emplace(std::move(name), child_idx);
                if (sub_off != 0 &&
                    !parse_directory_tree(meta, sub_off, child_idx, depth + 1, active_dirs)) {
                    cleanup_active();
                    return false;
                }
            } else {
                child.is_dir = false;
                child.mode = 0100444u;
                if (have_hash) {
                    auto it = streams_by_hash_.find(primary_key);
                    if (it == streams_by_hash_.end()) {
                        cleanup_active();
                        return false;
                    }
                    child.has_stream = true;
                    child.stream = it->second;
                    child.size = it->second.orig_size;
                }
                const size_t child_idx = nodes_.size();
                nodes_.push_back(std::move(child));
                nodes_[parent_idx].children.emplace(std::move(name), child_idx);
            }
        }
    }
    cleanup_active();
    return true;
}

bool WimFs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path)
        return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == "..")
                    return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == "..")
            return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

int WimFs::resolve_node(const char *path, size_t *idx_out) const {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    size_t cur = 0;
    for (const auto &seg : parts) {
        if (cur >= nodes_.size() || !nodes_[cur].is_dir)
            return ENOTDIR;
        const auto it = nodes_[cur].children.find(seg);
        if (it == nodes_[cur].children.end())
            return ENOENT;
        cur = it->second;
    }
    if (idx_out)
        *idx_out = cur;
    return 0;
}

int WimFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const WimNode &n = nodes_[idx];
    if (out) {
        *out = {};
        out->is_dir = n.is_dir;
        out->size = n.is_dir ? 0 : n.size;
        out->blocks = (out->size / 512ULL) + ((out->size % 512ULL) != 0 ? 1ULL : 0ULL);
        out->mode = n.mode;
        out->nlink = 1;
        out->ino = n.ino;
        out->atime_ns = n.atime_ns;
        out->mtime_ns = n.mtime_ns;
        out->ctime_ns = n.ctime_ns;
    }
    return 0;
}

int WimFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable)
        return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const WimNode &n = nodes_[idx];
    if (n.is_dir)
        return EISDIR;
    auto *h = new WimOpenHandle();
    h->has_stream = n.has_stream;
    h->stream = n.stream;
    h->file_size = n.size;
    *fh_out = h;
    return 0;
}

int WimFs::create(const char *, uint32_t, void **) { return EROFS; }

int WimFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read)
        *bytes_read = 0;
    if (!fh)
        return EBADF;
    auto *h = static_cast<WimOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    if (offset >= h->file_size || size == 0 || !h->has_stream)
        return 0;
    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(size, h->file_size - offset));
    if (!read_resource_range(h->stream, offset, buf, want))
        return EIO;
    if (bytes_read)
        *bytes_read = want;
    return 0;
}

int WimFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int WimFs::close(void *fh) {
    delete static_cast<WimOpenHandle *>(fh);
    return 0;
}

int WimFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const WimNode &dir = nodes_[idx];
    if (!dir.is_dir)
        return ENOTDIR;
    out->clear();
    out->reserve(dir.children.size());
    for (const auto &[name, child_idx] : dir.children) {
        const WimNode &ch = nodes_[child_idx];
        plyfs::PosixDirEntry de;
        de.name = name;
        de.ino = ch.ino;
        de.mode = ch.mode;
        de.is_dir = ch.is_dir;
        de.size = ch.is_dir ? 0 : ch.size;
        de.atime_ns = ch.atime_ns;
        de.mtime_ns = ch.mtime_ns;
        de.ctime_ns = ch.ctime_ns;
        out->push_back(std::move(de));
    }
    return 0;
}

int WimFs::mkdir(const char *, uint32_t) { return EROFS; }
int WimFs::unlink(const char *) { return EROFS; }
int WimFs::rmdir(const char *) { return EROFS; }
int WimFs::rename(const char *, const char *) { return EROFS; }

} // namespace wim_backend
