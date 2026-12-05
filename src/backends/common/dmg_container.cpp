#include "dmg_container.h"
#include "io_diagnostics.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#ifdef PLYFS_HAVE_ZLIB_HEADER
#include <zlib.h>
#endif
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <limits>

namespace unionfs_backends {

namespace {

constexpr size_t kMaxDmgPartitions = 1024u;
constexpr size_t kMaxDmgRuns = 262144u;
constexpr uint64_t kMaxDmgChunkBytes = (64ull << 20);

inline uint32_t rd32_be(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline uint64_t rd64_be(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(rd32_be(p)) << 32) | static_cast<uint64_t>(rd32_be(p + 4));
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

// 运行时按需动态加载 zlib1.dll / libbz2-1.dll，零静态导入污染
struct DmgCodecApi {
    using ZlibUncompressFn = int (*)(uint8_t *dst, unsigned long *dst_len,
                                     const uint8_t *src, unsigned long src_len);
    using Bz2DecompressFn = int (*)(char *dst, unsigned int *dst_len,
                                    char *src, unsigned int src_len,
                                    int small, int verbosity);

    ZlibUncompressFn z_uncompress = nullptr;
    Bz2DecompressFn bz2_decomp = nullptr;

    static const DmgCodecApi &get() {
        static DmgCodecApi api;
        static std::once_flag once;
        std::call_once(once, [&]() {
#ifdef _WIN32
            auto load_sym = [](const wchar_t *dll_name, const char *sym) -> FARPROC {
                HMODULE h = GetModuleHandleW(dll_name);
                if (!h) h = LoadLibraryW(dll_name);
                return h ? GetProcAddress(h, sym) : nullptr;
            };
            api.z_uncompress = reinterpret_cast<ZlibUncompressFn>(load_sym(L"zlib1.dll", "uncompress"));
            api.bz2_decomp = reinterpret_cast<Bz2DecompressFn>(load_sym(L"libbz2-1.dll", "BZ2_bzBuffToBuffDecompress"));
#else
            auto load_posix = [](const char *so1, const char *so2, const char *sym) -> void * {
                void *h = ::dlopen(so1, RTLD_LAZY | RTLD_LOCAL);
                if (!h && so2) h = ::dlopen(so2, RTLD_LAZY | RTLD_LOCAL);
                return h ? ::dlsym(h, sym) : nullptr;
            };
#ifdef __APPLE__
#ifdef PLYFS_HAVE_ZLIB_HEADER
            api.z_uncompress = ::uncompress;
#else
            api.z_uncompress = reinterpret_cast<ZlibUncompressFn>(load_posix("libz.1.dylib", "libz.dylib", "uncompress"));
#endif
            api.bz2_decomp = reinterpret_cast<Bz2DecompressFn>(load_posix("libbz2.1.0.dylib", "libbz2.dylib", "BZ2_bzBuffToBuffDecompress"));
#else
#ifdef PLYFS_HAVE_ZLIB_HEADER
            api.z_uncompress = ::uncompress;
#else
            api.z_uncompress = reinterpret_cast<ZlibUncompressFn>(load_posix("libz.so.1", "libz.so", "uncompress"));
#endif
            api.bz2_decomp = reinterpret_cast<Bz2DecompressFn>(load_posix("libbz2.so.1", "libbz2.so", "BZ2_bzBuffToBuffDecompress"));
#endif
#endif
        });
        return api;
    }
};

std::string extract_xml_tag_value(const std::string &block,
                                  const char *key_name,
                                  const char *val_tag) {
    const std::string key_tok = std::string("<key>") + key_name + "</key>";
    const size_t kp = block.find(key_tok);
    if (kp == std::string::npos) return {};
    const std::string open_tag = std::string("<") + val_tag + ">";
    const std::string close_tag = std::string("</") + val_tag + ">";
    const size_t vs = block.find(open_tag, kp + key_tok.size());
    if (vs == std::string::npos) return {};
    const size_t ve = block.find(close_tag, vs + open_tag.size());
    if (ve == std::string::npos) return {};
    return block.substr(vs + open_tag.size(), ve - (vs + open_tag.size()));
}

} // namespace

bool DmgBlockImagePort::is_dmg(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 512u) return false;
    uint8_t koly[512]{};
    if (!inner->pread(koly, sizeof(koly), inner->size() - 512u)) return false;
    if (std::memcmp(koly, "koly", 4) != 0) return false;
    const uint32_t ver = rd32_be(koly + 4);
    const uint32_t hdr_sz = rd32_be(koly + 8);
    const uint64_t xml_off = rd64_be(koly + 216);
    const uint64_t xml_len = rd64_be(koly + 224);
    if (ver != 4u || hdr_sz != 512u || xml_len == 0 || xml_len > (16ull << 20)) return false;
    if (xml_off > inner->size() || xml_len > inner->size() - xml_off) return false;
    return true;
}

DmgBlockImagePort::DmgBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                                     std::string *error_out)
    : inner_(std::move(inner)) {
    if (!is_dmg(inner_.get())) {
        if (error_out) *error_out = "无效 UDIF DMG trailer (koly)";
        return;
    }

    uint8_t koly[512]{};
    if (!inner_->pread(koly, sizeof(koly), inner_->size() - 512u)) return;
    data_fork_offset_ = rd64_be(koly + 24);
    const uint64_t xml_off = rd64_be(koly + 216);
    const uint64_t xml_len = rd64_be(koly + 224);
    const uint64_t sector_count = rd64_be(koly + 492);

    if (!safe_mul_u64(sector_count, 512ull, &virtual_size_)) {
        if (error_out) *error_out = "DMG sector_count 溢出";
        return;
    }

    std::string xml(static_cast<size_t>(xml_len), '\0');
    if (!inner_->pread(xml.data(), xml.size(), xml_off)) {
        if (error_out) *error_out = "读取 DMG XML plist 失败";
        return;
    }

    const size_t blkx_pos = xml.find("<key>blkx</key>");
    if (blkx_pos == std::string::npos) {
        if (error_out) *error_out = "DMG XML plist 缺少 blkx 表";
        return;
    }
    const size_t arr_start = xml.find("<array>", blkx_pos);
    const size_t arr_end = (arr_start == std::string::npos) ? std::string::npos : xml.find("</array>", arr_start);
    if (arr_start == std::string::npos || arr_end == std::string::npos) {
        if (error_out) *error_out = "DMG blkx array 格式损坏";
        return;
    }

    size_t cur = arr_start;
    while (cur < arr_end) {
        const size_t ds = xml.find("<dict>", cur);
        if (ds == std::string::npos || ds >= arr_end) break;
        const size_t de = xml.find("</dict>", ds);
        if (de == std::string::npos || de > arr_end) break;
        const std::string dict_txt = xml.substr(ds, de - ds + 7u);
        cur = de + 7u;

        const std::string pname = extract_xml_tag_value(dict_txt, "Name", "string");
        const std::string b64_data = extract_xml_tag_value(dict_txt, "Data", "data");
        std::vector<uint8_t> mish;
        if (b64_data.empty() || !base64_decode(b64_data, &mish) || mish.size() < 204u) {
            if (error_out) *error_out = "DMG BLKX Data 解码失败";
            return;
        }
        if (std::memcmp(mish.data(), "mish", 4) != 0) {
            if (error_out) *error_out = "DMG BLKX 缺少 mish 头";
            return;
        }

        const uint64_t first_sec = rd64_be(mish.data() + 8);
        const uint64_t num_secs = rd64_be(mish.data() + 16);
        const uint64_t data_off = rd64_be(mish.data() + 24);
        const uint32_t run_cnt = rd32_be(mish.data() + 200);
        if (204u + static_cast<uint64_t>(run_cnt) * 40ull > mish.size()) {
            if (error_out) *error_out = "DMG mish run_count 越界";
            return;
        }

        uint64_t p_off = 0, p_len = 0, p_end = 0;
        if (safe_mul_u64(first_sec, 512ull, &p_off) &&
            safe_mul_u64(num_secs, 512ull, &p_len) &&
            safe_add_u64(p_off, p_len, &p_end)) {
            if (partitions_.size() >= kMaxDmgPartitions) {
                if (error_out) *error_out = "DMG 分区数超上限";
                return;
            }
            partitions_.push_back({pname, p_off, p_len});
            if (p_end > virtual_size_) virtual_size_ = p_end;
        }

        for (uint32_t r = 0; r < run_cnt; ++r) {
            const uint8_t *rp = mish.data() + 204u + static_cast<size_t>(r) * 40u;
            const uint32_t etype = rd32_be(rp);
            const uint64_t sec_start = rd64_be(rp + 8);
            const uint64_t sec_len = rd64_be(rp + 16);
            const uint64_t comp_off = rd64_be(rp + 24);
            const uint64_t comp_len = rd64_be(rp + 32);

            if (etype == 0xFFFFFFFFu) break;    // TERMINATOR
            if (etype == 0x7FFFFFFEu) continue; // COMMENT

            ChunkType ct = ChunkType::Zero;
            if (etype == 0x00000000u) ct = ChunkType::Zero;
            else if (etype == 0x00000001u) ct = ChunkType::Raw;
            else if (etype == 0x00000002u) ct = ChunkType::Ignore;
            else if (etype == 0x80000005u) ct = ChunkType::Zlib;
            else if (etype == 0x80000006u) ct = ChunkType::Bzip2;
            else {
                if (error_out) *error_out = "不支持的 DMG BLKX 块压缩类型";
                return;
            }

            if (sec_len == 0) continue;
            uint64_t combined_sec = 0;
            uint64_t combined_comp = 0;
            uint64_t final_comp_off = 0;
            BlkxRun run{};
            if (!safe_add_u64(first_sec, sec_start, &combined_sec) ||
                !safe_mul_u64(combined_sec, 512ull, &run.virt_offset) ||
                !safe_mul_u64(sec_len, 512ull, &run.virt_length)) {
                if (error_out) *error_out = "DMG run 逻辑偏移溢出";
                return;
            }
            uint64_t virt_end = 0;
            if (!safe_add_u64(run.virt_offset, run.virt_length, &virt_end)) {
                if (error_out) *error_out = "DMG run 逻辑结尾溢出";
                return;
            }
            if (!safe_add_u64(data_fork_offset_, data_off, &combined_comp) ||
                !safe_add_u64(combined_comp, comp_off, &final_comp_off)) {
                if (error_out) *error_out = "DMG run 物理偏移溢出";
                return;
            }
            run.comp_offset = final_comp_off;
            run.comp_length = comp_len;
            run.type = ct;
            if (ct == ChunkType::Raw || ct == ChunkType::Zlib || ct == ChunkType::Bzip2) {
                if (run.comp_offset > inner_->size() || run.comp_length > inner_->size() - run.comp_offset) {
                    if (error_out) *error_out = "DMG 物理块偏移越界";
                    return;
                }
            }
            if ((ct == ChunkType::Zlib || ct == ChunkType::Bzip2) &&
                (run.virt_length > kMaxDmgChunkBytes || run.comp_length > kMaxDmgChunkBytes)) {
                if (error_out) *error_out = "DMG 压缩块尺寸超限";
                return;
            }
            if (runs_.size() >= kMaxDmgRuns) {
                if (error_out) *error_out = "DMG BLKX run 数量超限";
                return;
            }
            runs_.push_back(run);
        }
    }

    if (runs_.empty() || virtual_size_ == 0) {
        if (error_out) *error_out = "DMG 无有效数据块";
        return;
    }

    std::sort(runs_.begin(), runs_.end(), [](const BlkxRun &a, const BlkxRun &b) {
        return a.virt_offset < b.virt_offset;
    });
    valid_ = true;
}

bool DmgBlockImagePort::load_chunk_locked(size_t run_idx, const std::vector<uint8_t> **out_data) {
    auto it = chunk_cache_.find(run_idx);
    if (it != chunk_cache_.end()) {
        chunk_lru_.remove(run_idx);
        chunk_lru_.push_front(run_idx);
        global_io_diagnostics().record_l1_hit(1);
        *out_data = &it->second;
        return true;
    }

    const BlkxRun &run = runs_[run_idx];
    if (run.virt_length > kMaxDmgChunkBytes || run.comp_length > kMaxDmgChunkBytes) return false;

    global_io_diagnostics().record_miss(1);
    std::vector<uint8_t> comp(static_cast<size_t>(run.comp_length));
    if (!comp.empty() && !inner_->pread(comp.data(), comp.size(), run.comp_offset)) return false;

    std::vector<uint8_t> plain(static_cast<size_t>(run.virt_length), 0);
    if (run.type == ChunkType::Zlib) {
        const auto &api = DmgCodecApi::get();
        if (!api.z_uncompress) return false;
        unsigned long dst_len = static_cast<unsigned long>(plain.size());
        if (api.z_uncompress(plain.data(), &dst_len, comp.data(), static_cast<unsigned long>(comp.size())) != 0 ||
            dst_len != plain.size()) {
            return false;
        }
    } else if (run.type == ChunkType::Bzip2) {
        const auto &api = DmgCodecApi::get();
        if (!api.bz2_decomp) return false;
        unsigned int dst_len = static_cast<unsigned int>(plain.size());
        if (api.bz2_decomp(reinterpret_cast<char *>(plain.data()), &dst_len,
                           reinterpret_cast<char *>(comp.data()), static_cast<unsigned int>(comp.size()),
                           0, 0) != 0 || dst_len != plain.size()) {
            return false;
        }
    } else {
        return false;
    }

    if (chunk_cache_.size() >= kMaxChunkCache) {
        const size_t ev = chunk_lru_.back();
        chunk_lru_.pop_back();
        chunk_cache_.erase(ev);
    }
    chunk_lru_.push_front(run_idx);
    auto [ins, _] = chunk_cache_.emplace(run_idx, std::move(plain));
    *out_data = &ins->second;
    return true;
}

bool DmgBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (!buf || offset > virtual_size_ || size > virtual_size_ - offset) return false;

    ScopedLogicalReadTracker io_tracker;
    std::lock_guard<std::mutex> lk(mu_);

    auto *dst = static_cast<uint8_t *>(buf);
    auto it = std::upper_bound(
        runs_.begin(), runs_.end(), offset,
        [](uint64_t off, const BlkxRun &r) { return off < r.virt_offset; });
    size_t idx = (it == runs_.begin()) ? 0 : static_cast<size_t>((it - runs_.begin()) - 1);

    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        while (idx < runs_.size()) {
            uint64_t r_end = 0;
            if (!safe_add_u64(runs_[idx].virt_offset, runs_[idx].virt_length, &r_end)) return false;
            if (cur < r_end) break;
            ++idx;
        }
        if (idx >= runs_.size()) {
            std::memset(dst + done, 0, size - done);
            break;
        }
        const BlkxRun &r = runs_[idx];
        if (cur < r.virt_offset) {
            const size_t gap = static_cast<size_t>(std::min<uint64_t>(size - done, r.virt_offset - cur));
            std::memset(dst + done, 0, gap);
            done += gap;
            continue;
        }

        const uint64_t intra = cur - r.virt_offset;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(size - done, r.virt_length - intra));
        if (r.type == ChunkType::Zero || r.type == ChunkType::Ignore) {
            std::memset(dst + done, 0, chunk);
        } else if (r.type == ChunkType::Raw) {
            if (intra > r.comp_length || chunk > r.comp_length - intra) return false;
            if (!inner_->pread(dst + done, chunk, r.comp_offset + intra)) return false;
        } else {
            const std::vector<uint8_t> *decomp = nullptr;
            if (!load_chunk_locked(idx, &decomp) || !decomp ||
                intra > decomp->size() || chunk > decomp->size() - intra) {
                return false;
            }
            std::memcpy(dst + done, decomp->data() + intra, chunk);
        }
        done += chunk;
    }

    io_tracker.commit(size);
    return true;
}

} // namespace unionfs_backends
