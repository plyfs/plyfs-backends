#include "exfat_fs.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <limits>
#include <unordered_set>

namespace exfat_backend {
namespace {

constexpr uint32_t kExfatEoc = 0xFFFFFFFFu;
constexpr uint32_t kExfatBad = 0xFFFFFFF7u;
constexpr uint32_t kMaxExfatDirBytes = 64u * 1024u * 1024u;
constexpr uint64_t kMaxExfatBitmapBytes = 128ULL * 1024ULL * 1024ULL;

bool is_safe_exfat_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (unsigned char ch : name) {
        if (ch < 0x20u || ch == '/' || ch == '\\')
            return false;
    }
    return true;
}

constexpr uint8_t kEntryEnd = 0x00u;
constexpr uint8_t kEntryBitmap = 0x81u;
constexpr uint8_t kEntryUpcase = 0x82u;
constexpr uint8_t kEntryVolumeLabel = 0x83u;
constexpr uint8_t kEntryFile = 0x85u;
constexpr uint8_t kEntryStream = 0xC0u;
constexpr uint8_t kEntryFileName = 0xC1u;

constexpr uint8_t kFlagAllocationPossible = 0x01u;
constexpr uint8_t kFlagNoFatChain = 0x02u;
constexpr uint16_t kAttrReadOnly = 0x0001u;
constexpr uint16_t kAttrDirectory = 0x0010u;
constexpr uint16_t kAttrArchive = 0x0020u;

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

void wr16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64(uint8_t *p, uint64_t v) noexcept {
    wr32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32(p + 4, static_cast<uint32_t>(v >> 32));
}

uint32_t calc_boot_checksum(const uint8_t *sectors0_to_10, uint32_t sector_size) noexcept {
    uint32_t sum = 0;
    const uint32_t total = 11u * sector_size;
    for (uint32_t i = 0; i < total; ++i) {
        if (i == 106u || i == 107u || i == 112u)
            continue;
        sum = ((sum & 1u) ? 0x80000000u : 0u) + (sum >> 1u) + sectors0_to_10[i];
    }
    return sum;
}

uint32_t calc_table_checksum(const uint8_t *data, size_t len) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; ++i) {
        sum = ((sum & 1u) ? 0x80000000u : 0u) + (sum >> 1u) + data[i];
    }
    return sum;
}

uint16_t calc_entry_set_checksum(const uint8_t *entries, size_t count) noexcept {
    uint16_t sum = 0;
    const size_t bytes = count * 32u;
    for (size_t i = 0; i < bytes; ++i) {
        if (i == 2u || i == 3u)
            continue;
        sum = static_cast<uint16_t>(((sum & 1u) ? 0x8000u : 0u) + (sum >> 1u) + entries[i]);
    }
    return sum;
}

uint16_t upcase_u16(uint16_t ch) noexcept {
    if (ch >= 'a' && ch <= 'z')
        return static_cast<uint16_t>(ch - 'a' + 'A');
    return ch;
}

uint16_t calc_name_hash(const std::vector<uint16_t> &u16) noexcept {
    uint16_t hash = 0;
    for (uint16_t ch : u16) {
        const uint16_t up = upcase_u16(ch);
        const uint8_t lo = static_cast<uint8_t>(up & 0xFFu);
        const uint8_t hi = static_cast<uint8_t>((up >> 8) & 0xFFu);
        hash = static_cast<uint16_t>(((hash & 1u) ? 0x8000u : 0u) + (hash >> 1u) + lo);
        hash = static_cast<uint16_t>(((hash & 1u) ? 0x8000u : 0u) + (hash >> 1u) + hi);
    }
    return hash;
}

std::vector<uint16_t> utf8_to_utf16(const std::string &s) {
    std::vector<uint16_t> out;
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0xFFFDu;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
        i += adv;
        if (cp >= 0x10000u) {
            cp -= 0x10000u;
            out.push_back(static_cast<uint16_t>(0xD800u + (cp >> 10)));
            out.push_back(static_cast<uint16_t>(0xDC00u + (cp & 0x3FFu)));
        } else {
            out.push_back(static_cast<uint16_t>(cp));
        }
    }
    return out;
}

std::string utf16_to_utf8(const std::vector<uint16_t> &u16) {
    std::string out;
    for (size_t i = 0; i < u16.size(); ++i) {
        uint32_t cp = u16[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < u16.size()) {
            const uint32_t lo = u16[i + 1];
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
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

bool equal_ci_u16(const std::vector<uint16_t> &a, const std::vector<uint16_t> &b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (upcase_u16(a[i]) != upcase_u16(b[i]))
            return false;
    }
    return true;
}

uint32_t current_exfat_timestamp() noexcept {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_val{};
#ifdef _WIN32
    localtime_s(&tm_val, &tt);
#else
    localtime_r(&tt, &tm_val);
#endif
    const uint32_t year = (tm_val.tm_year + 1900 >= 1980)
                              ? static_cast<uint32_t>(tm_val.tm_year + 1900 - 1980)
                              : 0u;
    const uint32_t mon = static_cast<uint32_t>(tm_val.tm_mon + 1);
    const uint32_t day = static_cast<uint32_t>(tm_val.tm_mday);
    const uint32_t hr = static_cast<uint32_t>(tm_val.tm_hour);
    const uint32_t min = static_cast<uint32_t>(tm_val.tm_min);
    const uint32_t sec2 = static_cast<uint32_t>(tm_val.tm_sec / 2);
    return ((year & 0x7Fu) << 25) | ((mon & 0x0Fu) << 21) | ((day & 0x1Fu) << 16) |
           ((hr & 0x1Fu) << 11) | ((min & 0x3Fu) << 5) | (sec2 & 0x1Fu);
}

int64_t exfat_timestamp_to_ns(uint32_t ts) noexcept {
    if (ts == 0) return 0;
    std::tm tm_val{};
    tm_val.tm_year = static_cast<int>(((ts >> 25) & 0x7Fu) + 1980 - 1900);
    tm_val.tm_mon = static_cast<int>(((ts >> 21) & 0x0Fu) - 1);
    tm_val.tm_mday = static_cast<int>((ts >> 16) & 0x1Fu);
    tm_val.tm_hour = static_cast<int>((ts >> 11) & 0x1Fu);
    tm_val.tm_min = static_cast<int>((ts >> 5) & 0x3Fu);
    tm_val.tm_sec = static_cast<int>((ts & 0x1Fu) * 2u);
    tm_val.tm_isdst = -1;
    const std::time_t tt = std::mktime(&tm_val);
    return tt > 0 ? static_cast<int64_t>(tt) * 1000000000LL : 0;
}

} // namespace

ExfatFs::ExfatFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get())) {
        root_utf8_ = fport->utf8_path();
    }
    if (load_boot_sector()) {
        loaded_ = true;
    }
}

ExfatFs::~ExfatFs() {
    std::lock_guard<std::mutex> lk(mu_);
    if (loaded_ && port_ && !port_->is_readonly()) {
        port_->flush();
    }
}

bool ExfatFs::load_boot_sector() {
    if (port_->size() < 24u * 512u)
        return false;
    uint8_t boot[512] = {};
    if (!port_->pread(boot, sizeof(boot), 0))
        return false;
    if (boot[510] != 0x55 || boot[511] != 0xAA)
        return false;
    if (std::memcmp(boot + 3, "EXFAT   ", 8) != 0)
        return false;

    const uint8_t bps_shift = boot[108];
    const uint8_t spc_shift = boot[109];
    if (bps_shift < 9 || bps_shift > 12 || spc_shift > 16 ||
        static_cast<uint32_t>(bps_shift) + spc_shift > 25u)
        return false;
    sector_size_ = 1u << bps_shift;
    sectors_per_cluster_ = 1u << spc_shift;
    cluster_bytes_ = sector_size_ * sectors_per_cluster_;

    fat_offset_sec_ = rd32(boot + 80);
    fat_length_sec_ = rd32(boot + 84);
    cluster_heap_offset_sec_ = rd32(boot + 88);
    cluster_count_ = rd32(boot + 92);
    root_cluster_ = rd32(boot + 96);
    if (cluster_count_ < 2 || cluster_count_ > 0xFFFFFFF0u ||
        root_cluster_ < 2 || root_cluster_ >= cluster_count_ + 2u)
        return false;

    const uint64_t fat_end_sec = static_cast<uint64_t>(fat_offset_sec_) + fat_length_sec_;
    if (fat_length_sec_ == 0 || fat_offset_sec_ < 24u || fat_end_sec > cluster_heap_offset_sec_)
        return false;
    const uint64_t heap_off_bytes = static_cast<uint64_t>(cluster_heap_offset_sec_) * sector_size_;
    const uint64_t heap_bytes = static_cast<uint64_t>(cluster_count_) * cluster_bytes_;
    if (heap_bytes / cluster_bytes_ != cluster_count_ ||
        heap_off_bytes > port_->size() ||
        heap_bytes > port_->size() - heap_off_bytes)
        return false;

    // 扫描根目录中的 Allocation Bitmap (0x81)
    bool dir_bad = false;
    const size_t max_dir_clus = std::max<size_t>(1u, kMaxExfatDirBytes / cluster_bytes_);
    std::vector<uint32_t> rchain = get_cluster_chain(root_cluster_, 0, false, max_dir_clus, &dir_bad);
    if (dir_bad || rchain.empty()) return false;
    for (uint32_t rc : rchain) {
        std::vector<uint8_t> buf;
        if (!read_cluster(rc, &buf)) return false;
        for (size_t off = 0; off + 32 <= buf.size(); off += 32) {
            if (buf[off] == kEntryEnd) break;
            if (buf[off] == kEntryBitmap) {
                bitmap_cluster_ = rd32(buf.data() + off + 20);
                bitmap_length_ = rd64(buf.data() + off + 24);
                break;
            }
        }
        if (bitmap_cluster_ >= 2) break;
    }
    const uint64_t min_bm_bytes = (static_cast<uint64_t>(cluster_count_) + 7ull) / 8ull;
    return bitmap_cluster_ >= 2 &&
           bitmap_cluster_ < cluster_count_ + 2u &&
           bitmap_length_ >= min_bm_bytes &&
           bitmap_length_ <= kMaxExfatBitmapBytes;
}

uint64_t ExfatFs::cluster_offset(uint32_t cluster) const noexcept {
    return static_cast<uint64_t>(cluster_heap_offset_sec_ +
                                 static_cast<uint64_t>(cluster - 2u) * sectors_per_cluster_) *
           sector_size_;
}

bool ExfatFs::read_cluster(uint32_t cluster, std::vector<uint8_t> *out) {
    if (cluster < 2 || cluster >= cluster_count_ + 2)
        return false;
    out->resize(cluster_bytes_);
    return port_->pread(out->data(), cluster_bytes_, cluster_offset(cluster));
}

bool ExfatFs::write_cluster(uint32_t cluster, const void *data, size_t len) {
    if (is_readonly() || cluster < 2 || cluster >= cluster_count_ + 2 || len != cluster_bytes_)
        return false;
    return port_->pwrite(data, cluster_bytes_, cluster_offset(cluster));
}

bool ExfatFs::zero_cluster(uint32_t cluster) {
    std::vector<uint8_t> zeros(cluster_bytes_, 0);
    return write_cluster(cluster, zeros.data(), zeros.size());
}

uint32_t ExfatFs::read_fat(uint32_t cluster) {
    if (cluster < 2 || cluster >= cluster_count_ + 2)
        return kExfatEoc;
    const uint64_t off = static_cast<uint64_t>(fat_offset_sec_) * sector_size_ +
                         static_cast<uint64_t>(cluster) * 4u;
    uint8_t raw[4] = {};
    if (!port_->pread(raw, sizeof(raw), off))
        return kExfatEoc;
    return rd32(raw);
}

bool ExfatFs::write_fat(uint32_t cluster, uint32_t value) {
    if (is_readonly() || cluster < 2 || cluster >= cluster_count_ + 2)
        return false;
    const uint64_t off = static_cast<uint64_t>(fat_offset_sec_) * sector_size_ +
                         static_cast<uint64_t>(cluster) * 4u;
    uint8_t raw[4] = {};
    wr32(raw, value);
    return port_->pwrite(raw, sizeof(raw), off);
}

bool ExfatFs::is_cluster_allocated(uint32_t cluster) {
    if (cluster < 2 || cluster >= cluster_count_ + 2)
        return true;
    const uint32_t bit = cluster - 2u;
    const uint32_t clus_idx = bit / (cluster_bytes_ * 8u);
    const uint32_t in_clus_bit = bit % (cluster_bytes_ * 8u);
    std::vector<uint32_t> bchain = get_cluster_chain(bitmap_cluster_, bitmap_length_, true);
    if (clus_idx >= bchain.size()) return true;
    uint8_t byte_val = 0;
    const uint64_t off = cluster_offset(bchain[clus_idx]) + (in_clus_bit / 8u);
    if (!port_->pread(&byte_val, 1, off)) return true;
    return (byte_val & (1u << (in_clus_bit % 8u))) != 0;
}

bool ExfatFs::set_cluster_bitmap(uint32_t cluster, bool used) {
    if (is_readonly() || cluster < 2 || cluster >= cluster_count_ + 2)
        return false;
    const uint32_t bit = cluster - 2u;
    const uint32_t clus_idx = bit / (cluster_bytes_ * 8u);
    const uint32_t in_clus_bit = bit % (cluster_bytes_ * 8u);
    std::vector<uint32_t> bchain = get_cluster_chain(bitmap_cluster_, bitmap_length_, true);
    if (clus_idx >= bchain.size()) return false;
    const uint64_t off = cluster_offset(bchain[clus_idx]) + (in_clus_bit / 8u);
    uint8_t byte_val = 0;
    if (!port_->pread(&byte_val, 1, off)) return false;
    if (used)
        byte_val |= static_cast<uint8_t>(1u << (in_clus_bit % 8u));
    else
        byte_val &= static_cast<uint8_t>(~(1u << (in_clus_bit % 8u)));
    return port_->pwrite(&byte_val, 1, off);
}

uint32_t ExfatFs::alloc_cluster(uint32_t prev_cluster, bool *contiguous_out) {
    if (is_readonly()) return 0;
    const uint32_t max_c = cluster_count_ + 2u;
    // 若存在前驱簇，优先尝试紧邻下一个簇以保持 NoFatChain
    if (prev_cluster >= 2 && prev_cluster + 1u < max_c && !is_cluster_allocated(prev_cluster + 1u)) {
        const uint32_t nc = prev_cluster + 1u;
        if (set_cluster_bitmap(nc, true) && zero_cluster(nc)) {
            if (contiguous_out) *contiguous_out = true;
            next_alloc_hint_ = (nc + 1u < max_c) ? (nc + 1u) : 2u;
            return nc;
        }
    }

    uint32_t start = next_alloc_hint_;
    if (start < 2 || start >= max_c) start = 2;
    for (uint32_t pass = 0; pass < 2; ++pass) {
        const uint32_t begin = (pass == 0) ? start : 2;
        const uint32_t end = (pass == 0) ? max_c : start;
        for (uint32_t c = begin; c < end; ++c) {
            if (!is_cluster_allocated(c)) {
                if (!set_cluster_bitmap(c, true) || !zero_cluster(c))
                    return 0;
                if (contiguous_out) *contiguous_out = (prev_cluster == 0 || c == prev_cluster + 1u);
                next_alloc_hint_ = (c + 1u < max_c) ? (c + 1u) : 2u;
                return c;
            }
        }
    }
    return 0;
}

bool ExfatFs::materialize_fat_chain(uint32_t first_cluster, uint32_t cluster_cnt) {
    if (cluster_cnt == 0 || first_cluster < 2) return true;
    for (uint32_t i = 0; i < cluster_cnt; ++i) {
        const uint32_t cur = first_cluster + i;
        const uint32_t next = (i + 1u < cluster_cnt) ? (cur + 1u) : kExfatEoc;
        if (!write_fat(cur, next))
            return false;
    }
    return true;
}

void ExfatFs::free_clusters(uint32_t first_cluster, uint64_t data_len, bool no_fat_chain) {
    if (first_cluster < 2 || data_len == 0)
        return;
    std::vector<uint32_t> chain = get_cluster_chain(first_cluster, data_len, no_fat_chain);
    for (uint32_t c : chain) {
        set_cluster_bitmap(c, false);
        if (!no_fat_chain)
            write_fat(c, 0);
        if (c < next_alloc_hint_)
            next_alloc_hint_ = c;
    }
}

std::vector<uint32_t> ExfatFs::get_cluster_chain(uint32_t first_cluster,
                                                 uint64_t data_len,
                                                 bool no_fat_chain,
                                                 size_t max_clusters,
                                                 bool *truncated_or_cycle_out) {
    if (truncated_or_cycle_out) *truncated_or_cycle_out = false;
    std::vector<uint32_t> chain;
    if (first_cluster < 2 || first_cluster >= cluster_count_ + 2u || max_clusters == 0)
        return chain;
    if (no_fat_chain) {
        if (data_len == 0) return chain;
        const uint64_t cnt64 = (data_len / cluster_bytes_) + ((data_len % cluster_bytes_) != 0 ? 1ull : 0ull);
        const uint64_t max_avail = static_cast<uint64_t>(cluster_count_ + 2u - first_cluster);
        if (cnt64 > max_clusters || cnt64 > max_avail) {
            if (truncated_or_cycle_out) *truncated_or_cycle_out = true;
        }
        const size_t cap = static_cast<size_t>(std::min<uint64_t>(cnt64, std::min<uint64_t>(max_clusters, max_avail)));
        chain.reserve(cap);
        for (size_t i = 0; i < cap; ++i)
            chain.push_back(first_cluster + static_cast<uint32_t>(i));
        return chain;
    }
    std::unordered_set<uint32_t> seen;
    uint32_t c = first_cluster;
    while (c >= 2 && c < cluster_count_ + 2u) {
        if (chain.size() >= max_clusters || !seen.insert(c).second) {
            if (truncated_or_cycle_out) *truncated_or_cycle_out = true;
            break;
        }
        chain.push_back(c);
        const uint32_t next = read_fat(c);
        if (next == kExfatEoc || next == 0 || next == kExfatBad)
            break;
        c = next;
    }
    return chain;
}

bool ExfatFs::list_dir(uint32_t dir_clus, uint64_t dir_len, bool no_fat_chain, std::vector<DirItem> *out) {
    out->clear();
    if (no_fat_chain && dir_len > kMaxExfatDirBytes) return false;
    const size_t max_dir_clus = std::max<size_t>(1u, kMaxExfatDirBytes / cluster_bytes_);
    bool bad_chain = false;
    std::vector<uint32_t> chain = get_cluster_chain(dir_clus, dir_len, no_fat_chain, max_dir_clus, &bad_chain);
    if (bad_chain) return false;
    if (chain.empty()) return true;

    const uint32_t per_clus = cluster_bytes_ / 32u;
    std::vector<uint8_t> all_slots;
    all_slots.reserve(chain.size() * cluster_bytes_);
    for (uint32_t c : chain) {
        std::vector<uint8_t> blk;
        if (!read_cluster(c, &blk)) return false;
        all_slots.insert(all_slots.end(), blk.begin(), blk.end());
    }

    const uint32_t total_slots = static_cast<uint32_t>(chain.size() * per_clus);
    for (uint32_t idx = 0; idx < total_slots;) {
        const uint8_t etype = all_slots[idx * 32u];
        if (etype == kEntryEnd)
            break;
        if (etype != kEntryFile) {
            ++idx;
            continue;
        }
        const uint8_t sec_cnt = all_slots[idx * 32u + 1];
        if (sec_cnt < 2 || idx + sec_cnt >= total_slots) {
            ++idx;
            continue;
        }
        const uint16_t stored_sum = rd16(all_slots.data() + idx * 32u + 2);
        const uint16_t actual_sum = calc_entry_set_checksum(all_slots.data() + idx * 32u,
                                                            static_cast<size_t>(sec_cnt) + 1u);
        if (stored_sum != actual_sum || all_slots[(idx + 1u) * 32u] != kEntryStream) {
            ++idx;
            continue;
        }

        const uint8_t *file_e = all_slots.data() + idx * 32u;
        const uint8_t *stream_e = all_slots.data() + (idx + 1u) * 32u;
        const uint8_t name_len = stream_e[3];
        std::vector<uint16_t> u16;
        u16.reserve(name_len);
        for (uint8_t s = 2; s <= sec_cnt; ++s) {
            const uint8_t *fn_e = all_slots.data() + (idx + s) * 32u;
            if (fn_e[0] != kEntryFileName) break;
            for (size_t k = 0; k < 15 && u16.size() < name_len; ++k) {
                u16.push_back(rd16(fn_e + 2 + k * 2));
            }
        }

        DirItem item;
        item.utf16_name = std::move(u16);
        item.utf8_name = utf16_to_utf8(item.utf16_name);
        if (!is_safe_exfat_name(item.utf8_name)) {
            idx += static_cast<uint32_t>(sec_cnt) + 1u;
            continue;
        }
        item.file_attr = rd16(file_e + 4);
        item.crt_ts = rd32(file_e + 8);
        item.mod_ts = rd32(file_e + 12);
        item.acc_ts = rd32(file_e + 16);
        item.secondary_count = sec_cnt;
        item.no_fat_chain = (stream_e[1] & kFlagNoFatChain) != 0;
        item.valid_data_length = rd64(stream_e + 8);
        item.first_cluster = rd32(stream_e + 20);
        item.data_length = rd64(stream_e + 24);
        item.entry_index = idx;
        out->push_back(std::move(item));
        idx += static_cast<uint32_t>(sec_cnt) + 1u;
    }
    return true;
}

bool ExfatFs::find_in_dir(uint32_t dir_clus, uint64_t dir_len, bool no_fat_chain,
                          const std::string &utf8_name, DirItem *out) {
    std::vector<DirItem> items;
    if (!list_dir(dir_clus, dir_len, no_fat_chain, &items))
        return false;
    const std::vector<uint16_t> target_u16 = utf8_to_utf16(utf8_name);
    for (const auto &it : items) {
        if (equal_ci_u16(it.utf16_name, target_u16)) {
            if (out) *out = it;
            return true;
        }
    }
    return false;
}

bool ExfatFs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path) return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == "..") return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == "..") return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

int ExfatFs::resolve_parent(const char *path, DirItem *parent_out, std::string *leaf_out) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts) || parts.empty())
        return EINVAL;

    DirItem cur{};
    cur.file_attr = kAttrDirectory;
    cur.first_cluster = root_cluster_;
    cur.no_fat_chain = false;
    cur.data_length = 0;

    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        DirItem next{};
        if (!find_in_dir(cur.first_cluster, cur.data_length, cur.no_fat_chain, parts[i], &next))
            return ENOENT;
        if ((next.file_attr & kAttrDirectory) == 0)
            return ENOTDIR;
        cur = std::move(next);
    }
    *parent_out = std::move(cur);
    *leaf_out = parts.back();
    return 0;
}

int ExfatFs::resolve_path(const char *path, DirItem *parent_out, DirItem *item_out) {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;

    DirItem root{};
    root.file_attr = kAttrDirectory;
    root.first_cluster = root_cluster_;
    root.no_fat_chain = false;
    root.data_length = 0;
    if (parts.empty()) {
        if (parent_out) *parent_out = root;
        if (item_out) *item_out = root;
        return 0;
    }

    DirItem cur = root;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        DirItem next{};
        if (!find_in_dir(cur.first_cluster, cur.data_length, cur.no_fat_chain, parts[i], &next))
            return ENOENT;
        if ((next.file_attr & kAttrDirectory) == 0)
            return ENOTDIR;
        cur = std::move(next);
    }
    DirItem leaf{};
    if (!find_in_dir(cur.first_cluster, cur.data_length, cur.no_fat_chain, parts.back(), &leaf))
        return ENOENT;
    if (parent_out) *parent_out = std::move(cur);
    if (item_out) *item_out = std::move(leaf);
    return 0;
}

bool ExfatFs::add_dir_entry(DirItem *parent_dir,
                            const std::string &utf8_name,
                            uint16_t attr,
                            uint32_t first_cluster,
                            uint64_t valid_len,
                            uint64_t data_len,
                            bool no_fat_chain,
                            uint32_t *out_entry_idx,
                            uint8_t *out_sec_cnt) {
    if (is_readonly()) return false;
    const std::vector<uint16_t> u16 = utf8_to_utf16(utf8_name);
    if (u16.empty() || u16.size() > 255) return false;

    const uint8_t fn_cnt = static_cast<uint8_t>((u16.size() + 14) / 15);
    const uint8_t sec_cnt = static_cast<uint8_t>(1u + fn_cnt);
    const uint32_t needed = static_cast<uint32_t>(sec_cnt) + 1u;

    std::vector<uint32_t> chain = get_cluster_chain(
        parent_dir->first_cluster, parent_dir->data_length, parent_dir->no_fat_chain);
    if (chain.empty()) return false;

    const uint32_t per_clus = cluster_bytes_ / 32u;
    uint32_t run_start = 0;
    uint32_t run_len = 0;
    bool found = false;

    auto scan_slots = [&]() -> bool {
        run_len = 0;
        const uint32_t total = static_cast<uint32_t>(chain.size() * per_clus);
        for (uint32_t ci = 0; ci < chain.size(); ++ci) {
            std::vector<uint8_t> blk;
            if (!read_cluster(chain[ci], &blk)) return false;
            for (uint32_t si = 0; si < per_clus; ++si) {
                const uint32_t idx = ci * per_clus + si;
                const uint8_t etype = blk[si * 32u];
                const bool is_free = (etype == kEntryEnd) || ((etype & 0x80u) == 0);
                if (is_free) {
                    if (run_len == 0) run_start = idx;
                    ++run_len;
                    if (etype == kEntryEnd && idx + needed <= total) {
                        found = true;
                        return true;
                    }
                    if (run_len >= needed) {
                        found = true;
                        return true;
                    }
                } else {
                    run_len = 0;
                }
            }
        }
        return true;
    };

    if (!scan_slots()) return false;
    if (!found) {
        if (parent_dir->no_fat_chain) {
            if (!materialize_fat_chain(parent_dir->first_cluster, static_cast<uint32_t>(chain.size())))
                return false;
            parent_dir->no_fat_chain = false;
        }
        bool contig = false;
        const uint32_t nc = alloc_cluster(chain.back(), &contig);
        if (nc == 0) return false;
        if (!write_fat(chain.back(), nc) || !write_fat(nc, kExfatEoc))
            return false;
        chain.push_back(nc);
        parent_dir->data_length = static_cast<uint64_t>(chain.size()) * cluster_bytes_;
        parent_dir->valid_data_length = parent_dir->data_length;
        if (run_len == 0)
            run_start = static_cast<uint32_t>((chain.size() - 1u) * per_clus);
    }

    std::vector<uint8_t> set_bytes(static_cast<size_t>(needed) * 32u, 0);
    const uint32_t ts = current_exfat_timestamp();

    // 0x85 File entry
    uint8_t *file_e = set_bytes.data();
    file_e[0] = kEntryFile;
    file_e[1] = sec_cnt;
    wr16(file_e + 4, attr);
    wr32(file_e + 8, ts);
    wr32(file_e + 12, ts);
    wr32(file_e + 16, ts);

    // 0xC0 Stream extension entry
    uint8_t *stream_e = set_bytes.data() + 32u;
    stream_e[0] = kEntryStream;
    stream_e[1] = kFlagAllocationPossible | (no_fat_chain ? kFlagNoFatChain : 0u);
    stream_e[3] = static_cast<uint8_t>(u16.size());
    wr16(stream_e + 4, calc_name_hash(u16));
    wr64(stream_e + 8, valid_len);
    wr32(stream_e + 20, first_cluster);
    wr64(stream_e + 24, data_len);

    // 0xC1 FileName entries
    for (uint8_t f = 0; f < fn_cnt; ++f) {
        uint8_t *fn_e = set_bytes.data() + static_cast<size_t>(2u + f) * 32u;
        fn_e[0] = kEntryFileName;
        fn_e[1] = 0;
        for (size_t k = 0; k < 15; ++k) {
            const size_t char_idx = static_cast<size_t>(f) * 15u + k;
            const uint16_t ch = (char_idx < u16.size()) ? u16[char_idx] : 0u;
            wr16(fn_e + 2u + k * 2u, ch);
        }
    }

    wr16(file_e + 2, calc_entry_set_checksum(set_bytes.data(), needed));

    for (uint32_t i = 0; i < needed; ++i) {
        const uint32_t abs_idx = run_start + i;
        const uint32_t ci = abs_idx / per_clus;
        const uint32_t si = abs_idx % per_clus;
        std::vector<uint8_t> blk;
        if (!read_cluster(chain[ci], &blk)) return false;
        std::memcpy(blk.data() + si * 32u, set_bytes.data() + i * 32u, 32u);
        if (!write_cluster(chain[ci], blk.data(), blk.size())) return false;
    }

    if (out_entry_idx) *out_entry_idx = run_start;
    if (out_sec_cnt) *out_sec_cnt = sec_cnt;
    return true;
}

bool ExfatFs::mark_entry_deleted(const DirItem &parent_dir, uint32_t entry_idx, uint8_t sec_cnt) {
    if (is_readonly()) return false;
    std::vector<uint32_t> chain = get_cluster_chain(
        parent_dir.first_cluster, parent_dir.data_length, parent_dir.no_fat_chain);
    const uint32_t per_clus = cluster_bytes_ / 32u;
    const uint32_t count = static_cast<uint32_t>(sec_cnt) + 1u;
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t abs_idx = entry_idx + i;
        const uint32_t ci = abs_idx / per_clus;
        const uint32_t si = abs_idx % per_clus;
        if (ci >= chain.size()) return false;
        std::vector<uint8_t> blk;
        if (!read_cluster(chain[ci], &blk)) return false;
        blk[si * 32u] &= 0x7Fu; // 清除 InUse bit (0x80)
        if (!write_cluster(chain[ci], blk.data(), blk.size())) return false;
    }
    return true;
}

bool ExfatFs::update_entry_stream(uint32_t parent_clus,
                                  uint64_t parent_len,
                                  bool parent_nfc,
                                  uint32_t entry_idx,
                                  uint8_t sec_cnt,
                                  uint32_t first_cluster,
                                  uint64_t valid_len,
                                  uint64_t data_len,
                                  bool no_fat_chain) {
    if (is_readonly()) return false;
    std::vector<uint32_t> chain = get_cluster_chain(parent_clus, parent_len, parent_nfc);
    const uint32_t per_clus = cluster_bytes_ / 32u;
    const uint32_t total_slots = static_cast<uint32_t>(sec_cnt) + 1u;
    std::vector<uint8_t> set_bytes(static_cast<size_t>(total_slots) * 32u, 0);

    for (uint32_t i = 0; i < total_slots; ++i) {
        const uint32_t abs_idx = entry_idx + i;
        const uint32_t ci = abs_idx / per_clus;
        const uint32_t si = abs_idx % per_clus;
        if (ci >= chain.size()) return false;
        std::vector<uint8_t> blk;
        if (!read_cluster(chain[ci], &blk)) return false;
        std::memcpy(set_bytes.data() + i * 32u, blk.data() + si * 32u, 32u);
    }

    const uint32_t ts = current_exfat_timestamp();
    wr32(set_bytes.data() + 12, ts); // mod_ts
    wr32(set_bytes.data() + 16, ts); // acc_ts
    uint8_t *stream_e = set_bytes.data() + 32u;
    stream_e[1] = kFlagAllocationPossible | (no_fat_chain ? kFlagNoFatChain : 0u);
    wr64(stream_e + 8, valid_len);
    wr32(stream_e + 20, first_cluster);
    wr64(stream_e + 24, data_len);
    wr16(set_bytes.data() + 2, calc_entry_set_checksum(set_bytes.data(), total_slots));

    for (uint32_t i = 0; i < total_slots; ++i) {
        const uint32_t abs_idx = entry_idx + i;
        const uint32_t ci = abs_idx / per_clus;
        const uint32_t si = abs_idx % per_clus;
        std::vector<uint8_t> blk;
        if (!read_cluster(chain[ci], &blk)) return false;
        std::memcpy(blk.data() + si * 32u, set_bytes.data() + i * 32u, 32u);
        if (!write_cluster(chain[ci], blk.data(), blk.size())) return false;
    }
    return true;
}

int ExfatFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    DirItem item{};
    const int rc = resolve_path(path, nullptr, &item);
    if (rc != 0) return rc;
    if (out) {
        *out = {};
        out->is_dir = (item.file_attr & kAttrDirectory) != 0;
        out->size = out->is_dir ? 0 : item.data_length;
        out->mode = out->is_dir ? (0040000u | 0755u) : (0100000u | 0644u);
        if (item.file_attr & kAttrReadOnly)
            out->mode &= ~0222u;
        out->ino = item.first_cluster;
        out->atime_ns = exfat_timestamp_to_ns(item.acc_ts);
        out->mtime_ns = exfat_timestamp_to_ns(item.mod_ts);
        out->ctime_ns = exfat_timestamp_to_ns(item.crt_ts);
    }
    return 0;
}

int ExfatFs::open(const char *path, bool writeable, void **fh_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (writeable && is_readonly()) return EROFS;
    DirItem parent{}, item{};
    const int rc = resolve_path(path, &parent, &item);
    if (rc != 0) return rc;
    if (item.file_attr & kAttrDirectory)
        return EISDIR;

    auto *h = new ExfatOpenHandle();
    h->writeable = writeable;
    h->no_fat_chain = item.no_fat_chain;
    h->first_cluster = item.first_cluster;
    h->valid_data_length = item.valid_data_length;
    h->data_length = item.data_length;
    h->parent_cluster = parent.first_cluster;
    h->parent_no_fat_chain = parent.no_fat_chain;
    h->parent_data_length = parent.data_length;
    h->entry_index = item.entry_index;
    h->secondary_count = item.secondary_count;
    *fh_out = h;
    return 0;
}

int ExfatFs::create(const char *path, uint32_t mode, void **fh_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    DirItem parent{};
    std::string leaf;
    const int rc = resolve_parent(path, &parent, &leaf);
    if (rc != 0) return rc;

    DirItem existing{};
    if (find_in_dir(parent.first_cluster, parent.data_length, parent.no_fat_chain, leaf, &existing))
        return EEXIST;

    const uint16_t attr = static_cast<uint16_t>(kAttrArchive | ((mode & 0222u) == 0 ? kAttrReadOnly : 0u));
    uint32_t entry_idx = 0;
    uint8_t sec_cnt = 0;
    if (!add_dir_entry(&parent, leaf, attr, 0, 0, 0, true, &entry_idx, &sec_cnt))
        return ENOSPC;

    auto *h = new ExfatOpenHandle();
    h->writeable = true;
    h->no_fat_chain = true;
    h->first_cluster = 0;
    h->valid_data_length = 0;
    h->data_length = 0;
    h->parent_cluster = parent.first_cluster;
    h->parent_no_fat_chain = parent.no_fat_chain;
    h->parent_data_length = parent.data_length;
    h->entry_index = entry_idx;
    h->secondary_count = sec_cnt;
    *fh_out = h;
    return 0;
}

int ExfatFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<ExfatOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (offset >= h->data_length || size == 0 || h->first_cluster < 2)
        return 0;

    const size_t avail = static_cast<size_t>(std::min<uint64_t>(size, h->data_length - offset));
    std::vector<uint32_t> local_chain;
    const std::vector<uint32_t> *chain_ptr = nullptr;
    if (!h->no_fat_chain) {
        if (is_readonly()) {
            if (!h->has_cached_chain) {
                h->cached_chain = get_cluster_chain(h->first_cluster, h->data_length, false);
                h->has_cached_chain = true;
            }
            chain_ptr = &h->cached_chain;
        } else {
            local_chain = get_cluster_chain(h->first_cluster, h->data_length, false);
            chain_ptr = &local_chain;
        }
    }
    const size_t total_clusters = h->no_fat_chain
        ? static_cast<size_t>((h->data_length + cluster_bytes_ - 1ull) / cluster_bytes_)
        : chain_ptr->size();
    auto cluster_at = [&](size_t idx) -> uint32_t {
        return h->no_fat_chain
            ? static_cast<uint32_t>(h->first_cluster + static_cast<uint32_t>(idx))
            : (*chain_ptr)[idx];
    };

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < avail) {
        const uint64_t pos = offset + done;
        const size_t ci = static_cast<size_t>(pos / cluster_bytes_);
        const uint32_t in_clus = static_cast<uint32_t>(pos % cluster_bytes_);
        if (ci >= total_clusters) break;
        const size_t first_take = std::min<size_t>(avail - done, cluster_bytes_ - in_clus);
        if (pos >= h->valid_data_length) {
            std::memset(dst + done, 0, first_take);
            done += first_take;
        } else {
            const uint32_t clus = cluster_at(ci);
            if (clus < 2 || clus >= cluster_count_ + 2) return EIO;
            // 在 valid_data_length 范围内合并连续簇，零临时 vector 分配直接 pread
            const size_t max_valid = static_cast<size_t>(
                std::min<uint64_t>(avail - done, h->valid_data_length - pos));
            size_t run_take = std::min<size_t>(first_take, max_valid);
            size_t next_ci = ci + 1u;
            uint32_t expect_clus = clus + 1u;
            while (run_take < max_valid &&
                   next_ci < total_clusters &&
                   expect_clus < cluster_count_ + 2 &&
                   run_take < 1024u * 1024u) {
                if (cluster_at(next_ci) != expect_clus)
                    break;
                const size_t step = std::min<size_t>(max_valid - run_take, cluster_bytes_);
                run_take += step;
                ++next_ci;
                ++expect_clus;
            }
            if (!port_->pread(dst + done, run_take, cluster_offset(clus) + in_clus))
                return EIO;
            done += run_take;
        }
    }
    if (bytes_read) *bytes_read = done;
    return 0;
}

int ExfatFs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!fh) return EBADF;
    auto *h = static_cast<ExfatOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly() || !h->writeable) return EROFS;
    if (size == 0) return 0;

    if (offset > (std::numeric_limits<uint64_t>::max)() - size) return EFBIG;
    const uint64_t end_pos = offset + size;
    const uint64_t needed64 = (end_pos / cluster_bytes_) + ((end_pos % cluster_bytes_) != 0 ? 1ull : 0ull);
    if (needed64 > cluster_count_) return ENOSPC;
    const uint32_t needed_clusters = static_cast<uint32_t>(needed64);
    std::vector<uint32_t> chain = get_cluster_chain(h->first_cluster, h->data_length, h->no_fat_chain);

    while (chain.size() < needed_clusters) {
        const uint32_t prev = chain.empty() ? 0u : chain.back();
        bool contig = false;
        const uint32_t nc = alloc_cluster(prev, &contig);
        if (nc == 0) return ENOSPC;

        if (chain.empty()) {
            h->first_cluster = nc;
            h->no_fat_chain = true;
        } else {
            if (h->no_fat_chain && !contig) {
                if (!materialize_fat_chain(h->first_cluster, static_cast<uint32_t>(chain.size())))
                    return EIO;
                h->no_fat_chain = false;
            }
            if (!h->no_fat_chain) {
                if (!write_fat(prev, nc) || !write_fat(nc, kExfatEoc))
                    return EIO;
            }
        }
        chain.push_back(nc);
    }

    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t pos = offset + done;
        const size_t ci = static_cast<size_t>(pos / cluster_bytes_);
        const uint32_t in_clus = static_cast<uint32_t>(pos % cluster_bytes_);
        const size_t put = std::min<size_t>(size - done, cluster_bytes_ - in_clus);
        std::vector<uint8_t> blk;
        if (in_clus != 0 || put < cluster_bytes_) {
            if (!read_cluster(chain[ci], &blk)) return EIO;
        } else {
            blk.resize(cluster_bytes_);
        }
        std::memcpy(blk.data() + in_clus, src + done, put);
        if (!write_cluster(chain[ci], blk.data(), blk.size())) return EIO;
        done += put;
    }

    if (end_pos > h->data_length)
        h->data_length = end_pos;
    if (end_pos > h->valid_data_length)
        h->valid_data_length = end_pos;

    if (!update_entry_stream(h->parent_cluster, h->parent_data_length, h->parent_no_fat_chain,
                             h->entry_index, h->secondary_count,
                             h->first_cluster, h->valid_data_length, h->data_length,
                             h->no_fat_chain))
        return EIO;

    if (bytes_written) *bytes_written = done;
    return 0;
}

int ExfatFs::close(void *fh) {
    if (!fh) return 0;
    delete static_cast<ExfatOpenHandle *>(fh);
    return 0;
}

int ExfatFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    DirItem dir{};
    const int rc = resolve_path(path, nullptr, &dir);
    if (rc != 0) return rc;
    if ((dir.file_attr & kAttrDirectory) == 0)
        return ENOTDIR;

    std::vector<DirItem> items;
    if (!list_dir(dir.first_cluster, dir.data_length, dir.no_fat_chain, &items))
        return EIO;

    out->clear();
    for (const auto &it : items) {
        plyfs::PosixDirEntry de;
        de.name = it.utf8_name;
        de.ino = it.first_cluster;
        de.is_dir = (it.file_attr & kAttrDirectory) != 0;
        de.mode = de.is_dir ? (0040000u | 0755u) : (0100000u | 0644u);
        if (it.file_attr & kAttrReadOnly)
            de.mode &= ~0222u;
        de.size = de.is_dir ? 0 : it.data_length;
        de.atime_ns = exfat_timestamp_to_ns(it.acc_ts);
        de.mtime_ns = exfat_timestamp_to_ns(it.mod_ts);
        de.ctime_ns = exfat_timestamp_to_ns(it.crt_ts);
        out->push_back(std::move(de));
    }
    return 0;
}

int ExfatFs::mkdir(const char *path, uint32_t mode) {
    (void)mode;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    DirItem parent{};
    std::string leaf;
    const int rc = resolve_parent(path, &parent, &leaf);
    if (rc != 0) return rc;

    DirItem existing{};
    if (find_in_dir(parent.first_cluster, parent.data_length, parent.no_fat_chain, leaf, &existing))
        return EEXIST;

    bool contig = false;
    const uint32_t dclus = alloc_cluster(0, &contig);
    if (dclus == 0) return ENOSPC;

    if (!add_dir_entry(&parent, leaf, kAttrDirectory, dclus,
                       cluster_bytes_, cluster_bytes_, true, nullptr, nullptr)) {
        free_clusters(dclus, cluster_bytes_, true);
        return ENOSPC;
    }
    return 0;
}

int ExfatFs::unlink(const char *path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    DirItem parent{}, item{};
    const int rc = resolve_path(path, &parent, &item);
    if (rc != 0) return rc;
    if (item.file_attr & kAttrDirectory)
        return EISDIR;
    if (!mark_entry_deleted(parent, item.entry_index, item.secondary_count))
        return EIO;
    free_clusters(item.first_cluster, item.data_length, item.no_fat_chain);
    return 0;
}

int ExfatFs::rmdir(const char *path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    DirItem parent{}, item{};
    const int rc = resolve_path(path, &parent, &item);
    if (rc != 0) return rc;
    if ((item.file_attr & kAttrDirectory) == 0)
        return ENOTDIR;
    if (item.first_cluster == root_cluster_)
        return EBUSY;

    std::vector<DirItem> children;
    if (!list_dir(item.first_cluster, item.data_length, item.no_fat_chain, &children))
        return EIO;
    if (!children.empty())
        return ENOTEMPTY;

    if (!mark_entry_deleted(parent, item.entry_index, item.secondary_count))
        return EIO;
    free_clusters(item.first_cluster, item.data_length, item.no_fat_chain);
    return 0;
}

int ExfatFs::rename(const char *from, const char *to) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;

    DirItem from_parent{}, from_item{};
    int rc = resolve_path(from, &from_parent, &from_item);
    if (rc != 0) return rc;
    if (from_item.first_cluster == root_cluster_)
        return EINVAL;

    DirItem to_parent{};
    std::string to_leaf;
    rc = resolve_parent(to, &to_parent, &to_leaf);
    if (rc != 0) return rc;

    const bool same_parent = (from_parent.first_cluster == to_parent.first_cluster);
    const bool same_name_ci = equal_ci_u16(from_item.utf16_name, utf8_to_utf16(to_leaf));
    if (same_parent && same_name_ci && from_item.utf8_name == to_leaf)
        return 0;

    DirItem to_item{};
    if (find_in_dir(to_parent.first_cluster, to_parent.data_length,
                    to_parent.no_fat_chain, to_leaf, &to_item) &&
        !(same_parent && same_name_ci)) {
        const bool from_dir = (from_item.file_attr & kAttrDirectory) != 0;
        const bool to_dir = (to_item.file_attr & kAttrDirectory) != 0;
        if (from_dir != to_dir)
            return to_dir ? EISDIR : ENOTDIR;
        if (to_dir) {
            std::vector<DirItem> ch;
            if (!list_dir(to_item.first_cluster, to_item.data_length, to_item.no_fat_chain, &ch))
                return EIO;
            if (!ch.empty()) return ENOTEMPTY;
        }
        if (!mark_entry_deleted(to_parent, to_item.entry_index, to_item.secondary_count))
            return EIO;
        free_clusters(to_item.first_cluster, to_item.data_length, to_item.no_fat_chain);
    }

    if (!mark_entry_deleted(from_parent, from_item.entry_index, from_item.secondary_count))
        return EIO;

    if (!add_dir_entry(&to_parent, to_leaf, from_item.file_attr, from_item.first_cluster,
                       from_item.valid_data_length, from_item.data_length,
                       from_item.no_fat_chain, nullptr, nullptr))
        return ENOSPC;
    return 0;
}

int ExfatFs::truncate(const char *path, uint64_t size) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (is_readonly()) return EROFS;
    DirItem parent{}, item{};
    const int rc = resolve_path(path, &parent, &item);
    if (rc != 0) return rc;
    if (item.file_attr & kAttrDirectory) return EISDIR;

    if (size == item.data_length) return 0;
    if (size < item.data_length) {
        const uint64_t keep64 = (size / cluster_bytes_) + ((size % cluster_bytes_) != 0 ? 1ull : 0ull);
        const uint32_t keep = static_cast<uint32_t>(std::min<uint64_t>(keep64, cluster_count_));
        std::vector<uint32_t> chain = get_cluster_chain(
            item.first_cluster, item.data_length, item.no_fat_chain);
        for (size_t i = keep; i < chain.size(); ++i) {
            set_cluster_bitmap(chain[i], false);
            if (!item.no_fat_chain) write_fat(chain[i], 0);
        }
        if (keep == 0) {
            item.first_cluster = 0;
            item.no_fat_chain = true;
        } else if (!item.no_fat_chain && keep <= chain.size()) {
            write_fat(chain[keep - 1u], kExfatEoc);
        }
        const uint64_t new_valid = std::min(item.valid_data_length, size);
        return update_entry_stream(parent.first_cluster, parent.data_length, parent.no_fat_chain,
                                   item.entry_index, item.secondary_count,
                                   item.first_cluster, new_valid, size, item.no_fat_chain)
                   ? 0
                   : EIO;
    }

    // 扩大文件：按需追加簇
    const uint64_t needed64 = (size / cluster_bytes_) + ((size % cluster_bytes_) != 0 ? 1ull : 0ull);
    if (needed64 > cluster_count_) return ENOSPC;
    const uint32_t needed = static_cast<uint32_t>(needed64);
    std::vector<uint32_t> chain = get_cluster_chain(
        item.first_cluster, item.data_length, item.no_fat_chain);
    while (chain.size() < needed) {
        const uint32_t prev = chain.empty() ? 0u : chain.back();
        bool contig = false;
        const uint32_t nc = alloc_cluster(prev, &contig);
        if (nc == 0) return ENOSPC;
        if (chain.empty()) {
            item.first_cluster = nc;
            item.no_fat_chain = true;
        } else {
            if (item.no_fat_chain && !contig) {
                if (!materialize_fat_chain(item.first_cluster, static_cast<uint32_t>(chain.size())))
                    return EIO;
                item.no_fat_chain = false;
            }
            if (!item.no_fat_chain) {
                if (!write_fat(prev, nc) || !write_fat(nc, kExfatEoc))
                    return EIO;
            }
        }
        chain.push_back(nc);
    }
    return update_entry_stream(parent.first_cluster, parent.data_length, parent.no_fat_chain,
                               item.entry_index, item.secondary_count,
                               item.first_cluster, item.valid_data_length, size, item.no_fat_chain)
               ? 0
               : EIO;
}

bool ExfatFs::format_image(const std::wstring &image_path,
                           uint64_t size_bytes,
                           const std::string &volume_label,
                           std::string *error_out) {
    constexpr uint32_t kSecSize = 512u;
    constexpr uint32_t kSpc = 8u; // 4 KiB clusters
    constexpr uint32_t kClusBytes = kSecSize * kSpc;

    if (size_bytes < 4ull * 1024ull * 1024ull) {
        if (error_out) *error_out = "exFAT image must be >= 4 MiB";
        return false;
    }
    const uint64_t vol_len_sec = size_bytes / kSecSize;
    constexpr uint32_t kFatOffsetSec = 24u;
    const uint32_t est_clusters = static_cast<uint32_t>((vol_len_sec - 64u) / kSpc);
    const uint32_t fat_len_sec = ((est_clusters + 2u) * 4u + kSecSize - 1u) / kSecSize;
    const uint32_t heap_off_sec = ((kFatOffsetSec + fat_len_sec + kSpc - 1u) / kSpc) * kSpc;
    const uint32_t clus_count = static_cast<uint32_t>((vol_len_sec - heap_off_sec) / kSpc);
    if (clus_count < 16u) {
        if (error_out) *error_out = "too few clusters for exFAT";
        return false;
    }

    // Create zeroed file
    {
#ifdef _WIN32
        FILE *fp = _wfopen(image_path.c_str(), L"wb");
#else
        std::string u8;
        for (wchar_t ch : image_path) {
            const uint32_t cp = static_cast<uint32_t>(ch);
            if (cp < 0x80u) u8.push_back(static_cast<char>(cp));
            else if (cp < 0x800u) {
                u8.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else if (cp < 0x10000u) {
                u8.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else {
                u8.push_back(static_cast<char>(0xF0u | (cp >> 18)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                u8.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
        }
        FILE *fp = std::fopen(u8.c_str(), "wb");
#endif
        if (!fp) {
            if (error_out) *error_out = "failed creating exFAT image";
            return false;
        }
        std::vector<uint8_t> zeros(kClusBytes, 0);
        const uint64_t chunks = (vol_len_sec * kSecSize) / kClusBytes;
        for (uint64_t i = 0; i < chunks; ++i) {
            if (fwrite(zeros.data(), 1, zeros.size(), fp) != zeros.size()) {
                fclose(fp);
                if (error_out) *error_out = "failed zeroing exFAT image";
                return false;
            }
        }
        fclose(fp);
    }

    unionfs_backends::FileBlockImagePort port(image_path, false);
    if (!port.is_open()) {
        if (error_out) *error_out = "failed reopening exFAT image";
        return false;
    }

    constexpr uint32_t kBitmapClus = 2u;
    const uint64_t bitmap_len = (clus_count + 7u) / 8u;
    const uint32_t bitmap_clus_cnt =
        static_cast<uint32_t>((bitmap_len + kClusBytes - 1u) / kClusBytes);
    const uint32_t actual_upcase_clus = kBitmapClus + bitmap_clus_cnt;
    const uint32_t actual_root_clus = actual_upcase_clus + 1u;

    // Boot region (sectors 0..10)
    std::vector<uint8_t> boot_region(11u * kSecSize, 0);
    uint8_t *b = boot_region.data();
    b[0] = 0xEB; b[1] = 0x76; b[2] = 0x90;
    std::memcpy(b + 3, "EXFAT   ", 8);
    wr64(b + 64, 0);
    wr64(b + 72, vol_len_sec);
    wr32(b + 80, kFatOffsetSec);
    wr32(b + 84, fat_len_sec);
    wr32(b + 88, heap_off_sec);
    wr32(b + 92, clus_count);
    wr32(b + 96, actual_root_clus);
    wr32(b + 100, 0x20261125u);
    wr16(b + 104, 0x0100u); // rev 1.00
    b[108] = 9; // 512B sector
    b[109] = 3; // 8 sectors per cluster = 4096B
    b[110] = 1; // 1 FAT
    b[111] = 0x80;
    b[510] = 0x55; b[511] = 0xAA;
    for (uint32_t s = 1; s <= 8; ++s) {
        b[s * kSecSize + 510] = 0x55;
        b[s * kSecSize + 511] = 0xAA;
    }

    const uint32_t boot_sum = calc_boot_checksum(boot_region.data(), kSecSize);
    std::vector<uint8_t> checksum_sec(kSecSize, 0);
    for (uint32_t i = 0; i < kSecSize; i += 4)
        wr32(checksum_sec.data() + i, boot_sum);

    // FAT entries for special clusters & root
    std::vector<uint8_t> fat_head(kClusBytes, 0);
    wr32(fat_head.data() + 0, 0xFFFFFFF8u);
    wr32(fat_head.data() + 4, 0xFFFFFFFFu);
    for (uint32_t i = 0; i < bitmap_clus_cnt; ++i) {
        const uint32_t c = kBitmapClus + i;
        wr32(fat_head.data() + c * 4u,
             (i + 1u < bitmap_clus_cnt) ? (c + 1u) : kExfatEoc);
    }
    wr32(fat_head.data() + actual_upcase_clus * 4u, kExfatEoc);
    wr32(fat_head.data() + actual_root_clus * 4u, kExfatEoc);

    // Allocation bitmap: mark clusters 2..actual_root_clus used
    std::vector<uint8_t> bmp(static_cast<size_t>(bitmap_clus_cnt) * kClusBytes, 0);
    for (uint32_t c = 2; c <= actual_root_clus; ++c) {
        const uint32_t bit = c - 2u;
        bmp[bit / 8u] |= static_cast<uint8_t>(1u << (bit % 8u));
    }

    // Minimal Up-case table (ASCII 0..127)
    std::vector<uint8_t> upcase(256, 0);
    for (uint16_t ch = 0; ch < 128; ++ch)
        wr16(upcase.data() + ch * 2u, upcase_u16(ch));
    const uint32_t upcase_sum = calc_table_checksum(upcase.data(), upcase.size());

    // Root directory entries: VolumeLabel(0x83), Bitmap(0x81), Upcase(0x82)
    std::vector<uint8_t> root_dir(kClusBytes, 0);
    // 0x83 Volume label
    root_dir[0] = kEntryVolumeLabel;
    const std::vector<uint16_t> lbl = utf8_to_utf16(volume_label);
    root_dir[1] = static_cast<uint8_t>(std::min<size_t>(lbl.size(), 11));
    for (size_t i = 0; i < root_dir[1]; ++i)
        wr16(root_dir.data() + 2 + i * 2, lbl[i]);
    // 0x81 Allocation Bitmap
    uint8_t *be = root_dir.data() + 32;
    be[0] = kEntryBitmap;
    wr32(be + 20, kBitmapClus);
    wr64(be + 24, bitmap_len);
    // 0x82 Up-case Table
    uint8_t *ue = root_dir.data() + 64;
    ue[0] = kEntryUpcase;
    wr32(ue + 4, upcase_sum);
    wr32(ue + 20, actual_upcase_clus);
    wr64(ue + 24, upcase.size());

    auto clus_off = [&](uint32_t c) -> uint64_t {
        return static_cast<uint64_t>(heap_off_sec + (c - 2u) * kSpc) * kSecSize;
    };

    const bool ok =
        port.pwrite(boot_region.data(), boot_region.size(), 0) &&
        port.pwrite(checksum_sec.data(), checksum_sec.size(), 11u * kSecSize) &&
        port.pwrite(boot_region.data(), boot_region.size(), 12u * kSecSize) &&
        port.pwrite(checksum_sec.data(), checksum_sec.size(), 23u * kSecSize) &&
        port.pwrite(fat_head.data(), fat_head.size(), static_cast<uint64_t>(kFatOffsetSec) * kSecSize) &&
        port.pwrite(bmp.data(), bmp.size(), clus_off(kBitmapClus)) &&
        port.pwrite(upcase.data(), upcase.size(), clus_off(actual_upcase_clus)) &&
        port.pwrite(root_dir.data(), root_dir.size(), clus_off(actual_root_clus)) &&
        port.flush();
    if (!ok && error_out) *error_out = "failed writing exFAT metadata";
    return ok;
}

bool ExfatFs::verify_consistency(std::string *error_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) {
        if (error_out) *error_out = "exFAT image not loaded";
        return false;
    }
    std::vector<uint8_t> main_boot(11u * sector_size_), main_sum(sector_size_);
    std::vector<uint8_t> bk_boot(11u * sector_size_), bk_sum(sector_size_);
    if (!port_->pread(main_boot.data(), main_boot.size(), 0) ||
        !port_->pread(main_sum.data(), main_sum.size(), 11u * sector_size_) ||
        !port_->pread(bk_boot.data(), bk_boot.size(), 12u * sector_size_) ||
        !port_->pread(bk_sum.data(), bk_sum.size(), 23u * sector_size_)) {
        if (error_out) *error_out = "failed reading boot regions";
        return false;
    }
    const uint32_t expected_sum = calc_boot_checksum(main_boot.data(), sector_size_);
    if (rd32(main_sum.data()) != expected_sum || rd32(bk_sum.data()) != expected_sum) {
        if (error_out) *error_out = "boot checksum mismatch";
        return false;
    }
    return true;
}

} // namespace exfat_backend
