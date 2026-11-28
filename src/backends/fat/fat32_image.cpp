#include "fat32_image.h"

#include <windows.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cwctype>
#include <unordered_set>

namespace fat_backend {
namespace {

constexpr uint32_t kFat32Mask = 0x0FFFFFFFu;
constexpr uint32_t kFat32EocMin = 0x0FFFFFF8u;
constexpr uint32_t kFat32EocMark = 0x0FFFFFFFu;
constexpr uint32_t kFat32Bad = 0x0FFFFFF7u;
constexpr uint32_t kMaxFatDirBytes = 64u * 1024u * 1024u;

constexpr uint8_t kAttrReadOnly = 0x01;
constexpr uint8_t kAttrHidden = 0x02;
constexpr uint8_t kAttrSystem = 0x04;
constexpr uint8_t kAttrVolumeId = 0x08;
constexpr uint8_t kAttrDirectory = 0x10;
constexpr uint8_t kAttrArchive = 0x20;
constexpr uint8_t kAttrLfn = 0x0F;

uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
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

uint8_t lfn_checksum(const uint8_t *sfn11) noexcept {
    uint8_t sum = 0;
    for (int i = 0; i < 11; ++i) {
        sum = static_cast<uint8_t>(((sum & 1u) ? 0x80u : 0u) + (sum >> 1u) + sfn11[i]);
    }
    return sum;
}

void current_dos_datetime(uint16_t *dos_date, uint16_t *dos_time) noexcept {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const uint16_t y = st.wYear >= 1980 ? static_cast<uint16_t>(st.wYear - 1980) : 0;
    *dos_date = static_cast<uint16_t>(((y & 0x7Fu) << 9) |
                                      ((st.wMonth & 0x0Fu) << 5) |
                                      (st.wDay & 0x1Fu));
    *dos_time = static_cast<uint16_t>(((st.wHour & 0x1Fu) << 11) |
                                      ((st.wMinute & 0x3Fu) << 5) |
                                      ((st.wSecond / 2) & 0x1Fu));
}

uint64_t dos_datetime_to_filetime(uint16_t date, uint16_t time) noexcept {
    if (date == 0)
        return 0;
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(1980 + ((date >> 9) & 0x7Fu));
    st.wMonth = static_cast<WORD>((date >> 5) & 0x0Fu);
    st.wDay = static_cast<WORD>(date & 0x1Fu);
    st.wHour = static_cast<WORD>((time >> 11) & 0x1Fu);
    st.wMinute = static_cast<WORD>((time >> 5) & 0x3Fu);
    st.wSecond = static_cast<WORD>((time & 0x1Fu) * 2);
    FILETIME local_ft{};
    FILETIME utc_ft{};
    if (!SystemTimeToFileTime(&st, &local_ft))
        return 0;
    if (!LocalFileTimeToFileTime(&local_ft, &utc_ft))
        utc_ft = local_ft;
    return (static_cast<uint64_t>(utc_ft.dwHighDateTime) << 32) | utc_ft.dwLowDateTime;
}

std::wstring decode_sfn_name(const uint8_t *sfn11) {
    int base_len = 8;
    while (base_len > 0 && sfn11[base_len - 1] == ' ')
        --base_len;
    int ext_len = 3;
    while (ext_len > 0 && sfn11[8 + ext_len - 1] == ' ')
        --ext_len;
    std::wstring out;
    for (int i = 0; i < base_len; ++i) {
        uint8_t c = sfn11[i];
        if (i == 0 && c == 0x05) c = 0xE5;
        out.push_back(static_cast<wchar_t>(c));
    }
    if (ext_len > 0) {
        out.push_back(L'.');
        for (int i = 0; i < ext_len; ++i) {
            out.push_back(static_cast<wchar_t>(sfn11[8 + i]));
        }
    }
    return out;
}

bool is_valid_sfn_char(wchar_t ch) noexcept {
    if (ch >= L'A' && ch <= L'Z') return true;
    if (ch >= L'0' && ch <= L'9') return true;
    switch (ch) {
    case L'$': case L'%': case L'\'': case L'-': case L'_': case L'@':
    case L'~': case L'`': case L'!': case L'(': case L')': case L'{':
    case L'}': case L'^': case L'#': case L'&':
        return true;
    default:
        return false;
    }
}

void build_sfn_candidate(const std::wstring &name, int suffix_num, uint8_t out11[11]) {
    std::memset(out11, ' ', 11);
    std::wstring base;
    std::wstring ext;
    const size_t dot = name.rfind(L'.');
    if (dot != std::wstring::npos && dot > 0) {
        base = name.substr(0, dot);
        ext = name.substr(dot + 1);
    } else {
        base = name;
    }
    auto sanitize = [](const std::wstring &src, size_t max_len) {
        std::string res;
        for (wchar_t ch : src) {
            if (ch == L' ' || ch == L'.') continue;
            wchar_t up = static_cast<wchar_t>(std::towupper(ch));
            if (is_valid_sfn_char(up)) {
                res.push_back(static_cast<char>(up));
            } else {
                res.push_back('_');
            }
            if (res.size() >= max_len) break;
        }
        return res;
    };

    std::string b = sanitize(base, 8);
    std::string e = sanitize(ext, 3);
    if (b.empty()) b = "FILE";

    if (suffix_num > 0) {
        std::string tail = "~" + std::to_string(suffix_num);
        if (b.size() + tail.size() > 8) {
            b.resize(8 - tail.size());
        }
        b += tail;
    }
    for (size_t i = 0; i < b.size() && i < 8; ++i)
        out11[i] = static_cast<uint8_t>(b[i]);
    for (size_t i = 0; i < e.size() && i < 3; ++i)
        out11[8 + i] = static_cast<uint8_t>(e[i]);
}

bool needs_lfn(const std::wstring &name, const uint8_t sfn11[11]) {
    const std::wstring sfn_decoded = decode_sfn_name(sfn11);
    return name != sfn_decoded;
}

void write_lfn_slot(uint8_t *slot,
                    uint8_t ord,
                    const wchar_t *chars13,
                    uint8_t chksum) noexcept {
    std::memset(slot, 0xFF, 32);
    slot[0] = ord;
    slot[11] = kAttrLfn;
    slot[12] = 0;
    slot[13] = chksum;
    slot[26] = 0;
    slot[27] = 0;
    auto put_u16 = [&](size_t off, uint16_t v) {
        slot[off] = static_cast<uint8_t>(v & 0xFFu);
        slot[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    };
    const size_t offsets[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    bool ended = false;
    for (int i = 0; i < 13; ++i) {
        if (!ended) {
            uint16_t u = static_cast<uint16_t>(chars13[i]);
            put_u16(offsets[i], u);
            if (u == 0) ended = true;
        }
    }
}

void make_dot_entry(uint8_t *slot,
                    const char *name11,
                    uint32_t cluster,
                    uint16_t crt_date,
                    uint16_t crt_time) noexcept {
    std::memset(slot, 0, 32);
    std::memcpy(slot, name11, 11);
    slot[11] = kAttrDirectory;
    wr16(slot + 14, crt_time);
    wr16(slot + 16, crt_date);
    wr16(slot + 18, crt_date);
    wr16(slot + 20, static_cast<uint16_t>((cluster >> 16) & 0xFFFFu));
    wr16(slot + 22, crt_time);
    wr16(slot + 24, crt_date);
    wr16(slot + 26, static_cast<uint16_t>(cluster & 0xFFFFu));
    wr32(slot + 28, 0);
}

} // namespace

Fat32Image::Fat32Image(const std::wstring &image_path, bool readonly)
    : image_path_(image_path), readonly_(readonly) {
    const DWORD access = readonly_ ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE);
    const DWORD share = FILE_SHARE_READ | (readonly_ ? FILE_SHARE_WRITE : 0);
    HANDLE h = CreateFileW(image_path_.c_str(), access, share, nullptr,
                           OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return;
    file_handle_ = h;
    if (!load_bpb()) {
        CloseHandle(h);
        file_handle_ = nullptr;
        return;
    }
    loaded_ = true;
}

Fat32Image::~Fat32Image() {
    std::lock_guard<std::mutex> lk(mu_);
    if (file_handle_) {
        if (loaded_ && !readonly_) {
            update_fsinfo();
            FlushFileBuffers(static_cast<HANDLE>(file_handle_));
        }
        CloseHandle(static_cast<HANDLE>(file_handle_));
        file_handle_ = nullptr;
    }
}

bool Fat32Image::read_at(uint64_t offset, void *buf, size_t size) {
    if (!file_handle_) return false;
    if (size == 0) return true;
    HANDLE h = static_cast<HANDLE>(file_handle_);
    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN))
        return false;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, 64u * 1024u * 1024u));
        DWORD rd = 0;
        if (!ReadFile(h, dst + done, chunk, &rd, nullptr) || rd == 0)
            return false;
        done += rd;
    }
    return true;
}

bool Fat32Image::write_at(uint64_t offset, const void *buf, size_t size) {
    if (!file_handle_ || readonly_) return false;
    if (size == 0) return true;
    HANDLE h = static_cast<HANDLE>(file_handle_);
    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN))
        return false;
    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, 64u * 1024u * 1024u));
        DWORD wr = 0;
        if (!WriteFile(h, src + done, chunk, &wr, nullptr) || wr != chunk)
            return false;
        done += wr;
    }
    return true;
}

bool Fat32Image::load_bpb() {
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(static_cast<HANDLE>(file_handle_), &fsz) || fsz.QuadPart < 512)
        return false;
    image_size_bytes_ = static_cast<uint64_t>(fsz.QuadPart);

    uint8_t bpb[512] = {};
    if (!read_at(0, bpb, sizeof(bpb)))
        return false;
    if (bpb[510] != 0x55 || bpb[511] != 0xAA)
        return false;
    if (std::memcmp(bpb + 82, "FAT32   ", 8) != 0)
        return false;

    bytes_per_sector_ = rd16(bpb + 11);
    sectors_per_cluster_ = bpb[13];
    reserved_sectors_ = rd16(bpb + 14);
    num_fats_ = bpb[16];
    const uint16_t root_ent_cnt = rd16(bpb + 17);
    const uint16_t fat_sz16 = rd16(bpb + 22);
    total_sectors_ = rd16(bpb + 19) != 0 ? rd16(bpb + 19) : rd32(bpb + 32);
    fat_size_sectors_ = fat_sz16 != 0 ? fat_sz16 : rd32(bpb + 36);
    root_cluster_ = rd32(bpb + 44) & kFat32Mask;
    fsinfo_sector_ = rd16(bpb + 48);

    if (bytes_per_sector_ < 512u || bytes_per_sector_ > 4096u ||
        (bytes_per_sector_ & (bytes_per_sector_ - 1u)) != 0)
        return false;
    if (sectors_per_cluster_ == 0u || sectors_per_cluster_ > 128u ||
        (sectors_per_cluster_ & (sectors_per_cluster_ - 1u)) != 0)
        return false;
    if (root_ent_cnt != 0 || num_fats_ == 0 || num_fats_ > 4 ||
        fat_size_sectors_ == 0 || reserved_sectors_ == 0)
        return false;

    const uint64_t data_start64 = static_cast<uint64_t>(reserved_sectors_) +
                                  static_cast<uint64_t>(num_fats_) * fat_size_sectors_;
    if (data_start64 >= total_sectors_ || data_start64 > 0xFFFFFFFFULL)
        return false;
    const uint64_t total_img_bytes = static_cast<uint64_t>(total_sectors_) * bytes_per_sector_;
    if (total_img_bytes > image_size_bytes_)
        return false;
    data_start_sector_ = static_cast<uint32_t>(data_start64);

    const uint32_t data_sectors = total_sectors_ - data_start_sector_;
    cluster_count_ = data_sectors / sectors_per_cluster_;
    if (cluster_count_ < 65525u || cluster_count_ > 0x0FFFFFF0u ||
        root_cluster_ < 2u || root_cluster_ >= cluster_count_ + 2u)
        return false;

    cluster_bytes_ = static_cast<uint32_t>(bytes_per_sector_) * sectors_per_cluster_;

    if (fsinfo_sector_ > 0 && fsinfo_sector_ < reserved_sectors_) {
        std::vector<uint8_t> fsi(bytes_per_sector_, 0);
        if (read_at(static_cast<uint64_t>(fsinfo_sector_) * bytes_per_sector_,
                    fsi.data(), fsi.size())) {
            if (rd32(fsi.data()) == 0x41615252u &&
                rd32(fsi.data() + 484) == 0x61417272u) {
                free_count_ = rd32(fsi.data() + 488);
                next_free_ = rd32(fsi.data() + 492);
                if (next_free_ < 2 || next_free_ >= cluster_count_ + 2)
                    next_free_ = 2;
            }
        }
    }
    return true;
}

uint64_t Fat32Image::cluster_offset(uint32_t cluster) const noexcept {
    return static_cast<uint64_t>(data_start_sector_ +
                                 static_cast<uint64_t>(cluster - 2) * sectors_per_cluster_) *
           bytes_per_sector_;
}

bool Fat32Image::read_cluster(uint32_t cluster, std::vector<uint8_t> *out) {
    if (cluster < 2 || cluster >= cluster_count_ + 2)
        return false;
    out->resize(cluster_bytes_);
    return read_at(cluster_offset(cluster), out->data(), cluster_bytes_);
}

bool Fat32Image::write_cluster(uint32_t cluster, const void *data, size_t size) {
    if (cluster < 2 || cluster >= cluster_count_ + 2 || size != cluster_bytes_)
        return false;
    return write_at(cluster_offset(cluster), data, size);
}

bool Fat32Image::zero_cluster(uint32_t cluster) {
    std::vector<uint8_t> zeros(cluster_bytes_, 0);
    return write_cluster(cluster, zeros.data(), zeros.size());
}

uint32_t Fat32Image::read_fat_entry(uint32_t cluster) {
    if (cluster >= cluster_count_ + 2)
        return kFat32EocMark;
    const uint64_t off = static_cast<uint64_t>(reserved_sectors_) * bytes_per_sector_ +
                         static_cast<uint64_t>(cluster) * 4u;
    uint8_t raw[4] = {};
    if (!read_at(off, raw, 4))
        return kFat32EocMark;
    return rd32(raw) & kFat32Mask;
}

bool Fat32Image::write_fat_entry(uint32_t cluster, uint32_t value) {
    if (readonly_ || cluster >= cluster_count_ + 2)
        return false;
    const uint64_t fat_bytes = static_cast<uint64_t>(fat_size_sectors_) * bytes_per_sector_;
    const uint64_t base = static_cast<uint64_t>(reserved_sectors_) * bytes_per_sector_ +
                          static_cast<uint64_t>(cluster) * 4u;
    uint8_t raw[4] = {};
    if (!read_at(base, raw, 4))
        return false;
    const uint32_t preserved_hi = rd32(raw) & ~kFat32Mask;
    wr32(raw, preserved_hi | (value & kFat32Mask));
    for (uint8_t f = 0; f < num_fats_; ++f) {
        if (!write_at(base + static_cast<uint64_t>(f) * fat_bytes, raw, 4))
            return false;
    }
    return true;
}

uint32_t Fat32Image::alloc_cluster(uint32_t prev_cluster) {
    if (readonly_) return 0;
    const uint32_t max_c = cluster_count_ + 2;
    uint32_t start = next_free_;
    if (start < 2 || start >= max_c) start = 2;

    for (uint32_t pass = 0; pass < 2; ++pass) {
        const uint32_t begin = (pass == 0) ? start : 2;
        const uint32_t end = (pass == 0) ? max_c : start;
        for (uint32_t c = begin; c < end; ++c) {
            if (read_fat_entry(c) == 0) {
                if (!write_fat_entry(c, kFat32EocMark))
                    return 0;
                if (prev_cluster >= 2) {
                    if (!write_fat_entry(prev_cluster, c)) {
                        write_fat_entry(c, 0);
                        return 0;
                    }
                }
                if (free_count_ != 0xFFFFFFFFu && free_count_ > 0)
                    --free_count_;
                next_free_ = (c + 1 < max_c) ? (c + 1) : 2;
                return c;
            }
        }
    }
    return 0;
}

bool Fat32Image::collect_cluster_chain(uint32_t start_cluster,
                                       size_t max_clusters,
                                       std::vector<uint32_t> *out) {
    out->clear();
    if (start_cluster < 2u || start_cluster >= cluster_count_ + 2u || max_clusters == 0u)
        return false;
    std::unordered_set<uint32_t> seen;
    uint32_t c = start_cluster;
    while (c >= 2u && c < cluster_count_ + 2u) {
        if (out->size() >= max_clusters || !seen.insert(c).second) {
            return false;
        }
        out->push_back(c);
        const uint32_t next = read_fat_entry(c);
        if (next >= kFat32EocMin || next == 0u || next == kFat32Bad) {
            return true;
        }
        c = next;
    }
    return true;
}

void Fat32Image::free_chain(uint32_t start_cluster) {
    std::vector<uint32_t> chain;
    std::unordered_set<uint32_t> seen;
    uint32_t c = start_cluster;
    const uint32_t max_c = cluster_count_ + 2u;
    while (c >= 2u && c < max_c && seen.insert(c).second && chain.size() < cluster_count_) {
        chain.push_back(c);
        const uint32_t next = read_fat_entry(c);
        if (next >= kFat32EocMin || next == 0u || next == kFat32Bad)
            break;
        c = next;
    }
    for (uint32_t clus : chain) {
        write_fat_entry(clus, 0);
        if (free_count_ != 0xFFFFFFFFu)
            ++free_count_;
        if (clus < next_free_)
            next_free_ = clus;
    }
}

void Fat32Image::update_fsinfo() {
    if (readonly_ || fsinfo_sector_ == 0 || fsinfo_sector_ >= reserved_sectors_)
        return;
    std::vector<uint8_t> fsi(bytes_per_sector_, 0);
    const uint64_t off = static_cast<uint64_t>(fsinfo_sector_) * bytes_per_sector_;
    if (!read_at(off, fsi.data(), fsi.size()))
        return;
    if (rd32(fsi.data()) != 0x41615252u || rd32(fsi.data() + 484) != 0x61417272u)
        return;
    wr32(fsi.data() + 488, free_count_);
    wr32(fsi.data() + 492, next_free_);
    write_at(off, fsi.data(), fsi.size());
}

void Fat32Image::flush() {
    std::lock_guard<std::mutex> lk(mu_);
    if (loaded_ && !readonly_ && file_handle_) {
        update_fsinfo();
        FlushFileBuffers(static_cast<HANDLE>(file_handle_));
    }
}

bool Fat32Image::is_valid_fat_name(const std::wstring &name) const {
    if (name.empty() || name.size() > 255)
        return false;
    if (name == L"." || name == L"..")
        return false;
    for (wchar_t c : name) {
        if (c < 0x20) return false;
        switch (c) {
        case L'"': case L'*': case L'/': case L':': case L'<':
        case L'>': case L'?': case L'\\': case L'|':
            return false;
        default:
            break;
        }
    }
    if (name.back() == L' ' || name.back() == L'.')
        return false;
    return true;
}

bool Fat32Image::split_path(const std::wstring &path, std::vector<std::wstring> *parts) const {
    parts->clear();
    std::wstring cur;
    for (wchar_t ch : path) {
        if (ch == L'\\' || ch == L'/') {
            if (!cur.empty()) {
                if (!is_valid_fat_name(cur)) return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) {
        if (!is_valid_fat_name(cur)) return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

bool Fat32Image::list_dir_raw(uint32_t dir_cluster, std::vector<DirEntryLoc> *entries) {
    entries->clear();
    const size_t max_dir_clus = std::max<size_t>(1u, kMaxFatDirBytes / cluster_bytes_);
    std::vector<uint32_t> chain;
    if (!collect_cluster_chain(dir_cluster, max_dir_clus, &chain))
        return false;

    uint32_t entry_idx = 0;

    std::wstring lfn_parts[20];
    uint8_t lfn_expected_sum = 0;
    uint32_t lfn_count = 0;
    bool lfn_active = false;

    auto reset_lfn = [&]() {
        lfn_active = false;
        lfn_count = 0;
        lfn_expected_sum = 0;
        for (auto &s : lfn_parts) s.clear();
    };

    for (uint32_t c : chain) {
        std::vector<uint8_t> buf;
        if (!read_cluster(c, &buf))
            return false;
        const size_t per_cluster = cluster_bytes_ / 32u;
        for (size_t i = 0; i < per_cluster; ++i, ++entry_idx) {
            const uint8_t *e = buf.data() + i * 32u;
            if (e[0] == 0x00) {
                return true;
            }
            if (e[0] == 0xE5) {
                reset_lfn();
                continue;
            }
            const uint8_t attr = e[11];
            if (attr == kAttrLfn) {
                const uint8_t ord = e[0];
                const uint8_t seq = ord & 0x1Fu;
                if (seq == 0 || seq > 20) {
                    reset_lfn();
                    continue;
                }
                if (ord & 0x40u) {
                    reset_lfn();
                    lfn_active = true;
                    lfn_expected_sum = e[13];
                    lfn_count = seq;
                } else if (!lfn_active || e[13] != lfn_expected_sum) {
                    reset_lfn();
                    continue;
                }
                std::wstring seg;
                const size_t offsets[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
                for (size_t k = 0; k < 13; ++k) {
                    uint16_t u = rd16(e + offsets[k]);
                    if (u == 0x0000u || u == 0xFFFFu) break;
                    seg.push_back(static_cast<wchar_t>(u));
                }
                lfn_parts[seq - 1] = std::move(seg);
                continue;
            }
            if (attr & kAttrVolumeId) {
                reset_lfn();
                continue;
            }

            DirEntryLoc loc;
            if (lfn_active && lfn_checksum(e) == lfn_expected_sum) {
                for (uint32_t k = 0; k < lfn_count; ++k) {
                    loc.name += lfn_parts[k];
                }
                loc.lfn_count = lfn_count;
            } else {
                loc.name = decode_sfn_name(e);
                loc.lfn_count = 0;
            }
            reset_lfn();

            loc.attr = attr;
            loc.crt_time = rd16(e + 14);
            loc.crt_date = rd16(e + 16);
            loc.acc_date = rd16(e + 18);
            loc.wrt_time = rd16(e + 22);
            loc.wrt_date = rd16(e + 24);
            loc.first_cluster = (static_cast<uint32_t>(rd16(e + 20)) << 16) | rd16(e + 26);
            loc.file_size = rd32(e + 28);
            loc.sfn_index = entry_idx;
            entries->push_back(std::move(loc));
        }
    }
    return true;
}

bool Fat32Image::find_in_dir(uint32_t dir_cluster, const std::wstring &name, DirEntryLoc *out) {
    std::vector<DirEntryLoc> entries;
    if (!list_dir_raw(dir_cluster, &entries))
        return false;
    for (const auto &e : entries) {
        if (_wcsicmp(e.name.c_str(), name.c_str()) == 0) {
            if (out) *out = e;
            return true;
        }
    }
    return false;
}

int Fat32Image::resolve_parent(const std::wstring &path,
                               uint32_t *parent_cluster,
                               std::wstring *leaf_name) {
    std::vector<std::wstring> parts;
    if (!split_path(path, &parts) || parts.empty())
        return EINVAL;
    uint32_t cur = root_cluster_;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        DirEntryLoc next;
        if (!find_in_dir(cur, parts[i], &next))
            return ENOENT;
        if ((next.attr & kAttrDirectory) == 0)
            return ENOTDIR;
        cur = next.first_cluster >= 2 ? next.first_cluster : root_cluster_;
    }
    *parent_cluster = cur;
    *leaf_name = parts.back();
    return 0;
}

int Fat32Image::resolve_path(const std::wstring &path,
                             uint32_t *parent_cluster,
                             DirEntryLoc *entry) {
    std::vector<std::wstring> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    if (parts.empty()) {
        if (parent_cluster) *parent_cluster = root_cluster_;
        if (entry) {
            *entry = {};
            entry->attr = kAttrDirectory;
            entry->first_cluster = root_cluster_;
        }
        return 0;
    }
    uint32_t cur = root_cluster_;
    for (size_t i = 0; i + 1 < parts.size(); ++i) {
        DirEntryLoc next;
        if (!find_in_dir(cur, parts[i], &next))
            return ENOENT;
        if ((next.attr & kAttrDirectory) == 0)
            return ENOTDIR;
        cur = next.first_cluster >= 2 ? next.first_cluster : root_cluster_;
    }
    DirEntryLoc leaf;
    if (!find_in_dir(cur, parts.back(), &leaf))
        return ENOENT;
    if (parent_cluster) *parent_cluster = cur;
    if (entry) *entry = std::move(leaf);
    return 0;
}

bool Fat32Image::add_dir_entry(uint32_t dir_cluster,
                               const std::wstring &name,
                               uint8_t attr,
                               uint32_t first_cluster,
                               uint32_t file_size,
                               uint32_t *out_sfn_index,
                               uint32_t *out_lfn_count) {
    if (readonly_) return false;
    std::vector<DirEntryLoc> existing;
    if (!list_dir_raw(dir_cluster, &existing))
        return false;

    uint8_t sfn11[11] = {};
    for (int suffix = 0; suffix < 9999; ++suffix) {
        build_sfn_candidate(name, suffix, sfn11);
        const std::wstring cand = decode_sfn_name(sfn11);
        bool clash = false;
        for (const auto &e : existing) {
            if (_wcsicmp(e.name.c_str(), cand.c_str()) == 0) {
                clash = true;
                break;
            }
        }
        if (!clash) break;
    }

    const bool write_lfn = needs_lfn(name, sfn11);
    const uint32_t lfn_cnt = write_lfn ? static_cast<uint32_t>((name.size() + 12) / 13) : 0u;
    const uint32_t needed = lfn_cnt + 1u;

    const size_t max_dir_clus = std::max<size_t>(1u, kMaxFatDirBytes / cluster_bytes_);
    std::vector<uint32_t> chain;
    if (!collect_cluster_chain(dir_cluster, max_dir_clus, &chain) || chain.empty())
        return false;

    const uint32_t per_cluster = cluster_bytes_ / 32u;
    uint32_t run_start = 0;
    uint32_t run_len = 0;
    bool found = false;

    auto scan_slots = [&]() -> bool {
        run_len = 0;
        uint32_t total = static_cast<uint32_t>(chain.size()) * per_cluster;
        for (uint32_t ci = 0; ci < chain.size(); ++ci) {
            std::vector<uint8_t> buf;
            if (!read_cluster(chain[ci], &buf)) return false;
            for (uint32_t si = 0; si < per_cluster; ++si) {
                const uint32_t idx = ci * per_cluster + si;
                const uint8_t first = buf[si * 32u];
                if (first == 0x00 || first == 0xE5) {
                    if (run_len == 0) run_start = idx;
                    ++run_len;
                    if (first == 0x00 && idx + needed <= total) {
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
        const uint32_t nc = alloc_cluster(chain.back());
        if (nc == 0 || !zero_cluster(nc))
            return false;
        chain.push_back(nc);
        if (run_len == 0)
            run_start = static_cast<uint32_t>(chain.size() - 1) * per_cluster;
        found = true;
    }

    const uint8_t chksum = lfn_checksum(sfn11);
    uint16_t ddate = 0;
    uint16_t dtime = 0;
    current_dos_datetime(&ddate, &dtime);

    auto write_slot_at = [&](uint32_t abs_idx, const uint8_t slot[32]) -> bool {
        const uint32_t ci = abs_idx / per_cluster;
        const uint32_t si = abs_idx % per_cluster;
        std::vector<uint8_t> buf;
        if (!read_cluster(chain[ci], &buf)) return false;
        std::memcpy(buf.data() + si * 32u, slot, 32);
        return write_cluster(chain[ci], buf.data(), buf.size());
    };

    for (uint32_t k = 0; k < lfn_cnt; ++k) {
        const uint32_t order_idx = lfn_cnt - 1 - k; // 逆序存放
        wchar_t chunk13[13] = {};
        const size_t base = static_cast<size_t>(order_idx) * 13u;
        for (size_t j = 0; j < 13; ++j) {
            if (base + j < name.size()) {
                chunk13[j] = name[base + j];
            } else if (base + j == name.size()) {
                chunk13[j] = 0;
            } else {
                chunk13[j] = 0xFFFF;
            }
        }
        uint8_t ord = static_cast<uint8_t>(order_idx + 1);
        if (k == 0) ord |= 0x40u;
        uint8_t lfn_slot[32] = {};
        write_lfn_slot(lfn_slot, ord, chunk13, chksum);
        if (!write_slot_at(run_start + k, lfn_slot)) return false;
    }

    uint8_t sfn_slot[32] = {};
    std::memcpy(sfn_slot, sfn11, 11);
    sfn_slot[11] = attr;
    wr16(sfn_slot + 14, dtime);
    wr16(sfn_slot + 16, ddate);
    wr16(sfn_slot + 18, ddate);
    wr16(sfn_slot + 20, static_cast<uint16_t>((first_cluster >> 16) & 0xFFFFu));
    wr16(sfn_slot + 22, dtime);
    wr16(sfn_slot + 24, ddate);
    wr16(sfn_slot + 26, static_cast<uint16_t>(first_cluster & 0xFFFFu));
    wr32(sfn_slot + 28, file_size);

    const uint32_t sfn_abs = run_start + lfn_cnt;
    if (!write_slot_at(sfn_abs, sfn_slot)) return false;

    if (out_sfn_index) *out_sfn_index = sfn_abs;
    if (out_lfn_count) *out_lfn_count = lfn_cnt;
    return true;
}

bool Fat32Image::mark_entry_deleted(uint32_t dir_cluster, uint32_t sfn_index, uint32_t lfn_count) {
    if (readonly_) return false;
    const uint32_t per_cluster = cluster_bytes_ / 32u;
    const uint32_t first_idx = (sfn_index >= lfn_count) ? (sfn_index - lfn_count) : sfn_index;

    const size_t max_dir_clus = std::max<size_t>(1u, kMaxFatDirBytes / cluster_bytes_);
    std::vector<uint32_t> chain;
    if (!collect_cluster_chain(dir_cluster, max_dir_clus, &chain))
        return false;
    for (uint32_t idx = first_idx; idx <= sfn_index; ++idx) {
        const uint32_t ci = idx / per_cluster;
        const uint32_t si = idx % per_cluster;
        if (ci >= chain.size()) return false;
        std::vector<uint8_t> buf;
        if (!read_cluster(chain[ci], &buf)) return false;
        buf[si * 32u] = 0xE5;
        if (!write_cluster(chain[ci], buf.data(), buf.size())) return false;
    }
    return true;
}

bool Fat32Image::update_sfn_entry(uint32_t dir_cluster,
                                  uint32_t sfn_index,
                                  uint32_t first_cluster,
                                  uint32_t file_size) {
    if (readonly_) return false;
    const uint32_t per_cluster = cluster_bytes_ / 32u;
    const uint32_t target_ci = sfn_index / per_cluster;
    const uint32_t target_si = sfn_index % per_cluster;

    std::unordered_set<uint32_t> seen;
    uint32_t c = dir_cluster;
    for (uint32_t ci = 0; ci < target_ci; ++ci) {
        if (!seen.insert(c).second) return false;
        c = read_fat_entry(c);
        if (c < 2 || c >= cluster_count_ + 2) return false;
    }
    std::vector<uint8_t> buf;
    if (!read_cluster(c, &buf)) return false;
    uint8_t *slot = buf.data() + target_si * 32u;
    uint16_t ddate = 0;
    uint16_t dtime = 0;
    current_dos_datetime(&ddate, &dtime);
    wr16(slot + 18, ddate);
    wr16(slot + 20, static_cast<uint16_t>((first_cluster >> 16) & 0xFFFFu));
    wr16(slot + 22, dtime);
    wr16(slot + 24, ddate);
    wr16(slot + 26, static_cast<uint16_t>(first_cluster & 0xFFFFu));
    wr32(slot + 28, file_size);
    return write_cluster(c, buf.data(), buf.size());
}

bool Fat32Image::is_dir_empty(uint32_t dir_cluster) {
    std::vector<DirEntryLoc> entries;
    if (!list_dir_raw(dir_cluster, &entries))
        return false;
    for (const auto &e : entries) {
        if (e.name != L"." && e.name != L"..")
            return false;
    }
    return true;
}

int Fat32Image::stat(const std::wstring &path, FileStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    DirEntryLoc loc;
    const int rc = resolve_path(path, nullptr, &loc);
    if (rc != 0) return rc;
    if (out) {
        *out = {};
        out->is_directory = (loc.attr & kAttrDirectory) != 0;
        out->file_size = out->is_directory ? 0 : loc.file_size;
        out->alloc_size = out->is_directory
                              ? 0
                              : ((static_cast<uint64_t>(loc.file_size) + cluster_bytes_ - 1) /
                                 cluster_bytes_) * cluster_bytes_;
        out->attributes = out->is_directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
        if (loc.attr & kAttrReadOnly)
            out->attributes |= FILE_ATTRIBUTE_READONLY;
        out->creation_time = dos_datetime_to_filetime(loc.crt_date, loc.crt_time);
        out->last_access_time = dos_datetime_to_filetime(loc.acc_date, 0);
        out->last_write_time = dos_datetime_to_filetime(loc.wrt_date, loc.wrt_time);
        out->index_number = loc.first_cluster;
    }
    return 0;
}

int Fat32Image::open(const std::wstring &path, FatOpenHandle **out, bool writeable) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (writeable && readonly_) return EROFS;
    uint32_t parent = 0;
    DirEntryLoc loc;
    const int rc = resolve_path(path, &parent, &loc);
    if (rc != 0) return rc;
    if (loc.attr & kAttrDirectory)
        return EISDIR;
    auto *h = new FatOpenHandle();
    h->is_directory = false;
    h->writeable = writeable;
    h->first_cluster = loc.first_cluster;
    h->file_size = loc.file_size;
    h->dir_cluster = parent;
    h->sfn_entry_index = loc.sfn_index;
    h->lfn_count = loc.lfn_count;
    *out = h;
    return 0;
}

int Fat32Image::create(const std::wstring &path, uint32_t file_attributes, FatOpenHandle **out) {
    (void)file_attributes;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_) return EROFS;

    uint32_t parent = 0;
    std::wstring leaf;
    const int rc = resolve_parent(path, &parent, &leaf);
    if (rc != 0) return rc;

    DirEntryLoc existing;
    if (find_in_dir(parent, leaf, &existing))
        return EEXIST;

    uint32_t sfn_idx = 0;
    uint32_t lfn_cnt = 0;
    if (!add_dir_entry(parent, leaf, kAttrArchive, 0, 0, &sfn_idx, &lfn_cnt))
        return ENOSPC;

    auto *h = new FatOpenHandle();
    h->is_directory = false;
    h->writeable = true;
    h->first_cluster = 0;
    h->file_size = 0;
    h->dir_cluster = parent;
    h->sfn_entry_index = sfn_idx;
    h->lfn_count = lfn_cnt;
    *out = h;
    return 0;
}

int Fat32Image::read(FatOpenHandle *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh) return EBADF;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (offset >= fh->file_size || size == 0 || fh->first_cluster < 2)
        return 0;

    const size_t avail = static_cast<size_t>(std::min<uint64_t>(size, fh->file_size - offset));
    std::unordered_set<uint32_t> seen;
    uint32_t c = fh->first_cluster;
    uint64_t skip_clusters = offset / cluster_bytes_;
    while (skip_clusters > 0 && c >= 2 && c < cluster_count_ + 2 && seen.insert(c).second) {
        c = read_fat_entry(c);
        --skip_clusters;
    }
    if (skip_clusters > 0 || c < 2 || c >= cluster_count_ + 2)
        return 0;

    size_t done = 0;
    uint32_t in_clus = static_cast<uint32_t>(offset % cluster_bytes_);
    uint8_t *dst = static_cast<uint8_t *>(buf);
    while (done < avail && c >= 2 && c < cluster_count_ + 2 && seen.insert(c).second) {
        std::vector<uint8_t> clus;
        if (!read_cluster(c, &clus)) return EIO;
        const size_t take = std::min<size_t>(avail - done, cluster_bytes_ - in_clus);
        std::memcpy(dst + done, clus.data() + in_clus, take);
        done += take;
        in_clus = 0;
        const uint32_t next = read_fat_entry(c);
        if (next >= kFat32EocMin || next == 0) break;
        c = next;
    }
    if (bytes_read) *bytes_read = done;
    return 0;
}

int Fat32Image::write(FatOpenHandle *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!fh) return EBADF;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_ || !fh->writeable) return EROFS;
    if (size == 0) return 0;
    if (offset + size > 0xFFFFFFFFull) return EFBIG;

    const uint64_t end_pos = offset + size;
    const uint32_t needed_clusters =
        static_cast<uint32_t>((end_pos + cluster_bytes_ - 1) / cluster_bytes_);

    std::vector<uint32_t> chain;
    if (fh->first_cluster >= 2u &&
        !collect_cluster_chain(fh->first_cluster, cluster_count_, &chain)) {
        return EIO;
    }

    while (chain.size() < needed_clusters) {
        const uint32_t prev = chain.empty() ? 0 : chain.back();
        const uint32_t nc = alloc_cluster(prev);
        if (nc == 0) return ENOSPC;
        if (!zero_cluster(nc)) return EIO;
        chain.push_back(nc);
        if (fh->first_cluster == 0)
            fh->first_cluster = nc;
    }

    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    uint32_t ci = static_cast<uint32_t>(offset / cluster_bytes_);
    uint32_t in_clus = static_cast<uint32_t>(offset % cluster_bytes_);
    while (done < size && ci < chain.size()) {
        std::vector<uint8_t> clus;
        if (in_clus != 0 || (size - done) < cluster_bytes_) {
            if (!read_cluster(chain[ci], &clus)) return EIO;
        } else {
            clus.resize(cluster_bytes_);
        }
        const size_t put = std::min<size_t>(size - done, cluster_bytes_ - in_clus);
        std::memcpy(clus.data() + in_clus, src + done, put);
        if (!write_cluster(chain[ci], clus.data(), clus.size())) return EIO;
        done += put;
        in_clus = 0;
        ++ci;
    }

    if (end_pos > fh->file_size)
        fh->file_size = static_cast<uint32_t>(end_pos);
    fh->dirty = true;
    if (!update_sfn_entry(fh->dir_cluster, fh->sfn_entry_index, fh->first_cluster, fh->file_size))
        return EIO;

    if (bytes_written) *bytes_written = done;
    return 0;
}

int Fat32Image::close(FatOpenHandle *fh) {
    if (!fh) return 0;
    std::lock_guard<std::mutex> lk(mu_);
    if (loaded_ && !readonly_ && fh->dirty) {
        update_sfn_entry(fh->dir_cluster, fh->sfn_entry_index, fh->first_cluster, fh->file_size);
        update_fsinfo();
    }
    delete fh;
    return 0;
}

int Fat32Image::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    DirEntryLoc dir_loc;
    const int rc = resolve_path(path, nullptr, &dir_loc);
    if (rc != 0) return rc;
    if ((dir_loc.attr & kAttrDirectory) == 0)
        return ENOTDIR;

    const uint32_t target = dir_loc.first_cluster >= 2 ? dir_loc.first_cluster : root_cluster_;
    std::vector<DirEntryLoc> raw;
    if (!list_dir_raw(target, &raw))
        return EIO;

    out->clear();
    for (const auto &r : raw) {
        if (!is_valid_fat_name(r.name))
            continue;
        DirEntry de;
        de.name = r.name;
        const bool is_dir = (r.attr & kAttrDirectory) != 0;
        de.attributes = is_dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
        if (r.attr & kAttrReadOnly)
            de.attributes |= FILE_ATTRIBUTE_READONLY;
        de.file_size = is_dir ? 0 : r.file_size;
        de.creation_time = dos_datetime_to_filetime(r.crt_date, r.crt_time);
        de.last_access_time = dos_datetime_to_filetime(r.acc_date, 0);
        de.last_write_time = dos_datetime_to_filetime(r.wrt_date, r.wrt_time);
        out->push_back(std::move(de));
    }
    return 0;
}

int Fat32Image::mkdir(const std::wstring &path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_) return EROFS;

    uint32_t parent = 0;
    std::wstring leaf;
    const int rc = resolve_parent(path, &parent, &leaf);
    if (rc != 0) return rc;

    DirEntryLoc existing;
    if (find_in_dir(parent, leaf, &existing))
        return EEXIST;

    const uint32_t new_clus = alloc_cluster(0);
    if (new_clus == 0) return ENOSPC;

    std::vector<uint8_t> init_clus(cluster_bytes_, 0);
    uint16_t ddate = 0;
    uint16_t dtime = 0;
    current_dos_datetime(&ddate, &dtime);
    const uint32_t dotdot_clus = (parent == root_cluster_) ? 0 : parent;
    make_dot_entry(init_clus.data(), ".          ", new_clus, ddate, dtime);
    make_dot_entry(init_clus.data() + 32, "..         ", dotdot_clus, ddate, dtime);
    if (!write_cluster(new_clus, init_clus.data(), init_clus.size())) {
        free_chain(new_clus);
        return EIO;
    }

    if (!add_dir_entry(parent, leaf, kAttrDirectory, new_clus, 0, nullptr, nullptr)) {
        free_chain(new_clus);
        return ENOSPC;
    }
    return 0;
}

int Fat32Image::unlink(const std::wstring &path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_) return EROFS;
    uint32_t parent = 0;
    DirEntryLoc loc;
    const int rc = resolve_path(path, &parent, &loc);
    if (rc != 0) return rc;
    if (loc.attr & kAttrDirectory)
        return EISDIR;
    if (!mark_entry_deleted(parent, loc.sfn_index, loc.lfn_count))
        return EIO;
    if (loc.first_cluster >= 2)
        free_chain(loc.first_cluster);
    return 0;
}

int Fat32Image::rmdir(const std::wstring &path) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_) return EROFS;
    uint32_t parent = 0;
    DirEntryLoc loc;
    const int rc = resolve_path(path, &parent, &loc);
    if (rc != 0) return rc;
    if ((loc.attr & kAttrDirectory) == 0)
        return ENOTDIR;
    if (loc.first_cluster == root_cluster_)
        return EBUSY;
    if (loc.first_cluster >= 2 && !is_dir_empty(loc.first_cluster))
        return ENOTEMPTY;
    if (!mark_entry_deleted(parent, loc.sfn_index, loc.lfn_count))
        return EIO;
    if (loc.first_cluster >= 2)
        free_chain(loc.first_cluster);
    return 0;
}

int Fat32Image::rename(const std::wstring &from, const std::wstring &to) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return EIO;
    if (readonly_) return EROFS;

    uint32_t from_parent = 0;
    DirEntryLoc from_loc;
    int rc = resolve_path(from, &from_parent, &from_loc);
    if (rc != 0) return rc;
    if (from_loc.first_cluster == root_cluster_ && (from_loc.attr & kAttrDirectory))
        return EINVAL;

    uint32_t to_parent = 0;
    std::wstring to_leaf;
    rc = resolve_parent(to, &to_parent, &to_leaf);
    if (rc != 0) return rc;

    const bool same_entry =
        (from_parent == to_parent) && (_wcsicmp(from_loc.name.c_str(), to_leaf.c_str()) == 0);
    if (same_entry && from_loc.name == to_leaf)
        return 0;

    DirEntryLoc to_loc;
    const bool to_exists = find_in_dir(to_parent, to_leaf, &to_loc);
    if (to_exists && !same_entry) {
        const bool from_dir = (from_loc.attr & kAttrDirectory) != 0;
        const bool to_dir = (to_loc.attr & kAttrDirectory) != 0;
        if (from_dir != to_dir)
            return to_dir ? EISDIR : ENOTDIR;
        if (to_dir && to_loc.first_cluster >= 2 && !is_dir_empty(to_loc.first_cluster))
            return ENOTEMPTY;
        if (!mark_entry_deleted(to_parent, to_loc.sfn_index, to_loc.lfn_count))
            return EIO;
        if (to_loc.first_cluster >= 2)
            free_chain(to_loc.first_cluster);
    }

    if (!mark_entry_deleted(from_parent, from_loc.sfn_index, from_loc.lfn_count))
        return EIO;

    if (!add_dir_entry(to_parent, to_leaf, from_loc.attr,
                       from_loc.first_cluster, from_loc.file_size, nullptr, nullptr))
        return ENOSPC;

    if ((from_loc.attr & kAttrDirectory) && from_parent != to_parent && from_loc.first_cluster >= 2) {
        std::vector<uint8_t> clus;
        if (read_cluster(from_loc.first_cluster, &clus) && clus.size() >= 64) {
            const uint32_t dotdot = (to_parent == root_cluster_) ? 0 : to_parent;
            wr16(clus.data() + 32 + 20, static_cast<uint16_t>((dotdot >> 16) & 0xFFFFu));
            wr16(clus.data() + 32 + 26, static_cast<uint16_t>(dotdot & 0xFFFFu));
            write_cluster(from_loc.first_cluster, clus.data(), clus.size());
        }
    }
    return 0;
}

bool Fat32Image::format_image(const std::wstring &image_path,
                              uint64_t size_bytes,
                              const std::string &volume_label,
                              std::string *error_out) {
    constexpr uint32_t kSectorSize = 512;
    constexpr uint8_t kSecPerClus = 1;
    constexpr uint16_t kRsvdSec = 32;
    constexpr uint8_t kNumFats = 2;
    constexpr uint32_t kRootClus = 2;

    if (size_bytes < 34ull * 1024ull * 1024ull) {
        if (error_out) *error_out = "FAT32 image size must be >= 34 MiB";
        return false;
    }
    const uint64_t total_sec64 = size_bytes / kSectorSize;
    if (total_sec64 > 0xFFFFFFFFull) {
        if (error_out) *error_out = "image size exceeds 32-bit sector count";
        return false;
    }
    const uint32_t total_sec = static_cast<uint32_t>(total_sec64);
    const uint32_t tmp_val1 = total_sec - kRsvdSec;
    const uint32_t tmp_val2 = (256u * kSecPerClus + kNumFats) / 2u;
    const uint32_t fat_sz = (tmp_val1 + tmp_val2 - 1u) / tmp_val2;
    const uint32_t data_sec = total_sec - kRsvdSec - kNumFats * fat_sz;
    const uint32_t clusters = data_sec / kSecPerClus;
    if (clusters < 65525u) {
        if (error_out) *error_out = "cluster count < 65525 for FAT32";
        return false;
    }

    HANDLE h = CreateFileW(image_path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (error_out) *error_out = "CreateFileW failed";
        return false;
    }

    LARGE_INTEGER li;
    li.QuadPart = static_cast<LONGLONG>(total_sec) * kSectorSize;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN) || !SetEndOfFile(h)) {
        CloseHandle(h);
        if (error_out) *error_out = "SetEndOfFile failed";
        return false;
    }

    auto write_sec = [&](uint32_t sec_idx, const uint8_t *buf, size_t len) -> bool {
        LARGE_INTEGER pos;
        pos.QuadPart = static_cast<LONGLONG>(sec_idx) * kSectorSize;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) return false;
        DWORD wr = 0;
        return WriteFile(h, buf, static_cast<DWORD>(len), &wr, nullptr) && wr == len;
    };

    uint8_t boot[512] = {};
    boot[0] = 0xEB; boot[1] = 0x58; boot[2] = 0x90;
    std::memcpy(boot + 3, "MSWIN4.1", 8);
    wr16(boot + 11, kSectorSize);
    boot[13] = kSecPerClus;
    wr16(boot + 14, kRsvdSec);
    boot[16] = kNumFats;
    boot[21] = 0xF8;
    wr16(boot + 24, 63);
    wr16(boot + 26, 255);
    wr32(boot + 32, total_sec);
    wr32(boot + 36, fat_sz);
    wr32(boot + 44, kRootClus);
    wr16(boot + 48, 1);
    wr16(boot + 50, 6);
    boot[64] = 0x80;
    boot[66] = 0x29;
    wr32(boot + 67, 0x20261125u);
    std::memset(boot + 71, ' ', 11);
    for (size_t i = 0; i < volume_label.size() && i < 11; ++i)
        boot[71 + i] = static_cast<uint8_t>(volume_label[i]);
    std::memcpy(boot + 82, "FAT32   ", 8);
    boot[510] = 0x55; boot[511] = 0xAA;

    uint8_t fsinfo[512] = {};
    wr32(fsinfo + 0, 0x41615252u);
    wr32(fsinfo + 484, 0x61417272u);
    wr32(fsinfo + 488, clusters - 1u);
    wr32(fsinfo + 492, 3u);
    wr32(fsinfo + 508, 0xAA550000u);

    uint8_t fat_sec0[512] = {};
    wr32(fat_sec0 + 0, 0x0FFFFFF8u);
    wr32(fat_sec0 + 4, 0x0FFFFFFFu);
    wr32(fat_sec0 + 8, 0x0FFFFFFFu);

    const uint8_t zero[512] = {};
    const uint32_t data_start = kRsvdSec + kNumFats * fat_sz;

    bool ok = write_sec(0, boot, 512) &&
              write_sec(1, fsinfo, 512) &&
              write_sec(6, boot, 512) &&
              write_sec(7, fsinfo, 512) &&
              write_sec(kRsvdSec, fat_sec0, 512) &&
              write_sec(kRsvdSec + fat_sz, fat_sec0, 512) &&
              write_sec(data_start, zero, 512);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok && error_out) *error_out = "failed writing FAT32 metadata";
    return ok;
}

bool Fat32Image::verify_consistency(std::string *error_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) {
        if (error_out) *error_out = "image not loaded";
        return false;
    }
    const uint64_t fat_bytes = static_cast<uint64_t>(fat_size_sectors_) * bytes_per_sector_;
    const uint64_t fat1_base = static_cast<uint64_t>(reserved_sectors_) * bytes_per_sector_;
    if (num_fats_ >= 2) {
        std::vector<uint8_t> f1(fat_bytes), f2(fat_bytes);
        if (!read_at(fat1_base, f1.data(), fat_bytes) ||
            !read_at(fat1_base + fat_bytes, f2.data(), fat_bytes)) {
            if (error_out) *error_out = "failed reading FAT tables";
            return false;
        }
        if (f1 != f2) {
            if (error_out) *error_out = "FAT1 and FAT2 mismatch";
            return false;
        }
    }
    return true;
}

} // namespace fat_backend
