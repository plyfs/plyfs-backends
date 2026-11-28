#include "udf_fs.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <limits>

namespace udf_backend {
namespace {

constexpr uint16_t kTagAvdp = 2;
constexpr uint16_t kTagVdp = 3;
constexpr uint16_t kTagPd = 5;
constexpr uint16_t kTagLvd = 6;
constexpr uint16_t kTagTd = 8;
constexpr uint16_t kTagFsd = 256;
constexpr uint16_t kTagFid = 257;
constexpr uint16_t kTagAed = 258;
constexpr uint16_t kTagFe = 261;
constexpr uint16_t kTagEfe = 266;

constexpr uint8_t kUdfFileTypeDir = 4;
[[maybe_unused]] constexpr uint8_t kUdfFileTypeFile = 5;
constexpr uint8_t kUdfFileTypeSymlink = 12;

constexpr uint8_t kFidDeleted = 0x04;
constexpr uint8_t kFidParent = 0x08;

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

bool verify_descriptor_tag(const uint8_t *buf, size_t len, uint16_t *ident_out = nullptr) noexcept {
    if (!buf || len < 16u)
        return false;
    uint32_t sum = 0;
    for (size_t i = 0; i < 16u; ++i) {
        if (i == 4u)
            continue;
        sum += buf[i];
    }
    if (static_cast<uint8_t>(sum & 0xFFu) != buf[4])
        return false;
    const uint16_t ident = rd16(buf);
    if (ident == 0)
        return false;
    if (ident_out)
        *ident_out = ident;
    return true;
}

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a != 0 && b > (std::numeric_limits<uint64_t>::max)() / a)
        return false;
    *out = a * b;
    return true;
}

void append_utf8_cp(uint32_t cp, std::string *out) {
    if (cp == 0 || cp > 0x10FFFFu)
        return;
    if (cp <= 0x7Fu) {
        out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::string decode_osta_cs0(const uint8_t *data, size_t len) {
    if (!data || len == 0)
        return {};
    const uint8_t comp_id = data[0];
    std::string out;
    if (comp_id == 8u) {
        out.reserve(len - 1);
        for (size_t i = 1; i < len; ++i) {
            const uint8_t ch = data[i];
            if (ch == 0)
                break;
            append_utf8_cp(ch, &out);
        }
        return out;
    }
    if (comp_id == 16u) {
        out.reserve((len - 1) * 2);
        for (size_t i = 1; i + 1 < len; i += 2) {
            const uint16_t u1 = (static_cast<uint16_t>(data[i]) << 8) | data[i + 1];
            if (u1 == 0)
                break;
            if (u1 >= 0xD800u && u1 <= 0xDBFFu && i + 3 < len) {
                const uint16_t u2 = (static_cast<uint16_t>(data[i + 2]) << 8) | data[i + 3];
                if (u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                    const uint32_t cp =
                        0x10000u + (((static_cast<uint32_t>(u1) - 0xD800u) << 10) |
                                    (static_cast<uint32_t>(u2) - 0xDC00u));
                    append_utf8_cp(cp, &out);
                    i += 2;
                    continue;
                }
            }
            append_utf8_cp(u1, &out);
        }
        return out;
    }
    return {};
}

int64_t parse_udf_timestamp(const uint8_t *ts) noexcept {
    if (!ts)
        return 0;
    const uint16_t tz_and_type = rd16(ts);
    const uint8_t month = ts[4];
    const uint8_t day = ts[5];
    const int16_t year = static_cast<int16_t>(rd16(ts + 2));
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31)
        return 0;
    std::tm tm_val{};
    tm_val.tm_year = year - 1900;
    tm_val.tm_mon = month - 1;
    tm_val.tm_mday = day;
    tm_val.tm_hour = ts[6];
    tm_val.tm_min = ts[7];
    tm_val.tm_sec = ts[8];
    tm_val.tm_isdst = 0;

#ifdef _WIN32
    const std::time_t utc_sec = _mkgmtime(&tm_val);
#else
    const std::time_t utc_sec = ::timegm(&tm_val);
#endif
    if (utc_sec < 0)
        return 0;

    int16_t tz_min = static_cast<int16_t>(tz_and_type & 0x0FFFu);
    if (tz_min & 0x0800)
        tz_min = static_cast<int16_t>(tz_min | 0xF000);
    int64_t sec = static_cast<int64_t>(utc_sec);
    if (tz_min >= -1440 && tz_min <= 1440)
        sec -= static_cast<int64_t>(tz_min) * 60LL;

    const int64_t sub_ns =
        static_cast<int64_t>(ts[9]) * 10000000LL +
        static_cast<int64_t>(ts[10]) * 100000LL +
        static_cast<int64_t>(ts[11]) * 1000LL;
    constexpr int64_t kMaxSec = (std::numeric_limits<int64_t>::max)() / 1000000000LL;
    constexpr int64_t kMinSec = (std::numeric_limits<int64_t>::min)() / 1000000000LL;
    if (sec >= kMaxSec)
        return (std::numeric_limits<int64_t>::max)();
    if (sec <= kMinSec)
        return (std::numeric_limits<int64_t>::min)();
    const int64_t base = sec * 1000000000LL;
    if (sub_ns > 0 && base > (std::numeric_limits<int64_t>::max)() - sub_ns)
        return (std::numeric_limits<int64_t>::max)();
    return base + sub_ns;
}

uint32_t udf_perms_to_posix(uint32_t perms, uint8_t file_type) noexcept {
    uint32_t mode = 0;
    if (file_type == kUdfFileTypeDir)
        mode = 0040000u;
    else if (file_type == kUdfFileTypeSymlink)
        mode = 0120000u;
    else
        mode = 0100000u;

    // ECMA-167 14.9.5: Other [0..4], Group [5..9], Owner [10..14]
    if (perms & 0x0001u) mode |= 0001u;
    if (perms & 0x0002u) mode |= 0002u;
    if (perms & 0x0004u) mode |= 0004u;
    if (perms & 0x0020u) mode |= 0010u;
    if (perms & 0x0040u) mode |= 0020u;
    if (perms & 0x0080u) mode |= 0040u;
    if (perms & 0x0400u) mode |= 0100u;
    if (perms & 0x0800u) mode |= 0200u;
    if (perms & 0x1000u) mode |= 0400u;

    // 剥离只读介质写权限；若未显式设置权限，给出合理默认值
    mode &= ~0222u;
    if ((mode & 0777u) == 0)
        mode |= (file_type == kUdfFileTypeDir) ? 0555u : 0444u;
    if (file_type == kUdfFileTypeSymlink)
        mode = 0120777u;
    return mode;
}

bool check_vrs_nsr(unionfs_backends::BlockImagePort &port) {
    if (port.size() < 0x8000u + 2048u)
        return false;
    bool saw_nsr = false;
    uint8_t sec[2048] = {};
    for (uint32_t i = 0; i < 32u; ++i) {
        const uint64_t off = 0x8000ULL + static_cast<uint64_t>(i) * 2048ULL;
        if (off + sizeof(sec) > port.size())
            break;
        if (!port.pread(sec, sizeof(sec), off))
            break;
        if (std::memcmp(sec + 1, "NSR02", 5) == 0 ||
            std::memcmp(sec + 1, "NSR03", 5) == 0) {
            saw_nsr = true;
            break;
        }
        if (std::memcmp(sec + 1, "TEA01", 5) == 0)
            break;
        const bool known_vrs =
            std::memcmp(sec + 1, "BEA01", 5) == 0 ||
            std::memcmp(sec + 1, "BOOT2", 5) == 0 ||
            std::memcmp(sec + 1, "CD001", 5) == 0 ||
            std::memcmp(sec + 1, "CDW02", 5) == 0;
        if (!known_vrs)
            break;
    }
    return saw_nsr;
}

bool find_avdp_sector(unionfs_backends::BlockImagePort &port,
                      uint32_t sec_size,
                      uint8_t *avdp_buf) {
    if (sec_size < 512u || port.size() < sec_size)
        return false;
    const uint64_t total_sectors = port.size() / sec_size;
    uint64_t candidates[4] = {};
    size_t count = 0;
    auto push_cand = [&](uint64_t s) {
        if (s >= total_sectors)
            return;
        for (size_t i = 0; i < count; ++i) {
            if (candidates[i] == s)
                return;
        }
        candidates[count++] = s;
    };
    push_cand(256ULL);
    if (total_sectors > 0)
        push_cand(total_sectors - 1ULL);
    if (total_sectors > 256ULL)
        push_cand(total_sectors - 257ULL);
    push_cand(512ULL);

    for (size_t i = 0; i < count; ++i) {
        const uint64_t off = candidates[i] * sec_size;
        if (!port.pread(avdp_buf, sec_size, off))
            continue;
        uint16_t ident = 0;
        if (verify_descriptor_tag(avdp_buf, sec_size, &ident) && ident == kTagAvdp) {
            const uint32_t tag_loc = rd32(avdp_buf + 12);
            if (tag_loc == 0 || tag_loc == static_cast<uint32_t>(candidates[i]))
                return true;
            // 部分精简镜像 tagLocation 可能未填，仅接受 main_vds 合法的 AVDP
            const uint32_t main_len = rd32(avdp_buf + 16);
            const uint32_t main_loc = rd32(avdp_buf + 20);
            if (main_len >= sec_size && static_cast<uint64_t>(main_loc) < total_sectors)
                return true;
        }
    }
    return false;
}

std::string parse_udf_symlink_path(const uint8_t *data, size_t len) {
    std::string result;
    size_t pos = 0;
    while (pos + 4u <= len) {
        const uint8_t comp_type = data[pos];
        const uint8_t comp_len = data[pos + 1];
        if (pos + 4u + comp_len > len)
            break;
        if (comp_type == 1u || comp_type == 2u) {
            result = "/";
        } else if (comp_type == 3u) {
            if (!result.empty() && result.back() != '/')
                result.push_back('/');
            result += "..";
        } else if (comp_type == 4u) {
            if (!result.empty() && result.back() != '/')
                result.push_back('/');
            result += ".";
        } else if (comp_type == 5u && comp_len > 0) {
            std::string seg = decode_osta_cs0(data + pos + 4u, comp_len);
            if (!seg.empty()) {
                if (!result.empty() && result.back() != '/')
                    result.push_back('/');
                result += seg;
            }
        }
        pos += 4u + comp_len;
    }
    return result;
}

bool valid_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (char ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0')
            return false;
    }
    return true;
}

} // namespace

UdfFs::UdfFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get()))
        root_utf8_ = fport->utf8_path();
    if (load_volume())
        loaded_ = true;
}

bool UdfFs::probe_port(unionfs_backends::BlockImagePort &port) {
    if (!port.is_open() || port.size() < 260ULL * 512ULL)
        return false;
    if (check_vrs_nsr(port))
        return true;
    const uint32_t sec_sizes[] = {2048u, 512u, 4096u};
    std::vector<uint8_t> sec(4096u);
    for (uint32_t ss : sec_sizes) {
        if (find_avdp_sector(port, ss, sec.data()))
            return true;
    }
    return false;
}

bool UdfFs::load_volume() {
    const uint32_t sec_sizes[] = {2048u, 512u, 4096u};
    for (uint32_t ss : sec_sizes) {
        if (try_load_with_sector_size(ss))
            return true;
    }
    return false;
}

bool UdfFs::try_load_with_sector_size(uint32_t sec_size) {
    std::vector<uint8_t> avdp(sec_size, 0);
    if (!find_avdp_sector(*port_, sec_size, avdp.data()))
        return false;

    sector_size_ = sec_size;
    const uint32_t main_len = rd32(avdp.data() + 16);
    const uint32_t main_loc = rd32(avdp.data() + 20);
    const uint32_t resv_len = rd32(avdp.data() + 24);
    const uint32_t resv_loc = rd32(avdp.data() + 28);

    std::vector<PhysicalPartition> pds;
    std::vector<uint8_t> lvd_sec;
    bool vds_ok = scan_vds(main_loc, main_len, &pds, &lvd_sec);
    if (!vds_ok && resv_len >= sec_size) {
        pds.clear();
        lvd_sec.clear();
        vds_ok = scan_vds(resv_loc, resv_len, &pds, &lvd_sec);
    }
    if (!vds_ok)
        return false;

    phys_parts_ = std::move(pds);
    LongAd fsd_loc{};
    if (!parse_lvd(lvd_sec, phys_parts_, &fsd_loc))
        return false;

    if (fsd_loc.len < 512u)
        return false;
    std::vector<uint8_t> fsd(512u, 0);
    if (!read_partition_bytes(fsd_loc.part_ref, fsd_loc.lb_num, 0, fsd.data(), fsd.size()))
        return false;
    uint16_t ident = 0;
    if (!verify_descriptor_tag(fsd.data(), fsd.size(), &ident) || ident != kTagFsd)
        return false;

    root_icb_.len = rd32(fsd.data() + 400) & 0x3FFFFFFFu;
    root_icb_.type = static_cast<uint8_t>(rd32(fsd.data() + 400) >> 30);
    root_icb_.lb_num = rd32(fsd.data() + 404);
    root_icb_.part_ref = rd16(fsd.data() + 408);

    ParsedIcb root{};
    if (!read_icb(root_icb_, &root) || !root.is_dir)
        return false;
    root_dir_ = std::move(root);
    return true;
}

bool UdfFs::scan_vds(uint32_t extent_loc,
                     uint32_t extent_len,
                     std::vector<PhysicalPartition> *pds,
                     std::vector<uint8_t> *lvd_sec_out) {
    uint32_t cur_loc = extent_loc;
    uint32_t cur_len = extent_len;
    bool have_lvd = false;
    std::vector<uint8_t> sec(sector_size_);

    for (int hop = 0; hop < 8; ++hop) {
        if (cur_len < sector_size_)
            break;
        const uint32_t sec_count = std::min<uint32_t>(cur_len / sector_size_, 1024u);
        bool jumped = false;
        bool terminated = false;
        for (uint32_t i = 0; i < sec_count; ++i) {
            const uint64_t off = (static_cast<uint64_t>(cur_loc) + i) * sector_size_;
            if (off + sector_size_ > port_->size())
                break;
            if (!port_->pread(sec.data(), sec.size(), off))
                break;
            uint16_t ident = 0;
            if (!verify_descriptor_tag(sec.data(), sec.size(), &ident))
                break;
            if (ident == kTagTd) {
                terminated = true;
                break;
            }
            if (ident == kTagVdp) {
                cur_len = rd32(sec.data() + 20);
                cur_loc = rd32(sec.data() + 24);
                jumped = true;
                break;
            }
            if (ident == kTagPd && sec.size() >= 200u) {
                PhysicalPartition pd{};
                pd.part_num = rd16(sec.data() + 22);
                pd.start_loc = rd32(sec.data() + 188);
                pd.len_sectors = rd32(sec.data() + 192);
                bool replaced = false;
                for (auto &existing : *pds) {
                    if (existing.part_num == pd.part_num) {
                        existing = pd;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced)
                    pds->push_back(pd);
            } else if (ident == kTagLvd && sec.size() >= 440u) {
                *lvd_sec_out = sec;
                have_lvd = true;
            }
        }
        if (terminated || !jumped)
            break;
    }
    return have_lvd && !pds->empty();
}

bool UdfFs::parse_lvd(const std::vector<uint8_t> &lvd,
                      const std::vector<PhysicalPartition> &pds,
                      LongAd *fsd_loc_out) {
    if (lvd.size() < 440u)
        return false;
    const uint32_t lbs = rd32(lvd.data() + 212);
    if (lbs < 512u || lbs > 65536u || (lbs & (lbs - 1u)) != 0)
        return false;
    logical_block_size_ = lbs;

    fsd_loc_out->len = rd32(lvd.data() + 248) & 0x3FFFFFFFu;
    fsd_loc_out->type = static_cast<uint8_t>(rd32(lvd.data() + 248) >> 30);
    fsd_loc_out->lb_num = rd32(lvd.data() + 252);
    fsd_loc_out->part_ref = rd16(lvd.data() + 256);

    const uint32_t map_table_len = rd32(lvd.data() + 264);
    const uint32_t num_part_maps = rd32(lvd.data() + 268);
    if (440u + static_cast<uint64_t>(map_table_len) > lvd.size())
        return false;

    mapped_parts_.clear();
    size_t pos = 440u;
    const size_t end = 440u + map_table_len;
    for (uint32_t i = 0; i < num_part_maps && pos + 2u <= end; ++i) {
        const uint8_t mtype = lvd[pos];
        const uint8_t mlen = lvd[pos + 1];
        if (mlen < 2u || pos + mlen > end)
            return false;

        MappedPartition mp{};
        mp.map_type = mtype;
        if (mtype == 1u && mlen >= 6u) {
            mp.phys_part_num = rd16(lvd.data() + pos + 4u);
            if (!find_phys_partition(mp.phys_part_num))
                return false;
        } else if (mtype == 2u && mlen >= 64u) {
            const char *id = reinterpret_cast<const char *>(lvd.data() + pos + 5u);
            if (std::memcmp(id, "*UDF Metadata Partition", 23) == 0) {
                uint16_t pnum = rd16(lvd.data() + pos + 38u);
                if (!find_phys_partition(pnum)) {
                    const uint16_t alt_pnum = rd16(lvd.data() + pos + 36u);
                    if (find_phys_partition(alt_pnum))
                        pnum = alt_pnum;
                    else
                        return false;
                }
                mp.phys_part_num = pnum;
                mp.meta_file_loc = rd32(lvd.data() + pos + 40u);
                mp.meta_mirror_loc = rd32(lvd.data() + pos + 44u);
            } else {
                // 其他 Type 2 分区（如 Virtual/Sparable）尝试使用标准位置绑定物理分区
                mp.phys_part_num = pds.front().part_num;
            }
        }
        mapped_parts_.push_back(std::move(mp));
        pos += mlen;
    }

    if (mapped_parts_.empty()) {
        MappedPartition fallback{};
        fallback.map_type = 1u;
        fallback.phys_part_num = pds.front().part_num;
        mapped_parts_.push_back(fallback);
    }

    for (auto &mp : mapped_parts_) {
        if (mp.map_type == 2u) {
            if (!init_metadata_partition(&mp))
                return false;
        }
    }
    return true;
}

bool UdfFs::init_metadata_partition(MappedPartition *mp) {
    if (!mp)
        return false;
    auto try_meta_loc = [&](uint32_t lbn) -> bool {
        if (lbn == 0xFFFFFFFFu)
            return false;
        std::vector<uint8_t> buf(logical_block_size_);
        if (!read_phys_block(mp->phys_part_num, lbn, 0, buf.data(), buf.size()))
            return false;
        uint16_t ident = 0;
        if (!verify_descriptor_tag(buf.data(), buf.size(), &ident) ||
            (ident != kTagFe && ident != kTagEfe))
            return false;

        const size_t ea_off = (ident == kTagEfe) ? 208u : 168u;
        const size_t ad_start_base = (ident == kTagEfe) ? 216u : 176u;
        const uint32_t ea_len = rd32(buf.data() + ea_off);
        const uint32_t ad_len = rd32(buf.data() + ea_off + 4u);
        if (ad_start_base + static_cast<uint64_t>(ea_len) + ad_len > buf.size())
            return false;
        const uint16_t icb_flags = rd16(buf.data() + 34u);
        const uint16_t ad_type = icb_flags & 0x07u;

        // 构造临时 physical-ref 以便解析 metadata file 的物理 extents
        ParsedIcb meta_icb{};
        meta_icb.info_len = rd64(buf.data() + 56u);
        // 找到映射到该 phys_part_num 的 Type 1 ref，若无则暂时用 UINT16_MAX 直通物理区
        uint16_t phys_ref = 0xFFFFu;
        for (size_t i = 0; i < mapped_parts_.size(); ++i) {
            if (mapped_parts_[i].map_type == 1u &&
                mapped_parts_[i].phys_part_num == mp->phys_part_num) {
                phys_ref = static_cast<uint16_t>(i);
                break;
            }
        }
        // 先临时按 phys_part_num 查找后修正：借助一个临时 mapped_parts_ 槽位或直接解析 short_ad
        if (ad_type == 3u) {
            const uint8_t *p = buf.data() + ad_start_base + ea_len;
            meta_icb.is_inline = true;
            meta_icb.inline_data.assign(p, p + ad_len);
        } else {
            uint16_t ref_to_use = phys_ref;
            if (ref_to_use == 0xFFFFu) {
                // 如果 LVD 只有 Metadata 分区没有单独列 Type 1，补充一条内部直通物理引用
                ref_to_use = static_cast<uint16_t>(mapped_parts_.size());
            }
            if (!parse_ad_stream(ad_type, ref_to_use,
                                 buf.data() + ad_start_base + ea_len, ad_len,
                                 &meta_icb, 0))
                return false;
            for (auto &ex : meta_icb.extents) {
                ex.part_ref = mp->phys_part_num; // 在 meta_extents 中直接存放物理分区号
            }
        }
        mp->meta_is_inline = meta_icb.is_inline;
        mp->meta_inline = std::move(meta_icb.inline_data);
        mp->meta_extents = std::move(meta_icb.extents);
        mp->meta_file_size = meta_icb.info_len;
        return true;
    };

    if (try_meta_loc(mp->meta_file_loc))
        return true;
    if (mp->meta_mirror_loc != 0xFFFFFFFFu && try_meta_loc(mp->meta_mirror_loc))
        return true;
    return false;
}

const UdfFs::PhysicalPartition *UdfFs::find_phys_partition(uint16_t part_num) const noexcept {
    for (const auto &pd : phys_parts_) {
        if (pd.part_num == part_num)
            return &pd;
    }
    return nullptr;
}

bool UdfFs::read_phys_block(uint16_t phys_part_num,
                            uint32_t lb_num,
                            uint64_t offset_in_block,
                            void *buf,
                            size_t size) const {
    const PhysicalPartition *pd = find_phys_partition(phys_part_num);
    if (!pd)
        return false;
    uint64_t part_base = 0;
    uint64_t lb_off = 0;
    if (!safe_mul_u64(pd->start_loc, sector_size_, &part_base) ||
        !safe_mul_u64(lb_num, logical_block_size_, &lb_off))
        return false;
    if (part_base > (std::numeric_limits<uint64_t>::max)() - lb_off ||
        offset_in_block > (std::numeric_limits<uint64_t>::max)() - (part_base + lb_off))
        return false;
    const uint64_t abs_off = part_base + lb_off + offset_in_block;
    if (abs_off > port_->size() || size > port_->size() - abs_off)
        return false;
    return port_->pread(buf, size, abs_off);
}

bool UdfFs::read_partition_bytes(uint16_t part_ref,
                                 uint32_t lb_num,
                                 uint64_t extra_offset,
                                 void *buf,
                                 size_t size) const {
    if (part_ref >= mapped_parts_.size())
        return false;
    const MappedPartition &mp = mapped_parts_[part_ref];
    if (mp.map_type == 1u)
        return read_phys_block(mp.phys_part_num, lb_num, extra_offset, buf, size);

    if (mp.map_type != 2u)
        return false;
    uint64_t meta_off = 0;
    if (!safe_mul_u64(lb_num, logical_block_size_, &meta_off))
        return false;
    if (extra_offset > (std::numeric_limits<uint64_t>::max)() - meta_off)
        return false;
    meta_off += extra_offset;

    if (mp.meta_is_inline) {
        if (meta_off > mp.meta_inline.size() || size > mp.meta_inline.size() - meta_off)
            return false;
        if (size > 0)
            std::memcpy(buf, mp.meta_inline.data() + meta_off, size);
        return true;
    }

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = meta_off + done;
        bool matched = false;
        for (const auto &ex : mp.meta_extents) {
            if (cur >= ex.file_offset && cur < ex.file_offset + ex.length) {
                const uint64_t intra = cur - ex.file_offset;
                const size_t chunk = static_cast<size_t>(
                    std::min<uint64_t>(size - done, ex.length - intra));
                if (ex.sparse) {
                    std::memset(dst + done, 0, chunk);
                } else {
                    if (!read_phys_block(ex.part_ref, ex.lb_num, intra, dst + done, chunk))
                        return false;
                }
                done += chunk;
                matched = true;
                break;
            }
        }
        if (!matched)
            return false;
    }
    return true;
}

bool UdfFs::parse_ad_stream(uint16_t ad_type,
                            uint16_t cur_part_ref,
                            const uint8_t *ad_bytes,
                            size_t ad_len,
                            ParsedIcb *out,
                            int aed_depth) const {
    if (aed_depth > 128)
        return false;
    const size_t step = (ad_type == 0u) ? 8u : (ad_type == 1u) ? 16u : (ad_type == 2u) ? 20u : 0u;
    if (step == 0u)
        return false;

    uint64_t file_cursor = out->extents.empty()
                               ? 0
                               : (out->extents.back().file_offset + out->extents.back().length);
    for (size_t pos = 0; pos + step <= ad_len; pos += step) {
        const uint8_t *p = ad_bytes + pos;
        const uint32_t raw_len = rd32(p);
        const uint8_t ext_type = static_cast<uint8_t>(raw_len >> 30);
        const uint32_t len = raw_len & 0x3FFFFFFFu;
        if (len == 0 && ext_type == 0u)
            continue;

        uint32_t lb_num = 0;
        uint16_t part_ref = cur_part_ref;
        if (ad_type == 0u) {
            lb_num = rd32(p + 4);
        } else if (ad_type == 1u) {
            lb_num = rd32(p + 4);
            part_ref = rd16(p + 8);
        } else {
            lb_num = rd32(p + 12);
            part_ref = rd16(p + 16);
        }

        if (ext_type == 3u) {
            if (len < 24u || len > logical_block_size_)
                return false;
            std::vector<uint8_t> aed(len);
            if (!read_partition_bytes(part_ref, lb_num, 0, aed.data(), aed.size()))
                return false;
            uint16_t aed_ident = 0;
            if (!verify_descriptor_tag(aed.data(), aed.size(), &aed_ident) ||
                aed_ident != kTagAed)
                return false;
            const uint32_t sub_len = rd32(aed.data() + 20);
            if (24ULL + static_cast<uint64_t>(sub_len) > aed.size())
                return false;
            return parse_ad_stream(ad_type, part_ref, aed.data() + 24u, sub_len, out, aed_depth + 1);
        }

        if (len == 0)
            continue;
        if (out->extents.size() >= 65536u ||
            file_cursor > (std::numeric_limits<uint64_t>::max)() - len)
            return false;
        UdfExtent ex{};
        ex.file_offset = file_cursor;
        ex.length = len;
        ex.lb_num = lb_num;
        ex.part_ref = part_ref;
        ex.sparse = (ext_type == 1u || ext_type == 2u);
        out->extents.push_back(ex);
        file_cursor += len;
    }
    return true;
}

bool UdfFs::read_icb(const LongAd &loc, ParsedIcb *out, int depth) const {
    if (depth > 32)
        return false;
    std::vector<uint8_t> block(logical_block_size_);
    if (!read_partition_bytes(loc.part_ref, loc.lb_num, 0, block.data(), block.size()))
        return false;

    uint16_t ident = 0;
    if (!verify_descriptor_tag(block.data(), block.size(), &ident))
        return false;
    if (ident != kTagFe && ident != kTagEfe)
        return false;

    const bool is_efe = (ident == kTagEfe);
    const size_t min_size = is_efe ? 216u : 176u;
    if (block.size() < min_size)
        return false;

    const uint8_t *b = block.data();
    const uint8_t file_type = b[27];
    const uint16_t icb_flags = rd16(b + 34);
    const uint16_t ad_type = icb_flags & 0x07u;

    *out = {};
    out->file_type = file_type;
    out->is_dir = (file_type == kUdfFileTypeDir);
    out->is_symlink = (file_type == kUdfFileTypeSymlink);
    out->uid = rd32(b + 36);
    out->gid = rd32(b + 40);
    out->mode = udf_perms_to_posix(rd32(b + 44), file_type);
    out->link_count = rd16(b + 48);
    if (out->link_count == 0)
        out->link_count = 1;
    out->info_len = rd64(b + 56);
    out->ino = (static_cast<uint64_t>(loc.part_ref + 1u) << 32) | loc.lb_num;

    if (is_efe) {
        out->atime_ns = parse_udf_timestamp(b + 80);
        out->mtime_ns = parse_udf_timestamp(b + 92);
        out->ctime_ns = parse_udf_timestamp(b + 116);
    } else {
        out->atime_ns = parse_udf_timestamp(b + 72);
        out->mtime_ns = parse_udf_timestamp(b + 84);
        out->ctime_ns = parse_udf_timestamp(b + 96);
    }

    const size_t ea_off = is_efe ? 208u : 168u;
    const uint32_t ea_len = rd32(b + ea_off);
    const uint32_t ad_len = rd32(b + ea_off + 4u);
    if (static_cast<uint64_t>(min_size) + ea_len + ad_len > block.size())
        return false;

    const uint8_t *ad_ptr = b + min_size + ea_len;
    if (ad_type == 3u) {
        out->is_inline = true;
        out->inline_data.assign(ad_ptr, ad_ptr + ad_len);
        return true;
    }
    return parse_ad_stream(ad_type, loc.part_ref, ad_ptr, ad_len, out, 0);
}

bool UdfFs::read_icb_bytes(const ParsedIcb &icb,
                           uint64_t offset,
                           void *buf,
                           size_t size,
                           size_t *bytes_read) const {
    if (bytes_read)
        *bytes_read = 0;
    if (offset >= icb.info_len || size == 0)
        return true;
    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(size, icb.info_len - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);

    if (icb.is_inline) {
        if (offset >= icb.inline_data.size()) {
            std::memset(dst, 0, want);
        } else {
            const size_t avail = std::min<size_t>(
                want, icb.inline_data.size() - static_cast<size_t>(offset));
            std::memcpy(dst, icb.inline_data.data() + offset, avail);
            if (avail < want)
                std::memset(dst + avail, 0, want - avail);
        }
        if (bytes_read)
            *bytes_read = want;
        return true;
    }

    auto it = std::upper_bound(
        icb.extents.begin(), icb.extents.end(), offset,
        [](uint64_t off, const UdfExtent &ex) { return off < ex.file_offset; });
    size_t idx = (it == icb.extents.begin()) ? 0 : static_cast<size_t>((it - icb.extents.begin()) - 1);

    size_t done = 0;
    while (done < want) {
        const uint64_t cur = offset + done;
        while (idx < icb.extents.size() &&
               cur >= icb.extents[idx].file_offset + icb.extents[idx].length) {
            ++idx;
        }
        if (idx >= icb.extents.size()) {
            std::memset(dst + done, 0, want - done);
            done = want;
            break;
        }
        const UdfExtent &ex = icb.extents[idx];
        if (cur < ex.file_offset) {
            const size_t gap = static_cast<size_t>(
                std::min<uint64_t>(want - done, ex.file_offset - cur));
            std::memset(dst + done, 0, gap);
            done += gap;
            continue;
        }
        const uint64_t intra = cur - ex.file_offset;
        const size_t chunk = static_cast<size_t>(
            std::min<uint64_t>(want - done, ex.length - intra));
        if (ex.sparse) {
            std::memset(dst + done, 0, chunk);
        } else {
            if (!read_partition_bytes(ex.part_ref, ex.lb_num, intra, dst + done, chunk))
                return false;
        }
        done += chunk;
    }
    if (bytes_read)
        *bytes_read = done;
    return true;
}

bool UdfFs::list_dir_icb(const ParsedIcb &dir_icb, std::vector<DirItem> *out) const {
    out->clear();
    if (!dir_icb.is_dir)
        return false;
    if (dir_icb.info_len > 64ULL * 1024ULL * 1024ULL)
        return false;
    std::vector<uint8_t> data(static_cast<size_t>(dir_icb.info_len));
    size_t br = 0;
    if (!data.empty() && (!read_icb_bytes(dir_icb, 0, data.data(), data.size(), &br) || br != data.size()))
        return false;

    size_t pos = 0;
    while (pos + 38u <= data.size()) {
        const uint8_t *fid = data.data() + pos;
        uint16_t ident = 0;
        if (!verify_descriptor_tag(fid, data.size() - pos, &ident) || ident != kTagFid)
            break;
        const uint8_t fchar = fid[18];
        const uint8_t l_fi = fid[19];
        const uint16_t l_iu = rd16(fid + 36);
        const size_t rec_len = (38u + static_cast<size_t>(l_iu) + static_cast<size_t>(l_fi) + 3u) & ~size_t(3);
        if (pos + rec_len > data.size())
            break;

        if ((fchar & kFidDeleted) == 0 && (fchar & kFidParent) == 0 && l_fi > 0) {
            DirItem item{};
            item.name = decode_osta_cs0(fid + 38u + l_iu, l_fi);
            if (valid_entry_name(item.name)) {
                item.icb.len = rd32(fid + 20) & 0x3FFFFFFFu;
                item.icb.type = static_cast<uint8_t>(rd32(fid + 20) >> 30);
                item.icb.lb_num = rd32(fid + 24);
                item.icb.part_ref = rd16(fid + 28);
                item.is_dir = (fchar & 0x02u) != 0;
                out->push_back(std::move(item));
            }
        }
        pos += rec_len;
    }
    return true;
}

bool UdfFs::split_path(const char *path, std::vector<std::string> *parts) const {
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

int UdfFs::resolve_path(const char *path, ParsedIcb *out) const {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    ParsedIcb cur = root_dir_;
    for (const auto &seg : parts) {
        if (!cur.is_dir)
            return ENOTDIR;
        std::vector<DirItem> entries;
        if (!list_dir_icb(cur, &entries))
            return EIO;
        bool matched = false;
        for (const auto &entry : entries) {
            if (entry.name == seg) {
                ParsedIcb next{};
                if (!read_icb(entry.icb, &next))
                    return EIO;
                cur = std::move(next);
                matched = true;
                break;
            }
        }
        if (!matched)
            return ENOENT;
    }
    if (out)
        *out = std::move(cur);
    return 0;
}

int UdfFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    ParsedIcb icb{};
    const int rc = resolve_path(path, &icb);
    if (rc != 0)
        return rc;
    if (out) {
        *out = {};
        out->is_dir = icb.is_dir;
        out->is_symlink = icb.is_symlink;
        out->size = icb.is_dir ? 0 : icb.info_len;
        out->blocks = (out->size / 512ULL) + ((out->size % 512ULL) != 0 ? 1ULL : 0ULL);
        out->mode = icb.mode;
        out->nlink = icb.link_count;
        out->uid = icb.uid;
        out->gid = icb.gid;
        out->ino = icb.ino;
        out->atime_ns = icb.atime_ns;
        out->mtime_ns = icb.mtime_ns;
        out->ctime_ns = icb.ctime_ns;
    }
    return 0;
}

int UdfFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable)
        return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    ParsedIcb icb{};
    const int rc = resolve_path(path, &icb);
    if (rc != 0)
        return rc;
    if (icb.is_dir)
        return EISDIR;
    auto *h = new UdfOpenHandle();
    h->file_size = icb.info_len;
    h->is_inline = icb.is_inline;
    h->inline_data = std::move(icb.inline_data);
    h->extents = std::move(icb.extents);
    *fh_out = h;
    return 0;
}

int UdfFs::create(const char *, uint32_t, void **) { return EROFS; }

int UdfFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read)
        *bytes_read = 0;
    if (!fh)
        return EBADF;
    auto *h = static_cast<UdfOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    ParsedIcb tmp{};
    tmp.info_len = h->file_size;
    tmp.is_inline = h->is_inline;
    if (h->is_inline) {
        if (offset >= h->file_size || size == 0)
            return 0;
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(size, h->file_size - offset));
        uint8_t *dst = static_cast<uint8_t *>(buf);
        if (offset >= h->inline_data.size()) {
            std::memset(dst, 0, want);
        } else {
            const size_t avail = std::min<size_t>(
                want, h->inline_data.size() - static_cast<size_t>(offset));
            std::memcpy(dst, h->inline_data.data() + offset, avail);
            if (avail < want)
                std::memset(dst + avail, 0, want - avail);
        }
        if (bytes_read)
            *bytes_read = want;
        return 0;
    }
    tmp.extents = h->extents;
    return read_icb_bytes(tmp, offset, buf, size, bytes_read) ? 0 : EIO;
}

int UdfFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int UdfFs::close(void *fh) {
    delete static_cast<UdfOpenHandle *>(fh);
    return 0;
}

int UdfFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    ParsedIcb dir{};
    const int rc = resolve_path(path, &dir);
    if (rc != 0)
        return rc;
    if (!dir.is_dir)
        return ENOTDIR;
    std::vector<DirItem> raw;
    if (!list_dir_icb(dir, &raw))
        return EIO;
    out->clear();
    out->reserve(raw.size());
    for (const auto &item : raw) {
        ParsedIcb child{};
        if (!read_icb(item.icb, &child))
            return EIO;
        plyfs::PosixDirEntry de;
        de.name = item.name;
        de.ino = child.ino;
        de.mode = child.mode;
        de.is_dir = child.is_dir;
        de.size = child.is_dir ? 0 : child.info_len;
        de.atime_ns = child.atime_ns;
        de.mtime_ns = child.mtime_ns;
        de.ctime_ns = child.ctime_ns;
        out->push_back(std::move(de));
    }
    return 0;
}

int UdfFs::mkdir(const char *, uint32_t) { return EROFS; }
int UdfFs::unlink(const char *) { return EROFS; }
int UdfFs::rmdir(const char *) { return EROFS; }
int UdfFs::rename(const char *, const char *) { return EROFS; }

int UdfFs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    ParsedIcb icb{};
    const int rc = resolve_path(path, &icb);
    if (rc != 0)
        return rc;
    if (!icb.is_symlink)
        return EINVAL;
    if (icb.info_len > 65536u)
        return EIO;
    std::vector<uint8_t> raw(static_cast<size_t>(icb.info_len));
    size_t br = 0;
    if (!raw.empty() && (!read_icb_bytes(icb, 0, raw.data(), raw.size(), &br) || br != raw.size()))
        return EIO;
    *target_out = parse_udf_symlink_path(raw.data(), raw.size());
    return target_out->empty() ? EINVAL : 0;
}

} // namespace udf_backend
