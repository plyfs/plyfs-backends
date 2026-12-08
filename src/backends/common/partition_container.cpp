#include "partition_container.h"
#include "android_container.h"
#include "dmg_container.h"
#include "ftp_range_port.h"
#include "http_range_port.h"
#include "io_diagnostics.h"
#include "network_url_auth.h"
#include "virtual_disk_container.h"

#include <algorithm>
#include <cstring>
#include <cwchar>
#include <limits>

namespace unionfs_backends {
namespace {

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a != 0 && b > (std::numeric_limits<uint64_t>::max)() / a)
        return false;
    *out = a * b;
    return true;
}

bool safe_add_u64(uint64_t a, uint64_t b, uint64_t *out) noexcept {
    if (a > (std::numeric_limits<uint64_t>::max)() - b)
        return false;
    *out = a + b;
    return true;
}

uint16_t rd16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rd32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rd64_le(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(rd32_le(p)) |
           (static_cast<uint64_t>(rd32_le(p + 4)) << 32);
}

uint32_t rd32_be(const uint8_t *p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t rd64_be(const uint8_t *p) noexcept {
    return (static_cast<uint64_t>(rd32_be(p)) << 32) |
           static_cast<uint64_t>(rd32_be(p + 4));
}

bool is_zero_guid(const uint8_t *g16) noexcept {
    for (int i = 0; i < 16; ++i) {
        if (g16[i] != 0) return false;
    }
    return true;
}

std::string decode_gpt_utf16le_name(const uint8_t *p72, size_t max_bytes) {
    std::string out;
    const size_t limit = std::min<size_t>(max_bytes, 72u);
    for (size_t i = 0; i + 1 < limit; i += 2) {
        uint32_t cp = rd16_le(p72 + i);
        if (cp == 0) break;
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 3 < limit) {
            const uint32_t lo = rd16_le(p72 + i + 2);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                i += 2;
            }
        }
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

} // namespace

PartitionSliceBlockImagePort::PartitionSliceBlockImagePort(
    std::unique_ptr<BlockImagePort> inner,
    uint64_t byte_offset,
    uint64_t byte_length)
    : inner_(std::move(inner)),
      byte_offset_(byte_offset),
      byte_length_(byte_length) {
    if (inner_ && inner_->is_open() && byte_length_ > 0 &&
        byte_offset_ <= inner_->size() &&
        byte_length_ <= inner_->size() - byte_offset_) {
        valid_ = true;
    }
}

bool PartitionSliceBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > byte_length_ || size > byte_length_ - offset)
        return false;
    ScopedLogicalReadTracker io_tracker;
    if (!inner_->pread(buf, size, byte_offset_ + offset))
        return false;
    io_tracker.commit(size);
    return true;
}

bool PartitionSliceBlockImagePort::pwrite(const void *buf, size_t size, uint64_t offset) {
    if (!is_open() || is_readonly()) return false;
    if (size == 0) return true;
    if (offset > byte_length_ || size > byte_length_ - offset)
        return false;
    return inner_->pwrite(buf, size, byte_offset_ + offset);
}

bool PartitionSliceBlockImagePort::list_partitions(
    BlockImagePort *disk,
    std::vector<PartitionInfo> *out,
    std::string *error_out) {
    out->clear();
    if (!disk || !disk->is_open() || disk->size() < 512) {
        if (error_out) *error_out = "disk image not open or < 512 bytes";
        return false;
    }

    uint8_t mbr[512] = {};
    if (!disk->pread(mbr, sizeof(mbr), 0)) {
        if (error_out) *error_out = "failed reading LBA 0";
        return false;
    }
    if (mbr[510] != 0x55 || mbr[511] != 0xAA) {
        if (error_out) *error_out = "missing MBR 0x55AA signature";
        return false;
    }

    // 检查是否存在 Protective MBR (type 0xEE) + GPT Header ("EFI PART" at LBA 1)
    bool has_protective_mbr = false;
    for (int i = 0; i < 4; ++i) {
        if (mbr[446 + i * 16 + 4] == 0xEE) {
            has_protective_mbr = true;
            break;
        }
    }

    if (has_protective_mbr && disk->size() >= 1024) {
        uint8_t gpt[512] = {};
        if (disk->pread(gpt, sizeof(gpt), 512) &&
            std::memcmp(gpt, "EFI PART", 8) == 0) {
            const uint64_t entry_lba = rd64_le(gpt + 72);
            const uint32_t num_entries = rd32_le(gpt + 80);
            const uint32_t entry_size = rd32_le(gpt + 84);
            uint64_t entry_base_off = 0;
            if (entry_size >= 128u && entry_size <= 4096u &&
                num_entries > 0 && num_entries <= 1024u &&
                safe_mul_u64(entry_lba, 512ull, &entry_base_off) &&
                entry_base_off < disk->size()) {
                uint32_t idx = 0;
                std::vector<uint8_t> entry(entry_size);
                for (uint32_t i = 0; i < num_entries; ++i) {
                    const uint64_t rel_off = static_cast<uint64_t>(i) * entry_size;
                    uint64_t off = 0;
                    if (!safe_add_u64(entry_base_off, rel_off, &off) ||
                        off > disk->size() || entry_size > disk->size() - off) {
                        break;
                    }
                    if (!disk->pread(entry.data(), entry.size(), off)) break;
                    if (is_zero_guid(entry.data())) continue;
                    const uint64_t first_lba = rd64_le(entry.data() + 32);
                    const uint64_t last_lba = rd64_le(entry.data() + 40);
                    uint64_t byte_off = 0;
                    uint64_t byte_len = 0;
                    if (last_lba >= first_lba &&
                        (last_lba - first_lba) < (std::numeric_limits<uint64_t>::max)() &&
                        safe_mul_u64(first_lba, 512ull, &byte_off) &&
                        safe_mul_u64(last_lba - first_lba + 1ull, 512ull, &byte_len) &&
                        byte_off <= disk->size() && byte_len <= disk->size() - byte_off) {
                        PartitionInfo pi;
                        pi.index = ++idx;
                        pi.byte_offset = byte_off;
                        pi.byte_length = byte_len;
                        pi.is_gpt = true;
                        if (entry_size >= 128u) {
                            pi.name = decode_gpt_utf16le_name(entry.data() + 56, 72u);
                        }
                        out->push_back(std::move(pi));
                    }
                }
                if (!out->empty())
                    return true;
            }
        }
    }

    // 回退标准 MBR 4 个主分区表项
    uint32_t idx = 0;
    for (int i = 0; i < 4; ++i) {
        const uint8_t *e = mbr + 446 + i * 16;
        const uint8_t ptype = e[4];
        const uint32_t lba_start = rd32_le(e + 8);
        const uint32_t lba_len = rd32_le(e + 12);
        if (ptype == 0 || ptype == 0xEE || lba_len == 0)
            continue;
        const uint64_t byte_off = static_cast<uint64_t>(lba_start) * 512ull;
        const uint64_t byte_len = static_cast<uint64_t>(lba_len) * 512ull;
        if (byte_off <= disk->size() && byte_len <= disk->size() - byte_off) {
            PartitionInfo pi;
            pi.index = ++idx;
            pi.byte_offset = byte_off;
            pi.byte_length = byte_len;
            pi.is_gpt = false;
            pi.mbr_type = ptype;
            out->push_back(std::move(pi));
        }
    }
    if (out->empty()) {
        if (error_out) *error_out = "no valid partitions found";
        return false;
    }
    return true;
}

std::unique_ptr<BlockImagePort> PartitionSliceBlockImagePort::open_partition(
    std::unique_ptr<BlockImagePort> disk,
    uint32_t partition_index_1based,
    std::string *error_out) {
    if (!disk || !disk->is_open()) {
        if (error_out) *error_out = "disk image not open";
        return nullptr;
    }
    if (partition_index_1based == 0)
        return disk;

    std::vector<PartitionInfo> parts;
    if (!list_partitions(disk.get(), &parts, error_out))
        return nullptr;

    for (const auto &p : parts) {
        if (p.index == partition_index_1based) {
            auto slice = std::make_unique<PartitionSliceBlockImagePort>(
                std::move(disk), p.byte_offset, p.byte_length);
            return slice->is_open() ? std::move(slice) : nullptr;
        }
    }
    if (error_out) *error_out = "partition index out of range";
    return nullptr;
}

uint32_t FixedVhdBlockImagePort::compute_footer_checksum(const uint8_t footer512[512]) noexcept {
    uint32_t sum = 0;
    for (int i = 0; i < 512; ++i) {
        if (i >= 64 && i < 68)
            continue;
        sum += footer512[i];
    }
    return ~sum;
}

bool FixedVhdBlockImagePort::is_fixed_vhd(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 1024)
        return false;
    uint8_t footer[512] = {};
    if (!inner->pread(footer, sizeof(footer), inner->size() - 512ull))
        return false;
    if (std::memcmp(footer, "conectix", 8) != 0)
        return false;
    const uint32_t disk_type = rd32_be(footer + 60);
    if (disk_type != 2u) // 2 = Fixed Hard Disk
        return false;
    const uint32_t stored_sum = rd32_be(footer + 64);
    return stored_sum == compute_footer_checksum(footer);
}

FixedVhdBlockImagePort::FixedVhdBlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (!is_fixed_vhd(inner_.get()))
        return;
    uint8_t footer[512] = {};
    if (!inner_->pread(footer, sizeof(footer), inner_->size() - 512ull))
        return;
    const uint64_t cur_sz = rd64_be(footer + 48);
    if (cur_sz > 0 && cur_sz <= inner_->size() - 512ull) {
        virtual_size_ = cur_sz;
        valid_ = true;
    }
}

bool FixedVhdBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;
    ScopedLogicalReadTracker io_tracker;
    if (!inner_->pread(buf, size, offset))
        return false;
    io_tracker.commit(size);
    return true;
}

bool FixedVhdBlockImagePort::pwrite(const void *buf, size_t size, uint64_t offset) {
    if (!is_open() || is_readonly()) return false;
    if (size == 0) return true;
    if (offset > virtual_size_ || size > virtual_size_ - offset)
        return false;
    return inner_->pwrite(buf, size, offset);
}

std::unique_ptr<BlockImagePort> unwrap_block_container_port(
    std::unique_ptr<BlockImagePort> port,
    bool readonly,
    uint32_t part_idx,
    const std::string &part_name,
    int slot_override,
    std::string *error_out) {
    if (!port || !port->is_open()) {
        if (error_out) *error_out = "block container port is not open";
        return nullptr;
    }

    if (SparseBlockImagePort::is_sparse_image(port.get())) {
        if (!readonly) {
            if (error_out) *error_out = "Android sparse container is read-only";
            return nullptr;
        }
        auto sparse = std::make_unique<SparseBlockImagePort>(std::move(port));
        if (!sparse->is_open()) {
            if (error_out) *error_out = "invalid Android sparse image";
            return nullptr;
        }
        port = std::move(sparse);
    }

    if (SeekableZstdBlockImagePort::is_seekable_zstd(port.get())) {
        auto szst = std::make_unique<SeekableZstdBlockImagePort>(std::move(port));
        if (!szst->is_open()) {
            if (error_out) *error_out = "invalid Seekable Zstd container";
            return nullptr;
        }
        port = std::move(szst);
    }

    if (VhdxBlockImagePort::is_vhdx(port.get())) {
        auto vhdx = std::make_unique<VhdxBlockImagePort>(std::move(port));
        if (!vhdx->is_open()) {
            if (error_out) *error_out = "invalid VHDX container";
            return nullptr;
        }
        port = std::move(vhdx);
    } else if (Qcow2BlockImagePort::is_qcow2(port.get())) {
        auto qcow2 = std::make_unique<Qcow2BlockImagePort>(std::move(port));
        if (!qcow2->is_open()) {
            if (error_out) *error_out = "invalid QCOW2 container";
            return nullptr;
        }
        port = std::move(qcow2);
    } else if (DynamicVhdBlockImagePort::is_dynamic_vhd(port.get())) {
        auto dvhd = std::make_unique<DynamicVhdBlockImagePort>(std::move(port));
        if (!dvhd->is_open()) {
            if (error_out) *error_out = "invalid dynamic VHD container";
            return nullptr;
        }
        port = std::move(dvhd);
    } else if (FixedVhdBlockImagePort::is_fixed_vhd(port.get())) {
        auto vhd = std::make_unique<FixedVhdBlockImagePort>(std::move(port));
        if (!vhd->is_open()) {
            if (error_out) *error_out = "invalid fixed VHD container";
            return nullptr;
        }
        port = std::move(vhd);
    } else if (DmgBlockImagePort::is_dmg(port.get())) {
        if (!readonly) {
            if (error_out) *error_out = "UDIF DMG container is read-only";
            return nullptr;
        }
        auto dmg = std::make_unique<DmgBlockImagePort>(std::move(port), error_out);
        if (!dmg->is_open()) {
            return nullptr;
        }
        port = std::move(dmg);
    }

    if (part_idx > 0 || !part_name.empty()) {
        if (AndroidSuperBlockImagePort::is_super_image(port.get())) {
            if (!readonly) {
                if (error_out) *error_out = "Android super.img partition is read-only";
                return nullptr;
            }
            if (!part_name.empty()) {
                return AndroidSuperBlockImagePort::open_super_partition_by_name(
                    std::move(port), part_name, error_out, slot_override);
            }
            return AndroidSuperBlockImagePort::open_super_partition_by_index(
                std::move(port), part_idx, error_out, slot_override);
        }
        if (slot_override >= 0) {
            if (error_out) *error_out = "#slot=N requires Android super.img";
            return nullptr;
        }
        if (part_idx == 0) {
            if (error_out) *error_out = "named #part=<name> requires Android super.img";
            return nullptr;
        }
        return PartitionSliceBlockImagePort::open_partition(
            std::move(port), part_idx, error_out);
    }
    if (slot_override >= 0) {
        if (error_out) *error_out = "#slot=N requires #part=<name|N> on Android super.img";
        return nullptr;
    }
    return port;
}

std::unique_ptr<BlockImagePort> open_block_container(
    const std::wstring &spec,
    bool readonly,
    std::string *error_out,
    const HttpRangeOptions *http_opts) {
    std::wstring path = spec;
    uint32_t part_idx = 0;
    std::string part_name;
    int slot_override = -1;

    auto parse_strict_uint = [](const std::wstring &s, uint32_t *out) -> bool {
        if (s.empty())
            return false;
        uint64_t acc = 0;
        for (wchar_t wc : s) {
            if (wc < L'0' || wc > L'9')
                return false;
            acc = acc * 10ULL + static_cast<uint64_t>(wc - L'0');
            if (acc > 0xFFFFFFFFULL)
                return false;
        }
        *out = static_cast<uint32_t>(acc);
        return true;
    };

    for (;;) {
        const size_t part_pos = path.rfind(L"#part=");
        const size_t slot_pos = path.rfind(L"#slot=");
        if (part_pos == std::wstring::npos && slot_pos == std::wstring::npos)
            break;

        const bool pick_part =
            part_pos != std::wstring::npos &&
            (slot_pos == std::wstring::npos || part_pos > slot_pos);
        if (pick_part) {
            const std::wstring part_spec = path.substr(part_pos + 6);
            path = path.substr(0, part_pos);
            if (part_spec.empty()) {
                if (error_out) *error_out = "empty #part specifier";
                return nullptr;
            }
            uint32_t val = 0;
            if (parse_strict_uint(part_spec, &val)) {
                if (val == 0) {
                    if (error_out) *error_out = "invalid #part=N specifier";
                    return nullptr;
                }
                part_idx = val;
                part_name.clear();
            } else {
                part_idx = 0;
                part_name.clear();
                part_name.reserve(part_spec.size());
                for (wchar_t wc : part_spec) {
                    const uint32_t code = static_cast<uint32_t>(wc);
                    if (code == 0u || code > 0x7Fu) {
                        if (error_out) *error_out = "invalid #part=name specifier";
                        return nullptr;
                    }
                    part_name.push_back(static_cast<char>(code));
                }
            }
        } else {
            const std::wstring slot_spec = path.substr(slot_pos + 6);
            path = path.substr(0, slot_pos);
            uint32_t s_val = 0;
            if (!parse_strict_uint(slot_spec, &s_val) || s_val >= 8u) {
                if (error_out) *error_out = "invalid #slot=N specifier";
                return nullptr;
            }
            slot_override = static_cast<int>(s_val);
        }
    }

    std::unique_ptr<BlockImagePort> port;
    if (is_http_url(path) || is_webdav_url(path) || is_s3_url(path)) {
        if (!readonly) {
            if (error_out) *error_out = "HTTP/WebDAV/S3 remote block image is strictly read-only";
            return nullptr;
        }
        HttpRangeOptions effective_http = http_opts
            ? *http_opts
            : HttpRangeBlockImagePort::default_options_from_env();
        std::wstring resolved_url;
        std::string resolve_err;
        if (!resolve_http_family_url(path, &resolved_url, &effective_http, &resolve_err)) {
            if (error_out) *error_out = resolve_err.empty() ? "invalid remote URL" : resolve_err;
            return nullptr;
        }
        auto http_port = std::make_unique<HttpRangeBlockImagePort>(resolved_url, effective_http);
        if (!http_port->is_open()) {
            if (error_out) {
                const std::string detail = http_port->last_error();
                *error_out = detail.empty()
                    ? std::string("HTTP/S3/WebDAV endpoint unreachable or Range unsupported")
                    : detail;
            }
            return nullptr;
        }
        port = std::move(http_port);
    } else if (is_ftp_url(path)) {
        if (!readonly) {
            if (error_out) *error_out = "FTP remote block image is strictly read-only";
            return nullptr;
        }
        const HttpRangeOptions effective_http = http_opts
            ? *http_opts
            : HttpRangeBlockImagePort::default_options_from_env();
        auto ftp_port = std::make_unique<FtpRangeBlockImagePort>(path, effective_http);
        if (!ftp_port->is_open()) {
            if (error_out) {
                const std::string detail = ftp_port->last_error();
                *error_out = detail.empty() ? std::string("FTP endpoint unreachable or SIZE failed") : detail;
            }
            return nullptr;
        }
        port = std::move(ftp_port);
    } else {
        port = std::make_unique<FileBlockImagePort>(path, readonly);
        if (!port->is_open()) {
            if (error_out) *error_out = "cannot open container file";
            return nullptr;
        }
    }

    return unwrap_block_container_port(
        std::move(port), readonly, part_idx, part_name, slot_override, error_out);
}

std::unique_ptr<BlockImagePort> open_block_container_utf8(
    const std::string &spec_utf8,
    bool readonly,
    std::string *error_out,
    const HttpRangeOptions *http_opts) {
    std::wstring ws;
    size_t i = 0;
    while (i < spec_utf8.size()) {
        const unsigned char b0 = static_cast<unsigned char>(spec_utf8[i]);
        uint32_t cp = 0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < spec_utf8.size()) {
            const unsigned char b1 = static_cast<unsigned char>(spec_utf8[i + 1]);
            if ((b1 & 0xC0u) != 0x80u) {
                if (error_out) *error_out = "invalid UTF-8 source path";
                return nullptr;
            }
            cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < spec_utf8.size()) {
            const unsigned char b1 = static_cast<unsigned char>(spec_utf8[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(spec_utf8[i + 2]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
                if (error_out) *error_out = "invalid UTF-8 source path";
                return nullptr;
            }
            cp = ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < spec_utf8.size()) {
            const unsigned char b1 = static_cast<unsigned char>(spec_utf8[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(spec_utf8[i + 2]);
            const unsigned char b3 = static_cast<unsigned char>(spec_utf8[i + 3]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                if (error_out) *error_out = "invalid UTF-8 source path";
                return nullptr;
            }
            cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) | ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
            adv = 4;
        } else {
            if (error_out) *error_out = "invalid UTF-8 source path";
            return nullptr;
        }
#ifdef _WIN32
        if (cp <= 0xFFFFu) {
            ws.push_back(static_cast<wchar_t>(cp));
        } else {
            const uint32_t u = cp - 0x10000u;
            ws.push_back(static_cast<wchar_t>(0xD800u + (u >> 10)));
            ws.push_back(static_cast<wchar_t>(0xDC00u + (u & 0x3FFu)));
        }
#else
        ws.push_back(static_cast<wchar_t>(cp));
#endif
        i += adv;
    }
    return open_block_container(ws, readonly, error_out, http_opts);
}

} // namespace unionfs_backends
