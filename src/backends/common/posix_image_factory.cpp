#include "posix_image_factory.h"
#include "android_container.h"
#include "block_image_port.h"
#include "dmg_container.h"
#include "http_range_port.h"
#include "network_url_auth.h"
#include "partition_container.h"
#include "virtual_disk_container.h"
#include "../webdav/webdav_fs.h"

#include "../apfs/apfs_fs.h"
#include "../asar/asar_fs.h"
#include "../btrfs/btrfs_fs.h"
#include "../erofs/erofs_fs.h"
#include "../exfat/exfat_fs.h"
#include "../ext2/ext2_fs.h"
#include "../f2fs/f2fs_fs.h"
#include "../iso/iso9660_fs.h"
#include "../udf/udf_fs.h"
#include "../wim/wim_fs.h"
#include "../xfs/xfs_fs.h"
#include "../zip/zip_fs.h"
#include "vfsbridge/cached_posix_fs_ops.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>

namespace unionfs_backends {
namespace {

inline uint16_t rd16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

std::string to_lower_ascii(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool parse_strict_u32(const std::string &s, uint32_t *out) noexcept {
    if (s.empty() || !out) return false;
    uint64_t acc = 0;
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
        acc = acc * 10ULL + static_cast<uint64_t>(c - '0');
        if (acc > 0xFFFFFFFFULL) return false;
    }
    *out = static_cast<uint32_t>(acc);
    return true;
}

void extract_wim_img_specifier(const std::string &spec,
                               std::string *clean_spec_out,
                               uint32_t *img_idx_out) {
    *clean_spec_out = spec;
    *img_idx_out = 1u;
    const size_t pos = spec.rfind("#img=");
    if (pos == std::string::npos) return;
    const std::string tail = spec.substr(pos + 5u);
    const size_t next_hash = tail.find('#');
    const std::string num_s = (next_hash == std::string::npos) ? tail : tail.substr(0, next_hash);
    uint32_t parsed = 0;
    if (parse_strict_u32(num_s, &parsed) && parsed > 0u) {
        *img_idx_out = parsed;
        if (next_hash == std::string::npos) {
            *clean_spec_out = spec.substr(0, pos);
        } else {
            *clean_spec_out = spec.substr(0, pos) + tail.substr(next_hash);
        }
    }
}

bool has_partition_specifier(const std::string &spec) noexcept {
    return spec.find("#part=") != std::string::npos ||
           spec.find("#slot=") != std::string::npos;
}

class BorrowSlicePort final : public BlockImagePort {
public:
    BorrowSlicePort(BlockImagePort *parent, uint64_t off, uint64_t len) noexcept
        : parent_(parent), off_(off), len_(len) {}

    bool is_open() const noexcept override {
        return parent_ && parent_->is_open() && off_ <= parent_->size() &&
               len_ <= parent_->size() - off_;
    }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return len_; }
    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (!is_open()) return false;
        if (size == 0) return true;
        if (offset > len_ || size > len_ - offset) return false;
        return parent_->pread(buf, size, off_ + offset);
    }
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    BlockImagePort *parent_ = nullptr;
    uint64_t off_ = 0;
    uint64_t len_ = 0;
};

std::string detect_fs_magic_format(BlockImagePort &port) {
    if (!port.is_open()) return {};
    std::array<uint8_t, 4096> head{};
    const size_t head_read = static_cast<size_t>(std::min<uint64_t>(head.size(), port.size()));
    if (head_read > 0 && !port.pread(head.data(), head_read, 0)) {
        return {};
    }
    auto has_bytes = [&](size_t off, const void *sig, size_t n) noexcept -> bool {
        return off <= head_read && head_read - off >= n &&
               std::memcmp(head.data() + off, sig, n) == 0;
    };

    if (head_read >= 208u && has_bytes(0, "MSWIM\0\0\0", 8u) && rd32_le(head.data() + 8u) >= 208u) {
        return "wim";
    }
    if (head_read >= 512u && has_bytes(0, "XFSB", 4u)) {
        return "xfs";
    }
    if (port.size() >= 0x10048ULL) {
        uint8_t btrfs_sig[8]{};
        if (port.pread(btrfs_sig, sizeof(btrfs_sig), 0x10040ULL) &&
            std::memcmp(btrfs_sig, "_BHRfS_M", 8u) == 0) {
            return "btrfs";
        }
    }
    if (udf_backend::UdfFs::probe_port(port)) {
        return "udf";
    }
    if (port.size() >= 17ULL * 2048ULL) {
        uint8_t iso_sig[6]{};
        if (port.pread(iso_sig, sizeof(iso_sig), 16ULL * 2048ULL) &&
            std::memcmp(iso_sig + 1, "CD001", 5u) == 0) {
            return "iso";
        }
    }
    if (head_read >= 1028u && rd32_le(head.data() + 1024u) == 0xE0F5E1E2u) {
        return "erofs";
    }
    if (f2fs_backend::F2fsFs::probe_port(port)) {
        return "f2fs";
    }
    if (apfs_backend::ApfsFs::probe_port(port)) {
        return "apfs";
    }
    if (head_read >= 1024u + 128u && rd16_le(head.data() + 1024u + 56u) == 0xEF53u) {
        const uint32_t compat = rd32_le(head.data() + 1024u + 92u);
        const uint32_t incompat = rd32_le(head.data() + 1024u + 96u);
        return ((compat & 0x0004u) != 0 || (incompat & 0x02C0u) != 0) ? "ext4" : "ext2";
    }
    if (head_read >= 512u && head[510] == 0x55u && head[511] == 0xAAu &&
        std::memcmp(head.data() + 3u, "EXFAT   ", 8u) == 0) {
        return "exfat";
    }
    if (asar_backend::AsarFs::probe_port(port)) {
        return "asar";
    }
    if (zip_backend::ZipFs::probe_port(port)) {
        return "zip";
    }
    return {};
}

std::unique_ptr<plyfs::PosixFsOps> instantiate_fs(std::unique_ptr<BlockImagePort> port,
                                                  const std::string &fmt,
                                                  uint32_t wim_img_idx,
                                                  std::string *error_out) {
    std::unique_ptr<plyfs::PosixFsOps> fs;
    if (fmt == "iso") {
        auto p = std::make_unique<iso_backend::Iso9660Fs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "udf") {
        auto p = std::make_unique<udf_backend::UdfFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "asar") {
        auto p = std::make_unique<asar_backend::AsarFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "erofs") {
        auto p = std::make_unique<erofs_backend::ErofsFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "f2fs") {
        auto p = std::make_unique<f2fs_backend::F2fsFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "wim") {
        auto p = std::make_unique<wim_backend::WimFs>(std::move(port), wim_img_idx);
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "ext2" || fmt == "ext3" || fmt == "ext4") {
        auto p = std::make_unique<ext2_backend::Ext2Fs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "exfat") {
        auto p = std::make_unique<exfat_backend::ExfatFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "apfs") {
        auto p = std::make_unique<apfs_backend::ApfsFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "btrfs") {
        auto p = std::make_unique<btrfs_backend::BtrfsFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "xfs") {
        auto p = std::make_unique<xfs_backend::XfsFs>(std::move(port));
        if (p->is_loaded()) fs = std::move(p);
    } else if (fmt == "zip") {
        auto p = std::make_unique<zip_backend::ZipFs>(std::move(port));
        if (p->is_loaded()) {
            fs = std::move(p);
        } else if (error_out && !p->last_error().empty()) {
            *error_out = p->last_error();
        }
    } else {
        if (error_out) *error_out = "unsupported image format: " + fmt;
        return nullptr;
    }

    if (!fs && error_out && error_out->empty()) {
        *error_out = "failed to mount filesystem image (" + fmt + ")";
    }
    return fs;
}

} // namespace

bool is_supported_posix_image_format(const std::string &hint_lower) noexcept {
    const std::string h = to_lower_ascii(hint_lower);
    return h == "image" || h == "iso" || h == "udf" || h == "asar" ||
           h == "wim" || h == "zip" || h == "ext2" || h == "ext3" || h == "ext4" ||
           h == "exfat" || h == "erofs" || h == "f2fs" || h == "apfs" ||
           h == "btrfs" || h == "xfs" || h == "webdav" || h == "dav";
}

std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs(
    const std::string &spec_utf8,
    const std::string &format_hint,
    bool readonly,
    std::string *detected_format_out,
    std::string *error_out,
    const HttpRangeOptions *http_opts) {
    if (detected_format_out) detected_format_out->clear();
    if (error_out) error_out->clear();
    if (spec_utf8.empty()) {
        if (error_out) *error_out = "empty image source specification";
        return nullptr;
    }

    std::string clean_spec;
    uint32_t wim_img_idx = 1u;
    extract_wim_img_specifier(spec_utf8, &clean_spec, &wim_img_idx);

    const std::string hint_low = to_lower_ascii(format_hint);
    if (hint_low == "webdav" || hint_low == "dav" ||
        (is_webdav_url_utf8(clean_spec) && !clean_spec.empty() && clean_spec.back() == '/')) {
        auto dav = std::make_unique<webdav_backend::WebDavFs>(clean_spec, readonly, http_opts);
        if (dav->is_loaded()) {
            if (detected_format_out) *detected_format_out = "webdav";
            if (dav->is_readonly()) {
                return std::make_unique<plyfs::CachedPosixFsOps>(std::move(dav));
            }
            return dav;
        }
        if (error_out) *error_out = dav->last_error();
        return nullptr;
    }

    std::string port_err;
    auto port = open_block_container_utf8(clean_spec, readonly, &port_err, http_opts);
    if (!port || !port->is_open()) {
        if (is_webdav_url_utf8(clean_spec)) {
            auto dav = std::make_unique<webdav_backend::WebDavFs>(clean_spec, readonly, http_opts);
            if (dav->is_loaded()) {
                if (detected_format_out) *detected_format_out = "webdav";
                if (dav->is_readonly()) {
                    return std::make_unique<plyfs::CachedPosixFsOps>(std::move(dav));
                }
                return dav;
            }
        }
        if (error_out) {
            *error_out = port_err.empty() ? "failed to open block container" : port_err;
        }
        return nullptr;
    }

    std::string fmt = to_lower_ascii(format_hint);
    if (fmt == "archive" && zip_backend::ZipFs::probe_port(*port)) {
        fmt = "zip";
    }
    const bool auto_detect = (fmt.empty() || fmt == "auto" || fmt == "image");
    size_t discovered_partitions = 0;

    if (auto_detect) {
        fmt = detect_fs_magic_format(*port);
        if (fmt.empty() && !has_partition_specifier(clean_spec)) {
            if (AndroidSuperBlockImagePort::is_super_image(port.get())) {
                std::vector<SuperPartitionInfo> sparts;
                if (AndroidSuperBlockImagePort::list_super_partitions(port.get(), &sparts)) {
                    discovered_partitions = sparts.size();
                    for (const auto &sp : sparts) {
                        if (sp.byte_length == 0) continue;
                        std::string sub_err;
                        auto sub = open_block_container_utf8(
                            clean_spec + "#part=" + std::to_string(sp.index), readonly, &sub_err, http_opts);
                        if (!sub || !sub->is_open()) continue;
                        const std::string sub_fmt = detect_fs_magic_format(*sub);
                        if (!sub_fmt.empty()) {
                            port = std::move(sub);
                            fmt = sub_fmt;
                            break;
                        }
                    }
                }
            } else {
                std::vector<PartitionInfo> parts;
                if (PartitionSliceBlockImagePort::list_partitions(port.get(), &parts)) {
                    discovered_partitions = parts.size();
                    for (const auto &p : parts) {
                        if (p.byte_length == 0) continue;
                        BorrowSlicePort slice(port.get(), p.byte_offset, p.byte_length);
                        const std::string sub_fmt = detect_fs_magic_format(slice);
                        if (!sub_fmt.empty()) {
                            std::string part_err;
                            auto opened = PartitionSliceBlockImagePort::open_partition(
                                std::move(port), p.index, &part_err);
                            if (opened && opened->is_open()) {
                                port = std::move(opened);
                                fmt = sub_fmt;
                            }
                            break;
                        }
                    }
                }
            }
        }
        if (fmt.empty()) {
            std::string low_path = to_lower_ascii(clean_spec);
            const size_t qpos = low_path.find('?');
            if (qpos != std::string::npos) low_path.resize(qpos);
            if (low_path.size() >= 5u && low_path.compare(low_path.size() - 5u, 5u, ".asar") == 0) {
                fmt = "asar";
            } else if (low_path.size() >= 4u && low_path.compare(low_path.size() - 4u, 4u, ".zip") == 0) {
                fmt = "zip";
            } else if (low_path.size() >= 4u && low_path.compare(low_path.size() - 4u, 4u, ".iso") == 0) {
                fmt = "iso";
            } else if (low_path.size() >= 4u && low_path.compare(low_path.size() - 4u, 4u, ".udf") == 0) {
                fmt = "udf";
            } else if (low_path.size() >= 4u &&
                       (low_path.compare(low_path.size() - 4u, 4u, ".wim") == 0 ||
                        low_path.compare(low_path.size() - 4u, 4u, ".esd") == 0 ||
                        low_path.compare(low_path.size() - 4u, 4u, ".swm") == 0)) {
                fmt = "wim";
            }
        }
    }

    if (fmt.empty()) {
        if (error_out) {
            if (discovered_partitions > 0) {
                *error_out = "unrecognized filesystem in " +
                             std::to_string(discovered_partitions) +
                             " partition(s); run 'plyfs inspect <image>' to view partitions";
            } else {
                *error_out = "unrecognized filesystem image format";
            }
        }
        return nullptr;
    }

    auto fs = instantiate_fs(std::move(port), fmt, wim_img_idx, error_out);
    if (!fs) return nullptr;
    if (detected_format_out) *detected_format_out = fmt;
    if (fs->is_readonly()) {
        return std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    }
    return fs;
}

std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs_from_port(
    std::unique_ptr<BlockImagePort> raw_port,
    const std::string &format_hint,
    bool readonly,
    uint32_t part_index_1based,
    uint32_t wim_img_idx,
    std::string *detected_format_out,
    std::string *error_out) {
    if (detected_format_out) detected_format_out->clear();
    if (error_out) error_out->clear();
    if (!raw_port || !raw_port->is_open()) {
        if (error_out) *error_out = "custom block source is not open";
        return nullptr;
    }

    std::string port_err;
    auto port = unwrap_block_container_port(
        std::move(raw_port), readonly, part_index_1based, "", -1, &port_err);
    if (!port || !port->is_open()) {
        if (error_out) {
            *error_out = port_err.empty() ? "failed to unwrap block container" : port_err;
        }
        return nullptr;
    }

    std::string fmt = to_lower_ascii(format_hint);
    if (fmt == "archive" && zip_backend::ZipFs::probe_port(*port)) {
        fmt = "zip";
    }
    const bool auto_detect = (fmt.empty() || fmt == "auto" || fmt == "image");
    size_t discovered_partitions = 0;

    if (auto_detect) {
        fmt = detect_fs_magic_format(*port);
        if (fmt.empty() && part_index_1based == 0) {
            if (AndroidSuperBlockImagePort::is_super_image(port.get())) {
                std::vector<SuperPartitionInfo> sparts;
                if (AndroidSuperBlockImagePort::list_super_partitions(port.get(), &sparts)) {
                    discovered_partitions = sparts.size();
                    for (const auto &sp : sparts) {
                        if (sp.byte_length == 0) continue;
                        auto borrow = std::make_unique<BorrowSlicePort>(port.get(), 0, port->size());
                        std::string sub_err;
                        auto probe_sub = AndroidSuperBlockImagePort::open_super_partition_by_index(
                            std::move(borrow), sp.index, &sub_err, -1);
                        if (!probe_sub || !probe_sub->is_open()) continue;
                        const std::string sub_fmt = detect_fs_magic_format(*probe_sub);
                        probe_sub.reset();
                        if (!sub_fmt.empty()) {
                            auto opened = AndroidSuperBlockImagePort::open_super_partition_by_index(
                                std::move(port), sp.index, &sub_err, -1);
                            if (opened && opened->is_open()) {
                                port = std::move(opened);
                                fmt = sub_fmt;
                            }
                            break;
                        }
                    }
                }
            } else {
                std::vector<PartitionInfo> parts;
                if (PartitionSliceBlockImagePort::list_partitions(port.get(), &parts)) {
                    discovered_partitions = parts.size();
                    for (const auto &p : parts) {
                        if (p.byte_length == 0) continue;
                        BorrowSlicePort slice(port.get(), p.byte_offset, p.byte_length);
                        const std::string sub_fmt = detect_fs_magic_format(slice);
                        if (!sub_fmt.empty()) {
                            std::string part_err;
                            auto opened = PartitionSliceBlockImagePort::open_partition(
                                std::move(port), p.index, &part_err);
                            if (opened && opened->is_open()) {
                                port = std::move(opened);
                                fmt = sub_fmt;
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    if (fmt.empty()) {
        if (error_out) {
            if (discovered_partitions > 0) {
                *error_out = "unrecognized filesystem in " +
                             std::to_string(discovered_partitions) +
                             " partition(s)";
            } else {
                *error_out = "unrecognized filesystem image format";
            }
        }
        return nullptr;
    }

    auto fs = instantiate_fs(std::move(port), fmt, wim_img_idx, error_out);
    if (!fs) return nullptr;
    if (detected_format_out) *detected_format_out = fmt;
    if (fs->is_readonly()) {
        return std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    }
    return fs;
}

PosixImageInspectResult inspect_posix_image_utf8(const std::string &spec_utf8) {
    PosixImageInspectResult res;
    res.spec = spec_utf8;
    if (spec_utf8.empty()) {
        res.error = "empty image source specification";
        return res;
    }

    std::string clean_spec;
    uint32_t wim_img_idx = 1u;
    extract_wim_img_specifier(spec_utf8, &clean_spec, &wim_img_idx);

    // Detect outer virtual container type from raw path/file when local & no #part=
    const std::string base_path = clean_spec.substr(0, clean_spec.find('#'));
    const std::string low_base = to_lower_ascii(base_path);
    if (low_base.rfind("http://", 0) == 0 || low_base.rfind("https://", 0) == 0) {
        res.container_chain.push_back("http-range");
    } else {
        auto raw = std::make_unique<FileBlockImagePort>(base_path, /*readonly=*/true);
        if (raw && raw->is_open()) {
            if (SeekableZstdBlockImagePort::is_seekable_zstd(raw.get())) {
                res.container_chain.push_back("seekable-zstd");
            } else if (Qcow2BlockImagePort::is_qcow2(raw.get())) {
                res.container_chain.push_back("qcow2");
            } else if (VhdxBlockImagePort::is_vhdx(raw.get())) {
                res.container_chain.push_back("vhdx");
            } else if (DynamicVhdBlockImagePort::is_dynamic_vhd(raw.get())) {
                res.container_chain.push_back("vhd-dynamic");
            } else if (FixedVhdBlockImagePort::is_fixed_vhd(raw.get())) {
                res.container_chain.push_back("vhd-fixed");
            } else if (DmgBlockImagePort::is_dmg(raw.get())) {
                res.container_chain.push_back("dmg");
            } else if (SparseBlockImagePort::is_sparse_image(raw.get())) {
                res.container_chain.push_back("android-sparse");
            }
        }
    }

    std::string port_err;
    auto port = open_block_container_utf8(clean_spec, /*readonly=*/true, &port_err);
    if (!port || !port->is_open()) {
        res.error = port_err.empty() ? "failed to open block container" : port_err;
        return res;
    }
    res.container_bytes = port->size();

    std::string root_fmt = detect_fs_magic_format(*port);
    if (!root_fmt.empty()) {
        res.detected_fs = root_fmt;
    } else if (!has_partition_specifier(clean_spec)) {
        if (AndroidSuperBlockImagePort::is_super_image(port.get())) {
            res.container_chain.push_back("android-super");
            std::vector<SuperPartitionInfo> sparts;
            if (AndroidSuperBlockImagePort::list_super_partitions(port.get(), &sparts)) {
                for (const auto &sp : sparts) {
                    PosixImagePartitionSummary s;
                    s.index = sp.index;
                    s.name = sp.name;
                    s.table_kind = "android-super";
                    s.byte_length = sp.byte_length;
                    if (sp.byte_length > 0) {
                        std::string sub_err;
                        auto sub = open_block_container_utf8(
                            clean_spec + "#part=" + std::to_string(sp.index), true, &sub_err);
                        if (sub && sub->is_open()) {
                            s.detected_fs = detect_fs_magic_format(*sub);
                            if (res.detected_fs.empty() && !s.detected_fs.empty()) {
                                res.detected_fs = s.detected_fs;
                                res.selected_partition = "#part=" + std::to_string(sp.index);
                            }
                        }
                    }
                    res.partitions.push_back(std::move(s));
                }
            }
        } else {
            std::vector<PartitionInfo> parts;
            if (PartitionSliceBlockImagePort::list_partitions(port.get(), &parts) && !parts.empty()) {
                res.container_chain.push_back(parts.front().is_gpt ? "gpt" : "mbr");
                for (const auto &p : parts) {
                    PosixImagePartitionSummary s;
                    s.index = p.index;
                    s.name = p.name;
                    s.table_kind = p.is_gpt ? "gpt" : "mbr";
                    s.byte_offset = p.byte_offset;
                    s.byte_length = p.byte_length;
                    if (p.byte_length > 0) {
                        BorrowSlicePort slice(port.get(), p.byte_offset, p.byte_length);
                        s.detected_fs = detect_fs_magic_format(slice);
                        if (res.detected_fs.empty() && !s.detected_fs.empty()) {
                            res.detected_fs = s.detected_fs;
                            res.selected_partition = "#part=" + std::to_string(p.index);
                        }
                    }
                    res.partitions.push_back(std::move(s));
                }
            }
        }
    }

    // Attempt to open filesystem and list top-level entries
    std::string fs_fmt;
    std::string fs_err;
    auto fs = open_posix_image_fs(spec_utf8, "", /*readonly=*/true, &fs_fmt, &fs_err);
    if (fs) {
        if (res.detected_fs.empty()) res.detected_fs = fs_fmt;
        std::vector<plyfs::PosixDirEntry> entries;
        if (fs->readdir("/", &entries) == 0) {
            constexpr size_t kMaxList = 64;
            for (const auto &e : entries) {
                if (res.root_entries.size() >= kMaxList) break;
                if (e.name == "." || e.name == "..") continue;
                std::string label = e.name;
                if (e.is_dir) label.push_back('/');
                res.root_entries.push_back(std::move(label));
            }
        }
        res.ok = true;
        return res;
    }

    if (!res.partitions.empty()) {
        res.ok = true;
        return res;
    }
    res.error = fs_err.empty() ? "unrecognized filesystem image format" : fs_err;
    return res;
}

} // namespace unionfs_backends
