#include "posix_image_factory.h"
#include "block_image_port.h"
#include "partition_container.h"

#include "../apfs/apfs_fs.h"
#include "../asar/asar_fs.h"
#include "../erofs/erofs_fs.h"
#include "../exfat/exfat_fs.h"
#include "../ext2/ext2_fs.h"
#include "../f2fs/f2fs_fs.h"
#include "../iso/iso9660_fs.h"
#include "../udf/udf_fs.h"
#include "../wim/wim_fs.h"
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
    return {};
}

} // namespace

bool is_supported_posix_image_format(const std::string &hint_lower) noexcept {
    const std::string h = to_lower_ascii(hint_lower);
    return h == "image" || h == "iso" || h == "udf" || h == "asar" ||
           h == "wim" || h == "ext2" || h == "ext3" || h == "ext4" ||
           h == "exfat" || h == "erofs" || h == "f2fs" || h == "apfs";
}

std::unique_ptr<plyfs::PosixFsOps> open_posix_image_fs(
    const std::string &spec_utf8,
    const std::string &format_hint,
    bool readonly,
    std::string *detected_format_out,
    std::string *error_out) {
    if (detected_format_out) detected_format_out->clear();
    if (error_out) error_out->clear();
    if (spec_utf8.empty()) {
        if (error_out) *error_out = "empty image source specification";
        return nullptr;
    }

    std::string clean_spec;
    uint32_t wim_img_idx = 1u;
    extract_wim_img_specifier(spec_utf8, &clean_spec, &wim_img_idx);

    std::string port_err;
    auto port = open_block_container_utf8(clean_spec, readonly, &port_err);
    if (!port || !port->is_open()) {
        if (error_out) {
            *error_out = port_err.empty() ? "failed to open block container" : port_err;
        }
        return nullptr;
    }

    std::string fmt = to_lower_ascii(format_hint);
    if (fmt.empty() || fmt == "auto" || fmt == "image") {
        fmt = detect_fs_magic_format(*port);
        if (fmt.empty()) {
            const std::string low_path = to_lower_ascii(clean_spec);
            if (low_path.size() >= 5u && low_path.compare(low_path.size() - 5u, 5u, ".asar") == 0) {
                fmt = "asar";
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
        if (error_out) *error_out = "unrecognized filesystem image format";
        return nullptr;
    }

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
    } else {
        if (error_out) *error_out = "unsupported image format: " + fmt;
        return nullptr;
    }

    if (!fs) {
        if (error_out) *error_out = "failed to mount filesystem image (" + fmt + ")";
        return nullptr;
    }
    if (detected_format_out) *detected_format_out = fmt;
    if (fs->is_readonly()) {
        return std::make_unique<plyfs::CachedPosixFsOps>(std::move(fs));
    }
    return fs;
}

} // namespace unionfs_backends
