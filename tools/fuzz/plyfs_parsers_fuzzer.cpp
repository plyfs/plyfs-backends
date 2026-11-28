/**
 * @file plyfs_parsers_fuzzer.cpp
 *
 * M1.2 统一 Clang libFuzzer + ASan/UBSan 模糊测试入口与种子生成器。
 *
 * 覆盖全部 20 个跨平台纯 MIT 解析与路径边界目标：
 *   0: vfs_path      1: sparse       2: android_super  3: partition
 *   4: vhd_fixed     5: vhd_dynamic  6: vhdx           7: qcow2
 *   8: dmg           9: iso9660     10: udf           11: asar
 *  12: wim          13: erofs       14: f2fs          15: btrfs
 *  16: xfs          17: ext2        18: exfat         19: apfs
 *
 * 用法：
 *   - 编译器定义 -DPLYFS_FUZZ_GEN_SEEDS 时提供 main()，用于向指定目录输出初始语料。
 *   - libFuzzer 模式（未定义 PLYFS_FUZZ_GEN_SEEDS）：
 *       * 设置环境变量 PLYFS_FUZZ_TARGET=<名称或0..19> 定向单目标高压变异
 *       * 未设置时按 data[0] % 20 对全目标统一多路分派
 */

#include "apfs/apfs_fs.h"
#include "asar/asar_fs.h"
#include "btrfs/btrfs_fs.h"
#include "common/android_container.h"
#include "common/block_image_port.h"
#include "common/dmg_container.h"
#include "common/partition_container.h"
#include "common/virtual_disk_container.h"
#include "erofs/erofs_fs.h"
#include "exfat/exfat_fs.h"
#include "ext2/ext2_fs.h"
#include "f2fs/f2fs_fs.h"
#include "iso/iso9660_fs.h"
#include "udf/udf_fs.h"
#include "vfsbridge/plyfs_path.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "wim/wim_fs.h"
#include "xfs/xfs_fs.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr size_t kTargetCount = 20u;

constexpr std::array<const char *, kTargetCount> kTargetNames = {
    "vfs_path",   // 0
    "sparse",     // 1
    "super",      // 2
    "partition",  // 3
    "vhd_fixed",  // 4
    "vhd_dynamic",// 5
    "vhdx",       // 6
    "qcow2",      // 7
    "dmg",        // 8
    "iso9660",    // 9
    "udf",        // 10
    "asar",       // 11
    "wim",        // 12
    "erofs",      // 13
    "f2fs",       // 14
    "btrfs",      // 15
    "xfs",        // 16
    "ext2",       // 17
    "exfat",      // 18
    "apfs",       // 19
};

#ifndef PLYFS_FUZZ_GEN_SEEDS
/// 零拷贝只读内存块端口，尽量放大 libFuzzer 每秒执行吞吐。
class MemoryBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    MemoryBlockImagePort(const uint8_t *data, size_t size) noexcept
        : data_(data), size_(size) {}

    bool is_open() const noexcept override { return true; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return static_cast<uint64_t>(size_); }

    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (size == 0)
            return true;
        if (!buf || !data_ || offset > size_ || size > size_ - offset)
            return false;
        std::memcpy(buf, data_ + static_cast<size_t>(offset), size);
        return true;
    }

    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
};

std::unique_ptr<unionfs_backends::BlockImagePort> make_mem(const uint8_t *data,
                                                           size_t size) {
    return std::make_unique<MemoryBlockImagePort>(data, size);
}

void exercise_block_port(unionfs_backends::BlockImagePort *port) {
    if (!port || !port->is_open())
        return;
    const uint64_t sz = port->size();
    std::array<uint8_t, 512> buf{};
    if (sz > 0) {
        const size_t n0 = static_cast<size_t>(std::min<uint64_t>(buf.size(), sz));
        (void)port->pread(buf.data(), n0, 0);
        if (sz > 512u)
            (void)port->pread(buf.data(), std::min<size_t>(buf.size(), static_cast<size_t>(sz - 512u)), 512u);
        if (sz > 4096u)
            (void)port->pread(buf.data(), std::min<size_t>(buf.size(), static_cast<size_t>(sz - 4096u)), 4096u);
        const uint64_t tail_off = (sz > buf.size()) ? (sz - buf.size()) : 0ULL;
        const size_t n_tail = static_cast<size_t>(sz - tail_off);
        (void)port->pread(buf.data(), n_tail, tail_off);
        (void)port->pread(buf.data(), 16u, sz); // 越界探针
    }
}

void exercise_single_entry(plyfs::PosixFsOps &fs, const std::string &path) {
    plyfs::PosixStat st{};
    const int src = fs.stat(path.c_str(), &st);
    std::string sym_tgt;
    (void)fs.readlink(path.c_str(), &sym_tgt);
    if (src == 0 && !st.is_dir) {
        void *fh = nullptr;
        if (fs.open(path.c_str(), false, &fh) == 0 && fh) {
            std::array<uint8_t, 4096> rbuf{};
            size_t got = 0;
            (void)fs.read(fh, rbuf.data(), rbuf.size(), 0, &got);
            if (st.size > rbuf.size()) {
                (void)fs.read(fh, rbuf.data(), 512u, st.size - 512u, &got);
            }
            (void)fs.close(fh);
        }
    }
}

void exercise_fs(plyfs::PosixFsOps &fs) {
    plyfs::PosixStat root_st{};
    (void)fs.stat("/", &root_st);

    std::vector<plyfs::PosixDirEntry> root_entries;
    if (fs.readdir("/", &root_entries) != 0)
        return;

    const size_t root_cap = std::min<size_t>(root_entries.size(), 16u);
    for (size_t i = 0; i < root_cap; ++i) {
        const auto &e = root_entries[i];
        std::string norm;
        (void)plyfs::is_safe_vfs_entry_name(e.name, true);
        (void)plyfs::sanitize_relative_vfs_path(e.name, &norm, false);
        exercise_single_entry(fs, e.name);

        plyfs::PosixStat child_st{};
        if (fs.stat(e.name.c_str(), &child_st) == 0 && child_st.is_dir) {
            std::vector<plyfs::PosixDirEntry> sub_entries;
            if (fs.readdir(e.name.c_str(), &sub_entries) == 0) {
                const size_t sub_cap = std::min<size_t>(sub_entries.size(), 8u);
                for (size_t j = 0; j < sub_cap; ++j) {
                    const std::string sub_path = e.name + "/" + sub_entries[j].name;
                    exercise_single_entry(fs, sub_path);
                }
            }
        }
    }
}

void fuzz_vfs_path(const uint8_t *data, size_t size) {
    const size_t n = std::min<size_t>(size, 4096u);
    std::string raw(reinterpret_cast<const char *>(data), n);
    std::string sanitized;
    (void)plyfs::is_safe_vfs_entry_name(raw, false);
    (void)plyfs::is_safe_vfs_entry_name(raw, true);
    (void)plyfs::sanitize_relative_vfs_path(raw, &sanitized, false);
    (void)plyfs::sanitize_relative_vfs_path(raw, &sanitized, true);

    for (auto flavor : {plyfs::PathFlavor::Filesystem, plyfs::PathFlavor::Content}) {
        const auto parsed = plyfs::Path::parse(
            raw, flavor, plyfs::CasePolicy::PlatformDefault, plyfs::HostPlatform::Windows);
        if (parsed.ok()) {
            const plyfs::Path &p = parsed.value;
            (void)p.segments();
            (void)p.root_kind();
            (void)p.hash_value();
            (void)p.to_posix();
            (void)p.to_windows();
            (void)p.to_host_posix();
            (void)p.to_host_windows();
            const auto norm = p.normalized();
            if (norm.ok()) {
                (void)p.equals(norm.value);
                (void)norm.value.to_filesystem();
            }
        }
        const auto p_pos = plyfs::Path::parse(
            raw, flavor, plyfs::CasePolicy::PlatformDefault, plyfs::HostPlatform::Posix);
        if (p_pos.ok()) {
            (void)p_pos.value.to_posix();
            (void)p_pos.value.to_windows();
        }
    }

    const std::string slash_raw = "/" + raw;
    (void)plyfs::Path::parse(slash_raw, plyfs::PathFlavor::Filesystem);
}

void fuzz_target(size_t idx, const uint8_t *data, size_t size) {
    switch (idx) {
    case 0:
        fuzz_vfs_path(data, size);
        break;
    case 1: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::SparseBlockImagePort::is_sparse_image(&probe);
        unionfs_backends::SparseBlockImagePort sp(make_mem(data, size));
        exercise_block_port(&sp);
        break;
    }
    case 2: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::AndroidSuperBlockImagePort::is_super_image(&probe);
        std::vector<unionfs_backends::SuperPartitionInfo> infos;
        std::string err;
        (void)unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(&probe, &infos, &err);
        auto p1 = unionfs_backends::AndroidSuperBlockImagePort::open_super_partition_by_index(
            make_mem(data, size), 1u, &err);
        exercise_block_port(p1.get());
        break;
    }
    case 3: {
        MemoryBlockImagePort probe(data, size);
        std::vector<unionfs_backends::PartitionInfo> parts;
        std::string err;
        (void)unionfs_backends::PartitionSliceBlockImagePort::list_partitions(&probe, &parts, &err);
        auto p1 = unionfs_backends::PartitionSliceBlockImagePort::open_partition(
            make_mem(data, size), 1u, &err);
        exercise_block_port(p1.get());
        break;
    }
    case 4: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::FixedVhdBlockImagePort::is_fixed_vhd(&probe);
        unionfs_backends::FixedVhdBlockImagePort vhd(make_mem(data, size));
        exercise_block_port(&vhd);
        break;
    }
    case 5: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::DynamicVhdBlockImagePort::is_dynamic_vhd(&probe);
        unionfs_backends::DynamicVhdBlockImagePort vhd(make_mem(data, size));
        exercise_block_port(&vhd);
        break;
    }
    case 6: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::VhdxBlockImagePort::is_vhdx(&probe);
        unionfs_backends::VhdxBlockImagePort vhdx(make_mem(data, size));
        exercise_block_port(&vhdx);
        break;
    }
    case 7: {
        MemoryBlockImagePort probe(data, size);
        (void)unionfs_backends::Qcow2BlockImagePort::is_qcow2(&probe);
        unionfs_backends::Qcow2BlockImagePort qcow2(make_mem(data, size));
        exercise_block_port(&qcow2);
        break;
    }
    case 8: {
        std::string err;
        unionfs_backends::DmgBlockImagePort dmg(make_mem(data, size), &err);
        exercise_block_port(&dmg);
        break;
    }
    case 9: {
        iso_backend::Iso9660Fs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 10: {
        udf_backend::UdfFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 11: {
        asar_backend::AsarFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 12: {
        MemoryBlockImagePort probe(data, size);
        (void)wim_backend::WimFs::probe_port(probe);
        wim_backend::WimFs fs(make_mem(data, size), 1u);
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 13: {
        erofs_backend::ErofsFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 14: {
        f2fs_backend::F2fsFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 15: {
        btrfs_backend::BtrfsFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 16: {
        xfs_backend::XfsFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 17: {
        ext2_backend::Ext2Fs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 18: {
        exfat_backend::ExfatFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    case 19: {
        apfs_backend::ApfsFs fs(make_mem(data, size));
        if (fs.is_loaded())
            exercise_fs(fs);
        break;
    }
    default:
        break;
    }
}

int resolve_fixed_target() {
    static const int kCached = []() -> int {
        const char *env = std::getenv("PLYFS_FUZZ_TARGET");
        if (!env || !*env)
            return -1;
        const std::string s(env);
        bool digits = true;
        for (unsigned char c : s) {
            if (!std::isdigit(c)) {
                digits = false;
                break;
            }
        }
        if (digits) {
            const long v = std::strtol(s.c_str(), nullptr, 10);
            if (v >= 0 && static_cast<size_t>(v) < kTargetCount)
                return static_cast<int>(v);
        }
        for (size_t i = 0; i < kTargetCount; ++i) {
            if (s == kTargetNames[i])
                return static_cast<int>(i);
        }
        std::fprintf(stderr, "Unknown PLYFS_FUZZ_TARGET=%s, fallback to dispatch\n", s.c_str());
        return -1;
    }();
    return kCached;
}
#endif // !PLYFS_FUZZ_GEN_SEEDS

#ifdef PLYFS_FUZZ_GEN_SEEDS

inline void wr16_le(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
inline void wr32_le(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}
inline void wr64_le(uint8_t *p, uint64_t v) noexcept {
    wr32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    wr32_le(p + 4, static_cast<uint32_t>(v >> 32));
}
inline void wr16_be(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}
inline void wr64_be(uint8_t *p, uint64_t v) noexcept {
    wr32_be(p, static_cast<uint32_t>(v >> 32));
    wr32_be(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

std::string b64_enc(const uint8_t *data, size_t len) {
    static constexpr char kT[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t tri = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kT[(tri >> 18) & 0x3Fu]);
        out.push_back(kT[(tri >> 12) & 0x3Fu]);
        out.push_back((i + 1 < len) ? kT[(tri >> 6) & 0x3Fu] : '=');
        out.push_back((i + 2 < len) ? kT[tri & 0x3Fu] : '=');
    }
    return out;
}

std::vector<uint8_t> read_file_bytes(const std::string &path) {
    FILE *fp = std::fopen(path.c_str(), "rb");
    if (!fp)
        return {};
    std::fseek(fp, 0, SEEK_END);
    const long sz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::vector<uint8_t> out(sz > 0 ? static_cast<size_t>(sz) : 0u);
    if (!out.empty())
        (void)std::fread(out.data(), 1, out.size(), fp);
    std::fclose(fp);
    return out;
}

bool write_file_bytes(const std::string &path, const std::vector<uint8_t> &bytes) {
    FILE *fp = std::fopen(path.c_str(), "wb");
    if (!fp)
        return false;
    const bool ok =
        bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

std::vector<uint8_t> seed_sparse() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> out(28, 0);
    wr32_le(out.data() + 0, 0xED26FF3Au);
    wr16_le(out.data() + 4, 1);
    wr16_le(out.data() + 8, 28);
    wr16_le(out.data() + 10, 12);
    wr32_le(out.data() + 12, kBlk);
    wr32_le(out.data() + 16, 3);
    wr32_le(out.data() + 20, 3);

    std::vector<uint8_t> ch0(12 + kBlk, 0);
    wr16_le(ch0.data(), 0xCAC1u);
    wr32_le(ch0.data() + 4, 1);
    wr32_le(ch0.data() + 8, 12u + kBlk);
    std::memset(ch0.data() + 12, 0xAB, kBlk);
    out.insert(out.end(), ch0.begin(), ch0.end());

    uint8_t ch1[16]{};
    wr16_le(ch1, 0xCAC2u);
    wr32_le(ch1 + 4, 1);
    wr32_le(ch1 + 8, 16);
    wr32_le(ch1 + 12, 0x11223344u);
    out.insert(out.end(), ch1, ch1 + 16);

    uint8_t ch2[12]{};
    wr16_le(ch2, 0xCAC3u);
    wr32_le(ch2 + 4, 1);
    wr32_le(ch2 + 8, 12);
    out.insert(out.end(), ch2, ch2 + 12);
    return out;
}

std::vector<uint8_t> seed_super() {
    std::vector<uint8_t> img(20480u, 0);
    uint8_t *geo = img.data() + 4096u;
    wr32_le(geo + 0, 0x616C4467u);
    wr32_le(geo + 4, 52u);
    wr32_le(geo + 40, 65536u);
    wr32_le(geo + 44, 2u);
    wr32_le(geo + 48, 4096u);

    uint8_t *hdr = img.data() + 12288u;
    wr32_le(hdr + 0, 0x414C5030u);
    wr16_le(hdr + 4, 10u);
    wr32_le(hdr + 8, 128u);
    wr32_le(hdr + 44, 52u + 24u);
    wr32_le(hdr + 84, 1u);
    wr32_le(hdr + 88, 52u);
    wr32_le(hdr + 92, 52u);
    wr32_le(hdr + 96, 1u);
    wr32_le(hdr + 100, 24u);

    uint8_t *part = hdr + 128u;
    std::memcpy(part, "system_a", 8);
    wr32_le(part + 40, 0);
    wr32_le(part + 44, 1);
    uint8_t *ext = part + 52u;
    wr64_le(ext + 0, 8u);
    wr32_le(ext + 8, 0u);
    wr64_le(ext + 12, 32u);
    return img;
}

std::vector<uint8_t> seed_partition() {
    const uint32_t secs = 64u;
    std::vector<uint8_t> disk(secs * 512u, 0);
    disk[450] = 0xEEu;
    wr32_le(disk.data() + 454, 1u);
    wr32_le(disk.data() + 458, secs - 1u);
    disk[510] = 0x55u;
    disk[511] = 0xAAu;
    uint8_t *pe = disk.data() + 1024u;
    pe[0] = 0xEF;
    pe[1] = 0x57;
    pe[16] = 0x11;
    wr64_le(pe + 32, 34u);
    wr64_le(pe + 40, secs - 2u);
    const uint32_t pcrc = crc32_ieee(pe, 128u * 128u);
    uint8_t *gh = disk.data() + 512u;
    std::memcpy(gh, "EFI PART", 8);
    wr32_le(gh + 8, 0x00010000u);
    wr32_le(gh + 12, 92u);
    wr64_le(gh + 24, 1u);
    wr64_le(gh + 32, secs - 1u);
    wr64_le(gh + 40, 34u);
    wr64_le(gh + 48, secs - 2u);
    wr64_le(gh + 72, 2u);
    wr32_le(gh + 80, 128u);
    wr32_le(gh + 84, 128u);
    wr32_le(gh + 88, pcrc);
    wr32_le(gh + 16, crc32_ieee(gh, 92u));
    return disk;
}

std::vector<uint8_t> seed_vhd_fixed() {
    const uint64_t vsz = 4096u;
    std::vector<uint8_t> img(vsz + 512u, 0);
    std::memcpy(img.data(), "VHD_DATA", 8);
    uint8_t *f = img.data() + vsz;
    std::memcpy(f, "conectix", 8);
    wr32_be(f + 8, 2u);
    wr32_be(f + 12, 0x00010000u);
    wr64_be(f + 16, 0xFFFFFFFFFFFFFFFFULL);
    wr64_be(f + 40, vsz);
    wr64_be(f + 48, vsz);
    wr32_be(f + 60, 2u);
    wr32_be(f + 64, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(f, 512, 64, 4));
    return img;
}

std::vector<uint8_t> seed_vhd_dynamic() {
    const uint64_t vsz = 4096u;
    const uint32_t bsz = 4096u;
    uint8_t footer[512]{};
    std::memcpy(footer, "conectix", 8);
    wr32_be(footer + 8, 2u);
    wr32_be(footer + 12, 0x00010000u);
    wr64_be(footer + 16, 512u);
    wr64_be(footer + 40, vsz);
    wr64_be(footer + 48, vsz);
    wr32_be(footer + 60, 3u);
    wr32_be(footer + 64, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(footer, 512, 64, 4));

    uint8_t dyn[1024]{};
    std::memcpy(dyn, "cxsparse", 8);
    wr64_be(dyn + 8, 0xFFFFFFFFFFFFFFFFULL);
    wr64_be(dyn + 16, 1536u);
    wr32_be(dyn + 24, 0x00010000u);
    wr32_be(dyn + 28, 1u);
    wr32_be(dyn + 32, bsz);
    wr32_be(dyn + 36, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(dyn, 1024, 36, 4));

    std::vector<uint8_t> img(512 + 1024 + 512 + 512 + bsz + 512, 0);
    std::memcpy(img.data(), footer, 512);
    std::memcpy(img.data() + 512, dyn, 1024);
    wr32_be(img.data() + 1536, 4u); // block 0 at sector 4
    img[2048] = 0xFFu;
    std::memcpy(img.data() + 2560, "DYNVHD", 6);
    std::memcpy(img.data() + img.size() - 512, footer, 512);
    return img;
}

std::vector<uint8_t> seed_vhdx() {
    std::vector<uint8_t> img(0x50000u, 0);
    std::memcpy(img.data(), "vhdxfile", 8);
    auto wr_h = [&](size_t off, uint64_t seq) {
        uint8_t *h = img.data() + off;
        std::memcpy(h, "head", 4);
        wr64_le(h + 8, seq);
        wr16_le(h + 66, 1u);
        wr32_le(h + 4, unionfs_backends::VhdxBlockImagePort::crc32c(h, 4096, 4, 4));
    };
    wr_h(0x10000, 1u);
    wr_h(0x20000, 2u);
    return img;
}

std::vector<uint8_t> seed_qcow2() {
    const uint32_t cbits = 12u; // 4KB clusters
    const uint32_t csz = 1u << cbits;
    std::vector<uint8_t> img(5u * csz, 0);
    wr32_be(img.data() + 0, 0x514649FBu); // QFI\xfb
    wr32_be(img.data() + 4, 3u);          // version 3
    wr32_be(img.data() + 20, cbits);
    wr64_be(img.data() + 24, csz);        // virtual size = 4096
    wr32_be(img.data() + 36, 1u);         // l1_size
    wr64_be(img.data() + 40, csz);        // l1_table @ blk 1
    wr32_be(img.data() + 96, 104u);       // header_length
    wr64_be(img.data() + csz, (1ULL << 63) | (2ULL * csz)); // L1[0] -> L2 @ blk 2
    wr64_be(img.data() + 2u * csz, (1ULL << 63) | (3ULL * csz)); // L2[0] -> data @ blk 3
    std::memcpy(img.data() + 3u * csz, "QCOW2_OK", 8);
    return img;
}

std::vector<uint8_t> seed_apfs() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> apfs(kBlk * 10u, 0);
    auto stamp = [&](uint64_t idx) {
        wr64_le(apfs.data() + idx * kBlk, 0);
        wr64_le(apfs.data() + idx * kBlk,
                apfs_backend::apfs_fletcher64(apfs.data() + idx * kBlk, kBlk));
    };
    wr32_le(apfs.data() + 32, 0x4253584Eu);
    wr32_le(apfs.data() + 36, kBlk);
    wr64_le(apfs.data() + 40, 10u);
    wr64_le(apfs.data() + 160, 1u);
    wr64_le(apfs.data() + 168, 100u);
    stamp(0);
    wr64_le(apfs.data() + kBlk + 48, 2u);
    stamp(1);
    {
        uint8_t *b = apfs.data() + 2u * kBlk;
        wr16_le(b + 32, 7u);
        wr16_le(b + 34, 1u);
        wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u);
        wr64_le(b + 60, 100u);
        wr64_le(b + kBlk - 48, 3u);
        stamp(2);
    }
    {
        uint8_t *b = apfs.data() + 3u * kBlk;
        wr32_le(b + 32, 0x42535041u);
        wr64_le(b + 48, 4u);
        wr64_le(b + 56, 200u);
        std::memcpy(b + 704, "FuzzAPFS", 9u);
        stamp(3);
    }
    wr64_le(apfs.data() + 4u * kBlk + 48, 5u);
    stamp(4);
    {
        uint8_t *b = apfs.data() + 5u * kBlk;
        wr16_le(b + 32, 7u);
        wr16_le(b + 34, 1u);
        wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u);
        wr64_le(b + 60, 200u);
        wr64_le(b + kBlk - 48, 6u);
        stamp(5);
    }
    const std::string txt = "HelloAPFS!";
    std::memcpy(apfs.data() + 7u * kBlk, txt.data(), txt.size());
    struct KV { std::vector<uint8_t> k, v; };
    std::vector<KV> r(4);
    r[0].k.resize(8); wr64_le(r[0].k.data(), (3ULL << 60) | 2u);
    r[0].v.assign(92, 0); wr16_le(r[0].v.data() + 80, 0040555u);
    r[1].k.assign(22, 0); wr64_le(r[1].k.data(), (9ULL << 60) | 2u);
    wr32_le(r[1].k.data() + 8, 10u); std::memcpy(r[1].k.data() + 12, "hello.txt", 10u);
    r[1].v.assign(18, 0); wr64_le(r[1].v.data(), 10u); wr16_le(r[1].v.data() + 16, 8u);
    r[2].k.resize(8); wr64_le(r[2].k.data(), (3ULL << 60) | 10u);
    r[2].v.assign(108, 0); wr16_le(r[2].v.data() + 80, 0100444u);
    wr16_le(r[2].v.data() + 92, 1u); wr16_le(r[2].v.data() + 94, 12u);
    r[2].v[96] = 8u; wr16_le(r[2].v.data() + 98, 8u); wr64_le(r[2].v.data() + 100, txt.size());
    r[3].k.resize(16); wr64_le(r[3].k.data(), (8ULL << 60) | 10u);
    r[3].v.assign(16, 0); wr64_le(r[3].v.data(), kBlk); wr64_le(r[3].v.data() + 8, 7u);
    uint8_t *b = apfs.data() + 6u * kBlk;
    const uint16_t tl = 32u;
    wr16_le(b + 32, 3u); wr16_le(b + 34, 4u); wr16_le(b + 38, tl);
    size_t kc = 0, vc = 0;
    for (size_t i = 0; i < 4; ++i) {
        vc += r[i].v.size();
        wr16_le(b + 56 + i * 8, static_cast<uint16_t>(kc));
        wr16_le(b + 58 + i * 8, static_cast<uint16_t>(r[i].k.size()));
        wr16_le(b + 60 + i * 8, static_cast<uint16_t>(vc));
        wr16_le(b + 62 + i * 8, static_cast<uint16_t>(r[i].v.size()));
        std::memcpy(b + 56 + tl + kc, r[i].k.data(), r[i].k.size());
        std::memcpy(b + kBlk - 40 - vc, r[i].v.data(), r[i].v.size());
        kc += r[i].k.size();
    }
    stamp(6);
    return apfs;
}

std::vector<uint8_t> seed_dmg() {
    const std::string raw = "DMG_PAYLOAD_FUZZ_SEED";
    uLongf zb = compressBound(static_cast<uLong>(raw.size()));
    std::vector<uint8_t> z(zb);
    compress2(z.data(), &zb, reinterpret_cast<const uint8_t *>(raw.data()),
              static_cast<uLong>(raw.size()), Z_BEST_COMPRESSION);
    std::vector<uint8_t> dmg(z.begin(), z.begin() + zb);

    std::vector<uint8_t> m(204u + 80u, 0);
    std::memcpy(m.data(), "mish", 4);
    wr32_be(&m[4], 1u);
    wr64_be(&m[16], 1u);
    wr32_be(&m[200], 2u);
    wr32_be(&m[204], 0x80000005u);
    wr64_be(&m[220], 1u);
    wr64_be(&m[236], zb);
    wr32_be(&m[244], 0xFFFFFFFFu);
    wr64_be(&m[252], 1u);

    const std::string xml =
        "<plist><dict><key>blkx</key><array><dict><key>Name</key><string>disk</string>"
        "<key>Data</key><data>" + b64_enc(m.data(), m.size()) +
        "</data></dict></array></dict></plist>";
    const uint64_t xo = dmg.size();
    dmg.insert(dmg.end(), xml.begin(), xml.end());
    std::vector<uint8_t> k(512, 0);
    std::memcpy(k.data(), "koly", 4);
    wr32_be(&k[4], 4u);
    wr32_be(&k[8], 512u);
    wr64_be(&k[216], xo);
    wr64_be(&k[224], xml.size());
    wr64_be(&k[492], 1u);
    dmg.insert(dmg.end(), k.begin(), k.end());
    return dmg;
}

std::vector<uint8_t> seed_iso() {
    constexpr uint32_t kSec = 2048u;
    std::vector<uint8_t> iso(20u * kSec, 0);
    uint8_t *pvd = iso.data() + 16u * kSec;
    pvd[0] = 1u;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1u;
    wr32_le(pvd + 80, 20u); wr32_be(pvd + 84, 20u);
    wr16_le(pvd + 120, 1u); wr16_be(pvd + 122, 1u);
    wr16_le(pvd + 124, 1u); wr16_be(pvd + 126, 1u);
    wr16_le(pvd + 128, kSec); wr16_be(pvd + 130, kSec);
    auto wr_dr = [](uint8_t *dst, const std::string &name, uint32_t lba, uint32_t sz, uint8_t fl) -> uint8_t {
        uint8_t rlen = static_cast<uint8_t>(33u + name.size());
        if (rlen & 1u) ++rlen;
        dst[0] = rlen;
        wr32_le(dst + 2, lba); wr32_be(dst + 6, lba);
        wr32_le(dst + 10, sz); wr32_be(dst + 14, sz);
        dst[25] = fl;
        wr16_le(dst + 28, 1u); wr16_be(dst + 30, 1u);
        dst[32] = static_cast<uint8_t>(name.size());
        std::memcpy(dst + 33, name.data(), name.size());
        return rlen;
    };
    uint8_t *rd = iso.data() + 18u * kSec;
    size_t pos = 0;
    pos += wr_dr(rd + pos, "\x00", 18u, kSec, 2u);
    pos += wr_dr(rd + pos, "\x01", 18u, kSec, 2u);
    pos += wr_dr(rd + pos, "HI.TXT;1", 19u, 5u, 0u);
    wr_dr(pvd + 156, "\x00", 18u, kSec, 2u);
    iso[17u * kSec] = 255u;
    std::memcpy(iso.data() + 17u * kSec + 1, "CD001", 5);
    iso[17u * kSec + 6] = 1u;
    std::memcpy(iso.data() + 19u * kSec, "ISO96", 5);
    return iso;
}

std::vector<uint8_t> seed_udf() {
    std::vector<uint8_t> img(20u * 2048u, 0);
    std::memcpy(img.data() + 16u * 2048u + 1, "BEA01", 5);
    std::memcpy(img.data() + 17u * 2048u + 1, "NSR02", 5);
    std::memcpy(img.data() + 18u * 2048u + 1, "TEA01", 5);
    return img;
}

std::vector<uint8_t> seed_asar() {
    const std::string hdr = "{\"files\":{\"hi.txt\":{\"size\":4,\"offset\":\"0\"}}}";
    std::string padded = hdr;
    while (padded.size() % 4u != 0) padded.push_back('\0');
    std::vector<uint8_t> out(16u + padded.size() + 4u, 0);
    wr32_le(out.data() + 0, 4u);
    wr32_le(out.data() + 4, static_cast<uint32_t>(8u + padded.size()));
    wr32_le(out.data() + 8, static_cast<uint32_t>(4u + padded.size()));
    wr32_le(out.data() + 12, static_cast<uint32_t>(hdr.size()));
    std::memcpy(out.data() + 16, padded.data(), padded.size());
    std::memcpy(out.data() + 16 + padded.size(), "ASAR", 4);
    return out;
}

std::vector<uint8_t> seed_wim() {
    std::vector<uint8_t> wim(512, 0);
    std::memcpy(wim.data(), "MSWIM\0\0\0", 8);
    wr32_le(wim.data() + 8, 208u);
    wr32_le(wim.data() + 12, 0x010D00u);
    wr32_le(wim.data() + 20, 32768u);
    wr16_le(wim.data() + 40, 1u);
    wr16_le(wim.data() + 42, 1u);
    wr32_le(wim.data() + 44, 1u);
    return wim;
}

std::vector<uint8_t> seed_erofs() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(4u * kBlk, 0);
    uint8_t *sb = img.data() + 1024;
    wr32_le(sb + 0, 0xE0F5E1E2u);
    sb[12] = 12u;
    wr16_le(sb + 14, 0u);
    wr32_le(sb + 40, 1u);
    uint8_t *meta = img.data() + kBlk;
    wr16_le(meta + 0, 0u);
    wr16_le(meta + 4, 0040555u);
    wr16_le(meta + 6, 2u);
    wr32_le(meta + 8, 20u);
    wr32_le(meta + 16, 2u);
    uint8_t *n1 = meta + 32;
    wr16_le(n1 + 0, 4u);
    wr16_le(n1 + 4, 0100444u);
    wr16_le(n1 + 6, 1u);
    wr32_le(n1 + 8, 5u);
    std::memcpy(meta + 64, "EROFS", 5);
    uint8_t *dir = img.data() + 2u * kBlk;
    wr64_le(dir + 0, 1u);
    wr16_le(dir + 8, 12u);
    dir[10] = 1u;
    std::memcpy(dir + 12, "a.txt", 5);
    return img;
}

std::vector<uint8_t> seed_f2fs() {
    std::vector<uint8_t> img(8u * 4096u, 0);
    uint8_t *sb = img.data() + 1024u;
    wr32_le(sb + 0, 0xF2F52010u);
    wr16_le(sb + 4, 1u);
    wr32_le(sb + 16, 12u);
    wr32_le(sb + 20, 9u);
    wr32_le(sb + 76, 1u);
    wr32_le(sb + 84, 3u);
    wr32_le(sb + 92, 5u);
    wr32_le(sb + 96, 3u);
    return img;
}

std::vector<uint8_t> seed_btrfs() {
    std::vector<uint8_t> img(0x20000u, 0);
    uint8_t *sb = img.data() + 0x10000u;
    std::memcpy(sb + 0x40, "_BHRfS_M", 8);
    wr32_le(sb + 0x90, 4096u);
    wr32_le(sb + 0x94, 4096u);
    wr32_le(sb + 0x98, 4096u);
    return img;
}

std::vector<uint8_t> seed_xfs() {
    std::vector<uint8_t> img(32u * 4096u, 0);
    uint8_t *sb = img.data();
    std::memcpy(sb, "XFSB", 4);
    wr32_be(sb + 0x04, 4096u);
    wr64_be(sb + 0x08, 32u);
    wr64_be(sb + 0x38, 128u);
    wr32_be(sb + 0x54, 32u);
    wr32_be(sb + 0x58, 1u);
    wr16_be(sb + 0x64, 0xB4A5u);
    wr16_be(sb + 0x68, 512u);
    sb[0x7B] = 3u;
    sb[0x7C] = 5u;
    return img;
}

std::vector<uint8_t> seed_formatted_ext2(const std::string &tmp_dir) {
    const std::string p = tmp_dir + "/tmp_seed.ext2";
    const std::wstring wp(p.begin(), p.end());
    (void)ext2_backend::Ext2Fs::format_image(wp, 2ULL * 1024ULL * 1024ULL, "fuzz_ext2");
    auto bytes = read_file_bytes(p);
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return bytes;
}

std::vector<uint8_t> seed_formatted_exfat(const std::string &tmp_dir) {
    const std::string p = tmp_dir + "/tmp_seed.exfat";
    const std::wstring wp(p.begin(), p.end());
    (void)exfat_backend::ExfatFs::format_image(wp, 4ULL * 1024ULL * 1024ULL, "FUZZEXFAT");
    auto bytes = read_file_bytes(p);
    std::error_code ec;
    std::filesystem::remove(p, ec);
    return bytes;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <out_corpus_dir>\n", argv[0]);
        return 2;
    }
    const std::string root(argv[1]);
    std::error_code ec;
    std::filesystem::create_directories(root + "/all", ec);

    auto emit = [&](size_t idx, const std::string &tag, const std::vector<uint8_t> &bytes) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%02zu_%s", idx, kTargetNames[idx]);
        const std::string tdir = root + "/" + buf;
        std::filesystem::create_directories(tdir, ec);
        write_file_bytes(tdir + "/" + tag, bytes);

        std::vector<uint8_t> tagged;
        tagged.reserve(bytes.size() + 1u);
        tagged.push_back(static_cast<uint8_t>(idx));
        tagged.insert(tagged.end(), bytes.begin(), bytes.end());
        write_file_bytes(root + "/all/" + std::to_string(idx) + "_" + tag, tagged);
    };

    const auto s2v = [](const std::string &s) {
        return std::vector<uint8_t>(s.begin(), s.end());
    };
    emit(0, "ok", s2v("dir/sub/file.txt"));
    emit(0, "dotdot", s2v("../../etc/passwd"));
    emit(0, "win_res", s2v("foo\\CON.txt"));
    emit(0, "unc", s2v("\\\\server\\share\\x"));
    emit(1, "sparse", seed_sparse());
    emit(2, "super", seed_super());
    emit(3, "gpt", seed_partition());
    emit(4, "vhd_fixed", seed_vhd_fixed());
    emit(5, "vhd_dyn", seed_vhd_dynamic());
    emit(6, "vhdx", seed_vhdx());
    emit(7, "qcow2", seed_qcow2());
    emit(8, "dmg", seed_dmg());
    emit(9, "iso", seed_iso());
    emit(10, "udf", seed_udf());
    emit(11, "asar", seed_asar());
    emit(12, "wim", seed_wim());
    emit(13, "erofs", seed_erofs());
    emit(14, "f2fs", seed_f2fs());
    emit(15, "btrfs", seed_btrfs());
    emit(16, "xfs", seed_xfs());
    emit(17, "ext2", seed_formatted_ext2(root));
    emit(18, "exfat", seed_formatted_exfat(root));
    emit(19, "apfs", seed_apfs());
    return 0;
}

#else

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data)
        return 0;
    const int fixed = resolve_fixed_target();
    if (fixed >= 0) {
        fuzz_target(static_cast<size_t>(fixed), data, size);
        return 0;
    }
    if (size < 2u)
        return 0;
    const size_t idx = static_cast<size_t>(data[0]) % kTargetCount;
    fuzz_target(idx, data + 1, size - 1u);
    return 0;
}

#endif
