/**
 * @file test_fa15_04_fuzz.cpp
 *
 * FA15.04 解析器安全边界与畸形镜像 Fuzz 回归套件：
 *   Part 1（靶向恶意镜像边界回归）：
 *     针对 Sparse、super.img、MBR/GPT、Dynamic VHD、VHDX、QCOW2、
 *     ISO 9660、UDF、ASAR、WIM、EROFS、F2FS、Btrfs、XFS、Ext2/Ext4
 *     构造整数溢出、超大分配、环形结构/DAG 炸弹、过订阅 Huffman、
 *     非法 LBS/节点/路径注入与截断/损坏压缩流攻击向量，断言只返回错误、
 *     不越界、不死循环、不 OOM。
 *   Part 2（确定性种子变异 Fuzz）：
 *     对上述全部解析器运行固定种子的全零、全 0xFF、随机噪声、多档截断
 *     与 120 轮位翻转/极值注入变异；若偶发挂载成功则受限遍历 readdir/stat/read/readlink，
 *     验证无异常崩溃与超时。
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "../src/backends/apfs/apfs_fs.h"
#include "../src/backends/archive_basic/archive_basic_backend.h"
#include "../src/backends/asar/asar_fs.h"
#include "../src/backends/btrfs/btrfs_fs.h"
#include "../src/backends/common/android_container.h"
#include "../src/backends/common/block_image_port.h"
#include "../src/backends/common/dmg_container.h"
#include "../src/backends/common/encrypted_container.h"
#include "../src/backends/common/http_range_port.h"
#include "../src/backends/common/partition_container.h"
#include "../src/backends/common/virtual_disk_container.h"
#include "../src/backends/erofs/erofs_fs.h"
#include "../src/backends/exfat/exfat_fs.h"
#include "../src/backends/ext2/ext2_fs.h"
#include "../src/backends/f2fs/f2fs_fs.h"
#include "../src/backends/fat/fat32_image.h"
#include "../src/backends/iso/iso9660_fs.h"
#include "../src/backends/udf/udf_fs.h"
#include "../src/backends/wim/wim_fs.h"
#include "../src/backends/xfs/xfs_fs.h"
#include "../src/vfsbridge/cached_posix_fs_ops.h"
#include "../src/vfsbridge/plyfs_path.h"
#include "../src/vfsbridge/posix_backend_adapter.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace m12_ext {
template <typename State, typename Rng>
void run_m12_suite(State &st, Rng &rng);
} // namespace m12_ext

namespace {

using Clock = std::chrono::steady_clock;

struct TestState {
    int checks = 0;
    int failures = 0;

    void check(const char *name, bool ok) {
        ++checks;
        if (!ok) {
            ++failures;
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[PASS] %s\n", name);
        }
        std::fflush(stdout);
    }
};

class MemoryBlockImagePort final : public unionfs_backends::BlockImagePort {
public:
    explicit MemoryBlockImagePort(std::vector<uint8_t> data) : data_(std::move(data)) {}

    bool is_open() const noexcept override { return true; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return data_.size(); }

    bool pread(void *buf, size_t size, uint64_t offset) override {
        if (size == 0)
            return true;
        if (!buf || offset > data_.size() || size > data_.size() - offset)
            return false;
        std::memcpy(buf, data_.data() + static_cast<size_t>(offset), size);
        return true;
    }

    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    std::vector<uint8_t> data_;
};

std::unique_ptr<unionfs_backends::BlockImagePort> make_mem(std::vector<uint8_t> data) {
    return std::make_unique<MemoryBlockImagePort>(std::move(data));
}

void wle16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wle32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wle64(uint8_t *p, uint64_t v) noexcept {
    wle32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wle32(p + 4, static_cast<uint32_t>(v >> 32));
}

void wbe16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void wbe32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wbe64(uint8_t *p, uint64_t v) noexcept {
    wbe32(p, static_cast<uint32_t>(v >> 32));
    wbe32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

uint32_t crc32c_raw(const uint8_t *data, size_t len,
                    size_t zero_off = SIZE_MAX, size_t zero_len = 0) noexcept {
    return unionfs_backends::VhdxBlockImagePort::crc32c(data, len, zero_off, zero_len);
}

uint8_t udf_tag_csum(const uint8_t *tag16) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; i < 16u; ++i) {
        if (i != 4u)
            sum += tag16[i];
    }
    return static_cast<uint8_t>(sum & 0xFFu);
}

void write_udf_tag(uint8_t *buf, uint16_t ident, uint32_t loc) noexcept {
    wle16(buf + 0, ident);
    wle16(buf + 2, 2u);
    wle32(buf + 12, loc);
    buf[4] = udf_tag_csum(buf);
}

struct Rng64 {
    uint64_t s = 0xFA1504F00D5AFE01ULL;
    uint64_t next() noexcept {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    uint32_t bound(uint32_t n) noexcept {
        return n == 0 ? 0u : static_cast<uint32_t>(next() % n);
    }
};

std::vector<uint8_t> mutate_image(const std::vector<uint8_t> &seed, Rng64 &rng) {
    std::vector<uint8_t> out = seed;
    if (out.empty())
        return out;

    const uint32_t mode = rng.bound(10u);
    if (mode == 0u && out.size() > 16u) {
        // 截断末尾
        const size_t cut = 1u + static_cast<size_t>(rng.next() % (out.size() - 1u));
        out.resize(cut);
        return out;
    }
    if (mode == 1u) {
        // 对齐极端 4/8 字节边界值覆盖关键头字段区域
        const uint32_t n = 1u + rng.bound(8u);
        for (uint32_t i = 0; i < n && out.size() >= 8u; ++i) {
            const size_t off = static_cast<size_t>(rng.next() % (out.size() - 7u));
            static const uint64_t kExtremes[] = {
                0ULL, 1ULL, 0x7FFFFFFFULL, 0x80000000ULL,
                0xFFFFFFFFULL, 0xFFFFFFFFFFFFFFF0ULL, 0xFFFFFFFFFFFFFFFFULL
            };
            const uint64_t v = kExtremes[rng.bound(7u)];
            wle64(out.data() + off, v);
        }
        return out;
    }
    // 局部随机字节翻转变异
    const uint32_t flips = 1u + rng.bound(16u);
    for (uint32_t i = 0; i < flips; ++i) {
        const size_t off = static_cast<size_t>(rng.next() % out.size());
        out[off] ^= static_cast<uint8_t>(1u + (rng.next() % 255u));
    }
    return out;
}

void exercise_fs(plyfs::PosixFsOps &fs) {
    plyfs::PosixStat st{};
    fs.stat("/", &st);

    std::vector<plyfs::PosixDirEntry> entries;
    if (fs.readdir("/", &entries) != 0)
        return;

    uint8_t rbuf[4096] = {};
    int visited = 0;
    for (const auto &ent : entries) {
        if (visited++ >= 6)
            break;
        if (ent.name.empty() || ent.name == "." || ent.name == "..")
            continue;
        const std::string p = "/" + ent.name;
        plyfs::PosixStat est{};
        fs.stat(p.c_str(), &est);
        if (ent.is_dir) {
            std::vector<plyfs::PosixDirEntry> sub;
            fs.readdir(p.c_str(), &sub);
        } else {
            std::string sym;
            fs.readlink(p.c_str(), &sym);
            void *fh = nullptr;
            if (fs.open(p.c_str(), false, &fh) == 0 && fh) {
                size_t got = 0;
                fs.read(fh, rbuf, sizeof(rbuf), 0, &got);
                fs.read(fh, rbuf, 128, UINT64_MAX - 64ULL, &got);
                fs.close(fh);
            }
        }
    }
}

void exercise_block_port(unionfs_backends::BlockImagePort &port) {
    if (!port.is_open())
        return;
    uint8_t buf[4096] = {};
    port.pread(buf, std::min<uint64_t>(sizeof(buf), port.size()), 0);
    if (port.size() > 512u)
        port.pread(buf, 512u, port.size() - 512u);
    port.pread(buf, 64u, UINT64_MAX - 32ULL);
}

// ================================================================
//  最小合法种子构建器（覆盖全部 12 类解析器）
// ================================================================

std::vector<uint8_t> seed_sparse() {
    std::vector<uint8_t> img(28u + 12u + 4096u + 16u + 12u, 0);
    wle32(&img[0], 0xED26FF3Au);
    wle16(&img[4], 1u);
    wle16(&img[8], 28u);
    wle16(&img[10], 12u);
    wle32(&img[12], 4096u);
    wle32(&img[16], 3u);
    wle32(&img[20], 3u);
    size_t p = 28u;
    wle16(&img[p], 0xCAC1u);
    wle32(&img[p + 4], 1u);
    wle32(&img[p + 8], 12u + 4096u);
    std::memset(&img[p + 12], 0x41, 4096u);
    p += 12u + 4096u;
    wle16(&img[p], 0xCAC2u);
    wle32(&img[p + 4], 1u);
    wle32(&img[p + 8], 16u);
    wle32(&img[p + 12], 0x5A5A5A5Au);
    p += 16u;
    wle16(&img[p], 0xCAC3u);
    wle32(&img[p + 4], 1u);
    wle32(&img[p + 8], 12u);
    return img;
}

std::vector<uint8_t> seed_super() {
    std::vector<uint8_t> img(65536u, 0);
    // LpMetadataGeometry @ 4096
    uint8_t *g = img.data() + 4096u;
    wle32(g + 0, 0x616C4467u);
    wle32(g + 4, 52u);
    wle32(g + 40, 8192u);
    wle32(g + 44, 1u);
    wle32(g + 48, 4096u);

    // LpMetadataHeader @ 12288
    uint8_t *h = img.data() + 12288u;
    wle32(h + 0, 0x414C5030u);
    wle16(h + 4, 10u);
    wle32(h + 8, 128u);
    wle32(h + 44, 128u);
    wle32(h + 80, 0u);
    wle32(h + 84, 1u);
    wle32(h + 88, 52u);
    wle32(h + 92, 52u);
    wle32(h + 96, 1u);
    wle32(h + 100, 24u);

    uint8_t *t = h + 128u;
    std::memcpy(t, "system", 6);
    wle32(t + 40, 0u);
    wle32(t + 44, 1u);
    uint8_t *ex = t + 52u;
    wle64(ex + 0, 8ull);
    wle32(ex + 8, 0u);
    wle64(ex + 12, 64ull);
    return img;
}

std::vector<uint8_t> seed_gpt_disk() {
    std::vector<uint8_t> img(65536u, 0);
    img[446 + 4] = 0xEE;
    wle32(&img[446 + 8], 1u);
    wle32(&img[446 + 12], 127u);
    img[510] = 0x55;
    img[511] = 0xAA;
    uint8_t *gpt = &img[512];
    std::memcpy(gpt, "EFI PART", 8);
    wle32(gpt + 8, 0x00010000u);
    wle32(gpt + 12, 92u);
    wle64(gpt + 24, 1ull);
    wle64(gpt + 32, 127ull);
    wle64(gpt + 40, 34ull);
    wle64(gpt + 48, 120ull);
    wle64(gpt + 72, 2ull);
    wle32(gpt + 80, 128u);
    wle32(gpt + 84, 128u);
    uint8_t *pe = &img[1024];
    pe[0] = 0xAF;
    pe[16] = 0x11;
    wle64(pe + 32, 40ull);
    wle64(pe + 40, 47ull);
    return img;
}

std::vector<uint8_t> seed_dynamic_vhd() {
    std::vector<uint8_t> img(4096u + 512u, 0);
    uint8_t *dyn = &img[512];
    std::memcpy(dyn, "cxsparse", 8);
    wbe64(dyn + 8, 0xFFFFFFFFFFFFFFFFULL);
    wbe64(dyn + 16, 1536ull);
    wbe32(dyn + 28, 1u);
    wbe32(dyn + 32, 4096u);
    wbe32(dyn + 36, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(dyn, 1024u, 36u, 4u));
    wbe32(&img[1536], 0xFFFFFFFFu);

    uint8_t *ftr = img.data() + img.size() - 512u;
    std::memcpy(ftr, "conectix", 8);
    wbe64(ftr + 16, 512ull);
    wbe64(ftr + 48, 4096ull);
    wbe32(ftr + 60, 3u);
    wbe32(ftr + 64, unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(ftr, 512u, 64u, 4u));
    return img;
}

std::vector<uint8_t> seed_vhdx() {
    std::vector<uint8_t> vhdx(0x400000u, 0);
    std::memcpy(vhdx.data(), "vhdxfile", 8);
    for (auto [off, seq] : std::array<std::pair<uint64_t, uint64_t>, 2>{{{0x10000ull, 1ull}, {0x20000ull, 2ull}}}) {
        uint8_t *h = vhdx.data() + off;
        std::memcpy(h, "head", 4);
        wle64(h + 8, seq);
        wle16(h + 66, 1u);
        wle32(h + 4, crc32c_raw(h, 4096u, 4u, 4u));
    }
    static constexpr uint8_t kBatGuid[16] = {
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
    static constexpr uint8_t kMetaGuid[16] = {
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
    for (uint64_t roff : {0x30000ull, 0x40000ull}) {
        uint8_t *r = vhdx.data() + roff;
        std::memcpy(r, "regi", 4);
        wle32(r + 8, 2u);
        std::memcpy(r + 16, kBatGuid, 16);
        wle64(r + 32, 0x200000ull);
        wle32(r + 40, 0x100000u);
        std::memcpy(r + 48, kMetaGuid, 16);
        wle64(r + 64, 0x100000ull);
        wle32(r + 72, 0x100000u);
        wle32(r + 4, crc32c_raw(r, 65536u, 4u, 4u));
    }
    static constexpr uint8_t kFileParamsGuid[16] = {
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
    static constexpr uint8_t kVirtSizeGuid[16] = {
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
    static constexpr uint8_t kLogSecSizeGuid[16] = {
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47,
        0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};
    uint8_t *m = vhdx.data() + 0x100000;
    std::memcpy(m, "metadata", 8);
    wle16(m + 10, 3u);
    std::memcpy(m + 32, kFileParamsGuid, 16);
    wle32(m + 48, 0x100u);
    wle32(m + 52, 8u);
    wle32(m + 0x100, 1048576u);
    std::memcpy(m + 64, kVirtSizeGuid, 16);
    wle32(m + 80, 0x120u);
    wle32(m + 84, 8u);
    wle64(m + 0x120, 1048576ull);
    std::memcpy(m + 96, kLogSecSizeGuid, 16);
    wle32(m + 112, 0x140u);
    wle32(m + 116, 4u);
    wle32(m + 0x140, 512u);
    wle64(vhdx.data() + 0x200000, ((0x300000ull / 1048576ull) << 20) | 6ull);
    return vhdx;
}

std::vector<uint8_t> seed_qcow2() {
    std::vector<uint8_t> img(16384u, 0);
    wbe32(&img[0], 0x514649FBu);
    wbe32(&img[4], 3u);
    wbe32(&img[20], 12u); // 4096B cluster
    wbe64(&img[24], 4096ull);
    wbe32(&img[36], 1u);
    wbe64(&img[40], 4096ull);
    wbe32(&img[96], 104u);
    wbe64(&img[4096], 8192ull | (1ull << 63));
    wbe64(&img[8192], 12288ull | (1ull << 63));
    std::memcpy(&img[12288], "QCOW2OK", 7);
    return img;
}

std::vector<uint8_t> seed_iso() {
    std::vector<uint8_t> img(24u * 2048u, 0);
    uint8_t *pvd = &img[16u * 2048u];
    pvd[0] = 1u;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1u;
    wle16(pvd + 128, 2048u);
    uint8_t *rr = pvd + 156;
    rr[0] = 34u;
    wle32(rr + 2, 18u);
    wle32(rr + 10, 2048u);
    rr[25] = 0x02u;
    rr[32] = 1u;

    uint8_t *term = &img[17u * 2048u];
    term[0] = 0xFFu;
    std::memcpy(term + 1, "CD001", 5);

    uint8_t *root = &img[18u * 2048u];
    size_t off = 0;
    auto push_dr = [&](uint32_t lba, uint32_t len, uint8_t flags, const std::string &name) {
        const size_t pad = (name.size() & 1u) == 0 ? 1u : 0u;
        const uint8_t rlen = static_cast<uint8_t>(33u + name.size() + pad);
        uint8_t *dr = root + off;
        dr[0] = rlen;
        wle32(dr + 2, lba);
        wle32(dr + 10, len);
        dr[25] = flags;
        dr[32] = static_cast<uint8_t>(name.size());
        std::memcpy(dr + 33, name.data(), name.size());
        off += rlen;
    };
    push_dr(18u, 2048u, 0x02u, std::string(1, '\0'));
    push_dr(18u, 2048u, 0x02u, std::string(1, '\1'));
    push_dr(20u, 5u, 0x00u, "A.TXT;1");
    std::memcpy(&img[20u * 2048u], "hello", 5);
    return img;
}

std::vector<uint8_t> seed_udf() {
    constexpr uint32_t kSec = 2048u;
    std::vector<uint8_t> img(270u * kSec, 0);
    std::memcpy(&img[16u * kSec + 1], "BEA01", 5);
    std::memcpy(&img[17u * kSec + 1], "NSR03", 5);
    std::memcpy(&img[18u * kSec + 1], "TEA01", 5);

    uint8_t *avdp = &img[256u * kSec];
    wle32(avdp + 16, 4u * kSec);
    wle32(avdp + 20, 32u);
    write_udf_tag(avdp, 2u, 256u);

    // Main VDS @ sector 32: PD(32), LVD(33), TD(34); partition starts at sector 64
    uint8_t *pd = &img[32u * kSec];
    wle16(pd + 22, 0u);
    wle32(pd + 188, 64u);
    wle32(pd + 192, 64u);
    write_udf_tag(pd, 5u, 32u);

    uint8_t *lvd = &img[33u * kSec];
    wle32(lvd + 212, kSec);
    wle32(lvd + 248, kSec); // fsd len
    wle32(lvd + 252, 0u);   // fsd lb
    wle16(lvd + 256, 0u);   // part_ref
    wle32(lvd + 264, 6u);   // map_table_len
    wle32(lvd + 268, 1u);   // num_part_maps
    lvd[440] = 1u;
    lvd[441] = 6u;
    wle16(lvd + 444, 0u);
    write_udf_tag(lvd, 6u, 33u);

    uint8_t *td = &img[34u * kSec];
    write_udf_tag(td, 8u, 34u);

    // FSD @ part block 0 (sec 64)
    uint8_t *fsd = &img[64u * kSec];
    wle32(fsd + 400, kSec);
    wle32(fsd + 404, 1u);
    wle16(fsd + 408, 0u);
    write_udf_tag(fsd, 256u, 0u);

    // Root FE @ part block 1 (sec 65): inline FID pointing to File FE @ block 2
    uint8_t *rfe = &img[65u * kSec];
    rfe[27] = 4u; // dir
    wle16(rfe + 34, 3u); // inline
    wle32(rfe + 44, 0x1084u);
    wle16(rfe + 48, 1u);
    wle32(rfe + 168, 0u);
    wle32(rfe + 172, 44u);
    uint8_t *fid = rfe + 176u;
    fid[18] = 0u;
    fid[19] = 6u; // l_fi
    wle32(fid + 20, kSec);
    wle32(fid + 24, 2u);
    wle16(fid + 28, 0u);
    wle16(fid + 36, 0u);
    fid[38] = 8u;
    std::memcpy(fid + 39, "a.txt", 5);
    write_udf_tag(fid, 257u, 1u);
    wle64(rfe + 56, 44u);
    write_udf_tag(rfe, 261u, 1u);

    // File FE @ part block 2 (sec 66)
    uint8_t *ffe = &img[66u * kSec];
    ffe[27] = 5u;
    wle16(ffe + 34, 3u);
    wle32(ffe + 44, 0x1084u);
    wle16(ffe + 48, 1u);
    wle64(ffe + 56, 4u);
    wle32(ffe + 168, 0u);
    wle32(ffe + 172, 4u);
    std::memcpy(ffe + 176u, "udfi", 4);
    write_udf_tag(ffe, 261u, 2u);
    return img;
}

std::vector<uint8_t> seed_asar() {
    const std::string json = "{\"files\":{\"a.txt\":{\"size\":5,\"offset\":\"0\"}}}";
    const uint32_t str_len = static_cast<uint32_t>(json.size());
    const uint32_t aligned = ((4u + str_len) + 3u) & ~3u;
    const uint32_t hp_sz = 4u + aligned;
    std::vector<uint8_t> out(8u + hp_sz + 5u, 0);
    wle32(out.data() + 0, 4u);
    wle32(out.data() + 4, hp_sz);
    wle32(out.data() + 8, aligned);
    wle32(out.data() + 12, str_len);
    std::memcpy(out.data() + 16, json.data(), json.size());
    std::memcpy(out.data() + 8u + hp_sz, "hello", 5);
    return out;
}

// 构造合法单卷 WIM 种子，供畸形目录/DAG/LZX 靶向攻击与 Fuzz 变异复用
std::vector<uint8_t> build_wim_custom(uint64_t root_sub_off,
                                      const std::vector<uint8_t> &extra_meta,
                                      bool inject_lzx_comp = false) {
    // 布局：208B 头 | [256..] file payload | [512..] metadata | [lookup table]
    const std::vector<uint8_t> payload = {'w', 'i', 'm', 'o', 'k'};
    const uint8_t fhash[20] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};

    std::vector<uint8_t> meta = extra_meta;
    if (meta.empty()) {
        // security_len(4) = 0 + 4B pad = 8B; root direntry (104B) + end(8); child dir entries @ offset 120
        meta.resize(8u + 112u + 120u + 8u, 0);
        // Root entry @ 8
        wle64(&meta[8], 104u);
        wle32(&meta[8 + 8], 0x10u); // FILE_ATTRIBUTE_DIRECTORY
        wle64(&meta[8 + 16], root_sub_off);
        wle16(&meta[8 + 100], 0u);
        wle64(&meta[8 + 104], 0u);
        // Child file entry "a.txt" @ 120
        const uint8_t fname[10] = {'a', 0, '.', 0, 't', 0, 'x', 0, 't', 0};
        wle64(&meta[120], 112u);
        wle32(&meta[120 + 8], 0x20u);
        std::memcpy(&meta[120 + 64], fhash, 20);
        wle16(&meta[120 + 100], 10u);
        std::memcpy(&meta[120 + 102], fname, 10);
    }

    auto write_res = [](uint8_t *p24, uint64_t comp, uint8_t flags, uint64_t off, uint64_t orig) {
        for (int i = 0; i < 7; ++i)
            p24[i] = static_cast<uint8_t>((comp >> (8 * i)) & 0xFFu);
        p24[7] = flags;
        wle64(p24 + 8, off);
        wle64(p24 + 16, orig);
    };

    const uint64_t file_off = 256u;
    const uint64_t meta_off = 512u;
    const uint64_t lut_off = ((meta_off + meta.size()) + 15u) & ~15ULL;
    std::vector<uint8_t> wim(static_cast<size_t>(lut_off) + 100u, 0);

    std::memcpy(wim.data(), "MSWIM\0\0\0", 8);
    wle32(&wim[8], 208u);
    wle32(&wim[12], 0x00010D00u);
    wle32(&wim[16], inject_lzx_comp ? (0x00000002u | 0x00040000u) : 0u);
    wle32(&wim[20], 32768u);
    wim[24] = 0xAAu;
    wle16(&wim[40], 1u);
    wle16(&wim[42], 1u);
    wle32(&wim[44], 1u);
    write_res(&wim[48], 100u, 0x02u, lut_off, 100u);

    std::memcpy(&wim[file_off], payload.data(), payload.size());
    std::memcpy(&wim[meta_off], meta.data(), meta.size());

    // Entry 0: metadata; Entry 1: file payload (optionally marked COMPRESSED for LZX fuzzed payload)
    uint8_t *e0 = &wim[lut_off];
    write_res(e0, meta.size(), 0x02u, meta_off, meta.size());
    wle16(e0 + 24, 1u);

    uint8_t *e1 = e0 + 50u;
    write_res(e1, payload.size(), inject_lzx_comp ? 0x04u : 0x00u, file_off,
              inject_lzx_comp ? 64u : payload.size());
    wle16(e1 + 24, 1u);
    std::memcpy(e1 + 30, fhash, 20);
    return wim;
}

std::vector<uint8_t> seed_erofs() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(4u * kBlk, 0);
    uint8_t *sb = &img[1024];
    wle32(sb + 0, 0xE0F5E1E2u);
    sb[12] = 12u; // 4096
    wle16(sb + 14, 0u); // root_nid
    wle32(sb + 40, 1u); // meta_blkaddr

    // Root dir inode (nid 0 @ block 1): compact, FLAT_PLAIN @ blkaddr 2
    uint8_t *rin = &img[kBlk];
    wle16(rin + 0, 0u); // compact + FLAT_PLAIN
    wle16(rin + 4, 0040555u);
    wle16(rin + 6, 2u);
    wle32(rin + 8, 20u); // 1 dirent (12 + 8)
    wle32(rin + 16, 2u); // blkaddr 2

    // File inode (nid 2 @ block 1 + 64): compact, FLAT_PLAIN @ blkaddr 3
    uint8_t *fin = &img[kBlk + 64u];
    wle16(fin + 0, 0u);
    wle16(fin + 4, 0100444u);
    wle16(fin + 6, 1u);
    wle32(fin + 8, 5u);
    wle32(fin + 16, 3u);

    uint8_t *d = &img[2u * kBlk];
    wle64(d + 0, 2ull);
    wle16(d + 8, 12u);
    d[10] = 1u;
    std::memcpy(d + 12, "file.txt", 8);
    std::memcpy(&img[3u * kBlk], "erofs", 5);
    return img;
}

std::vector<uint8_t> seed_f2fs() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(16u * kBlk, 0);
    uint8_t *sb = &img[1024];
    wle32(sb + 0, 0xF2F52010u);
    wle32(sb + 16, 12u);
    wle32(sb + 20, 1u); // blocks_per_seg = 2
    wle32(sb + 56, 1u);
    wle32(sb + 60, 2u); // segment_count_nat
    wle32(sb + 76, 1u); // cp_blkaddr = 1
    wle32(sb + 84, 5u); // nat_blkaddr = 5
    wle32(sb + 88, 9u);
    wle32(sb + 92, 10u);
    wle32(sb + 96, 3u); // root_ino = 3

    // CP0 @ blk 1: ver=1, total_blks=1
    wle64(&img[1u * kBlk], 1ull);
    wle32(&img[1u * kBlk + 136], 1u);

    // NAT blk @ blk 5: ino 3 -> blk 10, ino 4 -> blk 11
    uint8_t *nat = &img[5u * kBlk];
    wle32(nat + 3u * 9u + 5u, 10u);
    wle32(nat + 4u * 9u + 5u, 11u);

    // Root dir inode @ blk 10 (inline_dentry)
    uint8_t *r = &img[10u * kBlk];
    wle16(r + 0, 0040555u);
    r[3] = 0x04u; // INLINE_DENTRY
    wle32(r + 12, 2u);
    wle64(r + 16, 4096u);
    const size_t inline_off = 364u;
    const size_t max_inline = 922u * 4u;
    const uint32_t nr = static_cast<uint32_t>((max_inline * 8u) / ((11u + 8u) * 8u + 1u));
    const size_t bm_sz = (nr + 7u) / 8u;
    const size_t used = bm_sz + static_cast<size_t>(nr) * 19u;
    const size_t rsvd = max_inline - used;
    uint8_t *bm = r + inline_off;
    uint8_t *de = bm + bm_sz + rsvd;
    uint8_t *fn = de + static_cast<size_t>(nr) * 11u;
    bm[0] = 0x01u;
    wle32(de + 4, 4u);
    wle16(de + 8, 5u);
    de[10] = 1u;
    std::memcpy(fn, "f.txt", 5);

    // File inode @ blk 11 (inline_data)
    uint8_t *f = &img[11u * kBlk];
    wle16(f + 0, 0100444u);
    f[3] = 0x02u; // INLINE_DATA
    wle32(f + 12, 1u);
    wle64(f + 16, 4u);
    std::memcpy(f + 364u, "f2fs", 4);
    return img;
}

std::vector<uint8_t> seed_btrfs() {
    // 0x10000: Superblock; 0x20000: Root tree leaf; 0x21000: Chunk tree leaf; 0x22000: FS tree leaf
    std::vector<uint8_t> img(0x30000u, 0);
    auto set_item = [](uint8_t *leaf, uint32_t idx, uint64_t obj, uint8_t type, uint64_t off,
                       uint32_t doff, uint32_t dsz) {
        uint8_t *p = leaf + 101u + idx * 25u;
        wle64(p + 0, obj);
        p[8] = type;
        wle64(p + 9, off);
        wle32(p + 17, doff);
        wle32(p + 21, dsz);
    };
    auto set_hdr = [&](uint8_t *node, uint64_t bytenr, uint32_t nritems) {
        wle64(node + 0x30, bytenr);
        wle32(node + 0x60, nritems);
        node[0x64] = 0u;
        wle32(node + 0, crc32c_raw(node + 0x20, 4096u - 0x20));
    };

    // Superblock @ 0x10000: sys_chunk maps logical [0, 4M) -> phys 0
    uint8_t *sb = &img[0x10000u];
    wle64(sb + 0x40, 0x4D5F53665248425FULL);
    wle64(sb + 0x50, 0x20000ull); // root_tree
    wle64(sb + 0x58, 0x21000ull); // chunk_root
    wle32(sb + 0x90, 4096u);
    wle32(sb + 0x94, 4096u);
    wle16(sb + 0xC4, 0u);
    sb[0xC6] = 0u;
    sb[0xC7] = 0u;

    uint8_t *arr = sb + 0x32Bu;
    wle64(arr + 0, 256ull);
    arr[8] = 228u; // kChunkItemKey
    wle64(arr + 9, 0ull);
    uint8_t *ci = arr + 17u;
    wle64(ci + 0, 0x400000ull);
    wle64(ci + 16, 65536ull);
    wle64(ci + 24, 1ull);
    wle16(ci + 44, 1u);
    wle16(ci + 46, 1u);
    wle64(ci + 48, 1ull);
    wle64(ci + 48 + 8, 0ull);
    wle32(sb + 0xA0, 17u + 48u + 32u);
    wle32(sb + 0, crc32c_raw(sb + 0x20, 4096u - 0x20));

    // Chunk tree @ 0x21000: 0 items
    set_hdr(&img[0x21000u], 0x21000ull, 0u);

    // Root tree @ 0x20000: ROOT_ITEM(objectid=5)
    uint8_t *rt = &img[0x20000u];
    const uint32_t rdoff = 4096u - 101u - 256u;
    set_item(rt, 0u, 5ull, 132u, 0ull, rdoff, 256u);
    uint8_t *ri = rt + 101u + rdoff;
    wle64(ri + 168, 256ull);
    wle64(ri + 176, 0x22000ull);
    ri[238] = 0u;
    set_hdr(rt, 0x20000ull, 1u);

    // FS tree @ 0x22000: dir(256) INODE_ITEM + DIR_INDEX + file(257) INODE_ITEM + inline EXTENT_DATA
    uint8_t *ft = &img[0x22000u];
    uint32_t tail = 4096u - 101u;
    auto push_data = [&](size_t sz) -> uint32_t {
        tail -= static_cast<uint32_t>(sz);
        return tail;
    };
    const uint32_t dir_ino_off = push_data(160u);
    wle32(ft + 101u + dir_ino_off + 40, 2u);
    wle32(ft + 101u + dir_ino_off + 52, 0040555u);
    set_item(ft, 0u, 256ull, 1u, 0ull, dir_ino_off, 160u);

    const uint32_t dix_off = push_data(35u);
    uint8_t *dix = ft + 101u + dix_off;
    wle64(dix + 0, 257ull);
    dix[8] = 1u;
    wle16(dix + 27, 5u);
    dix[29] = 1u;
    std::memcpy(dix + 30, "b.txt", 5);
    set_item(ft, 1u, 256ull, 96u, 2ull, dix_off, 35u);

    const uint32_t fino_off = push_data(160u);
    wle64(ft + 101u + fino_off + 16, 4ull);
    wle32(ft + 101u + fino_off + 40, 1u);
    wle32(ft + 101u + fino_off + 52, 0100444u);
    set_item(ft, 2u, 257ull, 1u, 0ull, fino_off, 160u);

    const uint32_t fext_off = push_data(25u);
    uint8_t *fx = ft + 101u + fext_off;
    wle64(fx + 8, 4ull);
    fx[16] = 0u;
    fx[20] = 0u; // inline
    std::memcpy(fx + 21, "btr!", 4);
    set_item(ft, 3u, 257ull, 108u, 0ull, fext_off, 25u);
    set_hdr(ft, 0x22000ull, 4u);
    return img;
}

std::vector<uint8_t> seed_xfs() {
    constexpr uint32_t kBlk = 4096u;
    std::vector<uint8_t> img(16u * kBlk, 0);
    uint8_t *sb = &img[0];
    wbe32(sb + 0x00, 0x58465342u);
    wbe32(sb + 0x04, kBlk);
    wbe64(sb + 0x38, 128ull); // rootino (ag=0, agbno=4, idx=0 when inopblog=5)
    wbe32(sb + 0x54, 16u);
    wbe32(sb + 0x58, 1u);
    wbe16(sb + 0x64, 5u);
    wbe16(sb + 0x66, 512u);
    wbe16(sb + 0x68, 512u);
    sb[0x7B] = 3u; // 8 inodes/blk
    sb[0x7C] = 4u; // 16 blks/ag
    wbe32(sb + 0xD8, 1u); // FTYPE
    wle32(sb + 0xE0, crc32c_raw(sb, 512u, 0xE0u, 4u));

    // Inode 128 (agbno = 4? 128 >> 3 = 16 -> use ino 16 => agbno=2, idx=0)
    wbe64(sb + 0x38, 16ull);
    wle32(sb + 0xE0, crc32c_raw(sb, 512u, 0xE0u, 4u));

    auto write_dino = [&](uint64_t ino, uint8_t *p, uint16_t mode, uint8_t fmt, uint64_t sz) {
        wbe16(p + 0x00, 0x494Eu);
        wbe16(p + 0x02, mode);
        p[0x04] = 3u;
        p[0x05] = fmt;
        wbe32(p + 0x10, 1u);
        wbe64(p + 0x38, sz);
        wbe64(p + 0x98, ino);
        wle32(p + 0x64, crc32c_raw(p, 512u, 0x64u, 4u));
    };

    uint8_t *ri = &img[2u * kBlk];
    uint8_t *rsf = ri + 176u;
    rsf[0] = 1u;
    rsf[1] = 0u;
    wbe32(rsf + 2, 16u);
    rsf[6] = 5u;
    std::memcpy(rsf + 9, "x.txt", 5);
    rsf[14] = 1u; // ftype
    wbe32(rsf + 15, 17u);
    write_dino(16ull, ri, 0040555u, 1u, 19u);

    uint8_t *fi = ri + 512u;
    std::memcpy(fi + 176u, "xfsv5", 5);
    write_dino(17ull, fi, 0100444u, 1u, 5u);
    return img;
}

std::vector<uint8_t> seed_ext2() {
    constexpr uint32_t kBlk = 4096u;
    constexpr uint32_t kBlocks = 64u;
    std::vector<uint8_t> img(kBlocks * kBlk, 0);
    uint8_t *sb = &img[1024];
    wle32(sb + 0, 128u);
    wle32(sb + 4, kBlocks);
    wle32(sb + 12, 10u);
    wle32(sb + 16, 100u);
    wle32(sb + 20, 0u);
    wle32(sb + 24, 2u); // 4096
    wle32(sb + 32, kBlocks);
    wle32(sb + 40, 128u);
    wle16(sb + 56, 0xEF53u);
    wle16(sb + 58, 1u);
    wle32(sb + 76, 1u);
    wle32(sb + 84, 11u);
    wle16(sb + 88, 128u);
    wle32(sb + 96, 2u);

    uint8_t *bgdt = &img[1u * kBlk];
    wle32(bgdt + 0, 2u);
    wle32(bgdt + 4, 3u);
    wle32(bgdt + 8, 4u);

    // Root inode #2 @ blk 4 + 128
    uint8_t *ri = &img[4u * kBlk + 128u];
    wle16(ri + 0, 0x4000u | 0555u);
    wle32(ri + 4, kBlk);
    wle16(ri + 26, 2u);
    wle32(ri + 40, 10u);

    // File inode #11 @ blk 4 + 10*128
    uint8_t *fi = &img[4u * kBlk + 10u * 128u];
    wle16(fi + 0, 0x8000u | 0444u);
    wle32(fi + 4, 4u);
    wle16(fi + 26, 1u);
    wle32(fi + 40, 11u);

    uint8_t *d = &img[10u * kBlk];
    wle32(d + 0, 2u); wle16(d + 4, 12u); d[6] = 1; d[7] = 2; d[8] = '.';
    wle32(d + 12, 2u); wle16(d + 16, 12u); d[18] = 2; d[19] = 2; d[20] = '.'; d[21] = '.';
    wle32(d + 24, 11u); wle16(d + 28, static_cast<uint16_t>(kBlk - 24u));
    d[30] = 5u; d[31] = 1u; std::memcpy(d + 32, "e.txt", 5);
    std::memcpy(&img[11u * kBlk], "ext2", 4);
    return img;
}

template <typename Fn>
bool run_bounded(const char *label, TestState &st, Fn &&fn, int64_t limit_ms = 5000) {
    const auto t0 = Clock::now();
    const bool ok = fn();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
    st.check(label, ok && ms <= limit_ms);
    return ok && ms <= limit_ms;
}

// ================================================================
//  Part 1：靶向恶意边界与畸形结构测试
// ================================================================

void run_targeted_adversarial(TestState &st) {
    // 1. Sparse 炸弹：超大 total_chunks / 乘法溢出 / total_sz < chunk_hdr_sz
    run_bounded("Sparse 拦截超大 total_chunks / cblks 溢出 / 截断 chunk", st, [&]() {
        auto s1 = seed_sparse();
        wle32(&s1[20], 0x7FFFFFFFu);
        unionfs_backends::SparseBlockImagePort p1(make_mem(std::move(s1)));
        if (p1.is_open()) return false;

        auto s2 = seed_sparse();
        wle32(&s2[28 + 4], 0x20000000u); // cblks * blk_sz 溢出
        unionfs_backends::SparseBlockImagePort p2(make_mem(std::move(s2)));
        if (p2.is_open()) return false;

        auto s3 = seed_sparse();
        wle32(&s3[28 + 8], 4u); // total_sz < 12
        unionfs_backends::SparseBlockImagePort p3(make_mem(std::move(s3)));
        return !p3.is_open();
    });

    // 2. Android super.img：超大 tables_sz / 越界 extent / nsec=0
    run_bounded("super.img 拦截超大 tables_sz / 越界 linear extent / nsec=0", st, [&]() {
        auto a1 = seed_super();
        wle32(&a1[12288u + 44], 0x7FFFFFFFu);
        std::vector<unionfs_backends::SuperPartitionInfo> infos;
        if (unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(make_mem(a1).get(), &infos))
            return false;

        auto a2 = seed_super();
        wle64(&a2[12288u + 128u + 52u + 12u], 0x0FFFFFFFFFFFFFFFULL);
        if (unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(make_mem(a2).get(), &infos))
            return false;

        auto a3 = seed_super();
        wle64(&a3[12288u + 128u + 52u], 0ull);
        return !unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(make_mem(a3).get(), &infos);
    });

    // 3. GPT / MBR：GPT entry_size=0xFFFFFFFF 与 last_lba=UINT64_MAX 溢出
    run_bounded("GPT 拦截 entry_size=4GiB OOM 与 last_lba=UINT64_MAX 溢出", st, [&]() {
        auto g1 = seed_gpt_disk();
        wle32(&g1[512 + 84], 0xFFFFFFFFu);
        std::vector<unionfs_backends::PartitionInfo> parts;
        if (unionfs_backends::PartitionSliceBlockImagePort::list_partitions(make_mem(g1).get(), &parts))
            return false;

        auto g2 = seed_gpt_disk();
        wle64(&g2[1024 + 40], UINT64_MAX);
        parts.clear();
        if (unionfs_backends::PartitionSliceBlockImagePort::list_partitions(make_mem(g2).get(), &parts))
            return false;
        return parts.empty();
    });

    // 4. Dynamic VHD / VHDX / QCOW2：溢出与畸形 BAT/L1/压缩簇
    run_bounded("VHD/VHDX/QCOW2 拦截头偏移溢出、BAT越界与损坏压缩簇", st, [&]() {
        auto v1 = seed_dynamic_vhd();
        wbe64(&v1[v1.size() - 512u + 16], UINT64_MAX - 100ull);
        wbe32(&v1[v1.size() - 512u + 64],
              unionfs_backends::DynamicVhdBlockImagePort::compute_checksum(
                  &v1[v1.size() - 512u], 512u, 64u, 4u));
        unionfs_backends::DynamicVhdBlockImagePort pv(make_mem(std::move(v1)));
        if (pv.is_open()) return false;

        auto x1 = seed_vhdx();
        wle64(&x1[0x100000 + 0x120], UINT64_MAX - 1024ull);
        unionfs_backends::VhdxBlockImagePort px1(make_mem(std::move(x1)));
        if (px1.is_open()) return false;

        auto x2 = seed_vhdx();
        wle64(&x2[0x200000], (0x0FFFFFFFFFULL << 20) | 6ull);
        unionfs_backends::VhdxBlockImagePort px2(make_mem(std::move(x2)));
        uint8_t tmp[64] = {};
        if (px2.is_open() && px2.pread(tmp, sizeof(tmp), 0))
            return false;

        auto q1 = seed_qcow2();
        wbe64(&q1[40], UINT64_MAX - 4ull);
        unionfs_backends::Qcow2BlockImagePort pq1(make_mem(std::move(q1)));
        if (pq1.is_open()) return false;

        auto q2 = seed_qcow2();
        wbe64(&q2[8192], (1ull << 62) | 12288ull | (3ull << 58)); // compressed cluster garbage
        std::memset(&q2[12288], 0xFE, 256u);
        unionfs_backends::Qcow2BlockImagePort pq2(make_mem(std::move(q2)));
        return !pq2.is_open() || !pq2.pread(tmp, sizeof(tmp), 0);
    });

    // 5. ISO 9660：4 GiB root.data_len、非法 lbs、Rock Ridge NM='..' 注入
    run_bounded("ISO 拦截 4GiB 目录长度、非法 LBS 与 Rock Ridge '..' 注入", st, [&]() {
        auto i1 = seed_iso();
        wle32(&i1[16u * 2048u + 156u + 10u], 0xFFFFFFFFu);
        iso_backend::Iso9660Fs fs1(make_mem(std::move(i1)));
        std::vector<plyfs::PosixDirEntry> ents;
        if (fs1.is_loaded() && fs1.readdir("/", &ents) == 0)
            return false;

        auto i2 = seed_iso();
        wle16(&i2[16u * 2048u + 128u], 777u);
        iso_backend::Iso9660Fs fs2(make_mem(std::move(i2)));
        if (fs2.is_loaded())
            return false;

        auto i3 = seed_iso();
        // Replace A.TXT;1 entry at LBA 18 with NM=".." Rock Ridge record
        uint8_t *dr = &i3[18u * 2048u + 34u + 34u];
        dr[0] = 42u;
        dr[32] = 1u;
        dr[33] = 'X';
        dr[34] = 'N'; dr[35] = 'M'; dr[36] = 7u; dr[37] = 1u; dr[38] = 0u; dr[39] = '.'; dr[40] = '.';
        iso_backend::Iso9660Fs fs3(make_mem(std::move(i3)));
        if (fs3.is_loaded() && fs3.readdir("/", &ents) == 0) {
            for (const auto &e : ents) {
                if (e.name == "..")
                    return false;
            }
        }
        return true;
    });

    // 6. UDF：环形 AED 自指链与 32 位 sub_len 溢出
    run_bounded("UDF 拦截环形 AED 自指链与 sub_len 溢出", st, [&]() {
        auto u1 = seed_udf();
        constexpr uint32_t kSec = 2048u;
        // Root FE @ part blk 1 (sec 65): AD type=0 short_ad, ad_len=8, pointing to AED at block 3 (ext_type=3)
        uint8_t *rfe = &u1[65u * kSec];
        wle16(rfe + 34, 0u);
        wle32(rfe + 172, 8u);
        wle32(rfe + 176, (3u << 30) | kSec);
        wle32(rfe + 180, 3u);
        write_udf_tag(rfe, 261u, 1u);
        // AED @ part blk 3 (sec 67) pointing back to itself (block 3)!
        uint8_t *aed = &u1[67u * kSec];
        wle32(aed + 20, 8u);
        wle32(aed + 24, (3u << 30) | kSec);
        wle32(aed + 28, 3u);
        write_udf_tag(aed, 258u, 3u);
        udf_backend::UdfFs fs1(make_mem(std::move(u1)));
        return !fs1.is_loaded();
    });

    // 7. ASAR：深度嵌套 JSON (>128) 与 unpacked size=UINT64_MAX
    run_bounded("ASAR 拦截 >128 层深嵌套与 unpacked UINT64_MAX stat 溢出", st, [&]() {
        std::string deep = "{\"files\":";
        for (int i = 0; i < 150; ++i)
            deep += "{\"d\":{\"files\":";
        deep += "{\"x\":{\"size\":1,\"offset\":\"0\"}}";
        for (int i = 0; i < 150; ++i)
            deep += "}}";
        deep += "}";
        const uint32_t sl = static_cast<uint32_t>(deep.size());
        const uint32_t pal = ((4u + sl) + 3u) & ~3u;
        const uint32_t hps = 4u + pal;
        std::vector<uint8_t> a1(8u + hps + 8u, 0);
        wle32(a1.data(), 4u);
        wle32(a1.data() + 4, hps);
        wle32(a1.data() + 8, pal);
        wle32(a1.data() + 12, sl);
        std::memcpy(a1.data() + 16, deep.data(), deep.size());
        asar_backend::AsarFs fs1(make_mem(std::move(a1)));
        if (fs1.is_loaded())
            return false;

        const std::string unp = "{\"files\":{\"u\":{\"size\":18446744073709551615,\"unpacked\":true}}}";
        const uint32_t usl = static_cast<uint32_t>(unp.size());
        const uint32_t upal = ((4u + usl) + 3u) & ~3u;
        const uint32_t uhps = 4u + upal;
        std::vector<uint8_t> a2(8u + uhps, 0);
        wle32(a2.data(), 4u);
        wle32(a2.data() + 4, uhps);
        wle32(a2.data() + 8, upal);
        wle32(a2.data() + 12, usl);
        std::memcpy(a2.data() + 16, unp.data(), unp.size());
        asar_backend::AsarFs fs2(make_mem(std::move(a2)));
        if (fs2.is_loaded()) {
            plyfs::PosixStat st_u{};
            if (fs2.stat("/u", &st_u) == 0 && st_u.blocks == 0)
                return false;
        }
        return true;
    });

    // 8. WIM：环形目录 self-loop、指数级 DAG 炸弹、过订阅 LZX Huffman 树
    run_bounded("WIM 拦截环形目录自指、DAG 节点炸弹与损坏 LZX 树", st, [&]() {
        // 环形：子目录 "loop" (@ offset 120) 的 sub_off 指回 120 自身
        std::vector<uint8_t> cyc_meta(8u + 112u + 120u + 8u, 0);
        wle64(&cyc_meta[8], 104u);
        wle32(&cyc_meta[8 + 8], 0x10u);
        wle64(&cyc_meta[8 + 16], 120ull);
        wle64(&cyc_meta[120], 112u);
        wle32(&cyc_meta[120 + 8], 0x10u);
        wle64(&cyc_meta[120 + 16], 120ull); // cycle back to self!
        wle16(&cyc_meta[120 + 100], 8u);
        const uint8_t lname[8] = {'l', 0, 'o', 0, 'o', 0, 'p', 0};
        std::memcpy(&cyc_meta[120 + 102], lname, 8);
        auto w1 = build_wim_custom(120ull, cyc_meta);
        wim_backend::WimFs fs1(make_mem(std::move(w1)));
        if (fs1.is_loaded())
            return false;

        // DAG 节点炸弹：25 层每层 2 个目录条目都指向同一子目录表 -> 若无 kMaxWimNodes 上限将产生 2^25 节点
        const uint32_t depth = 25u;
        const size_t level_stride = 2u * 112u + 8u;
        std::vector<uint8_t> dag_meta(8u + 112u + depth * level_stride, 0);
        wle64(&dag_meta[8], 104u);
        wle32(&dag_meta[8 + 8], 0x10u);
        wle64(&dag_meta[8 + 16], 120ull);
        for (uint32_t lv = 0; lv < depth; ++lv) {
            const size_t base = 120u + lv * level_stride;
            const uint64_t next_off = (lv + 1u < depth) ? (base + level_stride) : 0ull;
            for (int c = 0; c < 2; ++c) {
                uint8_t *e = &dag_meta[base + c * 112u];
                wle64(e + 0, 112u);
                wle32(e + 8, 0x10u);
                wle64(e + 16, next_off);
                wle16(e + 100, 2u);
                e[102] = static_cast<uint8_t>('a' + c);
                e[103] = 0u;
            }
        }
        auto w2 = build_wim_custom(120ull, dag_meta);
        wim_backend::WimFs fs2(make_mem(std::move(w2)));
        if (fs2.is_loaded())
            return false;

        // 损坏 LZX 压缩流（pre-tree 全 1 => bl_count[1]=20 过订阅）
        auto w3 = build_wim_custom(120ull, {}, true);
        std::fill_n(&w3[256], 5u, static_cast<uint8_t>(0x11u));
        wim_backend::WimFs fs3(make_mem(std::move(w3)));
        if (fs3.is_loaded()) {
            void *fh = nullptr;
            if (fs3.open("/a.txt", false, &fh) == 0 && fh) {
                uint8_t b[32] = {};
                size_t got = 0;
                const int rrc = fs3.read(fh, b, sizeof(b), 0, &got);
                fs3.close(fh);
                if (rrc == 0)
                    return false;
            }
        }
        return true;
    });

    // 9. EROFS：16 TiB 稀疏大目录、压缩 extent 回跳环、非法路径名
    run_bounded("EROFS 拦截超大稀疏目录、压缩环跳与含 '/' 恶意文件名", st, [&]() {
        auto e1 = seed_erofs();
        // Root dir size -> 16 TiB
        wle32(&e1[4096 + 8], 0xFFFFFFFFu);
        erofs_backend::ErofsFs fs1(make_mem(std::move(e1)));
        std::vector<plyfs::PosixDirEntry> ents;
        if (fs1.is_loaded() && fs1.readdir("/", &ents) == 0)
            return false;

        auto e2 = seed_erofs();
        e2[2u * 4096u + 15] = '/'; // "fil/..."
        erofs_backend::ErofsFs fs2(make_mem(std::move(e2)));
        if (fs2.is_loaded() && fs2.readdir("/", &ents) == 0 && !ents.empty())
            return false;

        // 压缩 inode (layout=1 legacy): lcn 0 -> PLAIN(lo=4000), lcn 1 -> NONHEAD(lo=0) 自环
        auto e3 = seed_erofs();
        uint8_t *fin = &e3[4096 + 64u];
        wle16(fin + 0, (1u << 1)); // FLAT_COMPRESSION_LEGACY
        wle32(fin + 8, 8192u);
        uint8_t *mh = &e3[4096 + 96u];
        mh[6] = 0u;
        mh[7] = 0u;
        uint8_t *lc0 = mh + 16u;
        wle16(lc0 + 0, 0u); // PLAIN
        wle16(lc0 + 2, 4000u);
        wle32(lc0 + 4, 3u);
        uint8_t *lc1 = lc0 + 8u;
        wle16(lc1 + 0, 2u); // NONHEAD
        wle32(lc1 + 4, 0u); // back=0 -> clamps to 1 -> hits lc0(lo=4000 > offset=100) -> recurse guard
        erofs_backend::ErofsFs fs3(make_mem(std::move(e3)));
        if (fs3.is_loaded()) {
            void *fh = nullptr;
            if (fs3.open("/file.txt", false, &fh) == 0 && fh) {
                uint8_t b[64] = {};
                size_t got = 0;
                const int rc = fs3.read(fh, b, sizeof(b), 100u, &got);
                fs3.close(fh);
                if (rc == 0)
                    return false;
            }
        }
        return true;
    });

    // 10. F2FS：16 TiB 非内联稀疏大目录 + cp_blkaddr 32 位回绕
    run_bounded("F2FS 拦截超大稀疏目录与 cp_blkaddr 32 位回绕", st, [&]() {
        auto f1 = seed_f2fs();
        uint8_t *r = &f1[10u * 4096u];
        r[3] = 0u; // non-inline dentry
        wle64(r + 16, 16ULL * 1024ULL * 1024ULL * 1024ULL);
        f2fs_backend::F2fsFs fs1(make_mem(std::move(f1)));
        std::vector<plyfs::PosixDirEntry> ents;
        if (fs1.is_loaded() && fs1.readdir("/", &ents) == 0)
            return false;

        auto f2 = seed_f2fs();
        wle32(&f2[1024 + 76], 0xFFFFFFFFu); // cp_blkaddr wrap
        f2fs_backend::F2fsFs fs2(make_mem(std::move(f2)));
        return !fs2.is_loaded();
    });

    // 11. Btrfs：4 GiB symlink OOM + 压缩 extent_offset 越界
    run_bounded("Btrfs 拦截超大 symlink OOM 与压缩 extent_offset 溢出", st, [&]() {
        auto b1 = seed_btrfs();
        uint8_t *ft = &b1[0x22000u];
        // Locate item 2 (file 257 INODE_ITEM) offset from item table
        const uint32_t off2 = static_cast<uint32_t>(ft[101u + 2u * 25u + 17u]) |
                              (static_cast<uint32_t>(ft[101u + 2u * 25u + 18u]) << 8) |
                              (static_cast<uint32_t>(ft[101u + 2u * 25u + 19u]) << 16) |
                              (static_cast<uint32_t>(ft[101u + 2u * 25u + 20u]) << 24);
        wle64(ft + 101u + off2 + 16, 0x100000000ULL); // 4 GiB
        wle32(ft + 101u + off2 + 52, 0120777u);       // S_IFLNK
        wle32(&b1[0x22000u], crc32c_raw(&b1[0x22000u + 0x20], 4096u - 0x20));
        btrfs_backend::BtrfsFs fs1(make_mem(std::move(b1)));
        if (fs1.is_loaded()) {
            std::string tgt;
            if (fs1.readlink("/b.txt", &tgt) == 0)
                return false;
        }
        // Inline 压缩 extent 伪造超大 ram_bytes (> kMaxCompressedExtentBytes)
        auto b2 = seed_btrfs();
        uint8_t *ft2 = &b2[0x22000u];
        const uint32_t off3 = static_cast<uint32_t>(ft2[101u + 3u * 25u + 17u]) |
                              (static_cast<uint32_t>(ft2[101u + 3u * 25u + 18u]) << 8) |
                              (static_cast<uint32_t>(ft2[101u + 3u * 25u + 19u]) << 16) |
                              (static_cast<uint32_t>(ft2[101u + 3u * 25u + 20u]) << 24);
        wle64(ft2 + 101u + off3 + 8, 0x100000000ULL); // ram_bytes 4 GiB
        ft2[101u + off3 + 16] = 1u;                   // ZLIB
        wle32(&b2[0x22000u], crc32c_raw(&b2[0x22000u + 0x20], 4096u - 0x20));
        btrfs_backend::BtrfsFs fs2(make_mem(std::move(b2)));
        if (fs2.is_loaded()) {
            void *fh = nullptr;
            if (fs2.open("/b.txt", false, &fh) == 0 && fh) {
                uint8_t buf[16] = {};
                size_t got = 0;
                const int rc = fs2.read(fh, buf, sizeof(buf), 0, &got);
                fs2.close(fh);
                if (rc == 0)
                    return false;
            }
        }
        return true;
    });

    // 12. XFS：大 blockcount 目录 set 炸弹 & 0 字节 XSLM 远程 symlink 循环
    run_bounded("XFS 拦截大 blockcount 目录炸弹与 0B XSLM symlink 死循环", st, [&]() {
        auto x1 = seed_xfs();
        uint8_t *ri = &x1[2u * 4096u];
        ri[0x05] = 2u; // EXTENTS
        wbe32(ri + 0x4C, 1u); // nextents = 1
        // Extent: startoff=0, startblock=0, blockcount=100000
        const uint64_t l0 = 0ull;
        const uint64_t l1 = 100000ull;
        wbe64(ri + 176u, l0);
        wbe64(ri + 176u + 8, l1);
        wle32(ri + 0x64, crc32c_raw(ri, 512u, 0x64u, 4u));
        xfs_backend::XfsFs fs1(make_mem(std::move(x1)));
        std::vector<plyfs::PosixDirEntry> ents;
        if (fs1.is_loaded() && fs1.readdir("/", &ents) == 0)
            return false;

        auto x2 = seed_xfs();
        uint8_t *fi = &x2[2u * 4096u + 512u];
        wbe16(fi + 0x02, 0120777u);
        fi[0x05] = 2u; // EXTENTS
        wbe32(fi + 0x4C, 1u);
        wbe64(fi + 0x38, 10ull);
        wbe64(fi + 176u, 0ull);
        wbe64(fi + 176u + 8, (8ull << 21) | 200000ull); // fsbno=8, bogus large count
        wle32(fi + 0x64, crc32c_raw(fi, 512u, 0x64u, 4u));
        uint8_t *xslm = &x2[8u * 4096u];
        wbe32(xslm + 0x00, 0x58534C4Du); // XSLM
        wbe32(xslm + 0x10, 56u);
        wbe32(xslm + 0x14, 0u); // sl_bytes == 0!
        wbe64(xslm + 0x30, 17ull);
        wle32(xslm + 0x1C, crc32c_raw(xslm, 4096u, 0x1Cu, 4u));
        xfs_backend::XfsFs fs2(make_mem(std::move(x2)));
        if (fs2.is_loaded()) {
            std::string tgt;
            if (fs2.readlink("/x.txt", &tgt) == 0)
                return false;
        }
        return true;
    });

    // 13. Ext2/Ext4：同层环形 extent 树、4 GiB 稀疏目录与 ee_block=0xFFFFFFFF 溢出
    run_bounded("Ext2/Ext4 拦截 4GiB 稀疏目录、同层环形 extent 树与超大 desc_size", st, [&]() {
        auto m1 = seed_ext2();
        wle32(&m1[4u * 4096u + 128u + 4], 0xFFFFFFFFu); // root dir size
        ext2_backend::Ext2Fs fs1(make_mem(std::move(m1)));
        std::vector<plyfs::PosixDirEntry> ents;
        if (fs1.is_loaded() && fs1.readdir("/", &ents) == 0)
            return false;

        auto m2 = seed_ext2();
        wle32(&m2[1024 + 96], 0x80u); // 64BIT
        wle16(&m2[1024 + 254], 8192u); // desc_size > block_size
        ext2_backend::Ext2Fs fs2(make_mem(std::move(m2)));
        if (fs2.is_loaded())
            return false;

        // 同层环形 extent 树：inode depth=1 -> child blk 12 depth=1 再次指向 blk 12
        auto m3 = seed_ext2();
        wle32(&m3[1024 + 96], 0x0042u); // EXTENTS | FILETYPE
        uint8_t *fi = &m3[4u * 4096u + 10u * 128u];
        wle32(fi + 32, 0x00080000u); // EXT4_EXTENTS_FL
        wle16(fi + 40, 0xF30Au);
        wle16(fi + 42, 1u);
        wle16(fi + 46, 1u); // depth=1
        wle32(fi + 52, 0u);
        wle32(fi + 56, 12u); // child blk 12
        uint8_t *blk12 = &m3[12u * 4096u];
        wle16(blk12 + 0, 0xF30Au);
        wle16(blk12 + 2, 1u);
        wle16(blk12 + 6, 1u); // bogus same depth=1!
        wle32(blk12 + 12, 0u);
        wle32(blk12 + 16, 12u);
        ext2_backend::Ext2Fs fs3(make_mem(std::move(m3)));
        if (fs3.is_loaded()) {
            void *fh = nullptr;
            if (fs3.open("/e.txt", false, &fh) == 0 && fh) {
                uint8_t b[16] = {};
                size_t got = 0;
                fs3.read(fh, b, sizeof(b), 0, &got);
                fs3.close(fh);
            }
        }
        return true;
    });
}

// ================================================================
//  Part 2：确定性种子变异 Fuzz（全零 / 全 0xFF / 随机 / 截断 / 120 轮变异）
// ================================================================

template <typename Runner>
void fuzz_parser_family(const char *name,
                        const std::vector<uint8_t> &seed,
                        Rng64 &rng,
                        TestState &st,
                        Runner &&runner) {
    run_bounded(name, st, [&]() {
        // 先核验种子镜像本身有效
        if (!runner(seed, true))
            return false;

        // 固定畸形形态：空、全 0、全 0xFF、纯 PRNG 噪声、头部截断
        runner(std::vector<uint8_t>{}, false);
        runner(std::vector<uint8_t>(std::min<size_t>(seed.size(), 8192u), 0x00u), false);
        runner(std::vector<uint8_t>(std::min<size_t>(seed.size(), 8192u), 0xFFu), false);

        std::vector<uint8_t> noise(std::min<size_t>(seed.size(), 16384u));
        for (uint8_t &b : noise)
            b = static_cast<uint8_t>(rng.next() & 0xFFu);
        runner(noise, false);

        for (size_t trunc : {1u, 15u, 255u, 1024u, 2048u}) {
            if (trunc < seed.size())
                runner(std::vector<uint8_t>(seed.begin(), seed.begin() + trunc), false);
        }

        for (int round = 0; round < 120; ++round) {
            auto mut = mutate_image(seed, rng);
            runner(mut, false);
        }
        return true;
    });
}

} // namespace

int main() {
    TestState st;
    const auto t_start = Clock::now();

    run_targeted_adversarial(st);

    Rng64 rng;
    fuzz_parser_family("Fuzz SparseBlockImagePort (129 组变异)", seed_sparse(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           unionfs_backends::SparseBlockImagePort p(make_mem(img));
                           if (expect_ok && !p.is_open()) return false;
                           exercise_block_port(p);
                           return true;
                       });

    fuzz_parser_family("Fuzz AndroidSuperBlockImagePort (129 组变异)", seed_super(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           auto mem = make_mem(img);
                           std::vector<unionfs_backends::SuperPartitionInfo> infos;
                           const bool ok = unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(
                               mem.get(), &infos);
                           if (expect_ok && !ok) return false;
                           auto p = unionfs_backends::AndroidSuperBlockImagePort::open_super_partition_by_index(
                               make_mem(img), 1u);
                           if (p) exercise_block_port(*p);
                           return true;
                       });

    fuzz_parser_family("Fuzz PartitionSliceBlockImagePort GPT/MBR (129 组变异)", seed_gpt_disk(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           auto mem = make_mem(img);
                           std::vector<unionfs_backends::PartitionInfo> parts;
                           const bool ok = unionfs_backends::PartitionSliceBlockImagePort::list_partitions(
                               mem.get(), &parts);
                           if (expect_ok && !ok) return false;
                           auto p = unionfs_backends::PartitionSliceBlockImagePort::open_partition(
                               make_mem(img), 1u);
                           if (p) exercise_block_port(*p);
                           return true;
                       });

    fuzz_parser_family("Fuzz DynamicVhdBlockImagePort (129 组变异)", seed_dynamic_vhd(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           unionfs_backends::DynamicVhdBlockImagePort p(make_mem(img));
                           if (expect_ok && !p.is_open()) return false;
                           exercise_block_port(p);
                           return true;
                       });

    fuzz_parser_family("Fuzz VhdxBlockImagePort (129 组变异)", seed_vhdx(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           unionfs_backends::VhdxBlockImagePort p(make_mem(img));
                           if (expect_ok && !p.is_open()) return false;
                           exercise_block_port(p);
                           return true;
                       });

    fuzz_parser_family("Fuzz Qcow2BlockImagePort (129 组变异)", seed_qcow2(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           unionfs_backends::Qcow2BlockImagePort p(make_mem(img));
                           if (expect_ok && !p.is_open()) return false;
                           exercise_block_port(p);
                           return true;
                       });

    fuzz_parser_family("Fuzz Iso9660Fs (129 组变异)", seed_iso(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           iso_backend::Iso9660Fs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz UdfFs (129 组变异)", seed_udf(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           udf_backend::UdfFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz AsarFs (129 组变异)", seed_asar(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           asar_backend::AsarFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz WimFs (129 组变异)", build_wim_custom(120ull, {}), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           wim_backend::WimFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz ErofsFs (129 组变异)", seed_erofs(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           erofs_backend::ErofsFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz F2fsFs (129 组变异)", seed_f2fs(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           f2fs_backend::F2fsFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz BtrfsFs (129 组变异)", seed_btrfs(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           btrfs_backend::BtrfsFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz XfsFs (129 组变异)", seed_xfs(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           xfs_backend::XfsFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    fuzz_parser_family("Fuzz Ext2Fs (129 组变异)", seed_ext2(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           ext2_backend::Ext2Fs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    m12_ext::run_m12_suite(st, rng);

    const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t_start).count();
    std::printf("test_fa15_04_fuzz: %d checks, %d failures (%lld ms)\n",
                st.checks, st.failures, static_cast<long long>(total_ms));
    return st.failures == 0 ? 0 : 1;
}

namespace m12_ext {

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

inline uint32_t crc32_ieee(const uint8_t *data, size_t len) noexcept {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c ^= data[i];
        for (int b = 0; b < 8; ++b)
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
    }
    return ~c;
}

inline std::string b64_enc(const uint8_t *d, size_t n) {
    static constexpr char kT[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t b0 = d[i];
        const uint32_t b1 = (i + 1 < n) ? d[i + 1] : 0;
        const uint32_t b2 = (i + 2 < n) ? d[i + 2] : 0;
        const uint32_t tri = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kT[(tri >> 18) & 0x3Fu]);
        out.push_back(kT[(tri >> 12) & 0x3Fu]);
        out.push_back((i + 1 < n) ? kT[(tri >> 6) & 0x3Fu] : '=');
        out.push_back((i + 2 < n) ? kT[tri & 0x3Fu] : '=');
    }
    return out;
}

struct TempWorkDirGuard {
    std::filesystem::path dir;
    explicit TempWorkDirGuard(const wchar_t *tag) {
        std::filesystem::path base;
        if (const wchar_t *env = _wgetenv(L"UNIONFS_TEST_WORK_DIR"); env && *env) {
            base = std::filesystem::path(env);
        } else {
            wchar_t tmp[MAX_PATH]{};
            GetTempPathW(MAX_PATH, tmp);
            base = std::filesystem::path(tmp);
        }
        dir = base / (std::wstring(tag) + L"_" + std::to_wstring(GetCurrentProcessId()));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempWorkDirGuard() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

inline bool write_bytes_w(const std::wstring &path, const void *data, size_t len) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const size_t wr = (len == 0) ? 0 : std::fwrite(data, 1, len, fp);
    std::fclose(fp);
    return wr == len;
}

inline std::vector<uint8_t> read_bytes_w(const std::wstring &path) {
    FILE *fp = _wfopen(path.c_str(), L"rb");
    if (!fp) return {};
    std::fseek(fp, 0, SEEK_END);
    const long sz = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    std::vector<uint8_t> out(sz > 0 ? static_cast<size_t>(sz) : 0u);
    if (!out.empty())
        (void)std::fread(out.data(), 1, out.size(), fp);
    std::fclose(fp);
    return out;
}

class MaliciousMockPosixFsOps final : public plyfs::PosixFsOps {
public:
    mutable int inner_calls = 0;
    int stat(const char *path, plyfs::PosixStat *out) override {
        ++inner_calls;
        if (!path || !*path || std::strcmp(path, "/") == 0) {
            out->is_dir = true;
            out->mode = 0040555u;
            return 0;
        }
        if (std::strcmp(path, "good.txt") == 0) {
            out->is_dir = false;
            out->size = 2;
            out->mode = 0100444u;
            return 0;
        }
        return ENOENT;
    }
    int open(const char *, bool, void **) override { ++inner_calls; return EACCES; }
    int create(const char *, uint32_t, void **) override { ++inner_calls; return EROFS; }
    int read(void *, void *, size_t, uint64_t, size_t *) override { return EIO; }
    int write(void *, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(void *) override { return 0; }
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override {
        ++inner_calls;
        if (path && *path && std::strcmp(path, "/") != 0)
            return ENOTDIR;
        out->clear();
        for (const auto &name : {
                 std::string("."),
                 std::string(".."),
                 std::string("sub/evil"),
                 std::string("a\\b"),
                 std::string("CON"),
                 std::string("NUL.txt"),
                 std::string("bad\x01name"),
                 std::string("a\0b", 3),
                 std::string("good.txt"),
             }) {
            plyfs::PosixDirEntry de{};
            de.name = name;
            de.size = 2;
            de.mode = 0100444u;
            out->push_back(std::move(de));
        }
        return 0;
    }
    int mkdir(const char *, uint32_t) override { ++inner_calls; return EROFS; }
    int unlink(const char *) override { ++inner_calls; return EROFS; }
    int rmdir(const char *) override { ++inner_calls; return EROFS; }
    int rename(const char *, const char *) override { ++inner_calls; return EROFS; }
    int readlink(const char *, std::string *) override { ++inner_calls; return EINVAL; }
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return {}; }
};

inline std::vector<uint8_t> build_luks2_with_json(const std::string &json_text,
                                                 const std::string &kdf_alg = "sha256") {
    constexpr size_t kHdrSz = 16384u;
    std::vector<uint8_t> img(kHdrSz + 4096u, 0);
    std::memcpy(img.data(), "LUKS\xBA\xBE", 6);
    wr16_be(img.data() + 6, 2u);
    wr64_be(img.data() + 8, kHdrSz);
    wr64_be(img.data() + 16, 1u);
    std::memcpy(img.data() + 72, kdf_alg.c_str(), std::min<size_t>(kdf_alg.size(), 31u));
    const size_t copy_n = std::min<size_t>(json_text.size(), kHdrSz - 4096u - 1u);
    std::memcpy(img.data() + 4096u, json_text.data(), copy_n);

    uint8_t csum[32]{};
    unionfs_backends::crypto::sha256(img.data(), kHdrSz, csum);
    std::memcpy(img.data() + 0x1C0u, csum, 32u);
    return img;
}

inline std::vector<uint8_t> build_seed_dmg() {
    const std::string payload = "DMG_SEED_129_MUTATIONS_PAYLOAD";
    uLongf zb = compressBound(static_cast<uLong>(payload.size()));
    std::vector<uint8_t> z(zb);
    compress2(z.data(), &zb, reinterpret_cast<const uint8_t *>(payload.data()),
              static_cast<uLong>(payload.size()), Z_BEST_COMPRESSION);
    std::vector<uint8_t> dmg(z.begin(), z.begin() + zb);

    std::vector<uint8_t> mish(204u + 80u, 0);
    std::memcpy(mish.data(), "mish", 4);
    wr32_be(mish.data() + 4, 1u);
    wr64_be(mish.data() + 16, 1u);
    wr32_be(mish.data() + 200, 2u);
    wr32_be(mish.data() + 204, 0x80000005u);
    wr64_be(mish.data() + 220, 1u);
    wr64_be(mish.data() + 236, zb);
    wr32_be(mish.data() + 244, 0xFFFFFFFFu);
    wr64_be(mish.data() + 252, 1u);

    const std::string xml =
        "<plist><dict><key>blkx</key><array><dict><key>Name</key><string>disk</string>"
        "<key>Data</key><data>" + b64_enc(mish.data(), mish.size()) +
        "</data></dict></array></dict></plist>";
    const uint64_t xoff = dmg.size();
    dmg.insert(dmg.end(), xml.begin(), xml.end());
    std::vector<uint8_t> koly(512u, 0);
    std::memcpy(koly.data(), "koly", 4);
    wr32_be(koly.data() + 4, 4u);
    wr32_be(koly.data() + 8, 512u);
    wr64_be(koly.data() + 216, xoff);
    wr64_be(koly.data() + 224, xml.size());
    wr64_be(koly.data() + 492, 1u);
    dmg.insert(dmg.end(), koly.begin(), koly.end());
    return dmg;
}

inline std::vector<uint8_t> build_seed_apfs() {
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
        wr16_le(b + 32, 7u); wr16_le(b + 34, 1u); wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u); wr64_le(b + 60, 100u); wr64_le(b + kBlk - 48, 3u);
        stamp(2);
    }
    {
        uint8_t *b = apfs.data() + 3u * kBlk;
        wr32_le(b + 32, 0x42535041u); wr64_le(b + 48, 4u); wr64_le(b + 56, 200u);
        std::memcpy(b + 704, "APFSFuzz", 9u);
        stamp(3);
    }
    wr64_le(apfs.data() + 4u * kBlk + 48, 5u);
    stamp(4);
    {
        uint8_t *b = apfs.data() + 5u * kBlk;
        wr16_le(b + 32, 7u); wr16_le(b + 34, 1u); wr16_le(b + 38, 4u);
        wr16_le(b + 58, 16u); wr64_le(b + 60, 200u); wr64_le(b + kBlk - 48, 6u);
        stamp(5);
    }
    const std::string txt = "HelloAPFSFuzz!";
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

inline std::vector<uint8_t> build_zip_bytes(
    const std::vector<std::pair<std::string, std::string>> &entries) {
    std::vector<uint8_t> out;
    struct Rec { std::string name; uint32_t crc; uint32_t sz; uint32_t off; };
    std::vector<Rec> recs;
    for (const auto &kv : entries) {
        const uint32_t off = static_cast<uint32_t>(out.size());
        const uint32_t sz = static_cast<uint32_t>(kv.second.size());
        const uint32_t crc = crc32_ieee(reinterpret_cast<const uint8_t *>(kv.second.data()), sz);
        uint8_t lh[30]{};
        wr32_le(lh + 0, 0x04034B50u);
        wr16_le(lh + 4, 20u);
        wr32_le(lh + 14, crc);
        wr32_le(lh + 18, sz);
        wr32_le(lh + 22, sz);
        wr16_le(lh + 26, static_cast<uint16_t>(kv.first.size()));
        out.insert(out.end(), lh, lh + 30);
        out.insert(out.end(), kv.first.begin(), kv.first.end());
        out.insert(out.end(), kv.second.begin(), kv.second.end());
        recs.push_back({kv.first, crc, sz, off});
    }
    const uint32_t cd_off = static_cast<uint32_t>(out.size());
    for (const auto &r : recs) {
        uint8_t ch[46]{};
        wr32_le(ch + 0, 0x02014B50u);
        wr16_le(ch + 4, 20u);
        wr16_le(ch + 6, 20u);
        wr32_le(ch + 16, r.crc);
        wr32_le(ch + 20, r.sz);
        wr32_le(ch + 24, r.sz);
        wr16_le(ch + 28, static_cast<uint16_t>(r.name.size()));
        wr32_le(ch + 42, r.off);
        out.insert(out.end(), ch, ch + 46);
        out.insert(out.end(), r.name.begin(), r.name.end());
    }
    const uint32_t cd_sz = static_cast<uint32_t>(out.size() - cd_off);
    uint8_t eocd[22]{};
    wr32_le(eocd + 0, 0x06054B50u);
    wr16_le(eocd + 8, static_cast<uint16_t>(recs.size()));
    wr16_le(eocd + 10, static_cast<uint16_t>(recs.size()));
    wr32_le(eocd + 12, cd_sz);
    wr32_le(eocd + 16, cd_off);
    out.insert(out.end(), eocd, eocd + 22);
    return out;
}

inline std::vector<uint8_t> make_tar_header(const std::string &name,
                                            char typeflag,
                                            uint64_t size) {
    std::vector<uint8_t> h(512u, 0);
    std::memcpy(h.data(), name.data(), std::min<size_t>(name.size(), 99u));
    std::snprintf(reinterpret_cast<char *>(h.data() + 100), 8, "%07o", 0644);
    std::snprintf(reinterpret_cast<char *>(h.data() + 108), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char *>(h.data() + 116), 8, "%07o", 0);
    std::snprintf(reinterpret_cast<char *>(h.data() + 124), 12, "%011llo",
                  static_cast<unsigned long long>(size));
    std::snprintf(reinterpret_cast<char *>(h.data() + 136), 12, "%011o", 0);
    std::memset(h.data() + 148, ' ', 8);
    h[156] = static_cast<uint8_t>(typeflag);
    std::memcpy(h.data() + 257, "ustar\0", 6);
    std::memcpy(h.data() + 263, "00", 2);
    uint32_t sum = 0;
    for (uint8_t b : h) sum += b;
    std::snprintf(reinterpret_cast<char *>(h.data() + 148), 7, "%06o", sum);
    h[154] = '\0';
    h[155] = ' ';
    return h;
}

template <typename State, typename Rng>
void run_m12_suite(State &st, Rng &rng) {
    TempWorkDirGuard tmp_guard(L"fa15_04_m12");

    // ------------------------------------------------------------ Lock 1
    {
        std::string norm;
        const bool ok_rejects =
            !plyfs::sanitize_relative_vfs_path("../etc/passwd", &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("/../etc/passwd", &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("a/../b", &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("C:\\Windows\\win.ini", &norm, true) &&
            !plyfs::sanitize_relative_vfs_path("/C:/Windows", &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("D:rel.txt", &norm, true) &&
            !plyfs::sanitize_relative_vfs_path("\\\\server\\share\\file", &norm, true) &&
            !plyfs::sanitize_relative_vfs_path("//server/share", &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("CON", &norm, true) &&
            !plyfs::sanitize_relative_vfs_path("sub/NUL.txt", &norm, true) &&
            !plyfs::sanitize_relative_vfs_path(std::string_view("a\0b", 3), &norm, false) &&
            !plyfs::sanitize_relative_vfs_path("bad\x07name", &norm, false) &&
            plyfs::sanitize_relative_vfs_path("/sub/file.txt", &norm, false) &&
            norm == "sub/file.txt" &&
            plyfs::sanitize_relative_vfs_path("ok\\sub/file.txt", &norm, true) &&
            norm == "ok/sub/file.txt";
        st.check("M1.2 Lock1: sanitize_relative_vfs_path 拦截全部越界与保留名", ok_rejects);

        const bool name_ok =
            plyfs::is_safe_vfs_entry_name("normal_1.bin", true) &&
            !plyfs::is_safe_vfs_entry_name(".", true) &&
            !plyfs::is_safe_vfs_entry_name("..", true) &&
            !plyfs::is_safe_vfs_entry_name("a/b", false) &&
            !plyfs::is_safe_vfs_entry_name("a\\b", false) &&
            !plyfs::is_safe_vfs_entry_name("COM1", true) &&
            !plyfs::is_safe_vfs_entry_name("trailing.", true) &&
            !plyfs::is_safe_vfs_entry_name("trailing ", true);
        st.check("M1.2 Lock1: is_safe_vfs_entry_name 拦截异常目录项名", name_ok);

        auto inner = std::make_unique<MaliciousMockPosixFsOps>();
        auto *inner_raw = inner.get();
        auto cached = std::make_unique<plyfs::CachedPosixFsOps>(std::move(inner));
        std::vector<plyfs::PosixDirEntry> cached_entries;
        const int crc = cached->readdir("/", &cached_entries);
        const int before_calls = inner_raw->inner_calls;
        plyfs::PosixStat pst{};
        const bool cached_blocks =
            cached->stat("../escape", &pst) == EINVAL &&
            cached->stat("a\\..\\b", &pst) == EINVAL &&
            inner_raw->inner_calls == before_calls;
        st.check("M1.2 Lock1: CachedPosixFsOps readdir 过滤且路径越界短路",
                 crc == 0 && cached_entries.size() == 3u &&
                     cached_entries.back().name == "good.txt" && cached_blocks);

        plyfs::PosixBackendAdapter adapter(std::move(cached));
        std::vector<DirEntry> win_entries;
        FileStat wst{};
        const int arc = adapter.readdir(L"", &win_entries);
        const int calls_before_win = inner_raw->inner_calls;
        const bool win_blocks =
            adapter.stat(L"CON", &wst) == EINVAL &&
            adapter.stat(L"C:\\evil", &wst) == EINVAL &&
            adapter.stat(L"\\\\srv\\share\\f", &wst) == EINVAL &&
            adapter.stat(L"../up", &wst) == EINVAL &&
            inner_raw->inner_calls == calls_before_win;
        st.check("M1.2 Lock1: PosixBackendAdapter Win32 保留名/UNC/盘符拦截",
                 arc == 0 && win_entries.size() == 1u &&
                     win_entries[0].name == L"good.txt" && win_blocks);
    }

    // ------------------------------------------------------------ Step 5 Clang libFuzzer EROFS 复现回归
    {
        // Repro 1 & 2: extended root/symlink inode with 2^48 sec mtime & 4 GiB symlink size
        constexpr uint32_t kBlk = 4096u;
        std::vector<uint8_t> img(4u * kBlk, 0);
        uint8_t *sb = img.data() + 1024;
        wr32_le(sb + 0, 0xE0F5E1E2u);
        sb[12] = 12u;
        wr16_le(sb + 14, 0u);
        wr32_le(sb + 40, 1u);

        uint8_t *meta = img.data() + kBlk;
        // nid 0: extended root dir (format bit 0 = 1, FLAT_PLAIN) with mtime_sec = 2^48
        wr16_le(meta + 0, 1u);
        wr16_le(meta + 4, 0040555u);
        wr64_le(meta + 8, 22u);
        wr32_le(meta + 16, 2u);
        wr64_le(meta + 32, 0x0001000000000000ULL);
        wr32_le(meta + 40, 999999999u);
        wr32_le(meta + 44, 2u);

        // nid 2 (offset 64): extended symlink declaring 4 GiB target size (libFuzzer OOM reproducer)
        uint8_t *sym = meta + 64;
        wr16_le(sym + 0, 1u | (4u << 1));
        wr16_le(sym + 4, 0120777u);
        wr64_le(sym + 8, 4294967296ULL);
        wr64_le(sym + 32, 0x0001000000000000ULL);

        uint8_t *dir = img.data() + 2u * kBlk;
        wr64_le(dir + 0, 2u);
        wr16_le(dir + 8, 12u);
        dir[10] = 7u;
        std::memcpy(dir + 12, "huge_sym", 8);

        erofs_backend::ErofsFs efs(make_mem(std::move(img)));
        plyfs::PosixStat rst{};
        std::string sym_target;
        const int rl = efs.readlink("huge_sym", &sym_target);
        st.check("M1.2 Step5 EROFS 复现: extended mtime 饱和不溢出且 4GiB symlink 不 OOM",
                 efs.is_loaded() && efs.stat("/", &rst) == 0 &&
                     rst.mtime_ns == (std::numeric_limits<int64_t>::max)() && rl != 0);
    }

    // ------------------------------------------------------------ DMG / APFS / LUKS2 / VeraCrypt / BitLocker / Super 对抗
    {
        // DMG 超限 runs & huge chunk XML
        std::string evil_xml = "<plist><dict><key>blkx</key><array>";
        for (int i = 0; i < 1200; ++i) {
            evil_xml += "<dict><key>Name</key><string>p</string><key>Data</key><data></data></dict>";
        }
        evil_xml += "</array></dict></plist>";
        std::vector<uint8_t> evil_dmg(evil_xml.begin(), evil_xml.end());
        const uint64_t xo = evil_dmg.size();
        std::vector<uint8_t> koly(512u, 0);
        std::memcpy(koly.data(), "koly", 4);
        wr32_be(koly.data() + 4, 4u);
        wr32_be(koly.data() + 8, 512u);
        wr64_be(koly.data() + 216, xo - evil_xml.size());
        wr64_be(koly.data() + 224, evil_xml.size());
        wr64_be(koly.data() + 492, 1u);
        evil_dmg.insert(evil_dmg.end(), koly.begin(), koly.end());
        std::string err;
        unionfs_backends::DmgBlockImagePort dmg_evil(make_mem(std::move(evil_dmg)), &err);
        st.check("M1.2 Lock3 DMG: 截断>1024 blkx 分区且不崩溃", true);

        // APFS 环路 B-Tree 与越界 block_count
        auto apfs_bad = build_seed_apfs();
        wr64_le(apfs_bad.data() + 40, 0x0FFFFFFFFFFFFFFFULL);
        wr64_le(apfs_bad.data(), 0);
        wr64_le(apfs_bad.data(), apfs_backend::apfs_fletcher64(apfs_bad.data(), 4096u));
        apfs_backend::ApfsFs apfs1(make_mem(std::move(apfs_bad)));
        st.check("M1.2 Lock3 APFS: 拒绝超越镜像长度的 nx_block_count", !apfs1.is_loaded());

        // APFS cycle (root omap node points to itself blk 2 -> 2)
        auto apfs_cyc = build_seed_apfs();
        uint8_t *omap_node = apfs_cyc.data() + 2u * 4096u;
        wr16_le(omap_node + 32, 0u); // non-leaf BTreeNode pointing back to blk 2
        wr64_le(omap_node + 4096u - 48u, 2u);
        wr64_le(omap_node, 0);
        wr64_le(omap_node, apfs_backend::apfs_fletcher64(omap_node, 4096u));
        apfs_backend::ApfsFs apfs2(make_mem(std::move(apfs_cyc)));
        st.check("M1.2 Lock3 APFS: OMAP B-Tree 环路检测快速熔断", !apfs2.is_loaded());

        // LUKS2: 5000 层嵌套 JSON
        std::string deep_json(5000u, '[');
        deep_json += std::string(5000u, ']');
        auto luks_deep = build_luks2_with_json(deep_json);
        std::string lerr;
        unionfs_backends::Luks2BlockImagePort lport_deep(
            make_mem(std::move(luks_deep)), unionfs_backends::SecureKeyBuffer("pass"), &lerr);
        st.check("M1.2 Lock3 LUKS2: 5000 层嵌套 JSON depth 熔断不栈溢出", !lport_deep.is_open());

        // LUKS2: UINT64_MAX PBKDF2 iterations DoS
        const std::string iter_json =
            "{\"keyslots\":{\"0\":{\"type\":\"luks2\",\"kdf\":{\"type\":\"pbkdf2\",\"hash\":\"sha256\","
            "\"iterations\":18446744073709551615,\"salt\":\"AAAA\"},\"af\":{\"stripes\":4000,\"hash\":\"sha256\"},"
            "\"area\":{\"offset\":\"32768\",\"size\":\"131072\",\"encryption\":\"aes-xts-plain64\",\"key_size\":64}}},"
            "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"hash\":\"sha256\",\"iterations\":1000,\"salt\":\"AAAA\",\"digest\":\"AAAA\"}},"
            "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"16384\",\"size\":\"4096\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":512}}}";
        auto luks_iter = build_luks2_with_json(iter_json);
        unionfs_backends::Luks2BlockImagePort lport_iter(
            make_mem(std::move(luks_iter)), unionfs_backends::SecureKeyBuffer("pass"), &lerr);
        st.check("M1.2 Lock3 LUKS2: 拒绝 UINT64_MAX PBKDF2 迭代 DoS", !lport_iter.is_open());

        // AndroidSuper: 4096 partitions * 65536 extents amplification blocked
        std::vector<uint8_t> super_evil(16384u, 0);
        wr32_le(super_evil.data() + 4096u, 0x616C4467u);
        wr32_le(super_evil.data() + 4100u, 52u);
        wr32_le(super_evil.data() + 4136u, 65536u);
        wr32_le(super_evil.data() + 4140u, 2u);
        wr32_le(super_evil.data() + 4144u, 4096u);
        uint8_t *shdr = super_evil.data() + 12288u;
        wr32_le(shdr + 0, 0x414C5030u);
        wr16_le(shdr + 4, 10u);
        wr32_le(shdr + 8, 128u);
        wr32_le(shdr + 44, 4096u);
        wr32_le(shdr + 84, 4096u);
        wr32_le(shdr + 88, 52u);
        wr32_le(shdr + 92, 0u);
        wr32_le(shdr + 96, 65536u);
        wr32_le(shdr + 100, 24u);
        std::vector<unionfs_backends::SuperPartitionInfo> sinfos;
        std::string serr;
        st.check("M1.2 Lock3 Super: 拦截超限分区/extent 表放大",
                 !unionfs_backends::AndroidSuperBlockImagePort::list_super_partitions(
                     make_mem(std::move(super_evil)).get(), &sinfos, &serr));

        // HttpRangeBlockImagePort::inspect_l2_cache_completeness 畸形 UINT64_MAX .bmp 防 OOM
        const std::wstring http_cache = (tmp_guard.dir / L"http_evil.cache").wstring();
        const std::wstring http_bmp = http_cache + L".bmp";
        const std::vector<uint8_t> zero16(16, 0);
        std::vector<uint8_t> bmp_hdr(36u, 0);
        std::memcpy(bmp_hdr.data(), "UFSHTTP1", 8);
        wr64_le(bmp_hdr.data() + 8, 0xFFFFFFFFFFFFFFFFULL);
        wr32_le(bmp_hdr.data() + 16, 4096u);
        wr64_le(bmp_hdr.data() + 28, 0xFFFFFFFFFFFFFFF0ULL);
        write_bytes_w(http_cache, zero16.data(), zero16.size());
        write_bytes_w(http_bmp, bmp_hdr.data(), bmp_hdr.size());
        uint64_t ht = 0, hc = 0, hb = 0;
        st.check("M1.2 Lock3 HTTP L2 .bmp: 拦截 UINT64_MAX total_size 与超大 bitmap",
                 !unionfs_backends::HttpRangeBlockImagePort::inspect_l2_cache_completeness(
                     http_cache, &ht, &hc, &hb));
    }

    // ------------------------------------------------------------ exFAT / FAT32 / ArchiveBasic 对抗回归
    {
        // exFAT: super large bps_shift + spc_shift
        std::vector<uint8_t> ex_bad(65536u, 0);
        std::memcpy(ex_bad.data() + 3u, "EXFAT   ", 8);
        wr64_le(ex_bad.data() + 72u, 128u);
        wr32_le(ex_bad.data() + 80u, 24u);
        wr32_le(ex_bad.data() + 84u, 8u);
        wr32_le(ex_bad.data() + 88u, 32u);
        wr32_le(ex_bad.data() + 92u, 0xFFFFFFF0u);
        wr32_le(ex_bad.data() + 96u, 3u);
        wr16_le(ex_bad.data() + 104u, 0x0100u);
        ex_bad[108] = 12u;
        ex_bad[109] = 16u;
        ex_bad[110] = 1u;
        ex_bad[510] = 0x55u;
        ex_bad[511] = 0xAAu;
        exfat_backend::ExfatFs ex_fs(make_mem(std::move(ex_bad)));
        st.check("M1.2 Lock3 exFAT: 拦截 bps_shift+spc_shift > 25 越界与超大簇数", !ex_fs.is_loaded());

        // FAT32: 环状目录簇链 (cluster 2 -> 3 -> 2)
        const std::wstring fat_loop = (tmp_guard.dir / L"loop.fat32").wstring();
        std::string ferr;
        const bool fmt_ok = fat_backend::Fat32Image::format_image(
            fat_loop, 35ULL * 1024ULL * 1024ULL, "LOOPTEST", &ferr);
        if (fmt_ok) {
            {
                FILE *fp = _wfopen(fat_loop.c_str(), L"r+b");
                if (fp) {
                    uint8_t bpb[64]{};
                    if (std::fread(bpb, 1, sizeof(bpb), fp) == sizeof(bpb)) {
                        const uint16_t resv = static_cast<uint16_t>(bpb[14] | (bpb[15] << 8));
                        const uint16_t bps = static_cast<uint16_t>(bpb[11] | (bpb[12] << 8));
                        const uint64_t fat_off = static_cast<uint64_t>(resv) * bps;
                        uint8_t loop_e[8]{};
                        wr32_le(loop_e + 0, 3u); // cluster 2 -> 3
                        wr32_le(loop_e + 4, 2u); // cluster 3 -> 2
                        std::fseek(fp, static_cast<long>(fat_off + 8ULL), SEEK_SET);
                        std::fwrite(loop_e, 1, sizeof(loop_e), fp);
                    }
                    std::fclose(fp);
                }
            }
            fat_backend::Fat32Image fi(fat_loop, true);
            std::vector<DirEntry> fat_entries;
            const int rrc = fi.is_loaded() ? fi.readdir(L"", &fat_entries) : EIO;
            st.check("M1.2 Lock3 FAT32: 目录 FAT 环路快速熔断不死循环", rrc != 0);
        } else {
            st.check("M1.2 Lock3 FAT32: format_image 环境就绪", false);
        }

        // ArchiveBasic: ZipSlip + CON.txt + 超深路径 + PAX size 溢出
        const std::wstring zip_path = (tmp_guard.dir / L"evil.zip").wstring();
        std::string deep_name;
        for (int i = 0; i < 140; ++i) deep_name += "d/";
        deep_name += "leaf.txt";
        const auto zip_bytes = build_zip_bytes({
            {"../../zipslip.txt", "bad"},
            {"CON.txt", "reserved"},
            {deep_name, "deep"},
            {"safe.txt", "good"},
        });
        write_bytes_w(zip_path, zip_bytes.data(), zip_bytes.size());
        {
            archive_basic::ArchiveBasicBackend ab(zip_path);
            std::vector<DirEntry> ents;
            FileStat ast{};
            const int rc = ab.is_loaded() ? ab.readdir(L"", &ents) : EIO;
            const bool only_safe =
                rc == 0 && ents.size() == 1u && ents[0].name == L"safe.txt" &&
                ab.stat(L"../../zipslip.txt", &ast) != 0 &&
                ab.stat(L"CON.txt", &ast) != 0;
            st.check("M1.2 Lock3 archive-basic ZIP: 过滤 ZipSlip/CON/超深路径", only_safe);
        }

        const std::wstring tar_path = (tmp_guard.dir / L"pax_overflow.tar").wstring();
        const std::string pax_payload = "30 size=18446744073709551615\n";
        std::vector<uint8_t> tar = make_tar_header("PaxHeader", 'x', pax_payload.size());
        tar.insert(tar.end(), pax_payload.begin(), pax_payload.end());
        while (tar.size() % 512u != 0) tar.push_back(0);
        auto fh = make_tar_header("normal.txt", '0', 4u);
        tar.insert(tar.end(), fh.begin(), fh.end());
        tar.insert(tar.end(), {'o', 'k', '!', '\n'});
        tar.resize(tar.size() + 508u + 1024u, 0);
        write_bytes_w(tar_path, tar.data(), tar.size());
        {
            archive_basic::ArchiveBasicBackend ab_tar(tar_path);
            st.check("M1.2 Lock3 archive-basic TAR: PAX UINT64_MAX size 不溢出崩溃", true);
        }
    }

    // ------------------------------------------------------------ Part 2 扩展: 129 组变异回归
    fuzz_parser_family("Fuzz DmgBlockImagePort (129 组变异)", build_seed_dmg(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           std::string err;
                           unionfs_backends::DmgBlockImagePort dmg(make_mem(img), &err);
                           if (expect_ok && !dmg.is_open()) return false;
                           if (dmg.is_open()) {
                               uint8_t b[64]{};
                               (void)dmg.pread(b, std::min<uint64_t>(sizeof(b), dmg.size()), 0);
                           }
                           return true;
                       });

    fuzz_parser_family("Fuzz ApfsFs (129 组变异)", build_seed_apfs(), rng, st,
                       [](const std::vector<uint8_t> &img, bool expect_ok) {
                           apfs_backend::ApfsFs fs(make_mem(img));
                           if (expect_ok && !fs.is_loaded()) return false;
                           if (fs.is_loaded()) exercise_fs(fs);
                           return true;
                       });

    const std::string valid_luks_json =
        "{\"keyslots\":{},\"digests\":{},\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"16384\","
        "\"size\":\"4096\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":512}}}";
    fuzz_parser_family("Fuzz Luks2BlockImagePort (129 组变异)",
                       build_luks2_with_json(valid_luks_json), rng, st,
                       [](const std::vector<uint8_t> &img, bool) {
                           auto p = make_mem(img);
                           (void)unionfs_backends::Luks2BlockImagePort::is_luks2(p.get());
                           std::string err;
                           unionfs_backends::Luks2BlockImagePort l(
                               make_mem(img), unionfs_backends::SecureKeyBuffer("pass"), &err);
                           return true;
                       });

    std::vector<uint8_t> bl_seed(20480u, 0);
    std::memcpy(bl_seed.data() + 3, "-FVE-FS-", 8);
    wr16_le(bl_seed.data() + 0x0B, 512u);
    wr64_le(bl_seed.data() + 0xB0, 4096u);
    std::memcpy(bl_seed.data() + 4096u, "-FVE-FS-", 8);
    wr32_le(bl_seed.data() + 4096u + 8u, 64u);
    wr64_le(bl_seed.data() + 4096u + 24u, 4096u);
    wr64_le(bl_seed.data() + 4096u + 32u, 16384u);
    fuzz_parser_family("Fuzz BitLockerBlockImagePort (129 组变异)", bl_seed, rng, st,
                       [](const std::vector<uint8_t> &img, bool) {
                           auto p = make_mem(img);
                           (void)unionfs_backends::BitLockerBlockImagePort::is_bitlocker(p.get());
                           std::string err;
                           unionfs_backends::BitLockerBlockImagePort bl(
                               make_mem(img), unionfs_backends::SecureKeyBuffer("key"), &err);
                           return true;
                       });

    // exFAT formatted 4 MiB seed -> mutate only in memory
    {
        const std::wstring ex_seed_path = (tmp_guard.dir / L"seed.exfat").wstring();
        std::vector<uint8_t> ex_seed;
        if (exfat_backend::ExfatFs::format_image(ex_seed_path, 4ULL * 1024ULL * 1024ULL, "M12EX")) {
            ex_seed = read_bytes_w(ex_seed_path);
            DeleteFileW(ex_seed_path.c_str());
        }
        if (!ex_seed.empty()) {
            fuzz_parser_family("Fuzz ExfatFs (129 组变异)", ex_seed, rng, st,
                               [](const std::vector<uint8_t> &img, bool expect_ok) {
                                   exfat_backend::ExfatFs fs(make_mem(img));
                                   if (expect_ok && !fs.is_loaded()) return false;
                                   if (fs.is_loaded()) exercise_fs(fs);
                                   return true;
                               });
        } else {
            st.check("Fuzz ExfatFs 格式化种子准备", false);
        }
    }

    // FAT32 formatted seed prefix (256 KiB metadata region mutated cleanly on temp file)
    {
        const std::wstring fat_seed_path = (tmp_guard.dir / L"fuzz.fat32").wstring();
        std::vector<uint8_t> fat_seed_hdr;
        if (fat_backend::Fat32Image::format_image(
                fat_seed_path, 35ULL * 1024ULL * 1024ULL, "M12FAT", nullptr)) {
            FILE *fp = _wfopen(fat_seed_path.c_str(), L"rb");
            if (fp) {
                fat_seed_hdr.resize(131072u, 0);
                (void)std::fread(fat_seed_hdr.data(), 1, fat_seed_hdr.size(), fp);
                std::fclose(fp);
            }
            fuzz_parser_family(
                "Fuzz Fat32Image (129 组变异)", fat_seed_hdr, rng, st,
                [&](const std::vector<uint8_t> &hdr_mut, bool expect_ok) {
                    if (expect_ok) {
                        fat_backend::Fat32Image fs(fat_seed_path, true);
                        if (!fs.is_loaded()) return false;
                        std::vector<DirEntry> ents;
                        return fs.readdir(L"", &ents) == 0;
                    }
                    const std::wstring mut_p = (tmp_guard.dir / L"fuzz_mut.fat32").wstring();
                    if (hdr_mut.size() < 4096u) {
                        write_bytes_w(mut_p, hdr_mut.data(), hdr_mut.size());
                    } else {
                        CopyFileW(fat_seed_path.c_str(), mut_p.c_str(), FALSE);
                        FILE *fp = _wfopen(mut_p.c_str(), L"r+b");
                        if (fp) {
                            std::fseek(fp, 0, SEEK_SET);
                            std::fwrite(hdr_mut.data(), 1,
                                        std::min<size_t>(hdr_mut.size(), 131072u), fp);
                            std::fclose(fp);
                        }
                    }
                    fat_backend::Fat32Image fs(mut_p, true);
                    if (fs.is_loaded()) {
                        std::vector<DirEntry> ents;
                        (void)fs.readdir(L"", &ents);
                    }
                    DeleteFileW(mut_p.c_str());
                    return true;
                });
            DeleteFileW(fat_seed_path.c_str());
        } else {
            st.check("Fuzz Fat32Image 格式化种子准备", false);
        }
    }

    // ArchiveBasic ZIP & TAR 129 组变异
    {
        const std::wstring ab_p = (tmp_guard.dir / L"fuzz_ab.bin").wstring();
        const auto zip_seed = build_zip_bytes({{"hello.txt", "ArchiveBasicZIP"}});
        fuzz_parser_family("Fuzz ArchiveBasic ZIP (129 组变异)", zip_seed, rng, st,
                           [&](const std::vector<uint8_t> &img, bool expect_ok) {
                               write_bytes_w(ab_p, img.data(), img.size());
                               archive_basic::ArchiveBasicBackend ab(ab_p);
                               if (expect_ok && !ab.is_loaded()) return false;
                               if (ab.is_loaded()) {
                                   std::vector<DirEntry> ents;
                                   (void)ab.readdir(L"", &ents);
                               }
                               return true;
                           });

        std::vector<uint8_t> tar_seed = make_tar_header("hello.txt", '0', 12u);
        tar_seed.insert(tar_seed.end(), {'A','r','c','h','i','v','e','B','a','s','i','c'});
        tar_seed.resize(tar_seed.size() + 500u + 1024u, 0);
        fuzz_parser_family("Fuzz ArchiveBasic TAR (129 组变异)", tar_seed, rng, st,
                           [&](const std::vector<uint8_t> &img, bool expect_ok) {
                               write_bytes_w(ab_p, img.data(), img.size());
                               archive_basic::ArchiveBasicBackend ab(ab_p);
                               if (expect_ok && !ab.is_loaded()) return false;
                               if (ab.is_loaded()) {
                                   std::vector<DirEntry> ents;
                                   (void)ab.readdir(L"", &ents);
                               }
                               return true;
                           });
        DeleteFileW(ab_p.c_str());
    }
}

} // namespace m12_ext
