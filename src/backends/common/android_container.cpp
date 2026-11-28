#include "android_container.h"
#include "io_diagnostics.h"

#include <algorithm>
#include <cstring>
#include <limits>

namespace unionfs_backends {
namespace {

constexpr uint32_t kSparseHeaderMagic = 0xED26FF3Au;
constexpr uint16_t kSparseChunkRaw = 0xCAC1u;
constexpr uint16_t kSparseChunkFill = 0xCAC2u;
constexpr uint16_t kSparseChunkDontCare = 0xCAC3u;
constexpr uint16_t kSparseChunkCrc32 = 0xCAC4u;

constexpr uint32_t kLpGeometryMagic = 0x616C4467u;
constexpr uint32_t kLpHeaderMagic = 0x414C5030u;
constexpr uint64_t kLpReservedBytes = 4096ULL;
constexpr uint32_t kLpGeometrySpace = 4096u;
constexpr uint32_t kLpTargetLinear = 0u;
constexpr uint32_t kLpTargetZero = 1u;
constexpr uint32_t kLpPartitionAttrUpdated = 0x2u;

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

uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

void sha256_bytes(const void *data, size_t len, uint8_t out[32]) noexcept {
    static constexpr uint32_t kK[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    const uint8_t *src = static_cast<const uint8_t *>(data);
    uint8_t block[64] = {};
    uint64_t total_bits = static_cast<uint64_t>(len) * 8ULL;

    auto compress = [&](const uint8_t blk[64]) {
        uint32_t w[64] = {};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
                   (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    size_t pos = 0;
    while (pos + 64 <= len) {
        compress(src + pos);
        pos += 64;
    }
    const size_t rem = len - pos;
    if (rem > 0)
        std::memcpy(block, src + pos, rem);
    block[rem] = 0x80u;
    if (rem >= 56) {
        compress(block);
        std::memset(block, 0, sizeof(block));
    }
    for (int i = 0; i < 8; ++i)
        block[56 + i] = static_cast<uint8_t>((total_bits >> ((7 - i) * 8)) & 0xFFu);
    compress(block);

    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
}

bool is_zero_sha256(const uint8_t s[32]) noexcept {
    for (int i = 0; i < 32; ++i) {
        if (s[i] != 0)
            return false;
    }
    return true;
}

struct LpGeometryInfo {
    uint32_t metadata_max_size = 0;
    uint32_t metadata_slot_count = 1;
    uint32_t logical_block_size = 4096;
};

bool read_lp_geometry(BlockImagePort *inner, LpGeometryInfo *geo_out) {
    if (!inner || !inner->is_open() || inner->size() < 16384ULL)
        return false;
    for (uint64_t off : {kLpReservedBytes, kLpReservedBytes + kLpGeometrySpace}) {
        uint8_t hdr52[52] = {};
        if (!inner->pread(hdr52, sizeof(hdr52), off))
            continue;
        if (rd32_le(hdr52) != kLpGeometryMagic)
            continue;
        const uint32_t struct_sz = rd32_le(hdr52 + 4);
        const uint32_t max_sz = rd32_le(hdr52 + 40);
        const uint32_t raw_slots = rd32_le(hdr52 + 44);
        const uint32_t blk_sz = rd32_le(hdr52 + 48);
        uint64_t geo_end = 0;
        if (struct_sz < 52u || struct_sz > kLpGeometrySpace ||
            max_sz < 4096u || max_sz > 16u * 1024u * 1024u ||
            !safe_add_u64(off, struct_sz, &geo_end) ||
            geo_end > inner->size()) {
            continue;
        }
        if (!is_zero_sha256(hdr52 + 8)) {
            std::vector<uint8_t> geo_buf(struct_sz, 0);
            if (!inner->pread(geo_buf.data(), geo_buf.size(), off))
                continue;
            std::memset(geo_buf.data() + 8, 0, 32);
            uint8_t calc[32] = {};
            sha256_bytes(geo_buf.data(), geo_buf.size(), calc);
            if (std::memcmp(calc, hdr52 + 8, 32) != 0)
                continue;
        }
        if (geo_out) {
            geo_out->metadata_max_size = max_sz;
            geo_out->metadata_slot_count = std::clamp<uint32_t>(raw_slots == 0 ? 1u : raw_slots, 1u, 8u);
            geo_out->logical_block_size = (blk_sz >= 512u) ? blk_sz : 4096u;
        }
        return true;
    }
    return false;
}

struct ParsedSlotTables {
    uint32_t slot_index = 0;
    uint32_t updated_nonempty_count = 0;
    uint32_t nonempty_part_count = 0;
    uint32_t has_any_bytes = 0;
    std::vector<SuperPartitionInfo> infos;
    std::vector<std::vector<SuperExtent>> part_extents;
};

bool parse_single_super_slot(BlockImagePort *inner,
                             const LpGeometryInfo &geo,
                             uint32_t slot_idx,
                             uint64_t slot_off,
                             ParsedSlotTables *out,
                             std::string *error_out) {
    if (slot_off > inner->size() || 128ULL > inner->size() - slot_off) {
        if (error_out) *error_out = "super.img metadata slot truncated";
        return false;
    }

    uint8_t hdr_probe[128] = {};
    if (!inner->pread(hdr_probe, sizeof(hdr_probe), slot_off)) {
        if (error_out) *error_out = "cannot read super.img metadata header";
        return false;
    }
    if (rd32_le(hdr_probe) != kLpHeaderMagic) {
        if (error_out) *error_out = "invalid super.img header magic";
        return false;
    }
    const uint16_t major_ver = rd16_le(hdr_probe + 4);
    const uint32_t header_sz = rd32_le(hdr_probe + 8);
    const uint32_t tables_sz = rd32_le(hdr_probe + 44);
    if (major_ver < 10u || header_sz < 128u || header_sz > 4096u ||
        tables_sz > 16u * 1024u * 1024u ||
        header_sz > inner->size() - slot_off ||
        tables_sz > inner->size() - slot_off - header_sz ||
        static_cast<uint64_t>(header_sz) + tables_sz > geo.metadata_max_size) {
        if (error_out) *error_out = "invalid super.img header dimensions";
        return false;
    }

    std::vector<uint8_t> hdr(header_sz, 0);
    if (!inner->pread(hdr.data(), hdr.size(), slot_off)) {
        if (error_out) *error_out = "failed reading full super.img metadata header";
        return false;
    }

    if (!is_zero_sha256(hdr.data() + 12)) {
        std::vector<uint8_t> hdr_chk = hdr;
        std::memset(hdr_chk.data() + 12, 0, 32);
        uint8_t calc[32] = {};
        sha256_bytes(hdr_chk.data(), hdr_chk.size(), calc);
        if (std::memcmp(calc, hdr.data() + 12, 32) != 0) {
            if (error_out) *error_out = "super.img header checksum mismatch";
            return false;
        }
    }

    const uint32_t part_off = rd32_le(hdr.data() + 80);
    const uint32_t part_num = rd32_le(hdr.data() + 84);
    const uint32_t part_esz = rd32_le(hdr.data() + 88);
    const uint32_t ext_off = rd32_le(hdr.data() + 92);
    const uint32_t ext_num = rd32_le(hdr.data() + 96);
    const uint32_t ext_esz = rd32_le(hdr.data() + 100);

    if (part_num > 4096u || ext_num > 65536u ||
        (part_num > 0 && part_esz < 52u) ||
        (ext_num > 0 && ext_esz < 24u)) {
        if (error_out) *error_out = "invalid super.img table descriptor";
        return false;
    }
    const uint64_t part_bytes = static_cast<uint64_t>(part_num) * part_esz;
    const uint64_t ext_bytes = static_cast<uint64_t>(ext_num) * ext_esz;
    if (part_off > tables_sz || part_bytes > tables_sz - part_off ||
        ext_off > tables_sz || ext_bytes > tables_sz - ext_off) {
        if (error_out) *error_out = "super.img partition/extent table out of bounds";
        return false;
    }

    std::vector<uint8_t> tables(tables_sz);
    if (tables_sz > 0 && !inner->pread(tables.data(), tables.size(), slot_off + header_sz)) {
        if (error_out) *error_out = "failed reading super.img metadata tables";
        return false;
    }

    if (!is_zero_sha256(hdr.data() + 48)) {
        uint8_t calc[32] = {};
        sha256_bytes(tables.data(), tables.size(), calc);
        if (std::memcmp(calc, hdr.data() + 48, 32) != 0) {
            if (error_out) *error_out = "super.img tables checksum mismatch";
            return false;
        }
    }

    out->slot_index = slot_idx;
    out->updated_nonempty_count = 0;
    out->nonempty_part_count = 0;
    out->has_any_bytes = 0;
    out->infos.clear();
    out->part_extents.clear();
    const uint64_t inner_sz = inner->size();
    constexpr uint64_t kMaxTotalSuperExtents = 131072ull;
    uint64_t total_assigned_extents = 0;

    for (uint32_t i = 0; i < part_num; ++i) {
        const uint8_t *pe = tables.data() + part_off + static_cast<size_t>(i) * part_esz;
        char raw_name[37] = {};
        std::memcpy(raw_name, pe, 36);
        std::string pname(raw_name);
        const uint32_t attrs = rd32_le(pe + 36);
        const uint32_t first_ext = rd32_le(pe + 40);
        const uint32_t num_ext = rd32_le(pe + 44);
        if (first_ext > ext_num || num_ext > ext_num - first_ext) {
            if (error_out) *error_out = "super.img extent range out of bounds";
            return false;
        }
        if (num_ext > kMaxTotalSuperExtents - total_assigned_extents) {
            if (error_out) *error_out = "super.img total extent budget exceeded";
            return false;
        }
        total_assigned_extents += num_ext;

        std::vector<SuperExtent> exts;
        exts.reserve(num_ext);
        uint64_t cursor = 0;
        for (uint32_t j = 0; j < num_ext; ++j) {
            const uint8_t *ee = tables.data() + ext_off +
                                static_cast<size_t>(first_ext + j) * ext_esz;
            const uint64_t nsec = rd64_le(ee);
            const uint32_t ttype = rd32_le(ee + 8);
            const uint64_t tdata = rd64_le(ee + 12);
            uint64_t len_bytes = 0;
            if (nsec == 0 || !safe_mul_u64(nsec, 512ULL, &len_bytes)) {
                if (error_out) *error_out = "invalid super.img extent sector count";
                return false;
            }
            SuperExtent se{};
            se.out_offset = cursor;
            se.byte_length = len_bytes;
            if (ttype == kLpTargetZero) {
                se.is_zero = true;
            } else if (ttype == kLpTargetLinear) {
                uint64_t phys = 0;
                if (!safe_mul_u64(tdata, 512ULL, &phys) ||
                    phys > inner_sz || len_bytes > inner_sz - phys) {
                    if (error_out) *error_out = "super.img linear extent out of bounds";
                    return false;
                }
                se.physical_offset = phys;
            } else {
                if (error_out) *error_out = "unsupported super.img extent target_type";
                return false;
            }
            if (cursor > (std::numeric_limits<uint64_t>::max)() - len_bytes)
                return false;
            cursor += len_bytes;
            exts.push_back(se);
        }

        if (cursor > 0) {
            out->has_any_bytes = 1;
            ++out->nonempty_part_count;
            if (attrs & kLpPartitionAttrUpdated)
                ++out->updated_nonempty_count;
        }

        SuperPartitionInfo info{};
        info.index = i + 1u;
        info.name = std::move(pname);
        info.attributes = attrs;
        info.byte_length = cursor;
        info.metadata_slot = slot_idx;
        out->infos.push_back(std::move(info));
        out->part_extents.push_back(std::move(exts));
    }
    return true;
}

bool parse_all_super_slots(BlockImagePort *inner,
                           int slot_override,
                           std::vector<ParsedSlotTables> *slots_out,
                           std::string *error_out) {
    slots_out->clear();
    LpGeometryInfo geo{};
    if (!read_lp_geometry(inner, &geo)) {
        if (error_out) *error_out = "not a valid Android super.img geometry";
        return false;
    }

    if (slot_override >= 0 && static_cast<uint32_t>(slot_override) >= geo.metadata_slot_count) {
        if (error_out) *error_out = "super.img metadata slot out of range";
        return false;
    }

    const uint64_t meta_base = kLpReservedBytes + 2ULL * kLpGeometrySpace; // 12288
    const uint32_t begin_slot = (slot_override >= 0) ? static_cast<uint32_t>(slot_override) : 0u;
    const uint32_t end_slot = (slot_override >= 0) ? (begin_slot + 1u) : geo.metadata_slot_count;
    std::string last_err;

    for (uint32_t s = begin_slot; s < end_slot; ++s) {
        uint64_t prim_rel = 0, prim_off = 0, bak_rel = 0, bak_off = 0;
        if (!safe_mul_u64(s, geo.metadata_max_size, &prim_rel) ||
            !safe_add_u64(meta_base, prim_rel, &prim_off) ||
            !safe_mul_u64(static_cast<uint64_t>(geo.metadata_slot_count) + s, geo.metadata_max_size, &bak_rel) ||
            !safe_add_u64(meta_base, bak_rel, &bak_off)) {
            continue;
        }
        ParsedSlotTables slot_tbl;
        std::string slot_err;
        if (parse_single_super_slot(inner, geo, s, prim_off, &slot_tbl, &slot_err) ||
            parse_single_super_slot(inner, geo, s, bak_off, &slot_tbl, &slot_err)) {
            slots_out->push_back(std::move(slot_tbl));
        } else {
            last_err = slot_err;
        }
    }

    if (slots_out->empty()) {
        if (error_out)
            *error_out = last_err.empty() ? "no valid super.img metadata slot found" : last_err;
        return false;
    }

    std::sort(slots_out->begin(), slots_out->end(),
              [](const ParsedSlotTables &a, const ParsedSlotTables &b) {
                  if (a.updated_nonempty_count != b.updated_nonempty_count)
                      return a.updated_nonempty_count > b.updated_nonempty_count;
                  if (a.nonempty_part_count != b.nonempty_part_count)
                      return a.nonempty_part_count > b.nonempty_part_count;
                  if (a.has_any_bytes != b.has_any_bytes)
                      return a.has_any_bytes > b.has_any_bytes;
                  return a.slot_index > b.slot_index;
              });
    return true;
}

} // namespace

// ================================================================
//  SparseBlockImagePort
// ================================================================

bool SparseBlockImagePort::is_sparse_image(BlockImagePort *inner) {
    if (!inner || !inner->is_open() || inner->size() < 28ULL)
        return false;
    uint8_t hdr[28] = {};
    if (!inner->pread(hdr, sizeof(hdr), 0))
        return false;
    if (rd32_le(hdr) != kSparseHeaderMagic)
        return false;
    const uint16_t major = rd16_le(hdr + 4);
    const uint16_t file_hdr_sz = rd16_le(hdr + 8);
    const uint16_t chunk_hdr_sz = rd16_le(hdr + 10);
    const uint32_t blk_sz = rd32_le(hdr + 12);
    return major == 1u && file_hdr_sz >= 28u && chunk_hdr_sz >= 12u &&
           blk_sz >= 512u && (blk_sz % 4u) == 0u;
}

SparseBlockImagePort::SparseBlockImagePort(std::unique_ptr<BlockImagePort> inner)
    : inner_(std::move(inner)) {
    if (inner_ && inner_->is_open())
        valid_ = parse_chunks();
}

bool SparseBlockImagePort::parse_chunks() {
    const uint64_t raw_sz = inner_->size();
    if (raw_sz < 28ULL)
        return false;
    uint8_t hdr[28] = {};
    if (!inner_->pread(hdr, sizeof(hdr), 0))
        return false;
    if (rd32_le(hdr) != kSparseHeaderMagic)
        return false;

    const uint16_t major = rd16_le(hdr + 4);
    const uint16_t file_hdr_sz = rd16_le(hdr + 8);
    const uint16_t chunk_hdr_sz = rd16_le(hdr + 10);
    const uint32_t blk_sz = rd32_le(hdr + 12);
    const uint32_t total_blks = rd32_le(hdr + 16);
    const uint32_t total_chunks = rd32_le(hdr + 20);

    if (major != 1u || file_hdr_sz < 28u || chunk_hdr_sz < 12u ||
        blk_sz < 512u || (blk_sz % 4u) != 0u || total_blks == 0u)
        return false;
    if (!safe_mul_u64(total_blks, blk_sz, &virtual_size_))
        return false;
    if (file_hdr_sz > raw_sz || total_chunks > 1048576u)
        return false;

    uint64_t in_off = file_hdr_sz;
    uint64_t out_off = 0;
    chunks_.clear();
    chunks_.reserve(std::min<uint32_t>(total_chunks, 4096u));

    uint8_t chdr[16] = {};
    for (uint32_t i = 0; i < total_chunks; ++i) {
        if (in_off > raw_sz || chunk_hdr_sz > raw_sz - in_off)
            return false;
        if (!inner_->pread(chdr, 12u, in_off))
            return false;
        const uint16_t ctype = rd16_le(chdr + 0);
        const uint32_t cblks = rd32_le(chdr + 4);
        const uint32_t total_sz = rd32_le(chdr + 8);
        if (total_sz < chunk_hdr_sz || total_sz > raw_sz - in_off)
            return false;

        uint64_t out_len = 0;
        if (!safe_mul_u64(cblks, blk_sz, &out_len))
            return false;
        if (out_off > virtual_size_ || out_len > virtual_size_ - out_off)
            return false;

        const uint64_t payload_off = in_off + chunk_hdr_sz;
        const uint64_t payload_sz = total_sz - chunk_hdr_sz;

        if (ctype == kSparseChunkRaw) {
            if (payload_sz != out_len)
                return false;
            if (out_len > 0) {
                SparseChunk c{};
                c.out_offset = out_off;
                c.out_length = out_len;
                c.kind = ChunkKind::Raw;
                c.raw_offset = payload_off;
                chunks_.push_back(c);
            }
        } else if (ctype == kSparseChunkFill) {
            if (payload_sz != 4u)
                return false;
            if (out_len > 0) {
                SparseChunk c{};
                c.out_offset = out_off;
                c.out_length = out_len;
                c.kind = ChunkKind::Fill;
                if (!inner_->pread(c.fill_bytes, 4u, payload_off))
                    return false;
                chunks_.push_back(c);
            }
        } else if (ctype == kSparseChunkDontCare) {
            if (payload_sz != 0u)
                return false;
            if (out_len > 0) {
                SparseChunk c{};
                c.out_offset = out_off;
                c.out_length = out_len;
                c.kind = ChunkKind::DontCare;
                chunks_.push_back(c);
            }
        } else if (ctype == kSparseChunkCrc32) {
            if (cblks != 0u || payload_sz != 4u)
                return false;
        } else {
            return false;
        }

        out_off += out_len;
        in_off += total_sz;
    }
    return true;
}

bool SparseBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open())
        return false;
    if (size == 0)
        return true;
    if (!buf || offset > virtual_size_ || size > virtual_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    auto it = std::upper_bound(
        chunks_.begin(), chunks_.end(), offset,
        [](uint64_t off, const SparseChunk &c) { return off < c.out_offset; });
    size_t idx = (it == chunks_.begin()) ? 0 : static_cast<size_t>((it - chunks_.begin()) - 1);

    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        while (idx < chunks_.size() &&
               cur >= chunks_[idx].out_offset + chunks_[idx].out_length) {
            ++idx;
        }
        if (idx >= chunks_.size()) {
            std::memset(dst + done, 0, size - done);
            break;
        }
        const SparseChunk &c = chunks_[idx];
        if (cur < c.out_offset) {
            const size_t gap = static_cast<size_t>(
                std::min<uint64_t>(size - done, c.out_offset - cur));
            std::memset(dst + done, 0, gap);
            done += gap;
            continue;
        }
        const uint64_t intra = cur - c.out_offset;
        const size_t chunk = static_cast<size_t>(
            std::min<uint64_t>(size - done, c.out_length - intra));
        if (c.kind == ChunkKind::Raw) {
            if (!inner_->pread(dst + done, chunk, c.raw_offset + intra))
                return false;
        } else if (c.kind == ChunkKind::Fill) {
            for (size_t k = 0; k < chunk; ++k)
                dst[done + k] = c.fill_bytes[(intra + k) & 3u];
        } else {
            std::memset(dst + done, 0, chunk);
        }
        done += chunk;
    }
    io_tracker.commit(size);
    return true;
}

// ================================================================
//  AndroidSuperBlockImagePort
// ================================================================

AndroidSuperBlockImagePort::AndroidSuperBlockImagePort(
    std::unique_ptr<BlockImagePort> inner,
    std::string part_name,
    std::vector<SuperExtent> extents,
    uint64_t byte_length)
    : inner_(std::move(inner)),
      part_name_(std::move(part_name)),
      extents_(std::move(extents)),
      byte_length_(byte_length) {
    if (inner_ && inner_->is_open() && byte_length_ > 0)
        valid_ = true;
}

bool AndroidSuperBlockImagePort::is_super_image(BlockImagePort *inner) {
    return read_lp_geometry(inner, nullptr);
}

bool AndroidSuperBlockImagePort::list_super_partitions(
    BlockImagePort *inner,
    std::vector<SuperPartitionInfo> *out,
    std::string *error_out,
    int slot_override) {
    if (!out)
        return false;
    std::vector<ParsedSlotTables> slots;
    if (!parse_all_super_slots(inner, slot_override, &slots, error_out))
        return false;
    *out = std::move(slots.front().infos);
    return true;
}

std::unique_ptr<BlockImagePort> AndroidSuperBlockImagePort::open_super_partition_by_index(
    std::unique_ptr<BlockImagePort> inner,
    uint32_t index_1based,
    std::string *error_out,
    int slot_override) {
    std::vector<ParsedSlotTables> slots;
    if (!parse_all_super_slots(inner.get(), slot_override, &slots, error_out))
        return nullptr;
    auto &best = slots.front();
    if (index_1based == 0 || index_1based > best.infos.size()) {
        if (error_out) *error_out = "super.img partition index out of range";
        return nullptr;
    }
    const size_t i = index_1based - 1u;
    if (best.infos[i].byte_length == 0) {
        if (error_out) *error_out = "super.img partition is empty";
        return nullptr;
    }
    return std::make_unique<AndroidSuperBlockImagePort>(
        std::move(inner),
        best.infos[i].name,
        std::move(best.part_extents[i]),
        best.infos[i].byte_length);
}

std::unique_ptr<BlockImagePort> AndroidSuperBlockImagePort::open_super_partition_by_name(
    std::unique_ptr<BlockImagePort> inner,
    const std::string &name,
    std::string *error_out,
    int slot_override) {
    std::vector<ParsedSlotTables> slots;
    if (!parse_all_super_slots(inner.get(), slot_override, &slots, error_out))
        return nullptr;
    bool found_empty = false;
    for (auto &slot : slots) {
        for (size_t i = 0; i < slot.infos.size(); ++i) {
            if (slot.infos[i].name == name) {
                if (slot.infos[i].byte_length == 0) {
                    found_empty = true;
                    continue;
                }
                return std::make_unique<AndroidSuperBlockImagePort>(
                    std::move(inner),
                    slot.infos[i].name,
                    std::move(slot.part_extents[i]),
                    slot.infos[i].byte_length);
            }
        }
    }
    if (error_out) {
        *error_out = found_empty ? "super.img partition is empty"
                                 : "super.img partition name not found";
    }
    return nullptr;
}

bool AndroidSuperBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!is_open())
        return false;
    if (size == 0)
        return true;
    if (!buf || offset > byte_length_ || size > byte_length_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    auto it = std::upper_bound(
        extents_.begin(), extents_.end(), offset,
        [](uint64_t off, const SuperExtent &e) { return off < e.out_offset; });
    size_t idx = (it == extents_.begin()) ? 0 : static_cast<size_t>((it - extents_.begin()) - 1);

    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        while (idx < extents_.size() &&
               cur >= extents_[idx].out_offset + extents_[idx].byte_length) {
            ++idx;
        }
        if (idx >= extents_.size())
            return false;
        const SuperExtent &e = extents_[idx];
        const uint64_t intra = cur - e.out_offset;
        const size_t chunk = static_cast<size_t>(
            std::min<uint64_t>(size - done, e.byte_length - intra));
        if (e.is_zero) {
            std::memset(dst + done, 0, chunk);
        } else {
            if (!inner_->pread(dst + done, chunk, e.physical_offset + intra))
                return false;
        }
        done += chunk;
    }
    io_tracker.commit(size);
    return true;
}

} // namespace unionfs_backends
