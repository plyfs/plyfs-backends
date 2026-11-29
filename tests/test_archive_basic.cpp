/**
 * @file test_archive_basic.cpp
 *
 * M1.1 单元测试：验证纯 MIT `archive-basic` 归档引擎与占位插件（不依赖 src/backends/archive 与 libarchive）：
 *   1. ZIP 原生解析：Store(0) + Deflate(8) 小/中/大(>8MiB流式)条目、隐式父目录、UTF-8 中文文件名、大小写不敏感查询；
 *   2. TAR 原生解析：USTAR + USTAR prefix + GNU LongName('L') + PAX 扩展头('x') + 随机读；
 *   3. 恶意路径过滤与 EROFS 只读强拒；
 *   4. 畸形/不支持格式 fail-closed（不崩溃，无 libarchive-13.dll 时返回清晰 diagnostic）；
 *   5. 当 `UNIONFS_ARCHIVE_BASIC_IS_ACTIVE_PLUGIN=1` 时，真实加载 `plugins/archive-backend.dll` 并通过 `vfsbridge` 创建与读取。
 */

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bzlib.h>
#include <lzma.h>
#include <zlib.h>
#include <zstd.h>

#include "../src/backends/archive_basic/archive_basic_backend.h"
#include "../src/vfsbridge/vfsbridge.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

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

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    const size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
}

void remove_tree(const std::wstring &dir) {
    const DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        SetFileAttributesW(dir.c_str(), FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(dir.c_str());
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 ||
                std::wcscmp(fd.cFileName, L"..") == 0) continue;
            remove_tree(dir + L"\\" + fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

bool write_bytes(const std::wstring &path, const void *data, size_t len) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;
    const size_t wr = (len == 0) ? 0 : std::fwrite(data, 1, len, fp);
    std::fclose(fp);
    return wr == len;
}

void push_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

void push_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}

bool deflate_raw(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    zs.next_in = in.empty() ? nullptr : const_cast<Bytef *>(in.data());
    zs.avail_in = static_cast<uInt>(in.size());
    uint8_t chunk[32768];
    int rc = Z_OK;
    do {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        if (rc == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            return false;
        }
        const size_t have = sizeof(chunk) - zs.avail_out;
        out->insert(out->end(), chunk, chunk + have);
    } while (zs.avail_out == 0);
    deflateEnd(&zs);
    return rc == Z_STREAM_END;
}

bool bzip2_raw(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    unsigned int dest_len = static_cast<unsigned int>(in.size() + in.size() / 100u + 1024u);
    out->resize(dest_len);
    const int rc = BZ2_bzBuffToBuffCompress(
        reinterpret_cast<char *>(out->data()),
        &dest_len,
        in.empty() ? nullptr : reinterpret_cast<char *>(const_cast<uint8_t *>(in.data())),
        static_cast<unsigned int>(in.size()),
        1, 0, 0);
    if (rc != BZ_OK) return false;
    out->resize(dest_len);
    return true;
}

bool zstd_raw(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    const size_t bound = ZSTD_compressBound(in.size());
    out->resize(bound);
    const size_t rc = ZSTD_compress(
        out->data(), out->size(),
        in.empty() ? nullptr : in.data(), in.size(), 1);
    if (ZSTD_isError(rc)) return false;
    out->resize(rc);
    return true;
}

bool gzip_raw(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    zs.next_in = in.empty() ? nullptr : const_cast<Bytef *>(in.data());
    zs.avail_in = static_cast<uInt>(in.size());
    uint8_t chunk[32768];
    int rc = Z_OK;
    do {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        if (rc == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            return false;
        }
        const size_t have = sizeof(chunk) - zs.avail_out;
        out->insert(out->end(), chunk, chunk + have);
    } while (zs.avail_out == 0);
    deflateEnd(&zs);
    return rc == Z_STREAM_END;
}

bool xz_raw(const std::vector<uint8_t> &in, std::vector<uint8_t> *out) {
    out->clear();
    const size_t bound = lzma_stream_buffer_bound(in.size());
    out->resize(bound);
    size_t out_pos = 0;
    const lzma_ret rc = lzma_easy_buffer_encode(
        1, LZMA_CHECK_CRC64, nullptr,
        in.empty() ? nullptr : in.data(), in.size(),
        out->data(), &out_pos, out->size());
    if (rc != LZMA_OK) return false;
    out->resize(out_pos);
    return true;
}

bool write_zero_zstd_bomb(const std::wstring &path, uint64_t total_plain_bytes) {
    ZSTD_CStream *cs = ZSTD_createCStream();
    if (!cs) return false;
    const size_t init_rc = ZSTD_initCStream(cs, 1);
    if (ZSTD_isError(init_rc)) {
        ZSTD_freeCStream(cs);
        return false;
    }
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) {
        ZSTD_freeCStream(cs);
        return false;
    }

    const std::vector<uint8_t> zeros(65536, 0);
    std::vector<uint8_t> out(ZSTD_CStreamOutSize());
    uint64_t rem = total_plain_bytes;
    bool ok = true;
    while (rem > 0 && ok) {
        const size_t step = static_cast<size_t>(std::min<uint64_t>(zeros.size(), rem));
        ZSTD_inBuffer zin{zeros.data(), step, 0};
        while (zin.pos < zin.size) {
            ZSTD_outBuffer zout{out.data(), out.size(), 0};
            const size_t rc = ZSTD_compressStream(cs, &zout, &zin);
            if (ZSTD_isError(rc)) {
                ok = false;
                break;
            }
            if (zout.pos > 0 && std::fwrite(out.data(), 1, zout.pos, fp) != zout.pos) {
                ok = false;
                break;
            }
        }
        rem -= step;
    }
    if (ok) {
        size_t flush_rc = 0;
        do {
            ZSTD_outBuffer zout{out.data(), out.size(), 0};
            flush_rc = ZSTD_endStream(cs, &zout);
            if (ZSTD_isError(flush_rc)) {
                ok = false;
                break;
            }
            if (zout.pos > 0 && std::fwrite(out.data(), 1, zout.pos, fp) != zout.pos) {
                ok = false;
                break;
            }
        } while (flush_rc > 0);
    }

    std::fclose(fp);
    ZSTD_freeCStream(cs);
    return ok;
}

inline uint8_t pattern_byte_at(uint64_t idx) noexcept {
    return static_cast<uint8_t>(((idx >> 12) * 131ULL + (idx & 0xFFULL) * 17ULL + 0x5Au) & 0xFFu);
}

void write_tar_octal(uint8_t *dst, size_t width, uint64_t val);

void build_ustar_header(uint8_t hdr[512], const std::string &name, uint64_t size) {
    std::memset(hdr, 0, 512);
    const size_t nlen = std::min<size_t>(name.size(), 99);
    std::memcpy(hdr, name.data(), nlen);
    write_tar_octal(hdr + 100, 8, 0644);
    write_tar_octal(hdr + 108, 8, 0);
    write_tar_octal(hdr + 116, 8, 0);
    write_tar_octal(hdr + 124, 12, size);
    write_tar_octal(hdr + 136, 12, 1700000000ULL);
    std::memset(hdr + 148, ' ', 8);
    hdr[156] = '0';
    std::memcpy(hdr + 257, "ustar", 5);
    hdr[262] = '\0';
    std::memcpy(hdr + 263, "00", 2);
    uint32_t sum = 0;
    for (size_t i = 0; i < 512; ++i) sum += hdr[i];
    write_tar_octal(hdr + 148, 7, sum);
    hdr[155] = ' ';
}

bool write_large_streaming_tar(const std::wstring &path,
                               bool use_zstd,
                               uint64_t big_bytes,
                               const std::string &head_text,
                               const std::string &tail_text) {
    FILE *fp = _wfopen(path.c_str(), L"wb");
    if (!fp) return false;

    ZSTD_CStream *zcs = nullptr;
    z_stream zs{};
    bool zs_ok = false;
    std::vector<uint8_t> out_buf(65536);

    if (use_zstd) {
        zcs = ZSTD_createCStream();
        if (!zcs || ZSTD_isError(ZSTD_initCStream(zcs, 1))) {
            if (zcs) ZSTD_freeCStream(zcs);
            std::fclose(fp);
            return false;
        }
        out_buf.resize(ZSTD_CStreamOutSize());
    } else {
        if (deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            std::fclose(fp);
            return false;
        }
        zs_ok = true;
    }

    auto feed = [&](const uint8_t *data, size_t len) -> bool {
        if (len == 0) return true;
        if (use_zstd) {
            ZSTD_inBuffer zin{data, len, 0};
            while (zin.pos < zin.size) {
                ZSTD_outBuffer zout{out_buf.data(), out_buf.size(), 0};
                const size_t rc = ZSTD_compressStream(zcs, &zout, &zin);
                if (ZSTD_isError(rc)) return false;
                if (zout.pos > 0 && std::fwrite(out_buf.data(), 1, zout.pos, fp) != zout.pos)
                    return false;
            }
            return true;
        }
        zs.next_in = const_cast<Bytef *>(data);
        zs.avail_in = static_cast<uInt>(len);
        while (zs.avail_in > 0) {
            zs.next_out = out_buf.data();
            zs.avail_out = static_cast<uInt>(out_buf.size());
            const int rc = deflate(&zs, Z_NO_FLUSH);
            if (rc == Z_STREAM_ERROR) return false;
            const size_t have = out_buf.size() - zs.avail_out;
            if (have > 0 && std::fwrite(out_buf.data(), 1, have, fp) != have) return false;
        }
        return true;
    };

    auto finish_stream = [&]() -> bool {
        if (use_zstd) {
            size_t rc = 0;
            do {
                ZSTD_outBuffer zout{out_buf.data(), out_buf.size(), 0};
                rc = ZSTD_endStream(zcs, &zout);
                if (ZSTD_isError(rc)) return false;
                if (zout.pos > 0 && std::fwrite(out_buf.data(), 1, zout.pos, fp) != zout.pos)
                    return false;
            } while (rc > 0);
            return true;
        }
        int rc = Z_OK;
        do {
            zs.next_out = out_buf.data();
            zs.avail_out = static_cast<uInt>(out_buf.size());
            rc = deflate(&zs, Z_FINISH);
            if (rc == Z_STREAM_ERROR) return false;
            const size_t have = out_buf.size() - zs.avail_out;
            if (have > 0 && std::fwrite(out_buf.data(), 1, have, fp) != have) return false;
        } while (zs.avail_out == 0);
        return rc == Z_STREAM_END;
    };

    bool ok = true;
    auto write_small_entry = [&](const std::string &name, const std::string &body) {
        if (!ok) return;
        uint8_t hdr[512];
        build_ustar_header(hdr, name, body.size());
        ok = ok && feed(hdr, 512);
        if (!body.empty()) ok = ok && feed(reinterpret_cast<const uint8_t *>(body.data()), body.size());
        const size_t rem = body.size() % 512;
        if (rem != 0) {
            std::vector<uint8_t> pad(512 - rem, 0);
            ok = ok && feed(pad.data(), pad.size());
        }
    };

    write_small_entry("head.txt", head_text);
    if (ok) {
        uint8_t hdr[512];
        build_ustar_header(hdr, "big_payload.bin", big_bytes);
        ok = feed(hdr, 512);
        std::vector<uint8_t> chunk(65536);
        uint64_t off = 0;
        while (ok && off < big_bytes) {
            const size_t step = static_cast<size_t>(std::min<uint64_t>(chunk.size(), big_bytes - off));
            for (size_t i = 0; i < step; ++i) {
                chunk[i] = pattern_byte_at(off + i);
            }
            ok = feed(chunk.data(), step);
            off += step;
        }
        const size_t rem = static_cast<size_t>(big_bytes % 512ULL);
        if (ok && rem != 0) {
            std::vector<uint8_t> pad(512 - rem, 0);
            ok = feed(pad.data(), pad.size());
        }
    }
    write_small_entry("tail.txt", tail_text);
    if (ok) {
        std::vector<uint8_t> eof_zeros(1024, 0);
        ok = feed(eof_zeros.data(), eof_zeros.size()) && finish_stream();
    }

    if (zcs) ZSTD_freeCStream(zcs);
    if (zs_ok) deflateEnd(&zs);
    std::fclose(fp);
    return ok;
}

bool write_large_zstd_zip(const std::wstring &path, uint64_t plain_bytes) {
    ZSTD_CStream *cs = ZSTD_createCStream();
    if (!cs || ZSTD_isError(ZSTD_initCStream(cs, 1))) {
        if (cs) ZSTD_freeCStream(cs);
        return false;
    }

    std::vector<uint8_t> comp;
    std::vector<uint8_t> in_chunk(65536);
    std::vector<uint8_t> out_chunk(ZSTD_CStreamOutSize());
    uLong crc = crc32(0L, Z_NULL, 0);
    uint64_t off = 0;
    bool ok = true;

    while (ok && off < plain_bytes) {
        const size_t step = static_cast<size_t>(std::min<uint64_t>(in_chunk.size(), plain_bytes - off));
        for (size_t i = 0; i < step; ++i) {
            in_chunk[i] = pattern_byte_at(off + i);
        }
        crc = crc32(crc, in_chunk.data(), static_cast<uInt>(step));
        ZSTD_inBuffer zin{in_chunk.data(), step, 0};
        while (zin.pos < zin.size) {
            ZSTD_outBuffer zout{out_chunk.data(), out_chunk.size(), 0};
            const size_t rc = ZSTD_compressStream(cs, &zout, &zin);
            if (ZSTD_isError(rc)) {
                ok = false;
                break;
            }
            comp.insert(comp.end(), out_chunk.data(), out_chunk.data() + zout.pos);
        }
        off += step;
    }
    if (ok) {
        size_t rc = 0;
        do {
            ZSTD_outBuffer zout{out_chunk.data(), out_chunk.size(), 0};
            rc = ZSTD_endStream(cs, &zout);
            if (ZSTD_isError(rc)) {
                ok = false;
                break;
            }
            comp.insert(comp.end(), out_chunk.data(), out_chunk.data() + zout.pos);
        } while (rc > 0);
    }
    ZSTD_freeCStream(cs);
    if (!ok) return false;

    const std::string name = "giant_zst.bin";
    std::vector<uint8_t> zip;
    const uint32_t lfh_off = 0;
    push_u32(zip, 0x04034b50u);
    push_u16(zip, 20);
    push_u16(zip, 0x0800);
    push_u16(zip, 93); // Zstd
    push_u16(zip, 0x1234);
    push_u16(zip, 0x5421);
    push_u32(zip, static_cast<uint32_t>(crc));
    push_u32(zip, static_cast<uint32_t>(comp.size()));
    push_u32(zip, static_cast<uint32_t>(plain_bytes));
    push_u16(zip, static_cast<uint16_t>(name.size()));
    push_u16(zip, 0);
    zip.insert(zip.end(), name.begin(), name.end());
    zip.insert(zip.end(), comp.begin(), comp.end());

    const uint32_t cd_off = static_cast<uint32_t>(zip.size());
    push_u32(zip, 0x02014b50u);
    push_u16(zip, 20);
    push_u16(zip, 20);
    push_u16(zip, 0x0800);
    push_u16(zip, 93);
    push_u16(zip, 0x1234);
    push_u16(zip, 0x5421);
    push_u32(zip, static_cast<uint32_t>(crc));
    push_u32(zip, static_cast<uint32_t>(comp.size()));
    push_u32(zip, static_cast<uint32_t>(plain_bytes));
    push_u16(zip, static_cast<uint16_t>(name.size()));
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u32(zip, 0x20u);
    push_u32(zip, lfh_off);
    zip.insert(zip.end(), name.begin(), name.end());

    const uint32_t cd_sz = static_cast<uint32_t>(zip.size()) - cd_off;
    push_u32(zip, 0x06054b50u);
    push_u16(zip, 0);
    push_u16(zip, 0);
    push_u16(zip, 1);
    push_u16(zip, 1);
    push_u32(zip, cd_sz);
    push_u32(zip, cd_off);
    push_u16(zip, 0);
    return write_bytes(path, zip.data(), zip.size());
}

struct ZipSpecItem {
    std::string name;
    std::vector<uint8_t> data;
    uint16_t method = 0; // 0=Store, 8=Deflate, 12=BZip2, 93=Zstd
    bool is_dir = false;
    uint16_t flags = 0x0800;
    std::string unicode_path_utf8; // 写入 Info-ZIP 0x7075 extra field
};

bool build_zip(const std::vector<ZipSpecItem> &items, std::vector<uint8_t> *zip_out) {
    zip_out->clear();
    struct CdRec {
        std::string name;
        std::vector<uint8_t> cd_extra;
        uint32_t crc = 0;
        uint32_t comp_sz = 0;
        uint32_t uncomp_sz = 0;
        uint32_t lfh_off = 0;
        uint16_t flags = 0x0800;
        uint16_t method = 0;
        uint32_t ext_attr = 0;
    };
    std::vector<CdRec> cds;
    for (const auto &it : items) {
        CdRec rec;
        rec.name = it.name;
        rec.flags = it.flags;
        rec.lfh_off = static_cast<uint32_t>(zip_out->size());
        rec.method = it.is_dir ? 0 : it.method;
        rec.ext_attr = it.is_dir ? 0x10u : 0x20u;
        rec.uncomp_sz = it.is_dir ? 0u : static_cast<uint32_t>(it.data.size());
        rec.crc = it.is_dir ? 0u : static_cast<uint32_t>(
            crc32(0L, it.data.data(), static_cast<uInt>(it.data.size())));
        std::vector<uint8_t> payload;
        if (!it.is_dir && it.method == 8) {
            if (!deflate_raw(it.data, &payload)) return false;
            rec.comp_sz = static_cast<uint32_t>(payload.size());
        } else if (!it.is_dir && it.method == 12) {
            if (!bzip2_raw(it.data, &payload)) return false;
            rec.comp_sz = static_cast<uint32_t>(payload.size());
        } else if (!it.is_dir && it.method == 93) {
            if (!zstd_raw(it.data, &payload)) return false;
            rec.comp_sz = static_cast<uint32_t>(payload.size());
        } else {
            payload = it.data;
            rec.comp_sz = rec.uncomp_sz;
        }

        if (!it.unicode_path_utf8.empty()) {
            const uint32_t name_crc = static_cast<uint32_t>(
                crc32(0L, reinterpret_cast<const Bytef *>(rec.name.data()),
                      static_cast<uInt>(rec.name.size())));
            push_u16(rec.cd_extra, 0x7075u);
            push_u16(rec.cd_extra, static_cast<uint16_t>(5 + it.unicode_path_utf8.size()));
            rec.cd_extra.push_back(1);
            push_u32(rec.cd_extra, name_crc);
            rec.cd_extra.insert(rec.cd_extra.end(),
                                it.unicode_path_utf8.begin(),
                                it.unicode_path_utf8.end());
        }

        push_u32(*zip_out, 0x04034b50u);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, rec.flags);
        push_u16(*zip_out, rec.method);
        push_u16(*zip_out, 0x1234);
        push_u16(*zip_out, 0x5421);
        push_u32(*zip_out, rec.crc);
        push_u32(*zip_out, rec.comp_sz);
        push_u32(*zip_out, rec.uncomp_sz);
        push_u16(*zip_out, static_cast<uint16_t>(rec.name.size()));
        push_u16(*zip_out, 0);
        zip_out->insert(zip_out->end(), rec.name.begin(), rec.name.end());
        zip_out->insert(zip_out->end(), payload.begin(), payload.end());
        cds.push_back(std::move(rec));
    }

    const uint32_t cd_off = static_cast<uint32_t>(zip_out->size());
    for (const auto &rec : cds) {
        push_u32(*zip_out, 0x02014b50u);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, rec.flags);
        push_u16(*zip_out, rec.method);
        push_u16(*zip_out, 0x1234);
        push_u16(*zip_out, 0x5421);
        push_u32(*zip_out, rec.crc);
        push_u32(*zip_out, rec.comp_sz);
        push_u32(*zip_out, rec.uncomp_sz);
        push_u16(*zip_out, static_cast<uint16_t>(rec.name.size()));
        push_u16(*zip_out, static_cast<uint16_t>(rec.cd_extra.size()));
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u32(*zip_out, rec.ext_attr);
        push_u32(*zip_out, rec.lfh_off);
        zip_out->insert(zip_out->end(), rec.name.begin(), rec.name.end());
        zip_out->insert(zip_out->end(), rec.cd_extra.begin(), rec.cd_extra.end());
    }
    const uint32_t cd_sz = static_cast<uint32_t>(zip_out->size()) - cd_off;
    push_u32(*zip_out, 0x06054b50u);
    push_u16(*zip_out, 0);
    push_u16(*zip_out, 0);
    push_u16(*zip_out, static_cast<uint16_t>(cds.size()));
    push_u16(*zip_out, static_cast<uint16_t>(cds.size()));
    push_u32(*zip_out, cd_sz);
    push_u32(*zip_out, cd_off);
    push_u16(*zip_out, 0);
    return true;
}

void write_tar_octal(uint8_t *dst, size_t width, uint64_t val) {
    std::memset(dst, '0', width - 1);
    dst[width - 1] = '\0';
    for (size_t i = width - 1; i > 0; --i) {
        dst[i - 1] = static_cast<uint8_t>('0' + (val & 7u));
        val >>= 3;
    }
}

void append_tar_record(std::vector<uint8_t> *tar,
                       const std::string &name,
                       const std::string &prefix,
                       char typeflag,
                       const std::vector<uint8_t> &payload,
                       uint64_t override_hdr_size = UINT64_MAX) {
    uint8_t hdr[512]{};
    const size_t nlen = std::min<size_t>(name.size(), 99);
    std::memcpy(hdr, name.data(), nlen);
    write_tar_octal(hdr + 100, 8, typeflag == '5' ? 0755 : 0644);
    write_tar_octal(hdr + 108, 8, 0);
    write_tar_octal(hdr + 116, 8, 0);
    write_tar_octal(hdr + 124, 12,
                    override_hdr_size == UINT64_MAX ? payload.size() : override_hdr_size);
    write_tar_octal(hdr + 136, 12, 1700000000ULL);
    std::memset(hdr + 148, ' ', 8);
    hdr[156] = static_cast<uint8_t>(typeflag);
    std::memcpy(hdr + 257, "ustar", 5);
    hdr[262] = '\0';
    std::memcpy(hdr + 263, "00", 2);
    if (!prefix.empty()) {
        const size_t plen = std::min<size_t>(prefix.size(), 155);
        std::memcpy(hdr + 345, prefix.data(), plen);
    }
    uint32_t sum = 0;
    for (uint8_t b : hdr) sum += b;
    write_tar_octal(hdr + 148, 7, sum);
    hdr[155] = ' ';
    tar->insert(tar->end(), hdr, hdr + 512);
    tar->insert(tar->end(), payload.begin(), payload.end());
    const size_t rem = payload.size() % 512;
    if (rem != 0) tar->insert(tar->end(), 512 - rem, 0);
}

std::string make_pax_record(const std::string &key, const std::string &val) {
    std::string body = " " + key + "=" + val + "\n";
    size_t len = body.size() + 1;
    while (true) {
        std::string s = std::to_string(len) + body;
        if (s.size() == len) return s;
        len = s.size();
    }
}

bool read_all_backend(Backend *bk, const std::wstring &path, std::vector<uint8_t> *out) {
    FileStat st{};
    if (bk->stat(path, &st) != 0 || st.is_directory) return false;
    FileHandle fh = nullptr;
    if (bk->open(path, &fh, false) != 0 || !fh) return false;
    out->assign(static_cast<size_t>(st.file_size), 0);
    size_t off = 0;
    while (off < out->size()) {
        size_t rd = 0;
        if (bk->read(fh, out->data() + off, out->size() - off, off, &rd) != 0 || rd == 0) {
            bk->close(fh);
            return false;
        }
        off += rd;
    }
    bk->close(fh);
    return true;
}

} // namespace

int main() {
    TestState st;
    const std::wstring dir = exe_dir();
    const std::wstring work = dir + L"\\test_archive_basic_work_" + std::to_wstring(GetCurrentProcessId());
    remove_tree(work);
    CreateDirectoryW(work.c_str(), nullptr);

    // ----------------------------------------------------------------
    // 1. 原生 ZIP：Store + Deflate + >8MiB 流式 Deflate + UTF-8 + 恶意路径过滤
    // ----------------------------------------------------------------
    {
        const std::string hello = "archive-basic store hello\n";
        std::vector<uint8_t> medium(256u * 1024u);
        for (size_t i = 0; i < medium.size(); ++i) {
            medium[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
        }
        // > 8 MiB（9 MiB）用于覆盖流式 inflate 跳过大偏移路径
        std::vector<uint8_t> huge(9u * 1024u * 1024u);
        for (size_t i = 0; i < huge.size(); ++i) {
            huge[i] = static_cast<uint8_t>('A' + (i / 1024u) % 26u);
        }
        const std::string utf8_name = "\xE4\xB8\xAD\xE6\x96\x87/\xE6\xB5\x8B\xE8\xAF\x95.txt"; // 中文/测试.txt
        const std::string utf8_body = "utf8-content-ok";

        const std::string bz2_text = "zip-bzip2-payload-ok";
        const std::string zst_text = "zip-zstd-payload-ok";
        const std::string uni_jp_utf8 = "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E/\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88.txt"; // 日本語/テスト.txt
        const std::string uni_jp_body = "infozip-0x7075-ok";

        std::vector<ZipSpecItem> specs;
        specs.push_back({"hello.txt", std::vector<uint8_t>(hello.begin(), hello.end()), 0, false, 0x0800, {}});
        specs.push_back({"deep/nested/medium.bin", medium, 8, false, 0x0800, {}});
        specs.push_back({"huge.bin", huge, 8, false, 0x0800, {}});
        specs.push_back({utf8_name, std::vector<uint8_t>(utf8_body.begin(), utf8_body.end()), 8, false, 0x0800, {}});
        specs.push_back({"codec/item.bz2bin", std::vector<uint8_t>(bz2_text.begin(), bz2_text.end()), 12, false, 0x0800, {}});
        specs.push_back({"codec/item.zstbin", std::vector<uint8_t>(zst_text.begin(), zst_text.end()), 93, false, 0x0800, {}});
        specs.push_back({"codec/huge_zst.bin", huge, 93, false, 0x0800, {}});
        specs.push_back({"jp_ascii_fallback/test.txt", std::vector<uint8_t>(uni_jp_body.begin(), uni_jp_body.end()), 8, false, 0x0000, uni_jp_utf8});
        specs.push_back({"../escape.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false, 0x0800, {}});
        specs.push_back({"/abs_evil.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false, 0x0800, {}});
        specs.push_back({"C:\\drive_evil.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false, 0x0800, {}});

        std::vector<uint8_t> zip_bytes;
        const std::wstring zip_path = work + L"\\sample.zip";
        st.check("构造测试 sample.zip 成功",
                 build_zip(specs, &zip_bytes) && write_bytes(zip_path, zip_bytes.data(), zip_bytes.size()));

        archive_basic::ArchiveBasicBackend bk(zip_path);
        st.check("ZIP 打开成功且 engine == zip",
                 bk.is_loaded() && bk.engine_name() == "zip" && bk.is_readonly());

        std::vector<uint8_t> got;
        st.check("Store 条目读取与大小写不敏感查找一致",
                 read_all_backend(&bk, L"HELLO.TXT", &got) &&
                     std::string(got.begin(), got.end()) == hello);

        st.check("Deflate 中等文件读取与隐式父目录合成正确",
                 bk.exists(L"deep") && bk.exists(L"deep\\nested") &&
                     read_all_backend(&bk, L"deep\\nested\\medium.bin", &got) &&
                     got == medium);

        // 大文件（>8MiB）流式随机切片读取（高偏移）
        FileHandle h_huge = nullptr;
        std::vector<uint8_t> slice(4096);
        size_t slice_rd = 0;
        const uint64_t off_huge = 8u * 1024u * 1024u + 12345u;
        st.check("Deflate 超 8MiB 大文件流式跳过与切片读取一致",
                 bk.open(L"huge.bin", &h_huge, false) == 0 &&
                     bk.read(h_huge, slice.data(), slice.size(), off_huge, &slice_rd) == 0 &&
                     slice_rd == slice.size() &&
                     std::memcmp(slice.data(), huge.data() + off_huge, slice.size()) == 0 &&
                     bk.close(h_huge) == 0);

        st.check("UTF-8 中文文件名查找与读取一致",
                 read_all_backend(&bk, L"\x4E2D\x6587\\\x6D4B\x8BD5.txt", &got) &&
                     std::string(got.begin(), got.end()) == utf8_body);

        st.check("ZIP BZip2(12) / Zstd(93) 条目及 Info-ZIP 0x7075 Unicode 路径读取一致",
                 read_all_backend(&bk, L"codec\\item.bz2bin", &got) &&
                     std::string(got.begin(), got.end()) == bz2_text &&
                     read_all_backend(&bk, L"codec\\item.zstbin", &got) &&
                     std::string(got.begin(), got.end()) == zst_text &&
                     read_all_backend(&bk, L"\x65E5\x672C\x8A9E\\\x30C6\x30B9\x30C8.txt", &got) &&
                     std::string(got.begin(), got.end()) == uni_jp_body);

        FileHandle h_huge_zst = nullptr;
        size_t zst_rd = 0;
        std::vector<uint8_t> zst_slice(4096);
        st.check("ZIP Zstd 超 8MiB 大文件流式跳过与切片读取一致",
                 bk.open(L"codec\\huge_zst.bin", &h_huge_zst, false) == 0 &&
                     bk.read(h_huge_zst, zst_slice.data(), zst_slice.size(), off_huge, &zst_rd) == 0 &&
                     zst_rd == zst_slice.size() &&
                     std::memcmp(zst_slice.data(), huge.data() + off_huge, zst_slice.size()) == 0 &&
                     bk.close(h_huge_zst) == 0);

        // 确定性验证 East Asian codepage 解码回退（GBK CP936 / Shift-JIS CP932 / CP949）
        auto test_cp_roundtrip = [&](UINT cp, const std::wstring &expected) {
            if (!IsValidCodePage(cp)) return true;
            const int mlen = WideCharToMultiByte(cp, 0, expected.data(), static_cast<int>(expected.size()),
                                                 nullptr, 0, nullptr, nullptr);
            if (mlen <= 0) return false;
            std::string mb(static_cast<size_t>(mlen), '\0');
            WideCharToMultiByte(cp, 0, expected.data(), static_cast<int>(expected.size()),
                                mb.data(), mlen, nullptr, nullptr);
            const std::wstring decoded = archive_basic::decode_entry_name(mb.data(), mb.size(), false, cp);
            return decoded == expected;
        };
        st.check("decode_entry_name 兼容 UTF-8 / GBK(936) / Shift-JIS(932) / CP949(949)",
                 archive_basic::decode_entry_name(utf8_name.data(), utf8_name.size(), false, 936) ==
                         L"\x4E2D\x6587/\x6D4B\x8BD5.txt" &&
                     test_cp_roundtrip(936, L"\x4E2D\x6587/\x6D4B\x8BD5.txt") &&
                     test_cp_roundtrip(932, L"\x65E5\x672C\x8A9E/\x30C6\x30B9\x30C8.txt") &&
                     test_cp_roundtrip(949, L"\xD55C\xAD6D\xC5B4/\xD14C\xC2A4\xD2B8.txt"));

        // 恶意路径过滤 + 根目录 readdir
        FileStat bad_st{};
        std::vector<DirEntry> root_entries;
        bool has_escape_entry = false;
        if (bk.readdir(L"", &root_entries) == 0) {
            for (const auto &de : root_entries) {
                if (de.name.find(L"evil") != std::wstring::npos ||
                    de.name.find(L"escape") != std::wstring::npos) {
                    has_escape_entry = true;
                }
            }
        }
        st.check("恶意逃逸/绝对路径被过滤且无法通过 stat/open 访问",
                 !has_escape_entry &&
                     bk.stat(L"../escape.txt", &bad_st) != 0 &&
                     bk.stat(L"abs_evil.txt", &bad_st) != 0 &&
                     bk.stat(L"drive_evil.txt", &bad_st) != 0);

        // EROFS 只读强拒
        FileHandle dummy_fh = nullptr;
        bool dummy_b = false;
        size_t dummy_rw = 0;
        st.check("所有写入与稀疏/快照接口一律返回 EROFS",
                 bk.open(L"hello.txt", &dummy_fh, true) == EROFS &&
                     bk.create(L"new.txt", 0, &dummy_fh) == EROFS &&
                     bk.write(nullptr, "x", 1, 0, &dummy_rw) == EROFS &&
                     bk.mkdir(L"d") == EROFS &&
                     bk.unlink(L"hello.txt") == EROFS &&
                     bk.rmdir(L"deep") == EROFS &&
                     bk.rename(L"a", L"b") == EROFS &&
                     bk.create_sparse(L"s", 1, 0, &dummy_fh) == EROFS &&
                     bk.query_block(L"hello.txt", 0, &dummy_b) == EROFS &&
                     bk.mark_block(L"hello.txt", 0) == EROFS &&
                     bk.snapshot(L"hello.txt", L"s1") == EROFS &&
                     bk.rollback(L"hello.txt", L"s1") == EROFS);
    }

    // ----------------------------------------------------------------
    // 2. 原生 TAR：USTAR + prefix + GNU LongName('L') + PAX('x') + 随机读
    // ----------------------------------------------------------------
    {
        std::vector<uint8_t> tar;
        const std::string s1 = "tar-plain";
        const std::string s2 = "tar-ustar-prefix";
        const std::string long_name =
            "very/deep/directory/chain/" + std::string(140, 'x') + "_longfile.txt";
        const std::string s3 = "tar-gnu-longname-payload";
        const std::string pax_name = "pax_dir/custom_\xE4\xB8\xAD\xE6\x96\x87_name.txt";
        const std::string s4 = "tar-pax-payload-123456789";

        append_tar_record(&tar, "plain.txt", "", '0',
                          std::vector<uint8_t>(s1.begin(), s1.end()));
        append_tar_record(&tar, "inner.txt", "pref/sub", '0',
                          std::vector<uint8_t>(s2.begin(), s2.end()));

        // GNU LongName ('L')
        std::vector<uint8_t> ln_bytes(long_name.begin(), long_name.end());
        ln_bytes.push_back('\0');
        append_tar_record(&tar, "././@LongLink", "", 'L', ln_bytes);
        append_tar_record(&tar, "truncated_fallback_name", "", '0',
                          std::vector<uint8_t>(s3.begin(), s3.end()));

        // PAX extended header ('x') 覆盖 path 与 size
        const std::string pax_payload =
            make_pax_record("path", pax_name) +
            make_pax_record("size", std::to_string(s4.size()));
        append_tar_record(&tar, "PaxHeader/item", "", 'x',
                          std::vector<uint8_t>(pax_payload.begin(), pax_payload.end()));
        append_tar_record(&tar, "ignored_short_name", "", '0',
                          std::vector<uint8_t>(s4.begin(), s4.end()), 0);

        // 恶意条目
        append_tar_record(&tar, "../tar_escape.txt", "", '0',
                          std::vector<uint8_t>{'b', 'a', 'd'});
        tar.insert(tar.end(), 1024, 0);

        const std::wstring tar_path = work + L"\\sample.tar";
        st.check("构造测试 sample.tar 成功",
                 write_bytes(tar_path, tar.data(), tar.size()));

        archive_basic::ArchiveBasicBackend bk(tar_path);
        st.check("TAR 打开成功且 engine == tar",
                 bk.is_loaded() && bk.engine_name() == "tar");

        std::vector<uint8_t> got;
        const std::wstring wlong(long_name.begin(), long_name.end());
        std::wstring wlong_bs = wlong;
        std::replace(wlong_bs.begin(), wlong_bs.end(), L'/', L'\\');
        st.check("TAR USTAR / prefix / GNU LongName / PAX 条目全准确读取",
                 read_all_backend(&bk, L"plain.txt", &got) &&
                     std::string(got.begin(), got.end()) == s1 &&
                     read_all_backend(&bk, L"pref\\sub\\inner.txt", &got) &&
                     std::string(got.begin(), got.end()) == s2 &&
                     read_all_backend(&bk, wlong_bs, &got) &&
                     std::string(got.begin(), got.end()) == s3 &&
                     read_all_backend(&bk, L"pax_dir\\custom_\x4E2D\x6587_name.txt", &got) &&
                     std::string(got.begin(), got.end()) == s4);

        // PAX 条目部分偏移读
        FileHandle h_pax = nullptr;
        char part[9]{};
        size_t part_rd = 0;
        st.check("TAR 部分偏移随机读准确且恶意逃逸条目被过滤",
                 bk.open(L"pax_dir\\custom_\x4E2D\x6587_name.txt", &h_pax, false) == 0 &&
                     bk.read(h_pax, part, 8, 8, &part_rd) == 0 &&
                     part_rd == 8 && std::memcmp(part, "payload-", 8) == 0 &&
                     bk.close(h_pax) == 0 &&
                     !bk.exists(L"tar_escape.txt"));

        // 2b. 压缩 TAR：.tar.gz / .tar.zst / .tar.xz / .tar.bz2
        auto verify_compressed_tar = [&](const wchar_t *fname,
                                         const char *expected_engine,
                                         const std::vector<uint8_t> &compressed) {
            const std::wstring cpath = work + L"\\" + fname;
            if (!write_bytes(cpath, compressed.data(), compressed.size())) return false;
            archive_basic::ArchiveBasicBackend cbk(cpath);
            if (!cbk.is_loaded() || cbk.engine_name() != expected_engine) return false;
            std::vector<uint8_t> cgot;
            if (!read_all_backend(&cbk, L"plain.txt", &cgot) ||
                std::string(cgot.begin(), cgot.end()) != s1) return false;
            if (!read_all_backend(&cbk, wlong_bs, &cgot) ||
                std::string(cgot.begin(), cgot.end()) != s3) return false;
            if (!read_all_backend(&cbk, L"pax_dir\\custom_\x4E2D\x6587_name.txt", &cgot) ||
                std::string(cgot.begin(), cgot.end()) != s4) return false;
            return !cbk.exists(L"tar_escape.txt");
        };

        std::vector<uint8_t> tar_gz, tar_zst, tar_xz, tar_bz2;
        st.check("压缩 TAR (.tar.gz / .tar.zst / .tar.xz / .tar.bz2) 构造与解析读取全通过",
                 gzip_raw(tar, &tar_gz) &&
                     zstd_raw(tar, &tar_zst) &&
                     xz_raw(tar, &tar_xz) &&
                     bzip2_raw(tar, &tar_bz2) &&
                     verify_compressed_tar(L"sample.tar.gz", "tar.gz", tar_gz) &&
                     verify_compressed_tar(L"sample.tar.zst", "tar.zst", tar_zst) &&
                     verify_compressed_tar(L"sample.tar.xz", "tar.xz", tar_xz) &&
                     verify_compressed_tar(L"sample.tar.bz2", "tar.bz2", tar_bz2));
        // 2c. 超 64 MiB 压缩 TAR（72 MiB .tar.zst & .tar.gz）：O(1) 内存流式挂载（无硬性上限）+ 软式转换提醒
        auto verify_large_streaming_tar = [&](const wchar_t *fname, const char *expected_engine, bool use_zstd) {
            const std::wstring lpath = work + L"\\" + fname;
            const uint64_t big_sz = 70ULL * 1024ULL * 1024ULL;
            const std::string head_msg = "head-entry-content\n";
            const std::string tail_msg = "tail-after-70mb-ok\n";
            if (!write_large_streaming_tar(lpath, use_zstd, big_sz, head_msg, tail_msg))
                return false;

            archive_basic::ArchiveBasicBackend lbk(lpath);
            if (!lbk.is_loaded() || !lbk.is_streaming_mode() || lbk.engine_name() != expected_engine)
                return false;
            if (lbk.advisory_note().find("mksquashfs") == std::string::npos ||
                lbk.advisory_note().find("Pro") != std::string::npos)
                return false;

            std::vector<uint8_t> got_small;
            if (!read_all_backend(&lbk, L"head.txt", &got_small) ||
                std::string(got_small.begin(), got_small.end()) != head_msg)
                return false;

            FileHandle h_big = nullptr;
            if (lbk.open(L"big_payload.bin", &h_big, false) != 0 || !h_big) return false;
            auto check_big_slice = [&](uint64_t off, size_t len) {
                std::vector<uint8_t> buf(len);
                size_t rd = 0;
                if (lbk.read(h_big, buf.data(), len, off, &rd) != 0 || rd != len) return false;
                for (size_t i = 0; i < len; ++i) {
                    if (buf[i] != pattern_byte_at(off + i)) return false;
                }
                return true;
            };
            // 顺序读取 + 尾部跨越 > 70 MiB + 回绕向后读取
            const bool seq_ok = check_big_slice(12345ULL, 4096u) &&
                                check_big_slice(35ULL * 1024ULL * 1024ULL + 99u, 8192u) &&
                                check_big_slice(69ULL * 1024ULL * 1024ULL + 513u, 4096u);
            const bool tail_ok = read_all_backend(&lbk, L"tail.txt", &got_small) &&
                                 std::string(got_small.begin(), got_small.end()) == tail_msg;
            const bool rewind_ok = check_big_slice(16ULL * 1024ULL * 1024ULL + 777u, 4096u) &&
                                   read_all_backend(&lbk, L"head.txt", &got_small) &&
                                   std::string(got_small.begin(), got_small.end()) == head_msg;
            lbk.close(h_big);
            return seq_ok && tail_ok && rewind_ok;
        };

        st.check("72 MiB 超大压缩 TAR (.tar.zst / .tar.gz) 零硬上限流式读取、回绕寻址与软式提醒全部通过",
                 verify_large_streaming_tar(L"large_72m.tar.zst", "tar.zst", true) &&
                     verify_large_streaming_tar(L"large_72m.tar.gz", "tar.gz", false));
    }

    // ----------------------------------------------------------------
    // 3. 超 256 MiB 大 ZIP 条目游标读取 + 畸形归档/非 TAR 炸弹秒拒 + 固实转换建议
    // ----------------------------------------------------------------
    {
        const uint64_t giant_sz = 260ULL * 1024ULL * 1024ULL;
        const std::wstring p_giant = work + L"\\giant_260m.zip";
        st.check("构造 260 MiB Zstd 条目 ZIP 成功",
                 write_large_zstd_zip(p_giant, giant_sz));
        archive_basic::ArchiveBasicBackend bk_giant(p_giant);
        FileHandle h_giant = nullptr;
        auto check_giant = [&](uint64_t off, size_t len) {
            std::vector<uint8_t> buf(len);
            size_t rd = 0;
            if (bk_giant.read(h_giant, buf.data(), len, off, &rd) != 0 || rd != len) return false;
            for (size_t i = 0; i < len; ++i) {
                if (buf[i] != pattern_byte_at(off + i)) return false;
            }
            return true;
        };
        st.check("260 MiB Zstd ZIP 条目高偏移顺序读与回绕寻址无硬上限全部通过并附转换建议",
                 bk_giant.is_loaded() &&
                     bk_giant.open(L"giant_zst.bin", &h_giant, false) == 0 &&
                     check_giant(258ULL * 1024ULL * 1024ULL + 123u, 4096u) &&
                     check_giant(258ULL * 1024ULL * 1024ULL + 8192u, 4096u) &&
                     check_giant(1024ULL * 1024ULL + 33u, 4096u) &&
                     bk_giant.close(h_giant) == 0 &&
                     bk_giant.advisory_note().find("mksquashfs") != std::string::npos &&
                     bk_giant.advisory_note().find("Pro") == std::string::npos);

        const uint8_t fake_7z[] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0, 0, 0, 0};
        const std::wstring p7z = work + L"\\fake.7z";
        write_bytes(p7z, fake_7z, sizeof(fake_7z));
        archive_basic::ArchiveBasicBackend bk_7z(p7z);
        st.check("伪造固实 7z fail-closed 且报错包含转换命令（无 Pro 字样）",
                 !bk_7z.is_loaded() &&
                     bk_7z.last_error().find("mksquashfs") != std::string::npos &&
                     bk_7z.last_error().find("Pro") == std::string::npos);

        std::vector<uint8_t> non_tar_gz;
        const std::vector<uint8_t> not_tar_bytes{'h', 'e', 'l', 'l', 'o', '-', 'n', 'o', 't', '-', 't', 'a', 'r'};
        const std::wstring p_nontar = work + L"\\not_a_tar.gz";
        gzip_raw(not_tar_bytes, &non_tar_gz);
        write_bytes(p_nontar, non_tar_gz.data(), non_tar_gz.size());
        archive_basic::ArchiveBasicBackend bk_nontar(p_nontar);
        st.check("非 TAR 的 gzip 流 fail-closed 且报错清晰",
                 !bk_nontar.is_loaded() && !bk_nontar.last_error().empty());

        const std::wstring p_bomb = work + L"\\not_a_tar_300m.zst";
        st.check("构造 300 MiB 全零非 TAR zstd 炸弹成功",
                 write_zero_zstd_bomb(p_bomb, 300ULL * 1024ULL * 1024ULL));
        archive_basic::ArchiveBasicBackend bk_bomb(p_bomb);
        st.check("300 MiB 非 TAR 压缩流在首 512 字节瞬间 fail-closed 且不 OOM",
                 !bk_bomb.is_loaded() && !bk_bomb.last_error().empty());

        archive_basic::ArchiveBasicBackend bk_missing(work + L"\\missing.zip");
        st.check("不存在归档返回 is_loaded=false",
                 !bk_missing.is_loaded() && !bk_missing.last_error().empty());
    }

    // ----------------------------------------------------------------
    // 4. UNIONFS_ARCHIVE_BASIC_IS_ACTIVE_PLUGIN=1 时验证插件 DLL 端到端加载
    // ----------------------------------------------------------------
#ifdef UNIONFS_ARCHIVE_BASIC_IS_ACTIVE_PLUGIN
    {
        const std::wstring plugin_dll = dir + L"\\plugins\\archive-backend.dll";
        HMODULE mod = LoadLibraryW(plugin_dll.c_str());
        using AbiFn = uint32_t (*)();
        using InitFn = void (*)();
        auto abi_fn = mod ? reinterpret_cast<AbiFn>(GetProcAddress(mod, "vfsbridge_plugin_abi_version")) : nullptr;
        auto init_fn = mod ? reinterpret_cast<InitFn>(GetProcAddress(mod, "vfsbridge_plugin_init")) : nullptr;
        bool plugin_ok = (mod != nullptr && abi_fn != nullptr && init_fn != nullptr &&
                          abi_fn() == VFSBRIDGE_PLUGIN_ABI_VERSION);
        if (plugin_ok) {
            init_fn();
            auto b1 = vfsbridge_create_backend(BackendType::Archive, work + L"\\sample.zip");
            auto b2 = vfsbridge_create_backend_by_name("archive", work + L"\\sample.tar");
            auto b3 = vfsbridge_create_backend_by_name("archive", work + L"\\sample.tar.gz");
            auto b4 = vfsbridge_create_backend_by_name("archive", work + L"\\sample.tar.zst");
            std::vector<uint8_t> data1, data2, data3, data4;
            plugin_ok = (b1 != nullptr && b2 != nullptr && b3 != nullptr && b4 != nullptr &&
                         read_all_backend(b1.get(), L"hello.txt", &data1) &&
                         read_all_backend(b2.get(), L"plain.txt", &data2) &&
                         read_all_backend(b3.get(), L"plain.txt", &data3) &&
                         read_all_backend(b4.get(), L"plain.txt", &data4) &&
                         std::string(data1.begin(), data1.end()) == "archive-basic store hello\n" &&
                         std::string(data2.begin(), data2.end()) == "tar-plain" &&
                         std::string(data3.begin(), data3.end()) == "tar-plain" &&
                         std::string(data4.begin(), data4.end()) == "tar-plain");
        }
        st.check("plugins/archive-backend.dll (archive-basic) ABI=3 注册与 ZIP/TAR/compressed-TAR 端到端通过",
                 plugin_ok);
        if (mod) FreeLibrary(mod);
    }
#endif

    remove_tree(work);
    std::printf("test_archive_basic summary: %d/%d passed, %d failed\n",
                st.checks - st.failures, st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
