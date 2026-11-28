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
#include <zlib.h>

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

struct ZipSpecItem {
    std::string name;
    std::vector<uint8_t> data;
    uint16_t method = 0; // 0=Store, 8=Deflate
    bool is_dir = false;
};

bool build_zip(const std::vector<ZipSpecItem> &items, std::vector<uint8_t> *zip_out) {
    zip_out->clear();
    struct CdRec {
        std::string name;
        uint32_t crc = 0;
        uint32_t comp_sz = 0;
        uint32_t uncomp_sz = 0;
        uint32_t lfh_off = 0;
        uint16_t method = 0;
        uint32_t ext_attr = 0;
    };
    std::vector<CdRec> cds;
    for (const auto &it : items) {
        CdRec rec;
        rec.name = it.name;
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
        } else {
            payload = it.data;
            rec.comp_sz = rec.uncomp_sz;
        }

        push_u32(*zip_out, 0x04034b50u);
        push_u16(*zip_out, 20);
        push_u16(*zip_out, 0x0800);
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
        push_u16(*zip_out, 0x0800);
        push_u16(*zip_out, rec.method);
        push_u16(*zip_out, 0x1234);
        push_u16(*zip_out, 0x5421);
        push_u32(*zip_out, rec.crc);
        push_u32(*zip_out, rec.comp_sz);
        push_u32(*zip_out, rec.uncomp_sz);
        push_u16(*zip_out, static_cast<uint16_t>(rec.name.size()));
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u16(*zip_out, 0);
        push_u32(*zip_out, rec.ext_attr);
        push_u32(*zip_out, rec.lfh_off);
        zip_out->insert(zip_out->end(), rec.name.begin(), rec.name.end());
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

        std::vector<ZipSpecItem> specs;
        specs.push_back({"hello.txt", std::vector<uint8_t>(hello.begin(), hello.end()), 0, false});
        specs.push_back({"deep/nested/medium.bin", medium, 8, false});
        specs.push_back({"huge.bin", huge, 8, false});
        specs.push_back({utf8_name, std::vector<uint8_t>(utf8_body.begin(), utf8_body.end()), 8, false});
        specs.push_back({"../escape.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false});
        specs.push_back({"/abs_evil.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false});
        specs.push_back({"C:\\drive_evil.txt", std::vector<uint8_t>{'b', 'a', 'd'}, 0, false});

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
    }

    // ----------------------------------------------------------------
    // 3. 畸形/不支持归档 fail-closed
    // ----------------------------------------------------------------
    {
        const uint8_t fake_7z[] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0, 0, 0, 0};
        const std::wstring p7z = work + L"\\fake.7z";
        write_bytes(p7z, fake_7z, sizeof(fake_7z));
        archive_basic::ArchiveBasicBackend bk_7z(p7z);
        // 测试目录通常不含 libarchive-13.dll，或即使从 System 意外加载了也不应加载成功伪造 7z
        st.check("伪造非 ZIP/TAR 归档 fail-closed 且无崩溃并携带诊断信息",
                 !bk_7z.is_loaded() && !bk_7z.last_error().empty());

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
            std::vector<uint8_t> data1, data2;
            plugin_ok = (b1 != nullptr && b2 != nullptr &&
                         read_all_backend(b1.get(), L"hello.txt", &data1) &&
                         read_all_backend(b2.get(), L"plain.txt", &data2) &&
                         std::string(data1.begin(), data1.end()) == "archive-basic store hello\n" &&
                         std::string(data2.begin(), data2.end()) == "tar-plain");
        }
        st.check("plugins/archive-backend.dll (archive-basic) ABI=3 注册与 ZIP/TAR 打开读写端到端通过",
                 plugin_ok);
        if (mod) FreeLibrary(mod);
    }
#endif

    remove_tree(work);
    std::printf("test_archive_basic summary: %d/%d passed, %d failed\n",
                st.checks - st.failures, st.checks, st.failures);
    return st.failures == 0 ? 0 : 1;
}
