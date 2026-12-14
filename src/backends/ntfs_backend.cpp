/**
 * @file ntfs_backend.cpp
 *
 * NtfsBackend 实现。
 * 使用 Win32 API CreateFile / ReadFile / WriteFile / FindFirstFile 等
 * 操作本地目录中的文件。
 */

#include "ntfs_backend.h"
#include <windows.h>
#include <winioctl.h>
#include <fileapi.h>
#include <errno.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <limits>
#include <vector>

/* ================================================================ */
/*  辅助函数                                                         */
/* ================================================================ */

/// Win32 FILETIME → uint64_t（100-ns 间隔）
static inline uint64_t filetime_to_u64(const FILETIME &ft) {
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

/// 从 HANDLE 获取 FileStat
static int get_file_stat(HANDLE h, FileStat *out) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        return EIO;
    }
    out->file_size       = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    out->alloc_size      = 0;  // 可选项，不强制
    out->creation_time   = filetime_to_u64(info.ftCreationTime);
    out->last_access_time = filetime_to_u64(info.ftLastAccessTime);
    out->last_write_time = filetime_to_u64(info.ftLastWriteTime);
    out->attributes      = info.dwFileAttributes;
    out->index_number    = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
    out->is_directory    = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return 0;
}

/// LastError → errno 风格错误码
static int error_from_win32(DWORD last_err) {
    switch (last_err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_NAME:
            return ENOENT;
        case ERROR_ACCESS_DENIED:
            return EACCES;
        case ERROR_SHARING_VIOLATION:
            return EBUSY;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS:
            return EEXIST;
        case ERROR_DIR_NOT_EMPTY:
            return ENOTEMPTY;
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL:
            return ENOSPC;
        case ERROR_WRITE_PROTECT:
            return EROFS;
        case ERROR_DIRECTORY:
            return ENOTDIR;
        case ERROR_INVALID_PARAMETER:
            return EINVAL;
        case ERROR_NOT_READY:
        case ERROR_BAD_UNIT:
            return EIO;
        default:
            return EIO;
    }
}

/// 将 DirEntry 从 WIN32_FIND_DATAW 转换
static DirEntry from_find_data(const WIN32_FIND_DATAW &fd) {
    DirEntry e;
    e.name            = fd.cFileName;
    e.attributes      = fd.dwFileAttributes;
    e.file_size       = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    e.creation_time   = filetime_to_u64(fd.ftCreationTime);
    e.last_access_time = filetime_to_u64(fd.ftLastAccessTime);
    e.last_write_time = filetime_to_u64(fd.ftLastWriteTime);
    return e;
}

/* ================================================================ */
/*  构造 / 析构                                                       */
/* ================================================================ */

NtfsBackend::NtfsBackend(const std::wstring &root_path)
    : root_path_(root_path)
{
    // 去掉多余尾随反斜杠，但保留盘符根目录（如 "C:\\"）的必要反斜杠
    while (root_path_.size() > 1 && root_path_.back() == L'\\') {
        if (root_path_.size() == 3 && root_path_[1] == L':')
            break;
        root_path_.pop_back();
    }
}

NtfsBackend::~NtfsBackend() = default;

/* ================================================================ */
/*  stat                                                             */
/* ================================================================ */

int NtfsBackend::stat(const std::wstring &path, FileStat *out) {
    HANDLE h = open_handle(full_path(path), FILE_READ_ATTRIBUTES, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    int rc = get_file_stat(h, out);
    CloseHandle(h);
    return rc;
}

bool NtfsBackend::path_exists(const std::wstring &path) {
    const std::wstring fp = full_path(path);
    const DWORD attrs = GetFileAttributesW(fp.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
            return true;
        FileStat st{};
        return stat(path, &st) == 0;
    }
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND || err == ERROR_INVALID_NAME)
        return false;
    FileStat st{};
    return stat(path, &st) == 0;
}

/* ================================================================ */
/*  open                                                             */
/* ================================================================ */

int NtfsBackend::open(const std::wstring &path, FileHandle *out, bool writeable) {
    DWORD access = writeable ? (FILE_GENERIC_READ | FILE_GENERIC_WRITE) : FILE_GENERIC_READ;
    HANDLE h = open_handle(full_path(path), access, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());
    *out = h;
    return 0;
}

/* ================================================================ */
/*  create                                                           */
/* ================================================================ */

int NtfsBackend::create(const std::wstring &path, uint32_t file_attributes,
                        FileHandle *out)
{
    DWORD access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
    HANDLE h = open_handle(full_path(path), access, CREATE_NEW,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_NORMAL);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    // 设置请求的文件属性
    if (file_attributes && file_attributes != FILE_ATTRIBUTE_NORMAL) {
        FILE_BASIC_INFO basic = {0};
        basic.FileAttributes = file_attributes;
        SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
    }

    *out = h;
    return 0;
}

/* ================================================================ */
/*  read / write / close                                             */
/* ================================================================ */

int NtfsBackend::read(FileHandle fh, void *buf, size_t size, uint64_t offset,
                      size_t *bytes_read)
{
    if (bytes_read) *bytes_read = 0;
    if (size > 0 && !buf) return EINVAL;
    if (size == 0) return 0;

    HANDLE h = (HANDLE)fh;
    auto *dst = static_cast<uint8_t *>(buf);
    size_t total = 0;
    constexpr size_t kMaxChunk = 64u * 1024u * 1024u;

    while (total < size) {
        if (total > std::numeric_limits<uint64_t>::max() - offset)
            return EINVAL;
        const uint64_t cur_off = offset + total;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - total, kMaxChunk));
        OVERLAPPED ov = {0};
        ov.Offset     = (DWORD)(cur_off & 0xFFFFFFFF);
        ov.OffsetHigh = (DWORD)(cur_off >> 32);

        DWORD dwRead = 0;
        if (!ReadFile(h, dst + total, chunk, &dwRead, &ov)) {
            DWORD err = GetLastError();
            if (err == ERROR_HANDLE_EOF) {
                break;
            }
            return error_from_win32(err);
        }
        total += dwRead;
        if (dwRead < chunk) {
            break;
        }
    }
    if (bytes_read) *bytes_read = total;
    return 0;
}

int NtfsBackend::write(FileHandle fh, const void *buf, size_t size,
                       uint64_t offset, size_t *bytes_written)
{
    if (bytes_written) *bytes_written = 0;
    if (size > 0 && !buf) return EINVAL;
    if (size == 0) return 0;

    HANDLE h = (HANDLE)fh;
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t total = 0;
    constexpr size_t kMaxChunk = 64u * 1024u * 1024u;

    while (total < size) {
        if (total > std::numeric_limits<uint64_t>::max() - offset)
            return EINVAL;
        const uint64_t cur_off = offset + total;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - total, kMaxChunk));
        OVERLAPPED ov = {0};
        ov.Offset     = (DWORD)(cur_off & 0xFFFFFFFF);
        ov.OffsetHigh = (DWORD)(cur_off >> 32);

        DWORD dwWritten = 0;
        if (!WriteFile(h, src + total, chunk, &dwWritten, &ov))
            return error_from_win32(GetLastError());
        total += dwWritten;
        if (dwWritten < chunk) {
            break;
        }
    }
    if (bytes_written) *bytes_written = total;
    return 0;
}

int NtfsBackend::close(FileHandle fh) {
    if (fh) {
        if (!CloseHandle((HANDLE)fh))
            return EIO;
    }
    return 0;
}

/* ================================================================ */
/*  readdir                                                          */
/* ================================================================ */

int NtfsBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!out) return EINVAL;
    std::wstring dir = full_path(path);
    std::wstring pattern = dir;
    if (!pattern.empty() && pattern.back() != L'\\')
        pattern.push_back(L'\\');
    pattern += L'*';

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            DWORD attrs = GetFileAttributesW(dir.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES)
                return ENOENT;
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
                return ENOTDIR;
            return 0;  // 确实是已存在的空目录
        }
        return error_from_win32(err);
    }

    do {
        // 跳过 . 和 ..
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        out->push_back(from_find_data(fd));
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    return 0;
}

/* ================================================================ */
/*  mkdir / unlink / rmdir / rename                                  */
/* ================================================================ */

int NtfsBackend::mkdir(const std::wstring &path) {
    if (!CreateDirectoryW(full_path(path).c_str(), nullptr))
        return error_from_win32(GetLastError());
    return 0;
}

int NtfsBackend::unlink(const std::wstring &path) {
    if (!DeleteFileW(full_path(path).c_str()))
        return error_from_win32(GetLastError());
    return 0;
}

int NtfsBackend::rmdir(const std::wstring &path) {
    if (!RemoveDirectoryW(full_path(path).c_str()))
        return error_from_win32(GetLastError());
    return 0;
}

int NtfsBackend::rename(const std::wstring &from, const std::wstring &to) {
    if (!MoveFileExW(full_path(from).c_str(), full_path(to).c_str(),
                     MOVEFILE_REPLACE_EXISTING))
        return error_from_win32(GetLastError());
    return 0;
}

/* ================================================================ */
/*  Block-level COW（稀疏文件 + cowmap 位图）                         */
/* ================================================================ */

// 块大小：64KB（与 DwarFS 块缓存对齐）
static constexpr uint64_t COW_BLOCK_SIZE = 65536;

/// cowmap 文件后缀
static constexpr const wchar_t *COWMAP_SUFFIX = L".cowmap";

/// cowmap 路径：原文件路径 + .cowmap
static std::wstring cowmap_path(const std::wstring &file_path) {
    return file_path + COWMAP_SUFFIX;
}

/// 计算 cowmap 大小（字节）所需位数
static uint64_t cowmap_size_bytes(uint64_t file_size) {
    uint64_t bits = (file_size + COW_BLOCK_SIZE - 1) / COW_BLOCK_SIZE;
    return (bits + 7) / 8;
}

int NtfsBackend::create_sparse(const std::wstring &path, uint64_t size,
                               uint32_t attributes, FileHandle *out)
{
    std::wstring fp = full_path(path);

    // 1. 创建文件
    HANDLE h = CreateFileW(fp.c_str(),
                           FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, CREATE_NEW,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    // 2. 标记为稀疏文件
    DWORD dummy;
    if (!DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &dummy, nullptr)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        DeleteFileW(fp.c_str());
        return error_from_win32(err);
    }

    // 3. 设置文件大小（稀疏分配，不写数据）
    LARGE_INTEGER li;
    li.QuadPart = size;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN) || !SetEndOfFile(h)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        DeleteFileW(fp.c_str());
        return error_from_win32(err);
    }

    // 4. 设置文件属性
    if (attributes && attributes != FILE_ATTRIBUTE_NORMAL) {
        FILE_BASIC_INFO basic = {0};
        basic.FileAttributes = attributes;
        SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
    }

    // 5. 创建空 cowmap sidecar（全 0 位图）
    std::lock_guard<std::mutex> cm_lk(cowmap_mu_);
    uint64_t cowmap_bytes = cowmap_size_bytes(size);
    std::wstring cm_path = cowmap_path(fp);
    HANDLE h_cm = CreateFileW(cm_path.c_str(),
                              FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_cm == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        CloseHandle(h);
        DeleteFileW(fp.c_str());
        return error_from_win32(err);
    }
    // 写入全零位图（检查返回值，防止半写入位图残留）
    if (cowmap_bytes > 0) {
        std::vector<char> zeros(static_cast<size_t>(std::min<uint64_t>(cowmap_bytes, 65536u)), 0);
        uint64_t remain = cowmap_bytes;
        while (remain > 0) {
            DWORD chunk = static_cast<DWORD>(std::min<uint64_t>(remain, zeros.size()));
            DWORD written = 0;
            if (!WriteFile(h_cm, zeros.data(), chunk, &written, nullptr) || written != chunk) {
                DWORD err = GetLastError();
                CloseHandle(h_cm);
                CloseHandle(h);
                DeleteFileW(cm_path.c_str());
                DeleteFileW(fp.c_str());
                return error_from_win32(err);
            }
            remain -= written;
        }
    }
    CloseHandle(h_cm);

    *out = (FileHandle)h;
    return 0;
}

int NtfsBackend::query_block(const std::wstring &path, uint64_t block_index,
                             bool *written)
{
    if (!written) return EINVAL;
    std::lock_guard<std::mutex> cm_lk(cowmap_mu_);
    std::wstring cm_path = cowmap_path(full_path(path));
    HANDLE h = CreateFileW(cm_path.c_str(), FILE_GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        // cowmap 不存在 → 文件未使用稀疏 COW
        return ENOENT;
    }

    // 定位到位图字节
    uint64_t byte_idx = block_index / 8;
    uint8_t bit_mask = (uint8_t)(1 << (block_index % 8));

    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)byte_idx;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }

    uint8_t byte_val = 0;
    DWORD read = 0;
    if (!ReadFile(h, &byte_val, 1, &read, nullptr) || read != 1) {
        // 超出位图范围 → 块未写入
        *written = false;
        CloseHandle(h);
        return 0;
    }

    *written = (byte_val & bit_mask) != 0;
    CloseHandle(h);
    return 0;
}

int NtfsBackend::mark_block(const std::wstring &path, uint64_t block_index)
{
    std::lock_guard<std::mutex> cm_lk(cowmap_mu_);
    std::wstring cm_path = cowmap_path(full_path(path));
    HANDLE h = CreateFileW(cm_path.c_str(),
                           FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    uint64_t byte_idx = block_index / 8;
    uint8_t bit_mask = (uint8_t)(1 << (block_index % 8));

    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)byte_idx;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }

    // 读-改-写（受 cowmap_mu_ 串行化保护）
    uint8_t byte_val = 0;
    DWORD read = 0;
    if (!ReadFile(h, &byte_val, 1, &read, nullptr) || read != 1) {
        byte_val = 0;
    }
    byte_val |= bit_mask;

    li.QuadPart = (LONGLONG)byte_idx;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }
    DWORD written = 0;
    if (!WriteFile(h, &byte_val, 1, &written, nullptr) || written != 1) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }

    CloseHandle(h);
    return 0;
}

/* ================================================================ */
/*  Snapshot / Rollback                                              */
/* ================================================================ */

// 快照元数据与脏块数据文件后缀
static constexpr const wchar_t *SNAP_META_SUFFIX = L".meta";
static constexpr const wchar_t *SNAP_DATA_SUFFIX = L".snapdata";

// 快照目录前缀
static constexpr const wchar_t *SNAP_DIR_PREFIX = L".snapshots";

// 获取快照目录路径
static std::wstring snap_dir(const std::wstring &base, const std::wstring &name) {
    std::wstring res = base;
    if (!res.empty() && res.back() != L'\\')
        res.push_back(L'\\');
    res += SNAP_DIR_PREFIX;
    res.push_back(L'\\');
    res += name;
    return res;
}

// 保存元数据：文件大小 + 属性（简单文本格式，无外部依赖）
static int save_meta(const std::wstring &meta_path, uint64_t size,
                     uint32_t attributes) {
    HANDLE h = CreateFileW(meta_path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());
    char buf[128];
    int len = snprintf(buf, sizeof(buf), "%llu %lu\n",
                       (unsigned long long)size, (unsigned long)attributes);
    if (len <= 0) {
        CloseHandle(h);
        return EIO;
    }
    DWORD written = 0;
    if (!WriteFile(h, buf, (DWORD)len, &written, nullptr) || written != (DWORD)len) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }
    CloseHandle(h);
    return 0;
}

static bool write_all_handle(HANDLE h, const void *data, size_t len) {
    const auto *p = static_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 1048576u));
        DWORD wr = 0;
        if (!WriteFile(h, p + done, chunk, &wr, nullptr) || wr != chunk)
            return false;
        done += wr;
    }
    return true;
}

static bool read_exact_handle(HANDLE h, void *data, size_t len) {
    auto *p = static_cast<uint8_t *>(data);
    size_t done = 0;
    while (done < len) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 1048576u));
        DWORD rd = 0;
        if (!ReadFile(h, p + done, chunk, &rd, nullptr) || rd == 0)
            return false;
        done += rd;
    }
    return true;
}

// 备份所有在 cowmap 中置位的 64KB 脏块，确保回滚可恢复快照时刻的实际内容
static int save_dirty_blocks(const std::wstring &file_path,
                             const std::wstring &cm_path,
                             uint64_t file_size,
                             const std::wstring &snap_data_path) {
    HANDLE h_cm = CreateFileW(cm_path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_cm == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    LARGE_INTEGER cm_sz{};
    if (!GetFileSizeEx(h_cm, &cm_sz) || cm_sz.QuadPart < 0) {
        DWORD err = GetLastError();
        CloseHandle(h_cm);
        return error_from_win32(err);
    }
    std::vector<uint8_t> bitmap(static_cast<size_t>(cm_sz.QuadPart));
    if (!bitmap.empty() && !read_exact_handle(h_cm, bitmap.data(), bitmap.size())) {
        CloseHandle(h_cm);
        return EIO;
    }
    CloseHandle(h_cm);

    HANDLE h_src = CreateFileW(file_path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h_src == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    HANDLE h_dst = CreateFileW(snap_data_path.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_dst == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        CloseHandle(h_src);
        return error_from_win32(err);
    }

    std::vector<uint8_t> block_buf(COW_BLOCK_SIZE);
    int rc = 0;
    for (size_t byte_i = 0; byte_i < bitmap.size() && rc == 0; ++byte_i) {
        uint8_t b = bitmap[byte_i];
        if (b == 0) continue;
        for (uint8_t bit = 0; bit < 8; ++bit) {
            if ((b & (1u << bit)) == 0) continue;
            uint64_t block_idx = static_cast<uint64_t>(byte_i) * 8u + bit;
            uint64_t off = block_idx * COW_BLOCK_SIZE;
            if (off >= file_size) continue;
            uint32_t want = static_cast<uint32_t>(
                std::min<uint64_t>(COW_BLOCK_SIZE, file_size - off));

            OVERLAPPED ov = {0};
            ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFu);
            ov.OffsetHigh = static_cast<DWORD>(off >> 32);
            DWORD rd = 0;
            if (!ReadFile(h_src, block_buf.data(), want, &rd, &ov)) {
                DWORD err = GetLastError();
                if (err != ERROR_HANDLE_EOF) {
                    rc = error_from_win32(err);
                    break;
                }
                rd = 0;
            }
            if (rd < want) {
                std::memset(block_buf.data() + rd, 0, want - rd);
            }
            if (!write_all_handle(h_dst, &block_idx, sizeof(block_idx)) ||
                !write_all_handle(h_dst, &want, sizeof(want)) ||
                !write_all_handle(h_dst, block_buf.data(), want)) {
                rc = EIO;
                break;
            }
        }
    }

    CloseHandle(h_dst);
    CloseHandle(h_src);
    if (rc != 0)
        DeleteFileW(snap_data_path.c_str());
    return rc;
}

static int restore_dirty_blocks(HANDLE h_target, const std::wstring &snap_data_path) {
    HANDLE h_src = CreateFileW(snap_data_path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h_src == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return 0; // 兼容旧格式无 .snapdata 快照
        return error_from_win32(err);
    }

    LARGE_INTEGER total_sz{};
    if (!GetFileSizeEx(h_src, &total_sz) || total_sz.QuadPart < 0) {
        CloseHandle(h_src);
        return EIO;
    }

    std::vector<uint8_t> block_buf(COW_BLOCK_SIZE);
    uint64_t pos = 0;
    const uint64_t end = static_cast<uint64_t>(total_sz.QuadPart);
    int rc = 0;
    while (pos < end) {
        uint64_t block_idx = 0;
        uint32_t data_len = 0;
        if (end - pos < sizeof(block_idx) + sizeof(data_len) ||
            !read_exact_handle(h_src, &block_idx, sizeof(block_idx)) ||
            !read_exact_handle(h_src, &data_len, sizeof(data_len)) ||
            data_len > COW_BLOCK_SIZE) {
            rc = EIO;
            break;
        }
        pos += sizeof(block_idx) + sizeof(data_len);
        if (end - pos < data_len) {
            rc = EIO;
            break;
        }
        if (data_len > 0) {
            if (!read_exact_handle(h_src, block_buf.data(), data_len)) {
                rc = EIO;
                break;
            }
            pos += data_len;
            const uint64_t off = block_idx * COW_BLOCK_SIZE;
            OVERLAPPED ov = {0};
            ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFu);
            ov.OffsetHigh = static_cast<DWORD>(off >> 32);
            DWORD wr = 0;
            if (!WriteFile(h_target, block_buf.data(), data_len, &wr, &ov) || wr != data_len) {
                rc = error_from_win32(GetLastError());
                break;
            }
        }
    }

    CloseHandle(h_src);
    return rc;
}

// 读取元数据
static int load_meta(const std::wstring &meta_path, uint64_t *size,
                     uint32_t *attributes) {
    HANDLE h = CreateFileW(meta_path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());
    char buf[128] = {0};
    DWORD read;
    if (!ReadFile(h, buf, sizeof(buf) - 1, &read, nullptr)) {
        CloseHandle(h);
        return EIO;
    }
    CloseHandle(h);
    unsigned long long s = 0;
    unsigned long a = 0;
    if (sscanf(buf, "%llu %lu", &s, &a) < 1)
        return EIO;
    *size = (uint64_t)s;
    *attributes = (uint32_t)a;
    return 0;
}

int NtfsBackend::snapshot(const std::wstring &path,
                          const std::wstring &snapshot_name)
{
    std::lock_guard<std::mutex> cm_lk(cowmap_mu_);
    std::wstring fp = full_path(path);
    std::wstring cm_path = cowmap_path(fp);

    // 检查 cowmap 是否存在
    if (GetFileAttributesW(cm_path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return ENOENT;  // 非稀疏 COW 文件

    // 获取文件元数据
    FileStat st;
    int rc = stat(path, &st);
    if (rc != 0) return rc;

    // 创建快照目录
    std::wstring snap_root = root_path_;
    if (!snap_root.empty() && snap_root.back() != L'\\')
        snap_root.push_back(L'\\');
    snap_root += SNAP_DIR_PREFIX;
    if (GetFileAttributesW(snap_root.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(snap_root.c_str(), nullptr))
            return error_from_win32(GetLastError());
    }
    std::wstring sd = snap_root + L"\\" + snapshot_name;
    if (GetFileAttributesW(sd.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(sd.c_str(), nullptr))
            return error_from_win32(GetLastError());
    }

    // 创建子目录（如果 path 包含目录）
    size_t slash = path.rfind(L'\\');
    if (slash != std::wstring::npos) {
        std::wstring sub = path.substr(0, slash);
        std::wstring sub_dir = sd + L"\\" + sub;
        // 逐层创建目录
        size_t pos = 0;
        while ((pos = sub.find(L'\\', pos)) != std::wstring::npos) {
            std::wstring part = sd + L"\\" + sub.substr(0, pos);
            if (GetFileAttributesW(part.c_str()) == INVALID_FILE_ATTRIBUTES)
                CreateDirectoryW(part.c_str(), nullptr);
            pos++;
        }
        if (GetFileAttributesW(sub_dir.c_str()) == INVALID_FILE_ATTRIBUTES)
            CreateDirectoryW(sub_dir.c_str(), nullptr);
    }

    // 拷贝 cowmap
    std::wstring snap_cm = sd + L"\\" + path + COWMAP_SUFFIX;
    if (!CopyFileW(cm_path.c_str(), snap_cm.c_str(), FALSE))
        return error_from_win32(GetLastError());

    // 备份脏块数据，防止快照后再次覆写同块导致回滚内容损坏
    std::wstring snap_data = sd + L"\\" + path + SNAP_DATA_SUFFIX;
    rc = save_dirty_blocks(fp, cm_path, st.file_size, snap_data);
    if (rc != 0) return rc;

    // 保存元数据
    std::wstring meta_path = sd + L"\\" + path + SNAP_META_SUFFIX;
    return save_meta(meta_path, st.file_size, st.attributes);
}

int NtfsBackend::rollback(const std::wstring &path,
                          const std::wstring &snapshot_name)
{
    std::lock_guard<std::mutex> cm_lk(cowmap_mu_);
    std::wstring fp = full_path(path);
    std::wstring cm_path = cowmap_path(fp);
    std::wstring sd = snap_dir(root_path_, snapshot_name);
    std::wstring snap_cm = sd + L"\\" + path + COWMAP_SUFFIX;
    std::wstring snap_data = sd + L"\\" + path + SNAP_DATA_SUFFIX;
    std::wstring meta_path = sd + L"\\" + path + SNAP_META_SUFFIX;

    // 检查快照是否存在
    if (GetFileAttributesW(snap_cm.c_str()) == INVALID_FILE_ATTRIBUTES)
        return ENOENT;

    // 读取快照元数据
    uint64_t snap_size = 0;
    uint32_t snap_attrs = 0;
    int rc = load_meta(meta_path, &snap_size, &snap_attrs);
    if (rc != 0) return rc;

    // 恢复文件大小与脏块数据（先恢复数据再恢复 cowmap，确保一致）
    HANDLE h = CreateFileW(fp.c_str(),
                           FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return error_from_win32(GetLastError());

    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)snap_size;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN) || !SetEndOfFile(h)) {
        DWORD err = GetLastError();
        CloseHandle(h);
        return error_from_win32(err);
    }

    rc = restore_dirty_blocks(h, snap_data);
    if (rc != 0) {
        CloseHandle(h);
        return rc;
    }

    // 恢复文件属性
    if (snap_attrs) {
        FILE_BASIC_INFO basic = {0};
        basic.FileAttributes = snap_attrs;
        SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
    }

    CloseHandle(h);

    // 恢复 cowmap
    if (!CopyFileW(snap_cm.c_str(), cm_path.c_str(), FALSE))
        return error_from_win32(GetLastError());

    return 0;
}

/* ================================================================ */
/*  只读 / base_path                                                 */
/* ================================================================ */

bool NtfsBackend::is_readonly() const {
    return false;
}

std::wstring NtfsBackend::base_path() const {
    return root_path_;
}

/* ================================================================ */
/*  内部辅助                                                         */
/* ================================================================ */

std::wstring NtfsBackend::full_path(const std::wstring &relative) const {
    std::wstring result = root_path_;
    if (!relative.empty()) {
        if (!result.empty() && result.back() != L'\\')
            result += L'\\';
        result += relative;
    }
    // 对接近/超过 MAX_PATH 的绝对路径自动加长路径前缀，避免 Win32 260 字符截断
    if (result.size() >= 240 &&
        result.compare(0, 4, L"\\\\?\\") != 0 &&
        result.compare(0, 4, L"\\\\.\\") != 0) {
        if (result.size() >= 2 && result[0] == L'\\' && result[1] == L'\\') {
            result = L"\\\\?\\UNC\\" + result.substr(2);
        } else if (result.size() >= 3 && result[1] == L':' && result[2] == L'\\') {
            result = L"\\\\?\\" + result;
        }
    }
    return result;
}

HANDLE NtfsBackend::open_handle(const std::wstring &full, DWORD access,
                                DWORD creation, DWORD extra_flags) const
{
    return CreateFileW(
        full.c_str(),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        creation,
        extra_flags | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
}
