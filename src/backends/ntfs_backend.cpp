/**
 * @file ntfs_backend.cpp
 *
 * NtfsBackend 实现。
 * 使用 Win32 API CreateFile / ReadFile / WriteFile / FindFirstFile 等
 * 操作本地目录中的文件。
 */

#include "ntfs_backend.h"
#include <windows.h>
#include <fileapi.h>
#include <errno.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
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
    // 确保根路径末尾无反斜杠
    while (!root_path_.empty() && root_path_.back() == L'\\')
        root_path_.pop_back();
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
    HANDLE h = (HANDLE)fh;
    OVERLAPPED ov = {0};
    ov.Offset     = (DWORD)(offset & 0xFFFFFFFF);
    ov.OffsetHigh = (DWORD)(offset >> 32);

    DWORD dwRead = 0;
    if (!ReadFile(h, buf, (DWORD)size, &dwRead, &ov)) {
        DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF) {
            *bytes_read = 0;
            return 0;
        }
        return error_from_win32(err);
    }
    *bytes_read = dwRead;
    return 0;
}

int NtfsBackend::write(FileHandle fh, const void *buf, size_t size,
                       uint64_t offset, size_t *bytes_written)
{
    HANDLE h = (HANDLE)fh;
    OVERLAPPED ov = {0};
    ov.Offset     = (DWORD)(offset & 0xFFFFFFFF);
    ov.OffsetHigh = (DWORD)(offset >> 32);

    DWORD dwWritten = 0;
    if (!WriteFile(h, buf, (DWORD)size, &dwWritten, &ov))
        return error_from_win32(GetLastError());

    *bytes_written = dwWritten;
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
    std::wstring pattern = full_path(path);
    if (!pattern.empty() && pattern.back() != L'\\')
        pattern.push_back(L'\\');
    pattern += L'*';

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return 0;  // 空目录 = 无条目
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
    // 写入全零位图
    if (cowmap_bytes > 0) {
        std::vector<char> zeros((size_t)cowmap_bytes, 0);
        DWORD written;
        WriteFile(h_cm, zeros.data(), (DWORD)zeros.size(), &written, nullptr);
    }
    CloseHandle(h_cm);

    *out = (FileHandle)h;
    return 0;
}

int NtfsBackend::query_block(const std::wstring &path, uint64_t block_index,
                             bool *written)
{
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
    SetFilePointerEx(h, li, nullptr, FILE_BEGIN);

    uint8_t byte_val = 0;
    DWORD read;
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

    // 读-改-写
    uint8_t byte_val = 0;
    DWORD read;
    if (!ReadFile(h, &byte_val, 1, &read, nullptr) || read != 1) {
        byte_val = 0;
    }
    byte_val |= bit_mask;

    li.QuadPart = (LONGLONG)byte_idx;
    SetFilePointerEx(h, li, nullptr, FILE_BEGIN);
    DWORD written;
    if (!WriteFile(h, &byte_val, 1, &written, nullptr)) {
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

// 快照元数据文件后缀
static constexpr const wchar_t *SNAP_META_SUFFIX = L".meta";

// 快照目录前缀
static constexpr const wchar_t *SNAP_DIR_PREFIX = L".snapshots";

// 获取快照目录路径
static std::wstring snap_dir(const std::wstring &base, const std::wstring &name) {
    return base + L"\\" + SNAP_DIR_PREFIX + L"\\" + name;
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
    DWORD written;
    WriteFile(h, buf, (DWORD)len, &written, nullptr);
    CloseHandle(h);
    return 0;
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
    std::wstring snap_root = root_path_ + L"\\" + SNAP_DIR_PREFIX;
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
    std::wstring parent_dir = sd;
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

    // 保存元数据
    std::wstring meta_path = sd + L"\\" + path + SNAP_META_SUFFIX;
    return save_meta(meta_path, st.file_size, st.attributes);
}

int NtfsBackend::rollback(const std::wstring &path,
                          const std::wstring &snapshot_name)
{
    std::wstring fp = full_path(path);
    std::wstring cm_path = cowmap_path(fp);
    std::wstring sd = snap_dir(root_path_, snapshot_name);
    std::wstring snap_cm = sd + L"\\" + path + COWMAP_SUFFIX;
    std::wstring meta_path = sd + L"\\" + path + SNAP_META_SUFFIX;

    // 检查快照是否存在
    if (GetFileAttributesW(snap_cm.c_str()) == INVALID_FILE_ATTRIBUTES)
        return ENOENT;

    // 读取快照元数据
    uint64_t snap_size = 0;
    uint32_t snap_attrs = 0;
    int rc = load_meta(meta_path, &snap_size, &snap_attrs);
    if (rc != 0) return rc;

    // 恢复 cowmap
    if (!CopyFileW(snap_cm.c_str(), cm_path.c_str(), FALSE))
        return error_from_win32(GetLastError());

    // 恢复文件大小（截断或扩展）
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

    // 恢复文件属性
    if (snap_attrs) {
        FILE_BASIC_INFO basic = {0};
        basic.FileAttributes = snap_attrs;
        SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
    }

    CloseHandle(h);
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
    // 如果 relative 为空，直接返回 root
    if (relative.empty())
        return root_path_;

    std::wstring result = root_path_;
    result += L'\\';
    result += relative;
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
