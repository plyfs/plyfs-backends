/**
 * @file git_backend.cpp
 *
 * GitBackend 实现（Backend 适配 + 路径映射层）。
 *
 * 读路径：
 *   stat/open → resolve_path(FetchForAccess)，缺失 promisor 叶子获取元数据
 *   readdir   → 本地查询；产品删除过滤先于对象解析和获取
 *   read         → open 时记录的 blob SHA → read_object（整解）→ 切区间
 *   并发：ObjectStore 只读（局部缓冲），与 ArchiveBackend 同约定。
 */

#include "git_backend.h"
#include <windows.h>
#include <cerrno>
#include <cstring>
#include <algorithm>

namespace {

/// 相对路径规范化：统一分隔符为 '\\' + 去尾部斜杠
std::wstring normalize_rel_path(const std::wstring &p) {
    std::wstring out;
    out.reserve(p.size());
    for (wchar_t c : p)
        out.push_back(c == L'/' ? L'\\' : c);
    while (!out.empty() && out.back() == L'\\')
        out.pop_back();
    return out;
}

/// 递归收集登记目录下的相对路径（每个文件 = 一条删除记录）
void collect_deleted_recursive(const std::wstring &dir, const std::wstring &rel,
                               std::set<std::wstring> *out) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        std::wstring child = rel.empty() ? fd.cFileName : rel + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            collect_deleted_recursive(full, child, out);
        else
            out->insert(child);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

} // namespace

GitBackend::GitBackend(const std::wstring &repo_path, bool use_checkout_time)
    : use_checkout_time_(use_checkout_time) {
    store_ = gitfs::GitObjectStore::open(repo_path);
    loaded_ = store_ && store_->is_loaded();
    // D1：mtime = 挂载时系统时间快照（一次 checkout 的写入时刻语义）
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    mount_time_ = (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    load_deleted_paths(repo_path);
}

/// 加载虚拟删除登记表：<gitdir>/../meta/deleted/**（普通 git 仓库无此目录）
void GitBackend::load_deleted_paths(const std::wstring &repo_path) {
    std::wstring base = repo_path;
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/'))
        base.pop_back();
    size_t slash = base.find_last_of(L'\\');
    if (slash == std::wstring::npos)
        return;
    std::wstring data_root = base.substr(0, slash);
    collect_deleted_recursive(data_root + L"\\meta\\deleted", L"", &deleted_paths_);
}

/// 该相对路径是否被用户在视图中删除（删除记录 → 内容源不再提供）
bool GitBackend::is_deleted(const std::wstring &path) const {
    if (deleted_paths_.empty())
        return false;
    return deleted_paths_.count(normalize_rel_path(path)) > 0;
}

// D4'（§8.7 定案）：gitlink = 空目录投影。resolve_path 对 gitlink 返回
// ENOTSUP（无法与"路径不存在"区分），用 gitlink_sha 判定后按目录暴露，
// 使挂载视图内子模块呈现为空目录（可进入、可被 submodule update 实体化）。
static void stat_as_gitlink_dir(FileStat *out, uint64_t mount_time) {
    out->file_size = 0;
    out->alloc_size = 0;
    out->creation_time = mount_time;
    out->last_access_time = mount_time;
    out->last_write_time = mount_time;
    out->attributes = FILE_ATTRIBUTE_DIRECTORY;
    out->is_directory = true;
}

int GitBackend::stat(const std::wstring &path, FileStat *out) {
    if (!loaded_)
        return EIO;
    if (is_deleted(path))   // 虚拟删除登记：内容源不再提供该路径
        return ENOENT;
    gitfs::GitPathResult r;
    uint64_t checkout = 0;
    int rc = store_->resolve_path(path, &r, gitfs::MissingBlobPolicy::FetchForAccess,
                                  use_checkout_time_ ? &checkout : nullptr);
    if (rc == ENOTSUP) {
        std::string sha;
        if (store_->gitlink_sha(path, &sha) == 0) {
            stat_as_gitlink_dir(out, mount_time_);
            return 0;
        }
    }
    if (rc != 0)
        return rc;
    out->file_size = r.is_dir ? 0 : r.size;
    out->alloc_size = out->file_size;
    const auto stamp = checkout && !r.is_dir ? checkout : mount_time_;
    out->creation_time = stamp;
    out->last_access_time = mount_time_;
    out->last_write_time = stamp;
    out->attributes = r.is_dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    out->is_directory = r.is_dir;
    return 0;
}

int GitBackend::open(const std::wstring &path, FileHandle *out, bool writeable) {
    if (writeable)
        return EROFS;   // 只读视图
    if (!loaded_)
        return EIO;
    if (is_deleted(path))   // 虚拟删除登记：内容源不再提供该路径
        return ENOENT;
    gitfs::GitPathResult r;
    int rc = store_->resolve_path(path, &r, gitfs::MissingBlobPolicy::FetchForAccess);
    if (rc == ENOTSUP) {
        std::string sha;
        if (store_->gitlink_sha(path, &sha) == 0)
            return EISDIR;   // D4'：gitlink 空目录投影，不可作文件打开
    }
    if (rc != 0)
        return rc;
    if (r.is_dir)
        return EISDIR;
    // FileHandle = 持有的 blob SHA（new std::string，close 时 delete）
    *out = new std::string(r.sha_hex);
    return 0;
}

int GitBackend::read(FileHandle fh, void *buf, size_t size, uint64_t offset,
                     size_t *bytes_read) {
    *bytes_read = 0;
    if (!fh)
        return EINVAL;
    const std::string &sha = *static_cast<std::string *>(fh);
    // 共享视图：对象缓存命中零拷贝（分块读不重复解压——基准实测重复整解
    // 大文件分块吞吐仅 3.4MB/s，见 docs/FastGit.md §8.2）
    gitfs::GitObjectType t;
    std::shared_ptr<const std::vector<uint8_t>> view;
    int rc = store_->read_blob_view(sha, &t, &view);
    if (rc != 0)
        return rc;
    if (offset >= view->size())
        return 0;   // 越界 = EOF
    size_t end = (size_t)std::min<uint64_t>(offset + size, view->size());
    size_t n = end - (size_t)offset;
    std::memcpy(buf, view->data() + offset, n);
    *bytes_read = n;
    return 0;
}

int GitBackend::close(FileHandle fh) {
    delete static_cast<std::string *>(fh);
    return 0;
}

int GitBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!loaded_)
        return EIO;
    gitfs::GitPathResult r;
    uint64_t checkout = 0;
    int rc = store_->resolve_path(path, &r, gitfs::MissingBlobPolicy::LocalOnly,
                                  use_checkout_time_ ? &checkout : nullptr);
    if (rc == ENOTSUP) {
        // D4'：gitlink 路径 = 空目录（子模块内部不可见，由 submodule update
        // 实体化后接管）
        std::string sha;
        if (store_->gitlink_sha(path, &sha) == 0) {
            out->clear();
            return 0;
        }
    }
    if (rc != 0)
        return rc;
    if (!r.is_dir)
        return ENOTDIR;
    std::string cache_key = r.sha_hex;
    // A new HEAD may reuse the very same subtree. Never return timestamps
    // cached for the previous checkout with that tree's directory entries.
    if (checkout) cache_key += ":" + std::to_string(checkout);
    if (!deleted_paths_.empty()) {
        cache_key.push_back('\0');
        cache_key += gitfs::wide_to_utf8(normalize_rel_path(path));
    }
    {
        std::shared_lock<std::shared_mutex> lk(dir_cache_mutex_);
        auto it = dir_cache_.find(cache_key);
        if (it != dir_cache_.end()) {
            *out = *it->second;
            return 0;
        }
    }

    std::shared_ptr<const std::vector<gitfs::GitTreeEntry>> entries_ptr;
    rc = store_->read_tree_shared(r.sha_hex, &entries_ptr);
    if (rc != 0)
        return rc;
    const auto &entries = *entries_ptr;
    if (use_checkout_time_ && deleted_paths_.empty())
        store_->prime_packed_stats(entries);

    auto built = std::make_shared<std::vector<DirEntry>>();
    built->reserve(entries.size());
    bool all_statted = true;
    for (const auto &e : entries) {
        DirEntry de;
        de.name = gitfs::utf8_to_wide(e.name);
        // 虚拟删除登记：被删路径不再出现在目录项里（跨卸载保持删除语义）
        if (is_deleted(path.empty() ? de.name : path + L"\\" + de.name))
            continue;
        de.creation_time = mount_time_;
        de.last_access_time = mount_time_;
        de.last_write_time = mount_time_;
        if (e.is_dir() || e.is_gitlink()) {
            // gitlink 与目录同投影（D4'：空目录，size 0）
            de.attributes = FILE_ATTRIBUTE_DIRECTORY;
            de.file_size = 0;
        } else {
            de.attributes = FILE_ATTRIBUTE_NORMAL;
            if (checkout) de.creation_time = de.last_write_time = checkout;
            // D4：gitlink 的条目 SHA 指向子模块 commit，通常不在本仓库对象库，
            // stat_object 失败时 size 留 0（readdir 仍列出条目）
            gitfs::GitObjectType t;
            uint64_t sz = 0;
            if (store_->stat_object(e.sha_hex, &t, &sz) == 0)
                de.file_size = sz;
            else
                all_statted = false;   // SL-7 A19: 缺块未取齐不固化到 DirEntry 缓存
        }
        built->push_back(std::move(de));
    }
    if (all_statted) {
        std::unique_lock<std::shared_mutex> lk(dir_cache_mutex_);
        if (dir_cache_.size() >= kDirCacheMax)
            dir_cache_.clear();
        dir_cache_[std::move(cache_key)] = built;
    }
    *out = *built;
    return 0;
}
