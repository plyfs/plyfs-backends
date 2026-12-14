/**
 * @file git_backend.h
 *
 * GitBackend — 裸 git 仓库只读后端（gitfs，MIT）。
 *
 * 挂载 .git 仓库后，文件系统视图 = HEAD 的 commit 树展开：
 *   - tree 对象 = 目录（readdir 惰性展开，每目录一次对象读）
 *   - blob 对象 = 文件（stat 只解对象头拿 size；read 懒加载整解）
 *   - HEAD/ref 变更（切分支）→ 下次操作重新 resolve_head → 视图即时切换，
 *     零物化（重操作免文件系统）。
 *
 * 语义决策（docs/FastGit/FastGit-vfs-implementation.md §4，2026-08-11 用户确认）：
 *   D1 mtime = 挂载时系统时间快照（模拟 checkout 写入时刻，挂载期内稳定）
 *   D3 大小写碰撞 = readdir 全暴露 + 查找先精确后大小写不敏感回退
 *   D4 gitlink = readdir 列出但 stat/open 报 ENOTSUP；symlink = 按普通
 *      只读文件暴露 blob 内容（目标路径文本）
 *
 * 与 ArchiveBackend 同约定：is_loaded() 供插件工厂判定；写操作全 EROFS。
 */

#pragma once
#include "vfsbridge/backend.h"
#include "git_object_store.h"
#include <memory>
#include <set>
#include <shared_mutex>
#include <string>
#include <unordered_map>

class GitBackend : public Backend {
public:
    explicit GitBackend(const std::wstring &repo_path, bool use_checkout_time = false);
    ~GitBackend() override = default;

    // --- Backend 接口实现 ---
    int stat(const std::wstring &path, FileStat *out) override;
    int open(const std::wstring &path, FileHandle *out, bool writeable = false) override;
    int create(const std::wstring &, uint32_t, FileHandle *) override { return EROFS; }
    int read(FileHandle fh, void *buf, size_t size, uint64_t offset,
             size_t *bytes_read) override;
    int write(FileHandle, const void *, size_t, uint64_t, size_t *) override { return EROFS; }
    int close(FileHandle fh) override;
    int readdir(const std::wstring &path, std::vector<DirEntry> *out) override;
    int mkdir(const std::wstring &) override { return EROFS; }
    int unlink(const std::wstring &) override { return EROFS; }
    int rmdir(const std::wstring &) override { return EROFS; }
    int rename(const std::wstring &, const std::wstring &) override { return EROFS; }
    bool is_readonly() const override { return true; }
    std::wstring base_path() const override {
        return store_ ? store_->base_path() : L"";
    }
    int create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) override { return EROFS; }
    int query_block(const std::wstring &, uint64_t, bool *) override { return EROFS; }
    int mark_block(const std::wstring &, uint64_t) override { return EROFS; }
    int snapshot(const std::wstring &, const std::wstring &) override { return EROFS; }
    int rollback(const std::wstring &, const std::wstring &) override { return EROFS; }

    bool is_loaded() const { return loaded_; }

private:
    /// 虚拟删除登记表（FastGit 数据根布局：<gitdir>/../meta/deleted/**，
    /// 每个**空文件**代表一条"该相对路径被用户在视图中删除"的记录）。
    ///
    /// 约定说明（产品侧写入方：src/gitfs/mount.cpp；本插件为独立 DLL，
    /// 不能反向依赖 gitfs，故格式在此就地声明并双向注释）：
    ///   - 登记表放在**虚拟化层**（数据根 meta/），不放在内容层（cow/）：
    ///     cow 是视图的只读数据源，放记账会泄漏成用户可见的 `*.wh` 文件，
    ///     且内容层不解释白障 → 被删文件在重挂后复活（FG-W4 D6）；
    ///   - 被登记的路径**不再由内容源提供**（readdir/stat/open 都报不存在），
    ///     删除语义因此跨卸载保持。
    /// 普通 git 仓库没有该目录 → 集合为空，行为与从前一致。
    void load_deleted_paths(const std::wstring &repo_path);
    bool is_deleted(const std::wstring &path) const;

    std::unique_ptr<gitfs::GitObjectStore> store_;
    bool loaded_ = false;
    uint64_t mount_time_ = 0;   // D1：挂载时系统时间快照（FILETIME 100ns/1601）
    // CowGit's fresh detached lower can date files from the local checkout
    // rather than the later mount. No commit author/committer dates are used.
    bool use_checkout_time_ = false;
    std::set<std::wstring> deleted_paths_;

    static constexpr size_t kDirCacheMax = 16384u;
    mutable std::shared_mutex dir_cache_mutex_;
    std::unordered_map<std::string, std::shared_ptr<const std::vector<DirEntry>>> dir_cache_;
};
