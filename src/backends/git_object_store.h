/**
 * @file git_object_store.h
 *
 * GitObjectStore — 裸 git 仓库对象库（gitfs 数据源，MIT）。
 *
 * M1 范围：loose object（objects/xx/yyyy...，zlib("type size\0"+内容)）
 *   + 引用解析（HEAD / refs/heads/* / packed-refs / detached）。
 * M3-1：pack 回退已实现（PackStore，见 git_pack.h）—— loose miss 后查
 *   objects/pack/*.idx，OFS/REF delta 链解析到最终内容，解压结果进 LRU。
 *
 * 字节布局依据：docs/FastGit/FastGit-vfs-implementation.md §1（2026-08-10 实测验证，
 * 自研解析器重建对象 SHA 与 git cat-file 逐一一致）。
 *
 * 许可证：MIT（zlib 为 zlib license，运行时动态加载 zlib1.dll，可选降级）。
 */

#pragma once
#include "gitfs/git_process.h"
#include "git_shared_cache.h"
#include <atomic>
#include <array>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "git_pack.h"

namespace gitfs {

/// git 对象类型（与 loose/pack header 的 type 字段对应）
enum class GitObjectType { Commit, Tree, Blob, Tag, Unknown };

/// 递归 tree 差集变更类型（AS-1b）
enum class TreeDiffKind { Added, Deleted, Modified };

/// 递归 tree 差集条目（相对仓库根，'/' 分隔，UTF-8 原始字节）
struct TreeDiffEntry {
    TreeDiffKind kind = TreeDiffKind::Modified;
    std::string path;
    std::string old_sha;
    std::string new_sha;
    uint32_t old_mode = 0;
    uint32_t new_mode = 0;
};

/// 目录枚举只查本地；具体路径访问可获取 promisor 仓库的缺失叶子 blob。
enum class MissingBlobPolicy { LocalOnly, FetchForAccess };

/// 实例级获取上限：LocalOnly 覆盖所有对象及叶子元数据路径，不发起 Git 请求。
enum class ObjectFetchPolicy { LocalOnly, AllowFetch };

/// tree 条目（字节布局：<mode ASCII> <name>\0<20B raw SHA>）
struct GitTreeEntry {
    uint32_t mode = 0;      // 100644 普通 / 100755 可执行 / 120000 symlink /
                            // 40000 目录 / 160000 gitlink（八进制字面量）
    std::string name;       // 原始 UTF-8 字节（git 文件名规范，任意字节）
    std::string sha_hex;    // 40 hex
    bool is_dir() const { return mode == 040000; }
    bool is_symlink() const { return mode == 0120000; }
    bool is_gitlink() const { return mode == 0160000; }
};

/// 路径解析结果（stat/open/readdir 共享）
struct GitPathResult {
    GitObjectType type = GitObjectType::Unknown;
    std::string sha_hex;      // 该路径对应对象的 40-hex（目录 = tree SHA）
    uint64_t size = 0;        // blob/symlink：对象头 size（无需整解）
    bool is_dir = false;
};

/// UTF-8 <-> 宽字符转换（git 文件名按 UTF-8 字节存，VFS 层用宽字符）
std::wstring utf8_to_wide(const std::string &s);
std::string wide_to_utf8(const std::wstring &w);

/**
 * GitObjectStore — 只读对象库。
 *
 * open 失败（非仓库 / zlib1.dll 不可用）返回 nullptr；is_loaded() 供插件
 * 工厂按 ArchiveBackend 同款约定判定。所有方法线程安全（只读 + 局部缓冲）。
 */
class GitObjectStore {
public:
    /// path = 仓库根（含 HEAD/objects 的裸仓库根 或 工作树根 .git）。
    static std::unique_ptr<GitObjectStore> open(const std::wstring &path,
        const std::vector<ProcessEnvironmentEdit> &environment = {},
        ObjectFetchPolicy policy = ObjectFetchPolicy::AllowFetch);

    bool is_loaded() const { return loaded_; }

    /// 按 40-hex SHA 读对象原始内容（loose → pack 回退，M3-1）。
    /// @param type [out] 对象实际类型（delta 解出后为目标类型）
    /// @param out  [out] payload（不含 "type size\0" 头部）
    /// @return 0 成功；ENOENT 对象不存在；EIO 损坏；ENOTSUP zlib 不可用
    int read_object(const std::string &hex_sha, GitObjectType *type,
                    std::vector<uint8_t> *out);

    /// 读对象解压内容的**共享视图**（内部 LRU 缓存，命中零拷贝）。
    ///
    /// 背景（docs/FastGit.md §8.2 基准，2026-08-12）：GitBackend::read
    /// 按 64KB 分块调用，若每块都整解，大文件分块读吞吐 3.4MB/s（整解 1060x 放大，
    /// 基准实测）——必须缓存"解压结果"而非"压缩字节"。缓存按对象 SHA 键控、
    /// 容量上限 LRU 淘汰，视图只读（shared_ptr<const>），多 handle 共享。
    ///
    /// M4-1：对象缺失（loose + pack miss）且仓库为 partial clone（promisor
    /// remote）→ 回退 `git cat-file`（git 触发 lazy fetch 按需下载），
    /// 成功结果进缓存。非 promisor 仓库 miss 保持 ENOENT（零额外开销）。
    ///
    /// @return 0 成功（view 指向缓存内对象）；ENOENT；EIO；ENOTSUP
    int read_blob_view(const std::string &hex_sha, GitObjectType *type,
                       std::shared_ptr<const std::vector<uint8_t>> *view);

    /// 仅查本地对象头部（type + 解压后 size），不触发获取或整解 blob 内容。
    int stat_object(const std::string &hex_sha, GitObjectType *type, uint64_t *size);

    // Batch hint for detached directory listings. Never fetch missing objects.
    void prime_packed_stats(const std::vector<GitTreeEntry> &entries);

    /// 解析 HEAD → commit SHA（HEAD 文件 / refs/heads/* / packed-refs / detached）。
    /// 每次调用重读 ref 文件（视图切换 = 改 HEAD/ref 即刻生效，零物化）。
    // A detached HEAD's local write time belongs to the same observation
    // as commit_hex. Symbolic refs have no such checkout time.
    int resolve_head(std::string *commit_hex, uint64_t *detached_time = nullptr);

    /// commit 对象 → 根 tree SHA。
    int commit_tree(const std::string &commit_hex, std::string *tree_hex);

    /// 读 tree 对象 → 展开条目（目录枚举；内部走 AS-1a 内容寻址 tree LRU 缓存）。
    int read_tree(const std::string &tree_sha, std::vector<GitTreeEntry> *out);

    /// AS-1a：零拷贝共享 tree 条目视图（推荐热路径使用）。
    int read_tree_shared(const std::string &tree_sha,
                         std::shared_ptr<const std::vector<GitTreeEntry>> *out);

    /// AS-1b：SHA 剪枝递归计算两棵 tree 的路径级差集（tree_a=""/tree_b="" 视为空树；
    /// 结果 >= git diff --name-only -z --no-renames 真值集；可选顺手收集缺失 blob SHA）。
    int diff_trees(const std::string &tree_a, const std::string &tree_b,
                   std::vector<TreeDiffEntry> *out, std::string *err = nullptr,
                   std::vector<std::string> *missing_blobs_out = nullptr);

    /// AS-1e：promisor 仓库批量 lazy fetch（单进程 `git cat-file --batch` 写入缓存）。
    int fetch_lazy_batch(const std::vector<std::string> &hex_shas,
                         size_t *fetched_out = nullptr);

    uint64_t tree_cache_hits() const noexcept { return tree_cache_hits_.load(std::memory_order_relaxed); }
    uint64_t tree_cache_misses() const noexcept { return tree_cache_misses_.load(std::memory_order_relaxed); }
    uint64_t stat_cache_hits() const noexcept { return stat_cache_hits_.load(std::memory_order_relaxed); }
    uint64_t stat_cache_misses() const noexcept { return stat_cache_misses_.load(std::memory_order_relaxed); }
    uint64_t pack_window_cache_hits() const { return packs_ ? packs_->window_cache_hits() : 0; }
    uint64_t pack_window_cache_misses() const { return packs_ ? packs_->window_cache_misses() : 0; }

    /// 相对路径（\ 分隔，首字符非 \）→ 对象。空路径 = 根（HEAD tree）。
    /// 大小写规则（D3 决策）：先精确匹配（区分大小写），无精确时大小写
    /// 不敏感回退 —— 碰撞条目各自可达，超越 NTFS 物理坍缩。
    /// policy 仅控制已存在 commit/tree 中的缺失叶子 blob；默认不获取。
    /// FetchForAccess 在 promisor 叶子 ENOENT 时用 cat-file -s 获取后重查，
    /// 元数据路径不接收完整 payload；获取失败返回 EIO，后续访问可重试。
    /// @return 0 成功；ENOENT；ENOTDIR 中间段是文件；ENOTSUP gitlink；
    ///         EIO/EINVAL 仓库损坏
    int resolve_path(const std::wstring &path, GitPathResult *out,
                     MissingBlobPolicy policy = MissingBlobPolicy::LocalOnly,
                     uint64_t *detached_time = nullptr);

    /// gitlink（子模块，mode 160000）识别：路径命中 gitlink 条目时输出
    /// 其 commit SHA（父仓库记录的版本）。resolve_path 对 gitlink 返回
    /// ENOTSUP 无法区分"gitlink"与"路径不存在"，enable 转换必须区分
    /// （§8.7：gitlink 目录干净删 / 脏移 cow）。
    /// @return 0 命中 gitlink（sha 输出）；ENOENT 路径不存在；
    ///         ENOTDIR 中间段是文件；其他 仓库损坏
    int gitlink_sha(const std::wstring &path, std::string *sha_hex);

    const std::wstring &base_path() const { return repo_dir_; }

    /// FG-N6 (AS-2)：L2 节点共享对象缓存只读观测计数
    bool l2_enabled() const { return l2_cache_ && l2_cache_->is_enabled(); }
    uint64_t l2_hits() const { return l2_hits_.load(std::memory_order_relaxed); }
    uint64_t l2_misses() const { return l2_misses_.load(std::memory_order_relaxed); }
    uint64_t l2_puts() const { return l2_puts_.load(std::memory_order_relaxed); }
    uint64_t l2_errors() const { return l2_errors_.load(std::memory_order_relaxed); }
    uint64_t l0_blob_decompresses() const { return l0_blob_decompresses_.load(std::memory_order_relaxed); }
    const std::string &primary_repo_key() const { return primary_repo_key_; }

private:
    ObjectFetchPolicy fetch_policy_ = ObjectFetchPolicy::AllowFetch; // open 时固定，不在读取期间切换。
    std::vector<ProcessEnvironmentEdit> git_environment_; // open时固定的子进程策略，不改父环境。
    std::wstring repo_dir_;      // 仓库/worktree gitdir（含 HEAD）
    std::wstring common_dir_;    // 公共 gitdir（含 objects/packed-refs；普通仓库 == repo_dir_，worktree 解析 commondir）
    std::string primary_repo_key_;
    std::unique_ptr<FgocClient> l2_cache_;
    bool loaded_ = false;
    bool promisor_ = false;      // partial clone（remote.origin.promisor=true，
                                 // open 时解析 .git/config；M4-1 lazy fetch 开关）

    /// pack 只读访问（M3-1：loose miss 回退；open 时创建，内容懒加载）
    std::unique_ptr<PackStore> packs_;

    /// FG-N5.2：alternates 只读对象库（objects/info/alternates，BFS 深度 <= 5）
    struct AlternateObjectDir {
        std::wstring objects_dir;
        std::string repo_key;
        std::unique_ptr<PackStore> packs;
    };
    std::vector<AlternateObjectDir> alternates_;

    /// FG-N5.2：递归加载 objects/info/alternates（支持相对路径、引号、注释与环路去重）。
    void load_alternates(const std::wstring &primary_objects_dir);

    /// 读指定 objects 目录的 loose 对象文件原始压缩字节（objects/<sha[0:2]>/<sha[2:]>）。
    static int read_loose_from_dir(const std::wstring &objects_dir,
                                   const std::string &hex_sha,
                                   std::vector<uint8_t> *comp);

    /// 读 loose 对象文件原始压缩字节（objects/<sha[0:2]>/<sha[2:]>）。
    int read_loose_file(const std::string &hex_sha, std::vector<uint8_t> *comp);

    /// partial clone 按需获取（M4-1）：`git cat-file blob` 触发 lazy fetch。
    /// @return 0 成功（结果已进缓存）；EIO 获取失败（离线/传输不支持）
    int fetch_lazy(const std::string &hex_sha, GitObjectType *type,
                   std::shared_ptr<const std::vector<uint8_t>> *view);

    /// SL-7 A5：只接收十进制大小，补齐对象后重查本地；不插入 blob LRU。
    int fetch_blob_metadata(const std::string &hex_sha, GitObjectType *type, uint64_t *size);

    // ---- 解压内容 LRU 缓存（read_blob_view；线程安全：cache_mutex_ 保护）----
    struct BlobCacheEntry {
        GitObjectType type = GitObjectType::Unknown;
        size_t bytes = 0;
        std::shared_ptr<const std::vector<uint8_t>> data;
    };
    static constexpr size_t kCacheMaxBytes = 256 * 1024 * 1024;   // 上限 256MB
    mutable std::mutex cache_mutex_;
    std::list<std::pair<std::string, BlobCacheEntry>> cache_lru_;   // 前端 = 最近使用
    std::unordered_map<std::string,
                       std::list<std::pair<std::string, BlobCacheEntry>>::iterator>
        cache_map_;
    size_t cache_bytes_ = 0;

    /// 缓存插入（超上限淘汰 LRU 尾部；调用方持锁）
    void cache_insert(const std::string &sha, GitObjectType type,
                      std::shared_ptr<const std::vector<uint8_t>> data);
    /// 缓存命中（移到 LRU 前端；调用方持锁）
    bool cache_lookup(const std::string &sha, GitObjectType *type,
                      std::shared_ptr<const std::vector<uint8_t>> *view);

    // ---- AS-1a / FG-N4.2a：Tree(O(1)查找索引) / Commit / Stat(32分片) / HEAD 缓存 ----
    struct TreeLookupData {
        std::shared_ptr<const std::vector<GitTreeEntry>> entries;
        std::unordered_map<std::string, size_t> exact_map;
        std::unordered_map<std::wstring, size_t> icase_map;
    };
    struct TreeCacheEntry {
        size_t bytes = 0;
        std::shared_ptr<const TreeLookupData> lookup;
    };
    size_t tree_cache_max_bytes_ = 64u * 1024u * 1024u;
    mutable std::mutex tree_cache_mutex_;
    std::list<std::pair<std::string, TreeCacheEntry>> tree_cache_lru_;
    std::unordered_map<std::string,
                       std::list<std::pair<std::string, TreeCacheEntry>>::iterator>
        tree_cache_map_;
    size_t tree_cache_bytes_ = 0;

    int read_tree_indexed(const std::string &tree_sha,
                          std::shared_ptr<const TreeLookupData> *out);
    static const GitTreeEntry *lookup_segment(const TreeLookupData &lookup,
                                              const std::wstring &seg_w);

    struct StatCacheEntry {
        GitObjectType type = GitObjectType::Unknown;
        uint64_t size = 0;
    };
    static constexpr size_t kCommitTreeCacheMax = 16384u;
    static constexpr size_t kStatCacheMax = 262144u;
    static constexpr size_t kStatShards = 32u;
    struct StatShard {
        mutable std::shared_mutex mutex;
        std::unordered_map<std::string, StatCacheEntry> map;
    };
    mutable std::shared_mutex commit_tree_mutex_;
    std::unordered_map<std::string, std::string> commit_tree_cache_;
    std::array<StatShard, kStatShards> stat_shards_;
    static size_t stat_shard_idx(const std::string &sha);
    void stat_cache_put(const std::string &sha, GitObjectType type, uint64_t size);

    struct FileStamp {
        bool exists = false;
        uint64_t size = 0;
        uint64_t mtime = 0;
        bool operator==(const FileStamp &o) const noexcept {
            return exists == o.exists && size == o.size && mtime == o.mtime;
        }
    };
    mutable std::mutex head_cache_mutex_;
    bool head_cache_valid_ = false;
    FileStamp head_file_stamp_{};
    std::wstring head_ref_path_;
    FileStamp head_ref_stamp_{};
    bool head_uses_packed_ = false;
    FileStamp packed_refs_stamp_{};
    std::string head_cached_commit_;

    mutable std::atomic<uint64_t> tree_cache_hits_{0};
    mutable std::atomic<uint64_t> tree_cache_misses_{0};
    mutable std::atomic<uint64_t> stat_cache_hits_{0};
    mutable std::atomic<uint64_t> stat_cache_misses_{0};
    mutable std::atomic<uint64_t> l2_hits_{0};
    mutable std::atomic<uint64_t> l2_misses_{0};
    mutable std::atomic<uint64_t> l2_puts_{0};
    mutable std::atomic<uint64_t> l2_errors_{0};
    mutable std::atomic<uint64_t> l0_blob_decompresses_{0};

    int diff_trees_rec(const std::string &prefix, const std::string &tree_a,
                       const std::string &tree_b, std::vector<TreeDiffEntry> *out,
                       std::vector<std::string> *missing_blobs_out);
};

} // namespace gitfs
