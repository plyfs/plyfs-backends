/**
 * @file git_pack.h
 *
 * PackStore — git pack 文件只读访问（M3-1：pack + idx 解析，MIT）。
 *
 * 背景（docs/FastGit.md §9.1）：大仓库 loose 对象数万级，逐文件
 * I/O 是冷缓存瓶颈；git gc/repack 后对象全部落在 .git/objects/pack/*.pack
 * （+ 同前缀 *.idx 索引）。本类直接从 pack 读取，**不经 unpack-objects 展开**
 * ——零物化、按需解压，与 GitObjectStore 的 256MB LRU 解压缓存配合。
 *
 * 格式依据 ms-git 源码（只读参考，未修改第三方代码）：
 *   - pack 头：packfile.c PACK_SIGNATURE 0x5041434b + version 2 + 对象数
 *   - 对象头变长编码：unpack-objects.c:537-551
 *   - OFS_DELTA 负偏移：unpack-objects.c:465-477
 *   - idx v1/v2 二分：packfile.c bsearch_pack(:2012)/nth_packed_object_offset(:2074)
 *   - patch_delta 指令流：patch-delta.c:15-120
 *
 * 线程安全：索引只在 miss 后追加发布，pack 地址保持稳定；查询只短暂持有
 * 索引共享锁。句柄懒打开单独同步，读取使用 OVERLAPPED 显式偏移并发进行。
 */

#pragma once
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace gitfs {

// git 对象类型（git_object_store.h 定义；scoped enum 可前置声明，
// 避免 git_object_store.h ↔ git_pack.h 循环 include）
enum class GitObjectType;

/// 单个 pack 的内部表示（实现细节；idx 字节 + 懒打开 pack 句柄）
struct PackFile {
    uint32_t id = 0;            // PackStore 内部唯一编号
    std::wstring idx_path;      // 完整 .idx 路径
    std::wstring pack_path;     // 同名 .pack
    std::vector<uint8_t> idx;   // 发布后只读
    int version = 0;            // 1 / 2
    uint32_t count = 0;         // 对象数（fanout[255]）
    std::mutex handle_mutex;   // 仅句柄首次打开或失败重试时使用
    std::atomic<HANDLE> handle{INVALID_HANDLE_VALUE};
    std::atomic<uint64_t> file_size{0};
    std::atomic<uint64_t> generation{0};   // 文件大小变化时递增，使旧页缓存失效
};

class PackStore {
public:
    /// objects_dir = <仓库根>\objects；索引按需发现、加载。
    /// 无 pack 也成功（对象库可能纯 loose）。
    static std::unique_ptr<PackStore> open(const std::wstring &objects_dir);

    ~PackStore();   // 关闭全部 pack 句柄（防泄漏/占用）

    /// 按 40-hex SHA 读对象（含 OFS/REF delta 链解析到最终内容）。
    /// @return 0 成功；ENOENT 对象不存在；EIO 损坏；ENOTSUP zlib 不可用
    int read(const std::string &hex_sha, GitObjectType *type,
             std::vector<uint8_t> *out);

    /// 对象类型 + 最终大小（delta 对象 = 目标大小；只流式解 delta 头
    /// 两个变长，不整解内容 —— stat/readdir 免大 blob 进内存）。
    int stat(const std::string &hex_sha, GitObjectType *type, uint64_t *size);

    /// 页窗口缓存可观测计数器
    uint64_t window_cache_hits() const;
    uint64_t window_cache_misses() const;

private:
    struct PageCacheImpl;
    std::wstring objects_dir_;
    std::mutex refresh_mutex_;                  // 串行枚举、加载新 idx
    std::shared_mutex packs_mutex_;             // 仅查询和追加发布
    std::set<std::wstring> loaded_indexes_;      // refresh_mutex_ 保护
    std::vector<std::unique_ptr<PackFile>> packs_; // 只追加；对象地址不因扩容失效
    std::unique_ptr<PageCacheImpl> page_cache_;

    /// miss 后重查并发现新索引；正常命中不扫描目录。
    int find_or_refresh(const uint8_t raw_sha[20], PackFile **pack, uint64_t *offset);
    void refresh_indexes(); // 调用方持有 refresh_mutex_

    /// 全 pack 顺序查找（SHA 二分）。@return 0 命中 / ENOENT
    int find(const uint8_t raw_sha[20], PackFile **pack, uint64_t *offset);

    /// 从 pack 偏移读对象（delta 链递归解析；depth 防环）。
    int read_at(PackFile &pack, uint64_t offset, int depth,
                GitObjectType *type, std::vector<uint8_t> *out);

    /// 经页窗口读取任意切片（若禁用页缓存则回退 pread）。
    int read_pack_slice(PackFile &p, uint64_t offset, uint8_t *dst,
                        size_t cap, size_t *got_out) const;

    /// 从 pack 偏移流式解压（优先零拷贝喂入 1MB 页窗口）。
    int pack_inflate(PackFile &p, uint64_t data_off, size_t max_prefix,
                     std::vector<uint8_t> *out, bool *reached_end) const;

    /// pack 句柄懒打开 + 文件大小缓存；打开失败不永久记忆。
    HANDLE pack_handle(PackFile &p);
};

} // namespace gitfs
