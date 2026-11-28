/**
 * @file git_pack.cpp
 *
 * PackStore 实现（M3-1：pack + idx 解析，不经 unpack-objects 展开）。
 *
 * 格式对照 ms-git 源码（只读参考，未修改第三方代码）：
 *   - pack 头：PACK_SIGNATURE 0x5041434b + version 2 + 对象数
 *   - 对象头：unpack-objects.c:537-551 —— type = (c>>4)&7；size 低 4 位，
 *     后续每字节 7 位（shift 从 4 起，+7/组），高位 0x80 续
 *   - OFS_DELTA 负偏移：unpack-objects.c:465-477 —— base_offset = c&127；
 *     while (c&128) { base_offset += 1; base_offset = (base_offset<<7)+(c&127); }
 *     base = 当前偏移 - base_offset，必须落在 (0, 当前偏移)（:479）
 *   - REF_DELTA：对象头后 20B raw base SHA
 *   - idx v1/v2：packfile.c bsearch_pack(:2012) —— v2 = 0xff744f63 + fanout[256]
 *     + SHA 表(20B×n) + CRC32 表(4B×n) + 4B offset 表（0x80000000 高位 →
 *     64 位 large 表索引）；v1 = fanout + (SHA+offset)×n；二分定位
 *   - patch_delta：patch-delta.c:15-120 —— 两个变长（源/目标大小）+ 指令流
 *     （copy：0x80 位 + 8bit 选 offset/size 字节，cp_size==0 → 0x10000；
 *     insert：cmd&0x7f 长度；cmd==0 非法）
 *
 * 大端序读取（git 格式全大端）。线程安全：只读 + 私有 OVERLAPPED 显式偏移，
 * 索引发布与句柄初始化同步，pread 不持有这些锁。
 */

#include "git_pack.h"

#include <windows.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <list>
#include <unordered_map>

#include "git_object_store.h"   // GitObjectType 完整定义
#include "zlib_dynamic.h"

namespace gitfs {

namespace {

constexpr size_t kPackWindowBytes = 1024u * 1024u;
constexpr size_t kDefaultPackCacheMb = 128u;
constexpr size_t kPackCacheShards = 16u;

size_t read_pack_cache_mb_env() {
    DWORD n = GetEnvironmentVariableA("FASTGIT_PACK_CACHE_MB", nullptr, 0);
    if (n == 0) return kDefaultPackCacheMb;
    std::string val(n, '\0');
    DWORD got = GetEnvironmentVariableA("FASTGIT_PACK_CACHE_MB", &val[0], n);
    if (got == 0) return kDefaultPackCacheMb;
    val.resize(got);
    size_t mb = 0;
    auto res = std::from_chars(val.data(), val.data() + val.size(), mb);
    if (res.ec != std::errc{} || res.ptr != val.data() + val.size())
        return kDefaultPackCacheMb;
    return mb;
}

struct ThreadOverlappedEvent {
    HANDLE handle = nullptr;
    ThreadOverlappedEvent() : handle(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ThreadOverlappedEvent() {
        if (handle) CloseHandle(handle);
    }
    ThreadOverlappedEvent(const ThreadOverlappedEvent &) = delete;
    ThreadOverlappedEvent &operator=(const ThreadOverlappedEvent &) = delete;
};

/// 私有 64 位并发位置读（OVERLAPPED 显式偏移 + 线程局部事件复用，无每读 CreateEvent 开销）。
int pack_pread_some(HANDLE file, uint64_t offset, void *buffer,
                    size_t length, size_t *got) {
    if (!file || !buffer || !got) return ERROR_INVALID_PARAMETER;
    *got = 0;
    if (length == 0) return 0;

    thread_local ThreadOverlappedEvent tl_ev;
    HANDLE ev = tl_ev.handle;
    bool owns_ev = false;
    if (!ev) {
        ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ev) return static_cast<int>(GetLastError());
        owns_ev = true;
    }

    while (length > 0) {
        DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(length, static_cast<size_t>(0xFFFFFFFFu)));

        ResetEvent(ev);
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFu);
        ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
        ov.hEvent = ev;

        DWORD rd = 0;
        if (ReadFile(file, buffer, chunk, &rd, &ov)) {
            // 同步完成
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (!GetOverlappedResult(file, &ov, &rd, TRUE)) {
                    int rc = static_cast<int>(GetLastError());
                    if (owns_ev) CloseHandle(ev);
                    return rc;
                }
            } else if (err == ERROR_HANDLE_EOF) {
                if (owns_ev) CloseHandle(ev);
                return 0;   // EOF
            } else {
                if (owns_ev) CloseHandle(ev);
                return static_cast<int>(err);
            }
        }

        if (rd == 0) {
            if (owns_ev) CloseHandle(ev);
            return 0;
        }

        *got += rd;
        if (rd < chunk) {
            if (owns_ev) CloseHandle(ev);
            return 0;
        }

        offset += rd;
        buffer = static_cast<char *>(buffer) + rd;
        length -= rd;
    }
    if (owns_ev) CloseHandle(ev);
    return 0;
}

// delta 链深上限（git index-pack 默认 --max-delta-depth 50）
constexpr int kMaxDeltaDepth = 50;
// 对象整解内存守卫（M3-1：pack 对象声明大小防御，1GB；产品化可改流式）
constexpr uint64_t kMaxObjectSize = 1024ull * 1024 * 1024;

/// 大端读取
uint32_t get_be32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
uint64_t get_be64(const uint8_t *p) {
    return (uint64_t(get_be32(p)) << 32) | uint64_t(get_be32(p + 4));
}

/// 40-hex → 20B raw（含大写容错）。@return false 非法
bool hex_to_raw(const std::string &hex, uint8_t raw[20]) {
    if (hex.size() != 40)
        return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < 20; i++) {
        int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        raw[i] = uint8_t((hi << 4) | lo);
    }
    return true;
}

/// pack 类型号 → GitObjectType（1 commit / 2 tree / 3 blob / 4 tag）
GitObjectType pack_type_to_git(int t) {
    switch (t) {
    case 1: return GitObjectType::Commit;
    case 2: return GitObjectType::Tree;
    case 3: return GitObjectType::Blob;
    case 4: return GitObjectType::Tag;
    default: return GitObjectType::Unknown;
    }
}

/// 整文件读取（idx 用；上限 512MB 防御）
/// @return 0 成功；ENOENT；EIO
int read_whole_file(const std::wstring &full, std::vector<uint8_t> *out) {
    HANDLE h = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return (GetLastError() == ERROR_FILE_NOT_FOUND ||
                GetLastError() == ERROR_PATH_NOT_FOUND) ? ENOENT : EIO;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        return EIO;
    }
    if (sz.QuadPart < 0 || sz.QuadPart > (LONGLONG)(512ull * 1024 * 1024)) {
        CloseHandle(h);   // idx 防御性上限（正常仓库 < 几百 MB）
        return EIO;
    }
    out->resize((size_t)sz.QuadPart);
    DWORD rd = 0;
    BOOL ok = ReadFile(h, out->data(), (DWORD)out->size(), &rd, nullptr);
    CloseHandle(h);
    if (!ok) return EIO;
    out->resize(rd);
    return 0;
}

/// pack 文件大小（实时刷新）。git 正常场景 pack 不可变（写时新名），
/// 快照永不陈旧；但外部改写（损坏模拟/恢复）后需刷新一次才能感知，
/// 若大小发生变化同步递增 generation 以作废页缓存。
static bool refresh_pack_size(PackFile &p) {
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(p.handle.load(std::memory_order_acquire), &sz))
        return false;
    const uint64_t next_size = static_cast<uint64_t>(sz.QuadPart);
    const uint64_t prev_size = p.file_size.exchange(next_size, std::memory_order_acq_rel);
    if (prev_size != next_size) {
        p.generation.fetch_add(1, std::memory_order_acq_rel);
    }
    return true;
}

/// 解析 pack 对象头（优先经 1MB 页缓存读取，偏移越界或缓存禁用时回退 pread）。
/// 变长大小最坏 10 字节 + 类型字节 = 11；REF_DELTA 另有 20B base SHA，
/// 64B 缓冲覆盖。@return 0 成功；EIO 越界/损坏
int parse_object_header_buf(const uint8_t *buf, size_t got, int *type,
                            uint64_t *decl_size, uint32_t *hdr_len) {
    if (!buf || got == 0)
        return EIO;
    size_t pos = 0;
    uint8_t c = buf[pos++];
    *type = (c >> 4) & 7;
    uint64_t size = c & 15;
    int shift = 4;
    while (c & 0x80) {
        if (pos >= got)
            return EIO;
        c = buf[pos++];
        if (shift > 57)   // 64 位平台溢出防御（ms-git 同判据，unpack-objects.c:544）
            return EIO;
        size += uint64_t(c & 0x7f) << shift;
        shift += 7;
    }
    *decl_size = size;
    *hdr_len = static_cast<uint32_t>(pos);
    return 0;
}

/// 解析 OFS_DELTA 负偏移（unpack-objects.c:465-477 精确复刻）。
/// 从 buf 的 pos 起解析；成功后 pos 越过变长。@return 0 成功；EIO
int parse_ofs_delta_offset(const uint8_t *buf, size_t buf_len, size_t *pos,
                           uint64_t cur_offset, uint64_t *base_offset) {
    if (*pos >= buf_len)
        return EIO;
    uint8_t c = buf[(*pos)++];
    uint64_t neg = c & 127;
    while (c & 0x80) {
        neg += 1;
        if (neg == 0 || (neg >> 57) != 0)   // MSB(base_offset, 7) 溢出防御
            return EIO;
        if (*pos >= buf_len)
            return EIO;
        c = buf[(*pos)++];
        neg = (neg << 7) + (c & 127);
    }
    if (neg == 0 || neg >= cur_offset)   // :479 越界判据
        return EIO;
    *base_offset = cur_offset - neg;
    return 0;
}

/// delta 数据头变长大小（ms-git delta.h get_delta_hdr_size 语义，2023+：
/// **小端组**——首字节低 7 位在最低位，后续字节左移累加，与 pack 对象头
/// 同款组序。实测验证：8000 编码为 c0 3e（0x40 | (0x3e<<7)））
bool read_delta_hdr(const uint8_t **dp, const uint8_t *end, uint64_t *out) {
    const uint8_t *d = *dp;
    uint64_t size = 0;
    int shift = 0;
    uint8_t cmd;
    do {
        if (d >= end)
            return false;
        cmd = *d++;
        if (shift > 57)
            return false;   // 溢出防御（64 位上限）
        size |= uint64_t(cmd & 0x7f) << shift;
        shift += 7;
    } while (cmd & 0x80);
    *dp = d;
    *out = size;
    return true;
}

/// 应用 delta（patch-delta.c:15-120 语义；返回目标内容）。
/// @return 0 成功；EIO 指令非法/越界/长度不符
int patch_delta(const uint8_t *delta, size_t delta_len,
                const std::vector<uint8_t> &base, std::vector<uint8_t> *out) {
    const uint8_t *d = delta;
    const uint8_t *end = delta + delta_len;
    uint64_t src_size = 0, dst_size = 0;
    if (!read_delta_hdr(&d, end, &src_size) || !read_delta_hdr(&d, end, &dst_size))
        return EIO;
    if (src_size != base.size())
        return EIO;
    if (dst_size > kMaxObjectSize)
        return EIO;
    out->resize((size_t)dst_size);
    size_t out_pos = 0;
    while (d < end) {
        uint8_t cmd = *d++;
        if (cmd & 0x80) {
            // copy：8bit 选 offset/size 字节（offset 4B / size 3B）
            uint64_t cp_off = 0, cp_size = 0;
            for (int i = 0; i < 4; i++) {
                if (cmd & (1u << i)) {
                    if (d >= end) return EIO;
                    cp_off |= uint64_t(*d++) << (8 * i);
                }
            }
            for (int i = 0; i < 3; i++) {
                if (cmd & (0x10u << i)) {
                    if (d >= end) return EIO;
                    cp_size |= uint64_t(*d++) << (8 * i);
                }
            }
            if (cp_size == 0)
                cp_size = 0x10000;   // patch-delta.c 约定
            if (cp_off > base.size() || cp_size > base.size() - cp_off)
                return EIO;
            if (out_pos > out->size() || cp_size > out->size() - out_pos)
                return EIO;
            std::memcpy(out->data() + out_pos, base.data() + (size_t)cp_off,
                        (size_t)cp_size);
            out_pos += (size_t)cp_size;
        } else if (cmd) {
            // insert：cmd&0x7f 长度（patch-delta.c insert 无延续字节）
            if (cmd > (size_t)(end - d))
                return EIO;
            if (out_pos > out->size() || cmd > out->size() - out_pos)
                return EIO;
            std::memcpy(out->data() + out_pos, d, cmd);
            d += cmd;
            out_pos += cmd;
        } else {
            return EIO;   // 指令 0 非法
        }
    }
    if (d != end || out_pos != out->size())
        return EIO;
    return 0;
}

} // namespace

// ------------------------------------------------------------------
// PackStore 页窗口缓存（Windows 安全等效 mmap：不锁 MapViewOfFile 节句柄）
// ------------------------------------------------------------------

struct PackStore::PageCacheImpl {
    struct PageKey {
        uint32_t pack_id = 0;
        uint64_t page_off = 0;
        uint64_t gen = 0;
        bool operator==(const PageKey &o) const noexcept {
            return pack_id == o.pack_id && page_off == o.page_off && gen == o.gen;
        }
    };
    struct PageKeyHash {
        size_t operator()(const PageKey &k) const noexcept {
            size_t h = static_cast<size_t>(k.pack_id) * 11400714819323198485ull;
            h ^= static_cast<size_t>(k.page_off) + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
            h ^= static_cast<size_t>(k.gen) + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
            return h;
        }
    };
    using PagePtr = std::shared_ptr<const std::vector<uint8_t>>;
    struct Shard {
        std::mutex mutex;
        std::list<std::pair<PageKey, PagePtr>> lru;
        std::unordered_map<PageKey, std::list<std::pair<PageKey, PagePtr>>::iterator, PageKeyHash> map;
        size_t bytes = 0;
    };

    size_t max_bytes = 0;
    size_t shard_max_bytes = 0;
    std::array<Shard, kPackCacheShards> shards;
    std::atomic<uint64_t> hits{0};
    std::atomic<uint64_t> misses{0};

    explicit PageCacheImpl(size_t mb) {
        max_bytes = mb * 1024u * 1024u;
        shard_max_bytes = max_bytes > 0 ? std::max<size_t>(kPackWindowBytes, max_bytes / kPackCacheShards) : 0;
    }

    int get_page(PackFile &p, uint64_t offset, PagePtr *page_out, size_t *off_in_page_out) {
        HANDLE h = p.handle.load(std::memory_order_acquire);
        if (h == INVALID_HANDLE_VALUE)
            return EIO;
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz))
            return EIO;
        const uint64_t live_size = static_cast<uint64_t>(sz.QuadPart);
        const uint64_t prev_size = p.file_size.load(std::memory_order_acquire);
        if (live_size != prev_size) {
            p.file_size.store(live_size, std::memory_order_release);
            p.generation.fetch_add(1, std::memory_order_acq_rel);
        }
        if (offset >= live_size)
            return EIO;

        const uint64_t page_off = offset & ~static_cast<uint64_t>(kPackWindowBytes - 1);
        const uint64_t gen = p.generation.load(std::memory_order_acquire);
        const size_t sidx = (static_cast<size_t>(p.id) ^ static_cast<size_t>(page_off >> 20)) & (kPackCacheShards - 1);
        const PageKey key{p.id, page_off, gen};
        Shard &sh = shards[sidx];

        {
            std::lock_guard<std::mutex> lk(sh.mutex);
            auto it = sh.map.find(key);
            if (it != sh.map.end()) {
                sh.lru.splice(sh.lru.begin(), sh.lru, it->second);
                hits.fetch_add(1, std::memory_order_relaxed);
                *page_out = it->second->second;
                *off_in_page_out = static_cast<size_t>(offset - page_off);
                return (*off_in_page_out < (*page_out)->size()) ? 0 : EIO;
            }
        }
        misses.fetch_add(1, std::memory_order_relaxed);

        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(kPackWindowBytes, live_size - page_off));
        auto raw_buf = std::make_shared<std::vector<uint8_t>>(want);
        size_t got = 0;
        if (pack_pread_some(h, page_off, raw_buf->data(), want, &got) != 0 || got == 0)
            return EIO;
        raw_buf->resize(got);
        PagePtr page = std::move(raw_buf);

        const size_t in_page = static_cast<size_t>(offset - page_off);
        if (in_page >= page->size())
            return EIO;

        if (shard_max_bytes > 0) {
            std::lock_guard<std::mutex> lk(sh.mutex);
            auto it = sh.map.find(key);
            if (it != sh.map.end()) {
                sh.lru.splice(sh.lru.begin(), sh.lru, it->second);
                *page_out = it->second->second;
                *off_in_page_out = in_page;
                return 0;
            }
            const size_t pbytes = page->size();
            sh.bytes += pbytes;
            sh.lru.emplace_front(key, page);
            sh.map[key] = sh.lru.begin();
            while (sh.bytes > shard_max_bytes && sh.lru.size() > 1) {
                auto &tail = sh.lru.back();
                sh.bytes -= tail.second->size();
                sh.map.erase(tail.first);
                sh.lru.pop_back();
            }
        }
        *page_out = std::move(page);
        *off_in_page_out = in_page;
        return 0;
    }
};

std::unique_ptr<PackStore> PackStore::open(const std::wstring &objects_dir) {
    auto store = std::make_unique<PackStore>();
    store->objects_dir_ = objects_dir;
    store->page_cache_ = std::make_unique<PageCacheImpl>(read_pack_cache_mb_env());
    return store;
}

uint64_t PackStore::window_cache_hits() const {
    return page_cache_ ? page_cache_->hits.load(std::memory_order_relaxed) : 0;
}

uint64_t PackStore::window_cache_misses() const {
    return page_cache_ ? page_cache_->misses.load(std::memory_order_relaxed) : 0;
}

int PackStore::read_pack_slice(PackFile &p, uint64_t offset, uint8_t *dst,
                               size_t cap, size_t *got_out) const {
    *got_out = 0;
    if (cap == 0)
        return 0;
    if (page_cache_ && page_cache_->max_bytes > 0) {
        size_t total = 0;
        while (total < cap) {
            PageCacheImpl::PagePtr page;
            size_t in_page = 0;
            int rc = page_cache_->get_page(p, offset + total, &page, &in_page);
            if (rc != 0) {
                if (total > 0) break;
                return rc;
            }
            const size_t avail = page->size() - in_page;
            const size_t take = std::min(cap - total, avail);
            std::memcpy(dst + total, page->data() + in_page, take);
            total += take;
            if (offset + total >= p.file_size.load(std::memory_order_acquire))
                break;
        }
        *got_out = total;
        return total > 0 ? 0 : EIO;
    }
    uint64_t file_size = p.file_size.load(std::memory_order_acquire);
    if (offset >= file_size) {
        refresh_pack_size(p);
        file_size = p.file_size.load(std::memory_order_acquire);
        if (offset >= file_size)
            return EIO;
    }
    return pack_pread_some(p.handle.load(std::memory_order_acquire), offset, dst,
                           std::min<size_t>(cap, static_cast<size_t>(file_size - offset)),
                           got_out) == 0 && *got_out > 0 ? 0 : EIO;
}

void PackStore::refresh_indexes() {
    std::wstring dir = objects_dir_;
    while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/'))
        dir.pop_back();
    std::wstring pattern = dir + L"\\pack\\*.idx";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        const std::wstring idx_path = dir + L"\\pack\\" + fd.cFileName;
        if (loaded_indexes_.count(idx_path))
            continue;
        auto entry = std::make_unique<PackFile>();
        PackFile &pf = *entry;
        pf.idx_path = idx_path;
        pf.pack_path = idx_path.substr(0, idx_path.size() - 4) + L".pack";
        // idx / pack 分步发布时不记住未就绪项，下次 miss 仍可重试同一路径。
        const DWORD attributes = GetFileAttributesW(pf.pack_path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
            continue;
        if (read_whole_file(idx_path, &pf.idx) != 0)
            continue;   // 读不到 idx 的 pack 跳过
        // 格式识别 + 布局校验（越界即弃）
        if (pf.idx.size() >= 8 && get_be32(pf.idx.data()) == 0xff744f63u) {
            // v2：magic + version + fanout + SHA + CRC32 + 4B offset (+ large)
            if (get_be32(pf.idx.data() + 4) != 2 || pf.idx.size() < 8 + 1024)
                continue;
            pf.version = 2;
            pf.count = get_be32(pf.idx.data() + 8 + 255 * 4);
            size_t need = 8 + 1024 + (size_t)pf.count * 20 +
                          (size_t)pf.count * 4 + (size_t)pf.count * 4;
            if (pf.idx.size() < need)
                continue;
        } else if (pf.idx.size() >= 1024 + 4) {
            // v1：fanout 直接开始（首 4B 是 fanout[0]，不可能 == v2 magic）
            pf.version = 1;
            pf.count = get_be32(pf.idx.data() + 255 * 4);
            if (pf.idx.size() < 1024 + (size_t)pf.count * 24)
                continue;
        } else {
            continue;
        }
        // 完整索引在锁外准备，发布后不替换已有对象、索引或句柄。
        {
            std::unique_lock<std::shared_mutex> lock(packs_mutex_);
            entry->id = static_cast<uint32_t>(packs_.size() + 1);
            packs_.push_back(std::move(entry));
        }
        loaded_indexes_.insert(idx_path);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/// idx 二分查找（v1/v2 统一；fanout 定位 + SHA 表二分，bsearch_pack 语义）
static bool idx_find(const PackFile &p, const uint8_t raw[20], uint64_t *offset) {
    const uint8_t *idx = p.idx.data();
    // fanout 基址：v1 在文件头，v2 在 magic+version（8B）之后
    const uint8_t *fanout = (p.version == 2) ? idx + 8 : idx;
    uint32_t first = raw[0];
    uint32_t lo = first == 0 ? 0 : get_be32(fanout + (uint32_t)(first - 1) * 4);
    uint32_t hi = get_be32(fanout + (uint32_t)first * 4);
    if (hi > p.count || lo > hi)
        return false;   // 损坏防御
    const uint8_t *sha_table = (p.version == 2) ? idx + 8 + 1024 : idx + 1024;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int cmp = std::memcmp(sha_table + (size_t)mid * 20, raw, 20);
        if (cmp < 0) {
            lo = mid + 1;
        } else if (cmp > 0) {
            hi = mid;
        } else {
            if (p.version == 2) {
                const uint8_t *off_table =
                    sha_table + (size_t)p.count * 20 + (size_t)p.count * 4;
                uint32_t off32 = get_be32(off_table + (size_t)mid * 4);
                if (off32 & 0x80000000u) {
                    uint32_t li = off32 & 0x7fffffffu;
                    const uint8_t *large = off_table + (size_t)p.count * 4;
                    if ((size_t)li * 8 + 8 > p.idx.size() -
                                              (size_t)(large - idx))
                        return false;
                    *offset = get_be64(large + (size_t)li * 8);
                } else {
                    *offset = off32;
                }
            } else {
                const uint8_t *entry = sha_table + (size_t)mid * 24;
                *offset = get_be32(entry + 20);
            }
            return true;
        }
    }
    return false;
}

int PackStore::find(const uint8_t raw[20], PackFile **pack, uint64_t *offset) {
    std::shared_lock<std::shared_mutex> lock(packs_mutex_);
    for (const auto &entry : packs_) {
        uint64_t off = 0;
        if (idx_find(*entry, raw, &off)) {
            *pack = entry.get();
            *offset = off;
            return 0;
        }
    }
    return ENOENT;
}

int PackStore::find_or_refresh(const uint8_t raw[20], PackFile **pack, uint64_t *offset) {
    if (!ZlibApi::get().loaded)
        return ENOTSUP;
    if (find(raw, pack, offset) == 0)
        return 0;
    std::lock_guard<std::mutex> lock(refresh_mutex_);
    // 另一条 miss 线程可能已发布索引，不重复扫描其成功结果。
    if (find(raw, pack, offset) == 0)
        return 0;
    refresh_indexes();
    return find(raw, pack, offset);
}

HANDLE PackStore::pack_handle(PackFile &p) {
    HANDLE ready = p.handle.load();
    if (ready != INVALID_HANDLE_VALUE)
        return ready;
    std::lock_guard<std::mutex> lock(p.handle_mutex);
    ready = p.handle.load();
    if (ready != INVALID_HANDLE_VALUE)
        return ready;
    // FILE_FLAG_OVERLAPPED：pread 用显式偏移，多线程共享句柄安全
    HANDLE h = CreateFileW(p.pack_path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return INVALID_HANDLE_VALUE;
    }
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    p.file_size = (uint64_t)sz.QuadPart;
    p.handle = h;
    return h;
}

/// 从 pack 偏移流式 inflate。max_prefix > 0 时产出达到即提前停止
/// （stat delta 头用；此时 reached_end 报告是否真正解到流结束）。
/// 优先经 1MB 页窗口直喂 zlib，避免 64KB 局部拷贝与重复 ReadFile。
int PackStore::pack_inflate(PackFile &p, uint64_t data_off, size_t max_prefix,
                            std::vector<uint8_t> *out, bool *reached_end) const {
    ZlibApi &z = ZlibApi::get();
    if (!z.loaded)
        return ENOTSUP;

    z_stream strm = {};
    if (z.inflateInit2_(&strm, 15 /* zlib 格式 */, ZLIB_VERSION,
                        sizeof(z_stream)) != Z_OK)
        return EIO;
    uint8_t in[65536];
    uint8_t tmp_large[65536];
    uint8_t tmp_small[64];
    uint8_t *tmp_buf = (max_prefix > 0 && max_prefix <= sizeof(tmp_small)) ? tmp_small : tmp_large;
    const size_t tmp_cap = (max_prefix > 0 && max_prefix <= sizeof(tmp_small)) ? sizeof(tmp_small) : sizeof(tmp_large);
    PageCacheImpl::PagePtr cur_page;
    uint64_t pos = data_off;
    int ret = Z_OK;
    int err = 0;
    const bool use_page_cache = page_cache_ && page_cache_->max_bytes > 0;
    while (ret != Z_STREAM_END) {
        if (strm.avail_in == 0) {
            if (use_page_cache) {
                size_t in_page = 0;
                if (page_cache_->get_page(p, pos, &cur_page, &in_page) != 0) {
                    err = EIO;
                    break;
                }
                const size_t avail = cur_page->size() - in_page;
                if (avail == 0) {
                    err = EIO;
                    break;
                }
                pos += avail;
                strm.next_in = const_cast<Bytef *>(cur_page->data() + in_page);
                strm.avail_in = static_cast<uInt>(avail);
            } else {
                if (pos >= p.file_size) {
                    refresh_pack_size(p);
                    if (pos >= p.file_size) {
                        err = EIO;   // 流未结束文件已尽
                        break;
                    }
                }
                size_t got = 0;
                if (pack_pread_some(p.handle, pos, in, sizeof(in), &got) != 0 ||
                    got == 0) {
                    err = EIO;
                    break;
                }
                pos += got;
                strm.next_in = in;
                strm.avail_in = static_cast<uInt>(got);
            }
        }
        strm.next_out = tmp_buf;
        strm.avail_out = static_cast<uInt>(tmp_cap);
        ret = z.inflate(&strm, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
            err = EIO;   // 数据损坏
            break;
        }
        size_t produced = tmp_cap - strm.avail_out;
        out->insert(out->end(), tmp_buf, tmp_buf + produced);
        if (max_prefix && out->size() >= max_prefix)
            break;   // 提前停（调用方只需前缀）
        if (ret == Z_BUF_ERROR && strm.avail_in == 0)
            continue;   // 输入耗尽无输出 → 循环读更多输入
    }
    z.inflateEnd(&strm);
    if (err != 0)
        return err;
    if (reached_end)
        *reached_end = (ret == Z_STREAM_END);
    return 0;
}

int PackStore::read(const std::string &hex_sha, GitObjectType *type,
                    std::vector<uint8_t> *out) {
    uint8_t raw[20];
    if (!hex_to_raw(hex_sha, raw))
        return EINVAL;
    PackFile *pack = nullptr;
    uint64_t off = 0;
    int rc = find_or_refresh(raw, &pack, &off);
    if (rc != 0)
        return rc;
    return read_at(*pack, off, 0, type, out);
}

int PackStore::read_at(PackFile &p, uint64_t offset, int depth,
                       GitObjectType *type, std::vector<uint8_t> *out) {
    if (depth > kMaxDeltaDepth)
        return EIO;   // 链过深/成环
    HANDLE h = pack_handle(p);
    if (h == INVALID_HANDLE_VALUE)
        return EIO;

    uint8_t hdr[64];
    size_t got = 0;
    if (read_pack_slice(p, offset, hdr, sizeof(hdr), &got) != 0)
        return EIO;

    int obj_type = 0;
    uint64_t decl = 0;
    uint32_t hdr_len = 0;
    if (parse_object_header_buf(hdr, got, &obj_type, &decl, &hdr_len) != 0)
        return EIO;

    if (obj_type >= 1 && obj_type <= 4) {
        // 普通对象：整解 + 大小校验
        if (decl > kMaxObjectSize)
            return EIO;
        std::vector<uint8_t> data;
        bool end = false;
        int rc = pack_inflate(p, offset + hdr_len, 0, &data, &end);
        if (rc != 0)
            return rc;
        if (!end || data.size() != decl)
            return EIO;
        *type = pack_type_to_git(obj_type);
        *out = std::move(data);
        return 0;
    }

    if (obj_type == 6 /* OFS_DELTA */ || obj_type == 7 /* REF_DELTA */) {
        if (decl > kMaxObjectSize)
            return EIO;
        if (got <= hdr_len)
            return EIO;

        PackFile *base_pack = &p;
        uint64_t base_off = 0;
        size_t pos = hdr_len;
        uint64_t delta_off = 0;
        if (obj_type == 6) {
            if (parse_ofs_delta_offset(hdr, got, &pos, offset, &base_off) != 0)
                return EIO;
            delta_off = offset + pos;
        } else {
            if (got < hdr_len + 20)
                return EIO;
            uint8_t base_raw[20];
            std::memcpy(base_raw, hdr + hdr_len, 20);
            delta_off = offset + hdr_len + 20;
            // base 全局查找（OFS base 必在同 pack；REF 可能跨 pack）
            if (find_or_refresh(base_raw, &base_pack, &base_off) != 0)
                return EIO;   // thin pack 缺 base = 仓库损坏
        }

        // delta 数据
        std::vector<uint8_t> delta;
        bool end = false;
        int rc = pack_inflate(p, delta_off, 0, &delta, &end);
        if (rc != 0)
            return rc;
        if (!end || delta.size() != decl)
            return EIO;

        // base 递归（OFS 同 pack，REF 可跨 pack）
        std::vector<uint8_t> base;
        GitObjectType bt;
        rc = read_at(*base_pack, base_off, depth + 1, &bt, &base);
        if (rc != 0)
            return rc;

        // 应用 delta
        std::vector<uint8_t> target;
        rc = patch_delta(delta.data(), delta.size(), base, &target);
        if (rc != 0)
            return rc;
        *type = bt;
        *out = std::move(target);
        return 0;
    }

    return EIO;   // 类型 0/5 非法
}

int PackStore::stat(const std::string &hex_sha, GitObjectType *type,
                    uint64_t *size) {
    uint8_t raw[20];
    if (!hex_to_raw(hex_sha, raw))
        return EINVAL;
    PackFile *pack = nullptr;
    uint64_t off = 0;
    int rc = find_or_refresh(raw, &pack, &off);
    if (rc != 0)
        return rc;
    PackFile &p = *pack;
    HANDLE h = pack_handle(p);
    if (h == INVALID_HANDLE_VALUE)
        return EIO;

    uint8_t hdr[64];
    size_t got = 0;
    if (read_pack_slice(p, off, hdr, sizeof(hdr), &got) != 0)
        return EIO;

    int obj_type = 0;
    uint64_t decl = 0;
    uint32_t hdr_len = 0;
    if (parse_object_header_buf(hdr, got, &obj_type, &decl, &hdr_len) != 0)
        return EIO;

    if (obj_type >= 1 && obj_type <= 4) {
        // 非 delta：对象头声明大小即最终大小（无需整解）
        if (type) *type = pack_type_to_git(obj_type);
        if (size) *size = decl;
        return 0;
    }
    if (obj_type == 6 || obj_type == 7) {
        // delta：流式解 delta 数据头两个变长（源/目标大小）→ 目标大小
        if (got <= hdr_len)
            return EIO;
        size_t pos = hdr_len;
        uint64_t delta_off = 0;
        if (obj_type == 6) {
            uint64_t base_off = 0;
            if (parse_ofs_delta_offset(hdr, got, &pos, off, &base_off) != 0)
                return EIO;
            delta_off = off + pos;
        } else {
            if (got < hdr_len + 20)
                return EIO;
            delta_off = off + hdr_len + 20;
        }
        // 前缀最多 20B（两个 64 位变长各 ≤10B）
        std::vector<uint8_t> prefix;
        bool end = false;
        int irc = pack_inflate(p, delta_off, 20, &prefix, &end);
        if (irc != 0)
            return irc;
        if (!end && prefix.size() < 20)
            return EIO;   // 流过早结束
        const uint8_t *dp = prefix.data();
        const uint8_t *de = prefix.data() + prefix.size();
        uint64_t src_size = 0, dst_size = 0;
        if (!read_delta_hdr(&dp, de, &src_size) || !read_delta_hdr(&dp, de, &dst_size))
            return EIO;
        if (type) *type = GitObjectType::Unknown;   // 最终类型需 base 递归
        if (size) *size = dst_size;
        return 0;
    }
    return EIO;
}

PackStore::~PackStore() {
    // 关闭全部 pack 句柄（懒加载泄漏防护；也保证析构后 pack 文件
    // 可被外部改写/删除 —— 测试用截断模拟损坏依赖此）
    for (auto &entry : packs_) {
        PackFile &p = *entry;
        if (p.handle != INVALID_HANDLE_VALUE) {
            CloseHandle(p.handle);
            p.handle = INVALID_HANDLE_VALUE;
        }
    }
}

} // namespace gitfs
