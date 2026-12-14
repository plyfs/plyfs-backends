/**
 * @file git_object_store.cpp
 *
 * GitObjectStore 实现（M1：loose object + 引用解析 + tree 展开）。
 *
 * loose object 字节布局（实测验证，docs/FastGit/FastGit-vfs-implementation.md §1.1）：
 *   文件 objects/<sha[0:2]>/<sha[2:]> = zlib 压缩的 "type size\0" + 内容。
 *   类型/大小从头部直接得到；zlib 流解压后长度 == size + 头部长度。
 *
 * zlib 运行时动态加载 zlib1.dll（可选降级，与 deflate_checkpoint 同风格）。
 */

#include "git_object_store.h"
#include "gitfs/git_cli.h"
#include <windows.h>
#include <zlib.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <charconv>
#include <deque>
#include <filesystem>
#include <mutex>
#include <sstream>
#include <unordered_set>

#include "zlib_dynamic.h"

namespace gitfs {

// ZlibApi::get() 定义（zlib_dynamic.h 声明；git_pack 共用同一动态加载）
ZlibApi &ZlibApi::get() {
    static ZlibApi api;
    static std::once_flag once;
    std::call_once(once, []() {
        api.dll = LoadLibraryW(L"zlib1.dll");
        if (!api.dll) return;
        api.inflate = reinterpret_cast<ZlibApi::Pfn_inflate>(GetProcAddress(api.dll, "inflate"));
        api.inflateInit2_ = reinterpret_cast<ZlibApi::Pfn_inflateInit2_>(GetProcAddress(api.dll, "inflateInit2_"));
        api.inflateEnd = reinterpret_cast<ZlibApi::Pfn_inflateEnd>(GetProcAddress(api.dll, "inflateEnd"));
        api.loaded = api.inflate && api.inflateInit2_ && api.inflateEnd;
        if (!api.loaded && api.dll) {
            FreeLibrary(api.dll);
            api.dll = nullptr;
        }
    });
    return api;
}

namespace {

/// 解 zlib 流到 out（追加输出）。stop_at_nul=true 时输出出现 \0 即停，
/// 并把 out 截断到 \0 之前（loose 头部解析用，只解头部几字节）。
/// @return 0 成功；ENOTSUP zlib 不可用；EIO 数据损坏/流过早结束
int zlib_decode(const std::vector<uint8_t> &comp, std::vector<uint8_t> *out,
                bool stop_at_nul) {
    ZlibApi &z = ZlibApi::get();
    if (!z.loaded) return ENOTSUP;

    z_stream strm = {};
    if (z.inflateInit2_(&strm, 15 /* zlib 格式 */, ZLIB_VERSION,
                        sizeof(z_stream)) != Z_OK)
        return EIO;
    strm.next_in = const_cast<Bytef *>(comp.data());
    strm.avail_in = (uInt)comp.size();

    uint8_t buf[4096];
    int ret = Z_OK;
    while (ret != Z_STREAM_END) {
        strm.next_out = buf;
        strm.avail_out = sizeof(buf);
        ret = z.inflate(&strm, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) {
            z.inflateEnd(&strm);
            return EIO;
        }
        size_t produced = sizeof(buf) - strm.avail_out;
        out->insert(out->end(), buf, buf + produced);
        if (stop_at_nul) {
            auto it = std::find(out->begin(), out->end(), 0);
            if (it != out->end()) {
                out->resize((size_t)(it - out->begin()));   // 不含 \0
                break;
            }
        }
        // 输入耗尽且非流结束（无更多输出）→ 数据不完整
        if (ret == Z_OK && strm.avail_in == 0 && strm.avail_out != 0) {
            z.inflateEnd(&strm);
            return EIO;
        }
    }
    z.inflateEnd(&strm);
    return 0;
}

/// 解析 loose 头部前缀 "type size"（不含 \0）→ 类型 + 解压后大小。
/// @return 0 成功；EIO 格式损坏
int parse_loose_header(const std::vector<uint8_t> &prefix,
                       GitObjectType *type, uint64_t *size) {
    auto sp = std::find(prefix.begin(), prefix.end(), ' ');
    if (sp == prefix.end() || sp == prefix.begin())
        return EIO;
    std::string t(prefix.begin(), sp);
    uint64_t sz = 0;
    for (auto it = sp + 1; it != prefix.end(); ++it) {
        if (*it < '0' || *it > '9')
            return EIO;
        sz = sz * 10 + uint64_t(*it - '0');
    }
    if (type) {
        if (t == "commit")      *type = GitObjectType::Commit;
        else if (t == "tree")   *type = GitObjectType::Tree;
        else if (t == "blob")   *type = GitObjectType::Blob;
        else if (t == "tag")    *type = GitObjectType::Tag;
        else                    *type = GitObjectType::Unknown;
    }
    if (size) *size = sz;
    return 0;
}

/// 整文件读取（文本语义，尾部去 \r\n；二进制原样返回）。
/// @return 0 成功（文件存在）；ENOENT；EIO
int read_file_all(const std::wstring &full, std::vector<uint8_t> *out) {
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
    if (sz.QuadPart < 0 || sz.QuadPart > (LONGLONG)(64ull * 1024 * 1024)) {
        CloseHandle(h);   // loose 对象为 zlib 压缩流，防御性上限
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

int read_text_file(const std::wstring &full, std::string *out) {
    std::vector<uint8_t> bytes;
    int rc = read_file_all(full, &bytes);
    if (rc != 0) return rc;
    out->assign((const char *)bytes.data(), bytes.size());
    // 去行尾 \r\n（git 文本文件统一 LF）
    while (!out->empty() && (out->back() == '\r' || out->back() == '\n'))
        out->pop_back();
    return 0;
}

/// 40-hex 合法性校验
bool is_hex_sha(const std::string &s) {
    if (s.size() != 40) return false;
    for (char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    return true;
}

std::string lower_hex(const std::string &s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(),
                   [](char c) { return (c >= 'A' && c <= 'F') ? char(c + 32) : c; });
    return r;
}

/// partial clone 检测（M4-1）：解析 .git/config 的 `[remote "origin"]` 段内
/// `promisor = true`（filter=blob:none clone 时 git 写入；不跑 git 进程，
/// 保持对象库"纯文件读取"依赖）。
bool config_promisor(const std::wstring &git_dir) {
    std::vector<uint8_t> bytes;
    if (read_file_all(git_dir + L"\\config", &bytes) != 0)
        return false;
    std::string s((const char *)bytes.data(), bytes.size());
    bool in_origin = false;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t eol = s.find('\n', pos);
        if (eol == std::string::npos) eol = s.size();
        std::string line = s.substr(pos, eol - pos);
        pos = eol + 1;
        size_t b = line.find_first_not_of(" \t\r");
        if (b == std::string::npos)
            continue;   // 空行不切段
        size_t e = line.find_last_not_of(" \t\r");
        line = line.substr(b, e - b + 1);
        if (!line.empty() && line[0] == '[') {
            // 段切换（[remote "origin"] → origin 段；其余段退出）
            in_origin = line.find("remote \"origin\"") != std::string::npos;
            continue;
        }
        if (in_origin) {
            size_t eq = line.find('=');
            if (eq == std::string::npos)
                continue;
            std::string k = line.substr(0, eq);
            while (!k.empty() && (k.back() == ' ' || k.back() == '\t'))
                k.pop_back();
            std::string v = line.substr(eq + 1);
            size_t vb = v.find_first_not_of(" \t");
            if (vb == std::string::npos) continue;
            v = v.substr(vb);
            if (k == "promisor" && (v == "true" || v == "1"))
                return true;
        }
    }
    return false;
}

} // namespace

// ------------------------------------------------------------------
// UTF-8 <-> 宽字符
// ------------------------------------------------------------------

std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) return "";
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr,
                        nullptr);
    return s;
}

// ------------------------------------------------------------------
// GitObjectStore
// ------------------------------------------------------------------

std::unique_ptr<GitObjectStore> GitObjectStore::open(const std::wstring &path,
        const std::vector<ProcessEnvironmentEdit> &environment, ObjectFetchPolicy policy) {
    auto store = std::make_unique<GitObjectStore>();
    store->fetch_policy_ = policy;
    store->git_environment_ = environment;
    // 仓库根判定：目录本身含 HEAD + (objects/ 或 commondir)，或工作树根（.git 子目录）
    std::wstring root = path;
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    auto resolve_common_dir = [](const std::wstring &dir, std::wstring *common_out) -> bool {
        if (GetFileAttributesW((dir + L"\\HEAD").c_str()) == INVALID_FILE_ATTRIBUTES)
            return false;
        DWORD oa = GetFileAttributesW((dir + L"\\objects").c_str());
        if (oa != INVALID_FILE_ATTRIBUTES && (oa & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (common_out) *common_out = dir;
            return true;
        }
        // Linked git worktree gitdir: HEAD + commondir
        std::string raw_common;
        if (read_text_file(dir + L"\\commondir", &raw_common) != 0 || raw_common.empty())
            return false;
        std::wstring cw = utf8_to_wide(raw_common);
        for (wchar_t &c : cw) if (c == L'/') c = L'\\';
        std::wstring combined = (cw.size() >= 2 && cw[1] == L':') || (!cw.empty() && cw[0] == L'\\')
                                    ? cw
                                    : (dir + L"\\" + cw);
        DWORD need = GetFullPathNameW(combined.c_str(), 0, nullptr, nullptr);
        if (!need) return false;
        std::wstring norm(need, L'\0');
        DWORD got = GetFullPathNameW(combined.c_str(), need, &norm[0], nullptr);
        if (!got || got >= need) return false;
        norm.resize(got);
        while (norm.size() > 3 && norm.back() == L'\\') norm.pop_back();
        DWORD coa = GetFileAttributesW((norm + L"\\objects").c_str());
        if (coa == INVALID_FILE_ATTRIBUTES || (coa & FILE_ATTRIBUTE_DIRECTORY) == 0)
            return false;
        if (common_out) *common_out = std::move(norm);
        return true;
    };
    std::wstring common_dir;
    if (!resolve_common_dir(root, &common_dir)) {
        if (GetFileAttributesW((root + L"\\.git").c_str()) != INVALID_FILE_ATTRIBUTES)
            root += L"\\.git";
        if (!resolve_common_dir(root, &common_dir))
            return nullptr;
    }
    store->repo_dir_ = root;
    store->common_dir_ = common_dir;
    store->primary_repo_key_ = fgoc_compute_repo_key(common_dir + L"\\objects");
    // zlib 可用性（zlib1.dll 动态加载；不可用 → 对象库不可用）
    store->loaded_ = ZlibApi::get().loaded;
    // pack 访问（M3-1：open 只枚举 idx 文件名，内容首次查找时懒加载）
    store->packs_ = PackStore::open(common_dir + L"\\objects");
    // FG-N5.2：递归加载 objects/info/alternates（支持多级共享对象库）
    store->load_alternates(common_dir + L"\\objects");
    // partial clone（M4-1：promisor remote → 缺失 blob 按需获取开关）
    store->promisor_ = config_promisor(common_dir);
    // AS-1a：环境变量 FASTGIT_TREE_CACHE_MB（0 = 禁用；默认 64 MB）
    {
        wchar_t buf[32]{};
        const DWORD n = GetEnvironmentVariableW(L"FASTGIT_TREE_CACHE_MB", buf, 32);
        if (n > 0 && n < 32) {
            wchar_t *endp = nullptr;
            unsigned long mb = wcstoul(buf, &endp, 10);
            if (endp != buf && *endp == L'\0') {
                store->tree_cache_max_bytes_ = static_cast<size_t>(mb) * 1024u * 1024u;
            }
        }
    }
    // FG-N6 (AS-2)：探测本机 L2 共享对象缓存守护进程（不可用则静默禁用，fail-open）
    store->l2_cache_ = std::make_unique<FgocClient>();
    store->l2_cache_->probe();
    return store;
}

namespace {

std::wstring normalize_objects_dir(const std::wstring &raw) {
    if (raw.empty()) return L"";
    std::wstring w = raw;
    for (wchar_t &c : w) if (c == L'/') c = L'\\';
    DWORD need = GetFullPathNameW(w.c_str(), 0, nullptr, nullptr);
    if (!need) return L"";
    std::wstring full(need, L'\0');
    DWORD got = GetFullPathNameW(w.c_str(), need, &full[0], nullptr);
    if (!got || got >= need) return L"";
    full.resize(got);
    while (full.size() > 3 && full.back() == L'\\') full.pop_back();
    return full;
}

std::wstring fold_alt_key(const std::wstring &norm) {
    if (norm.empty()) return L"";
    int need = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE,
                             norm.data(), static_cast<int>(norm.size()),
                             nullptr, 0, nullptr, nullptr, 0);
    if (need <= 0) return norm;
    std::wstring folded(static_cast<size_t>(need), L'\0');
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE,
                       norm.data(), static_cast<int>(norm.size()),
                       &folded[0], need, nullptr, nullptr, 0))
        return norm;
    return folded;
}

bool parse_alternate_entry(const std::string &raw_line, std::wstring *out_rel_or_abs) {
    size_t b = raw_line.find_first_not_of(" \t\r");
    if (b == std::string::npos) return false;
    size_t e = raw_line.find_last_not_of(" \t\r");
    std::string line = raw_line.substr(b, e - b + 1);
    if (line.empty() || line[0] == '#') return false;
    std::string unquoted;
    if (line.size() >= 2 && line.front() == '"' && line.back() == '"') {
        unquoted.reserve(line.size() - 2);
        for (size_t i = 1; i + 1 < line.size(); ++i) {
            if (line[i] == '\\' && i + 2 < line.size()) {
                char nxt = line[i + 1];
                if (nxt == '\\' || nxt == '"') { unquoted.push_back(nxt); ++i; continue; }
                if (nxt == 't') { unquoted.push_back('\t'); ++i; continue; }
                if (nxt == 'n') { unquoted.push_back('\n'); ++i; continue; }
            }
            unquoted.push_back(line[i]);
        }
    } else {
        unquoted = line;
    }
    if (unquoted.empty()) return false;
    *out_rel_or_abs = utf8_to_wide(unquoted);
    for (wchar_t &c : *out_rel_or_abs) if (c == L'/') c = L'\\';
    return !out_rel_or_abs->empty();
}

} // namespace

void GitObjectStore::load_alternates(const std::wstring &primary_objects_dir) {
    const std::wstring primary_norm = normalize_objects_dir(primary_objects_dir);
    if (primary_norm.empty()) return;
    std::unordered_set<std::wstring> visited;
    visited.insert(fold_alt_key(primary_norm));

    struct QueueNode {
        std::wstring objects_dir;
        int depth;
    };
    std::deque<QueueNode> queue;
    queue.push_back({primary_norm, 0});

    constexpr int kMaxAlternateDepth = 5;
    while (!queue.empty()) {
        QueueNode cur = std::move(queue.front());
        queue.pop_front();
        if (cur.depth >= kMaxAlternateDepth) continue;

        std::vector<uint8_t> raw_bytes;
        if (read_file_all(cur.objects_dir + L"\\info\\alternates", &raw_bytes) != 0)
            continue;
        std::string text(reinterpret_cast<const char *>(raw_bytes.data()), raw_bytes.size());
        size_t pos = 0;
        while (pos < text.size()) {
            size_t eol = text.find('\n', pos);
            if (eol == std::string::npos) eol = text.size();
            std::wstring entry;
            if (parse_alternate_entry(text.substr(pos, eol - pos), &entry)) {
                const bool is_abs =
                    (entry.size() >= 3 && entry[1] == L':' && entry[2] == L'\\') ||
                    (entry.size() >= 2 && entry[0] == L'\\' && entry[1] == L'\\');
                std::wstring candidate = is_abs ? entry : (cur.objects_dir + L"\\" + entry);
                std::wstring norm = normalize_objects_dir(candidate);
                if (!norm.empty()) {
                    std::wstring key = fold_alt_key(norm);
                    if (visited.insert(key).second) {
                        DWORD attr = GetFileAttributesW(norm.c_str());
                        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
                            alternates_.push_back({norm, fgoc_compute_repo_key(norm), PackStore::open(norm)});
                            queue.push_back({norm, cur.depth + 1});
                        }
                    }
                }
            }
            pos = eol + 1;
        }
    }
}

int GitObjectStore::read_loose_from_dir(const std::wstring &objects_dir,
                                        const std::string &hex_sha,
                                        std::vector<uint8_t> *comp) {
    std::string sha = lower_hex(hex_sha);
    if (!is_hex_sha(sha))
        return EINVAL;
    std::wstring rel = utf8_to_wide(sha.substr(0, 2)) + L"\\" +
                       utf8_to_wide(sha.substr(2));
    return read_file_all(objects_dir + L"\\" + rel, comp);
}

int GitObjectStore::read_loose_file(const std::string &hex_sha,
                                    std::vector<uint8_t> *comp) {
    return read_loose_from_dir(common_dir_ + L"\\objects", hex_sha, comp);
}

int GitObjectStore::read_object(const std::string &hex_sha, GitObjectType *type,
                                std::vector<uint8_t> *out) {
    // 走共享视图缓存（内部解压一次 + LRU）；read_object 语义 = 拷贝返回
    std::shared_ptr<const std::vector<uint8_t>> view;
    int rc = read_blob_view(hex_sha, type, &view);
    if (rc != 0)
        return rc;
    *out = *view;
    return 0;
}

void GitObjectStore::cache_insert(
    const std::string &sha, GitObjectType type,
    std::shared_ptr<const std::vector<uint8_t>> data) {
    // 超大对象（超过上限）不入缓存（防单对象撑爆上限）
    if (data->size() > kCacheMaxBytes)
        return;
    cache_bytes_ += data->size();
    cache_lru_.emplace_front(sha, BlobCacheEntry{type, data->size(), std::move(data)});
    cache_map_[sha] = cache_lru_.begin();
    while (cache_bytes_ > kCacheMaxBytes && cache_lru_.size() > 1) {
        auto &tail = cache_lru_.back();
        cache_bytes_ -= tail.second.bytes;
        cache_map_.erase(tail.first);
        cache_lru_.pop_back();
    }
}

bool GitObjectStore::cache_lookup(
    const std::string &sha, GitObjectType *type,
    std::shared_ptr<const std::vector<uint8_t>> *view) {
    auto it = cache_map_.find(sha);
    if (it == cache_map_.end())
        return false;
    cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);   // 移到前端
    if (type) *type = it->second->second.type;
    if (view) *view = it->second->second.data;
    return true;
}

int GitObjectStore::fetch_lazy(
    const std::string &hex_sha, GitObjectType *type,
    std::shared_ptr<const std::vector<uint8_t>> *view) {
    // `git cat-file blob <sha>`：promisor 仓库对缺失 blob 触发 lazy fetch
    // （HTTP 传输按需下载；file:// 等不支持时 git 报错 → 返回 EIO）
    GitCliOptions options; options.environment = git_environment_;
    GitCli cli(repo_dir_, std::move(options));
    auto r = cli.run({L"cat-file", L"blob", utf8_to_wide(hex_sha)});
    if (r.exit_code != 0) {
        // 一次性 stderr 提示（不刷屏）；离线/传输不支持时用户可见
        std::string detail = r.err.empty() ? "(无 stderr)" : r.err;
        if (detail.size() > 300) detail.resize(300);
        fprintf(stderr, "[gitfs] partial blob 获取失败 %s: %s\n",
                hex_sha.substr(0, 12).c_str(), detail.c_str());
        return EIO;
    }
    auto data = std::make_shared<std::vector<uint8_t>>(r.out.begin(), r.out.end());
    {
        std::lock_guard<std::mutex> lk(cache_mutex_);
        cache_insert(hex_sha, GitObjectType::Blob, data);   // 超大不入缓存
    }
    if (type) *type = GitObjectType::Blob;
    if (view) *view = std::move(data);
    return 0;
}

int GitObjectStore::fetch_blob_metadata(const std::string &hex_sha, GitObjectType *type,
                                        uint64_t *size) {
    // 已完成本地对象查询，且未持有索引 / LRU 锁；只请求当前叶子的 OID。
    GitCliOptions options; options.environment = git_environment_;
    GitCli cli(repo_dir_, std::move(options));
    auto r = cli.run({L"cat-file", L"-s", utf8_to_wide(hex_sha)});
    if (r.exit_code != 0 || r.timed_out)
        return EIO;

    size_t end = r.out.size();
    if (end && r.out[end - 1] == '\n') --end;
    if (end && r.out[end - 1] == '\r') --end;
    uint64_t expected_size = 0;
    auto parsed = std::from_chars(r.out.data(), r.out.data() + end, expected_size);
    if (parsed.ec != std::errc{} || parsed.ptr != r.out.data() + end)
        return EIO;

    GitObjectType actual_type;
    uint64_t actual_size = 0;
    int rc = stat_object(hex_sha, &actual_type, &actual_size);
    if (rc != 0)
        return rc == ENOENT ? EIO : rc;
    // delta 头查询保留 Unknown；实际 blob 类型由已解析的 tree 叶子 mode 约束。
    if (actual_size != expected_size ||
        (actual_type != GitObjectType::Blob && actual_type != GitObjectType::Unknown))
        return EIO;
    if (type) *type = actual_type;
    if (size) *size = actual_size;
    return 0;
}

int GitObjectStore::fetch_lazy_batch(const std::vector<std::string> &hex_shas,
                                     size_t *fetched_out) {
    if (fetched_out) *fetched_out = 0;
    if (!promisor_ || fetch_policy_ != ObjectFetchPolicy::AllowFetch || hex_shas.empty())
        return 0;

    std::vector<std::string> todo;
    todo.reserve(hex_shas.size());
    std::unordered_map<std::string, bool> seen;
    seen.reserve(hex_shas.size());
    for (const auto &raw : hex_shas) {
        std::string sha = lower_hex(raw);
        if (!is_hex_sha(sha) || seen.count(sha)) continue;
        seen.emplace(sha, true);
        {
            std::lock_guard<std::mutex> lk(cache_mutex_);
            if (cache_map_.count(sha)) continue;
        }
        GitObjectType t = GitObjectType::Unknown;
        uint64_t sz = 0;
        if (stat_object(sha, &t, &sz) == 0) continue;
        todo.push_back(std::move(sha));
    }
    if (todo.empty()) return 0;

    GitCliOptions options;
    options.environment = git_environment_;
    GitCli cli(repo_dir_, std::move(options));

    constexpr size_t kBatchSize = 128;
    size_t total_fetched = 0;
    for (size_t off = 0; off < todo.size(); off += kBatchSize) {
        const size_t end = std::min(todo.size(), off + kBatchSize);
        std::string stdin_text;
        stdin_text.reserve((end - off) * 41);
        for (size_t i = off; i < end; ++i) {
            stdin_text += todo[i];
            stdin_text.push_back('\n');
        }
        auto r = cli.run({L"cat-file", L"--batch"}, &stdin_text, 120000);
        if (r.exit_code != 0 || r.timed_out) {
            if (fetched_out) *fetched_out = total_fetched;
            return EIO;
        }
        size_t pos = 0;
        const std::string &out = r.out;
        while (pos < out.size()) {
            size_t nl = out.find('\n', pos);
            if (nl == std::string::npos) break;
            std::string hdr = out.substr(pos, nl - pos);
            pos = nl + 1;
            if (hdr.empty()) continue;
            auto sp1 = hdr.find(' ');
            if (sp1 == std::string::npos) return EIO;
            std::string sha = lower_hex(hdr.substr(0, sp1));
            std::string rest = hdr.substr(sp1 + 1);
            if (rest == "missing" || rest.rfind("missing", 0) == 0) continue;
            auto sp2 = rest.find(' ');
            if (sp2 == std::string::npos) return EIO;
            std::string type_str = rest.substr(0, sp2);
            uint64_t obj_size = 0;
            auto parsed = std::from_chars(rest.data() + sp2 + 1, rest.data() + rest.size(), obj_size);
            if (parsed.ec != std::errc{} || parsed.ptr != rest.data() + rest.size()) return EIO;
            if (pos + obj_size > out.size()) return EIO;

            GitObjectType ot = GitObjectType::Unknown;
            if (type_str == "blob") ot = GitObjectType::Blob;
            else if (type_str == "tree") ot = GitObjectType::Tree;
            else if (type_str == "commit") ot = GitObjectType::Commit;
            else if (type_str == "tag") ot = GitObjectType::Tag;

            auto data = std::make_shared<std::vector<uint8_t>>(
                reinterpret_cast<const uint8_t *>(out.data() + pos),
                reinterpret_cast<const uint8_t *>(out.data() + pos + static_cast<size_t>(obj_size)));
            pos += static_cast<size_t>(obj_size);
            // FastGit.md §9.1: cat-file --batch 内容后恒有一个分隔 LF
            if (pos < out.size() && out[pos] == '\n') ++pos;

            if (is_hex_sha(sha) && ot != GitObjectType::Unknown) {
                {
                    std::lock_guard<std::mutex> lk(cache_mutex_);
                    cache_insert(sha, ot, data);
                }
                stat_cache_put(sha, ot, obj_size);
                ++total_fetched;
            }
        }
    }
    if (fetched_out) *fetched_out = total_fetched;
    return 0;
}

int GitObjectStore::read_blob_view(
    const std::string &hex_sha, GitObjectType *type,
    std::shared_ptr<const std::vector<uint8_t>> *view) {
    std::string sha = lower_hex(hex_sha);
    if (!is_hex_sha(sha))
        return EINVAL;

    // L1 命中：进程内 256MB LRU
    {
        std::lock_guard<std::mutex> lk(cache_mutex_);
        if (cache_lookup(sha, type, view))
            return 0;
    }

    // L2 命中：本机同用户节点共享对象缓存（仅 blob，fail-open，失败回落 L0）
    if (l2_cache_ && l2_cache_->is_enabled()) {
        bool known_non_blob = false;
        {
            const StatShard &sh = stat_shards_[stat_shard_idx(sha)];
            std::shared_lock<std::shared_mutex> lk(sh.mutex);
            auto it = sh.map.find(sha);
            if (it != sh.map.end() && it->second.type != GitObjectType::Blob)
                known_non_blob = true;
        }
        if (!known_non_blob) {
            auto try_l2_key = [&](const std::string &rk, bool *hit_out, bool *err_out) -> int {
                *hit_out = false;
                *err_out = false;
                if (rk.empty()) return 0;
                std::vector<uint8_t> l2_decoded;
                const FgocGetOutcome res = l2_cache_->get(rk, sha, &l2_decoded);
                if (res == FgocGetOutcome::Hit) {
                    l2_hits_.fetch_add(1, std::memory_order_relaxed);
                    auto data = std::make_shared<std::vector<uint8_t>>(std::move(l2_decoded));
                    {
                        std::lock_guard<std::mutex> lk(cache_mutex_);
                        cache_insert(sha, GitObjectType::Blob, data);
                    }
                    if (type) *type = GitObjectType::Blob;
                    if (view) *view = std::move(data);
                    *hit_out = true;
                    return 0;
                }
                if (res == FgocGetOutcome::Error) {
                    l2_errors_.fetch_add(1, std::memory_order_relaxed);
                    *err_out = true;
                }
                return 0;
            };
            bool hit = false, io_err = false;
            try_l2_key(primary_repo_key_, &hit, &io_err);
            if (hit) return 0;
            if (!io_err) {
                for (const auto &alt : alternates_) {
                    try_l2_key(alt.repo_key, &hit, &io_err);
                    if (hit) return 0;
                    if (io_err) break;
                }
            }
            if (!io_err) l2_misses_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    auto maybe_put_l2 = [&](const std::string &rk, GitObjectType t,
                            const std::shared_ptr<const std::vector<uint8_t>> &data) {
        if (t != GitObjectType::Blob) return;
        l0_blob_decompresses_.fetch_add(1, std::memory_order_relaxed);
        if (l2_cache_ && l2_cache_->is_enabled() && !rk.empty()) {
            if (l2_cache_->put(rk, sha, data->data(), data->size()))
                l2_puts_.fetch_add(1, std::memory_order_relaxed);
        }
    };

    // L0 miss：local loose → local pack → alternates(loose → pack) 回退（FG-N5.2）
    std::string source_repo_key = primary_repo_key_;
    std::vector<uint8_t> comp;
    int rc = read_loose_file(sha, &comp);
    if (rc != 0 && rc != ENOENT)
        return rc;
    if (rc == ENOENT && packs_) {
        GitObjectType t;
        std::vector<uint8_t> decoded;
        int prc = packs_->read(sha, &t, &decoded);
        if (prc == 0) {
            auto data = std::make_shared<std::vector<uint8_t>>(std::move(decoded));
            {
                std::lock_guard<std::mutex> lk(cache_mutex_);
                cache_insert(sha, t, data);
            }
            maybe_put_l2(primary_repo_key_, t, data);
            if (type) *type = t;
            if (view) *view = std::move(data);
            return 0;
        }
        if (prc == EIO)
            return EIO;       // pack 损坏：如实上报，不静默降级
        if (prc == ENOTSUP)
            return ENOTSUP;
    }
    if (rc == ENOENT) {
        for (const auto &alt : alternates_) {
            int arc = read_loose_from_dir(alt.objects_dir, sha, &comp);
            if (arc == 0) {
                source_repo_key = alt.repo_key;
                rc = 0;
                break;
            }
            if (arc != ENOENT)
                return arc;
            if (alt.packs) {
                GitObjectType t;
                std::vector<uint8_t> decoded;
                int prc = alt.packs->read(sha, &t, &decoded);
                if (prc == 0) {
                    auto data = std::make_shared<std::vector<uint8_t>>(std::move(decoded));
                    {
                        std::lock_guard<std::mutex> lk(cache_mutex_);
                        cache_insert(sha, t, data);
                    }
                    maybe_put_l2(alt.repo_key, t, data);
                    if (type) *type = t;
                    if (view) *view = std::move(data);
                    return 0;
                }
                if (prc == EIO)
                    return EIO;
                if (prc == ENOTSUP)
                    return ENOTSUP;
            }
        }
    }
    // 主库与 alternates 均未命中：partial 仓库按需获取（M4-1）
    if (rc == ENOENT) {
        if (promisor_ && fetch_policy_ == ObjectFetchPolicy::AllowFetch)
            return fetch_lazy(sha, type, view);
        return ENOENT;
    }

    std::vector<uint8_t> decoded;
    rc = zlib_decode(comp, &decoded, false);
    if (rc != 0)
        return rc;

    auto nul = std::find(decoded.begin(), decoded.end(), 0);
    if (nul == decoded.end())
        return EIO;
    uint64_t hdr_size = 0;
    GitObjectType t;
    if (parse_loose_header(std::vector<uint8_t>(decoded.begin(), nul), &t,
                           &hdr_size) != 0)
        return EIO;
    size_t payload_len = decoded.size() - (size_t)(nul - decoded.begin()) - 1;
    if (hdr_size != payload_len)
        return EIO;   // 头部声明大小与实际解压不符 → 损坏

    auto data = std::make_shared<std::vector<uint8_t>>(nul + 1, decoded.end());
    {
        std::lock_guard<std::mutex> lk(cache_mutex_);
        // 并发下可能已由其他线程插入；重复插入无害（LRU 会淘汰旧条目）
        cache_insert(sha, t, data);
    }
    maybe_put_l2(source_repo_key, t, data);
    if (type) *type = t;
    if (view) *view = std::move(data);
    return 0;
}

size_t GitObjectStore::stat_shard_idx(const std::string &sha) {
    auto hex_nibble = [](char c) -> size_t {
        if (c >= '0' && c <= '9') return static_cast<size_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<size_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<size_t>(c - 'A' + 10);
        return 0;
    };
    if (sha.size() < 2) return 0;
    return ((hex_nibble(sha[0]) << 4) | hex_nibble(sha[1])) & (kStatShards - 1);
}

void GitObjectStore::stat_cache_put(const std::string &sha, GitObjectType type,
                                    uint64_t size) {
    StatShard &sh = stat_shards_[stat_shard_idx(sha)];
    std::unique_lock<std::shared_mutex> lk(sh.mutex);
    constexpr size_t kShardMax = kStatCacheMax / kStatShards;
    if (sh.map.size() >= kShardMax) sh.map.clear();
    sh.map[sha] = {type, size};
}

void GitObjectStore::prime_packed_stats(const std::vector<GitTreeEntry> &entries) {
    if (!packs_ || entries.size() < 32) return;

    // A packed checkout can otherwise issue one failed CreateFile per blob.
    // Check the loose fanout once per batch, never cache absence across HEAD
    // changes. If any bucket exists, retain the normal loose-first lookup.
    std::error_code ec;
    std::filesystem::directory_iterator it(common_dir_ + L"\\objects", ec), end;
    for (; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().native().size() == 2) return;
    }
    if (ec) return;
    for (const auto &entry : entries) {
        if (entry.is_dir() || entry.is_gitlink()) continue;
        GitObjectType type;
        uint64_t size;
        if (packs_->stat(entry.sha_hex, &type, &size) == 0)
            stat_cache_put(entry.sha_hex, type, size);
    }
}

int GitObjectStore::stat_object(const std::string &hex_sha, GitObjectType *type,
                                uint64_t *size) {
    std::string sha = lower_hex(hex_sha);
    if (!is_hex_sha(sha))
        return EINVAL;

    {
        const StatShard &sh = stat_shards_[stat_shard_idx(sha)];
        std::shared_lock<std::shared_mutex> lk(sh.mutex);
        auto it = sh.map.find(sha);
        if (it != sh.map.end()) {
            stat_cache_hits_.fetch_add(1, std::memory_order_relaxed);
            if (type) *type = it->second.type;
            if (size) *size = it->second.size;
            return 0;
        }
    }
    stat_cache_misses_.fetch_add(1, std::memory_order_relaxed);

    // 只解头部（"type size"），不整解内容：local loose → local pack → alternates(loose → pack)。
    std::vector<uint8_t> comp;
    int rc = read_loose_file(sha, &comp);
    if (rc != 0 && rc != ENOENT)
        return rc;
    if (rc == ENOENT && packs_) {
        // M3-1 pack 回退（delta 对象只流式解 delta 头两个变长）
        GitObjectType t;
        uint64_t sz = 0;
        int prc = packs_->stat(sha, &t, &sz);
        if (prc == 0) {
            stat_cache_put(sha, t, sz);
            if (type) *type = t;
            if (size) *size = sz;
            return 0;
        }
        if (prc == EIO)
            return EIO;
        if (prc == ENOTSUP)
            return ENOTSUP;
    }
    if (rc == ENOENT) {
        for (const auto &alt : alternates_) {
            int arc = read_loose_from_dir(alt.objects_dir, sha, &comp);
            if (arc == 0) {
                rc = 0;
                break;
            }
            if (arc != ENOENT)
                return arc;
            if (alt.packs) {
                GitObjectType t;
                uint64_t sz = 0;
                int prc = alt.packs->stat(sha, &t, &sz);
                if (prc == 0) {
                    stat_cache_put(sha, t, sz);
                    if (type) *type = t;
                    if (size) *size = sz;
                    return 0;
                }
                if (prc == EIO)
                    return EIO;
                if (prc == ENOTSUP)
                    return ENOTSUP;
            }
        }
    }
    if (rc != 0)
        return rc;
    std::vector<uint8_t> prefix;
    rc = zlib_decode(comp, &prefix, true);
    if (rc != 0)
        return rc;
    GitObjectType t = GitObjectType::Unknown;
    uint64_t sz = 0;
    rc = parse_loose_header(prefix, &t, &sz);
    if (rc != 0)
        return rc;
    stat_cache_put(sha, t, sz);
    if (type) *type = t;
    if (size) *size = sz;
    return 0;
}

int GitObjectStore::resolve_head(std::string *commit_hex, uint64_t *detached_time) {
    if (detached_time) *detached_time = 0;
    auto stamp_of = [](const std::wstring &p) -> FileStamp {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad) ||
            (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return {};
        }
        const uint64_t sz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        const uint64_t mt = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                            fad.ftLastWriteTime.dwLowDateTime;
        return {true, sz, mt};
    };

    const std::wstring head_path = repo_dir_ + L"\\HEAD";
    const std::wstring packed_path = common_dir_ + L"\\packed-refs";
    const FileStamp cur_head_stamp = stamp_of(head_path);
    {
        std::lock_guard<std::mutex> lk(head_cache_mutex_);
        if (head_cache_valid_ && cur_head_stamp.exists && cur_head_stamp == head_file_stamp_) {
            if (head_ref_path_.empty()) {
                if (detached_time) *detached_time = cur_head_stamp.mtime;
                *commit_hex = head_cached_commit_;
                return 0;
            }
            const FileStamp cur_ref = stamp_of(head_ref_path_);
            if (!head_uses_packed_) {
                if (cur_ref.exists && cur_ref == head_ref_stamp_) {
                    *commit_hex = head_cached_commit_;
                    return 0;
                }
            } else {
                const FileStamp cur_packed = stamp_of(packed_path);
                if (!cur_ref.exists && cur_packed.exists && cur_packed == packed_refs_stamp_) {
                    *commit_hex = head_cached_commit_;
                    return 0;
                }
            }
        }
    }

    std::string head;
    int rc = read_text_file(head_path, &head);
    if (rc != 0)
        return rc;

    if (head.rfind("ref: ", 0) == 0) {
        std::string ref = head.substr(5);
        // ref 可能含反斜杠（Windows 上 git 用 / 存 refs/heads/xx；防御性统一）
        std::replace(ref.begin(), ref.end(), '\\', '/');
        std::wstring ref_path = repo_dir_ + L"\\" + utf8_to_wide(ref);
        std::string val;
        if (read_text_file(ref_path, &val) != 0 && common_dir_ != repo_dir_) {
            ref_path = common_dir_ + L"\\" + utf8_to_wide(ref);
        }
        if (read_text_file(ref_path, &val) == 0) {
            if (is_hex_sha(val)) {
                const std::string resolved = lower_hex(val);
                {
                    std::lock_guard<std::mutex> lk(head_cache_mutex_);
                    head_cache_valid_ = cur_head_stamp.exists;
                    head_file_stamp_ = cur_head_stamp;
                    head_ref_path_ = ref_path;
                    head_ref_stamp_ = stamp_of(ref_path);
                    head_uses_packed_ = false;
                    head_cached_commit_ = resolved;
                }
                *commit_hex = resolved;
                return 0;
            }
            return EIO;
        }
        // refs/ 文件不存在 → packed-refs 回退
        std::string ptext;
        if (read_text_file(packed_path, &ptext) != 0)
            return ENOENT;
        std::istringstream ss(ptext);
        std::string line;
        while (std::getline(ss, line)) {
            if (line.empty() || line[0] == '#' || line[0] == '^')
                continue;   // 注释 / peeled 续行
            auto sp = line.find(' ');
            if (sp == std::string::npos || sp != 40)
                continue;
            if (line.substr(sp + 1) == ref) {
                const std::string resolved = lower_hex(line.substr(0, 40));
                {
                    std::lock_guard<std::mutex> lk(head_cache_mutex_);
                    head_cache_valid_ = cur_head_stamp.exists;
                    head_file_stamp_ = cur_head_stamp;
                    head_ref_path_ = ref_path;
                    head_ref_stamp_ = {};
                    head_uses_packed_ = true;
                    packed_refs_stamp_ = stamp_of(packed_path);
                    head_cached_commit_ = resolved;
                }
                *commit_hex = resolved;
                return 0;
            }
        }
        return ENOENT;
    }
    // detached HEAD：直接是 commit SHA
    if (is_hex_sha(head)) {
        const std::string resolved = lower_hex(head);
        {
            std::lock_guard<std::mutex> lk(head_cache_mutex_);
            head_cache_valid_ = cur_head_stamp.exists;
            head_file_stamp_ = cur_head_stamp;
            head_ref_path_.clear();
            head_ref_stamp_ = {};
            head_uses_packed_ = false;
            head_cached_commit_ = resolved;
        }
        if (detached_time) *detached_time = cur_head_stamp.mtime;
        *commit_hex = resolved;
        return 0;
    }
    return EIO;
}

int GitObjectStore::commit_tree(const std::string &commit_hex,
                                std::string *tree_hex) {
    const std::string sha = lower_hex(commit_hex);
    if (!is_hex_sha(sha))
        return EINVAL;
    {
        std::shared_lock<std::shared_mutex> lk(commit_tree_mutex_);
        auto it = commit_tree_cache_.find(sha);
        if (it != commit_tree_cache_.end()) {
            *tree_hex = it->second;
            return 0;
        }
    }
    GitObjectType t;
    std::vector<uint8_t> content;
    int rc = read_object(sha, &t, &content);
    if (rc != 0)
        return rc;
    if (t != GitObjectType::Commit)
        return EINVAL;
    // 首行 "tree <40hex>\n"（字节布局见 docs §1.6）
    if (content.size() < 46 || std::memcmp(content.data(), "tree ", 5) != 0)
        return EIO;
    std::string res = lower_hex(std::string((const char *)content.data() + 5, 40));
    if (!is_hex_sha(res))
        return EIO;
    {
        std::unique_lock<std::shared_mutex> lk(commit_tree_mutex_);
        if (commit_tree_cache_.size() >= kCommitTreeCacheMax) commit_tree_cache_.clear();
        commit_tree_cache_[sha] = res;
    }
    *tree_hex = std::move(res);
    return 0;
}

const GitTreeEntry *GitObjectStore::lookup_segment(const TreeLookupData &lookup,
                                                   const std::wstring &seg_w) {
    const std::string seg_utf8 = wide_to_utf8(seg_w);
    auto eit = lookup.exact_map.find(seg_utf8);
    if (eit != lookup.exact_map.end())
        return &(*lookup.entries)[eit->second];
    std::wstring lw = seg_w;
    if (!lw.empty()) CharLowerBuffW(&lw[0], static_cast<DWORD>(lw.size()));
    auto iit = lookup.icase_map.find(lw);
    if (iit != lookup.icase_map.end())
        return &(*lookup.entries)[iit->second];
    return nullptr;
}

int GitObjectStore::read_tree_indexed(const std::string &tree_sha,
                                      std::shared_ptr<const TreeLookupData> *out) {
    const std::string sha = lower_hex(tree_sha);
    if (!is_hex_sha(sha))
        return EINVAL;

    if (tree_cache_max_bytes_ > 0) {
        std::lock_guard<std::mutex> lk(tree_cache_mutex_);
        auto it = tree_cache_map_.find(sha);
        if (it != tree_cache_map_.end()) {
            tree_cache_lru_.splice(tree_cache_lru_.begin(), tree_cache_lru_, it->second);
            tree_cache_hits_.fetch_add(1, std::memory_order_relaxed);
            if (out) *out = it->second->second.lookup;
            return 0;
        }
    }
    tree_cache_misses_.fetch_add(1, std::memory_order_relaxed);

    // 锁外读取与解析 tree payload，避免串行化并发读；优先直解 loose/pack 避免污染 256MB blob LRU。
    GitObjectType t = GitObjectType::Unknown;
    std::vector<uint8_t> content;
    int rc = 0;
    {
        std::vector<uint8_t> comp;
        int lrc = read_loose_file(sha, &comp);
        if (lrc == 0) {
            std::vector<uint8_t> decoded;
            lrc = zlib_decode(comp, &decoded, false);
            if (lrc != 0) return lrc;
            auto nul = std::find(decoded.begin(), decoded.end(), 0);
            if (nul == decoded.end()) return EIO;
            uint64_t hdr_size = 0;
            if (parse_loose_header(std::vector<uint8_t>(decoded.begin(), nul), &t, &hdr_size) != 0)
                return EIO;
            size_t payload_len = decoded.size() - static_cast<size_t>(nul - decoded.begin()) - 1;
            if (hdr_size != payload_len) return EIO;
            content.assign(nul + 1, decoded.end());
        } else if (lrc == ENOENT && packs_) {
            int prc = packs_->read(sha, &t, &content);
            if (prc == ENOENT) rc = read_object(sha, &t, &content);
            else rc = prc;
        } else if (lrc == ENOENT) {
            rc = read_object(sha, &t, &content);
        } else {
            rc = lrc;
        }
    }
    if (rc != 0)
        return rc;
    if (t != GitObjectType::Tree)
        return EINVAL;

    auto parsed = std::make_shared<std::vector<GitTreeEntry>>();
    size_t est_bytes = 0;
    size_t pos = 0;
    while (pos < content.size()) {
        // mode（ASCII 八进制）直到空格
        size_t sp = pos;
        while (sp < content.size() && content[sp] != ' ')
            sp++;
        if (sp >= content.size())
            return EIO;
        uint32_t mode = 0;
        for (size_t i = pos; i < sp; i++) {
            if (content[i] < '0' || content[i] > '7')
                return EIO;
            mode = mode * 8 + uint32_t(content[i] - '0');
        }
        // name（UTF-8 原始字节）直到 \0
        size_t nl = sp + 1;
        while (nl < content.size() && content[nl] != 0)
            nl++;
        if (nl >= content.size())
            return EIO;
        std::string name((const char *)content.data() + sp + 1, nl - sp - 1);
        // 20B raw SHA
        if (nl + 21 > content.size())
            return EIO;
        const uint8_t *raw = content.data() + nl + 1;
        constexpr char digits[] = "0123456789abcdef";
        std::string hex(40, '0');
        for (size_t i = 0; i < 20; ++i) {
            hex[2 * i] = digits[raw[i] >> 4];
            hex[2 * i + 1] = digits[raw[i] & 15];
        }
        est_bytes += sizeof(GitTreeEntry) + name.size() + 64u;
        parsed->push_back(GitTreeEntry{mode, std::move(name), std::move(hex)});
        pos = nl + 21;
    }

    auto lookup = std::make_shared<TreeLookupData>();
    lookup->entries = parsed;
    lookup->exact_map.reserve(parsed->size());
    lookup->icase_map.reserve(parsed->size());
    for (size_t idx = 0; idx < parsed->size(); ++idx) {
        const auto &e = (*parsed)[idx];
        lookup->exact_map.emplace(e.name, idx);
        std::wstring lw = utf8_to_wide(e.name);
        if (!lw.empty()) CharLowerBuffW(&lw[0], static_cast<DWORD>(lw.size()));
        lookup->icase_map.emplace(std::move(lw), idx);
        est_bytes += 96u + e.name.size() * sizeof(wchar_t);
    }

    if (tree_cache_max_bytes_ > 0 && est_bytes <= tree_cache_max_bytes_) {
        std::lock_guard<std::mutex> lk(tree_cache_mutex_);
        auto it = tree_cache_map_.find(sha);
        if (it != tree_cache_map_.end()) {
            tree_cache_lru_.splice(tree_cache_lru_.begin(), tree_cache_lru_, it->second);
            if (out) *out = it->second->second.lookup;
            return 0;
        }
        tree_cache_bytes_ += est_bytes;
        tree_cache_lru_.emplace_front(sha, TreeCacheEntry{est_bytes, lookup});
        tree_cache_map_[sha] = tree_cache_lru_.begin();
        while (tree_cache_bytes_ > tree_cache_max_bytes_ && tree_cache_lru_.size() > 1) {
            auto &tail = tree_cache_lru_.back();
            tree_cache_bytes_ -= tail.second.bytes;
            tree_cache_map_.erase(tail.first);
            tree_cache_lru_.pop_back();
        }
    }
    if (out) *out = std::move(lookup);
    return 0;
}

int GitObjectStore::read_tree_shared(const std::string &tree_sha,
                                     std::shared_ptr<const std::vector<GitTreeEntry>> *out) {
    std::shared_ptr<const TreeLookupData> lookup;
    int rc = read_tree_indexed(tree_sha, &lookup);
    if (rc != 0)
        return rc;
    if (out) *out = lookup->entries;
    return 0;
}

int GitObjectStore::read_tree(const std::string &tree_sha,
                              std::vector<GitTreeEntry> *out) {
    std::shared_ptr<const std::vector<GitTreeEntry>> shared;
    int rc = read_tree_shared(tree_sha, &shared);
    if (rc != 0)
        return rc;
    out->insert(out->end(), shared->begin(), shared->end());
    return 0;
}

int GitObjectStore::diff_trees_rec(const std::string &prefix,
                                   const std::string &tree_a,
                                   const std::string &tree_b,
                                   std::vector<TreeDiffEntry> *out,
                                   std::vector<std::string> *missing_blobs_out) {
    const std::string a_norm = tree_a.empty() ? std::string{} : lower_hex(tree_a);
    const std::string b_norm = tree_b.empty() ? std::string{} : lower_hex(tree_b);
    if (!a_norm.empty() && !b_norm.empty() && a_norm == b_norm)
        return 0;

    static const std::shared_ptr<const std::vector<GitTreeEntry>> kEmpty =
        std::make_shared<std::vector<GitTreeEntry>>();
    std::shared_ptr<const std::vector<GitTreeEntry>> list_a = kEmpty;
    std::shared_ptr<const std::vector<GitTreeEntry>> list_b = kEmpty;
    if (!a_norm.empty()) {
        int rc = read_tree_shared(a_norm, &list_a);
        if (rc != 0) return rc;
    }
    if (!b_norm.empty()) {
        int rc = read_tree_shared(b_norm, &list_b);
        if (rc != 0) return rc;
    }

    auto maybe_collect_missing = [&](const GitTreeEntry &e) {
        if (!missing_blobs_out) return;
        if (e.mode == 0100644 || e.mode == 0100755 || e.is_symlink()) {
            GitObjectType t = GitObjectType::Unknown;
            uint64_t sz = 0;
            if (stat_object(e.sha_hex, &t, &sz) == ENOENT) {
                missing_blobs_out->push_back(e.sha_hex);
            }
        }
    };

    std::unordered_map<std::string, const GitTreeEntry *> map_a;
    map_a.reserve(list_a->size());
    for (const auto &ea : *list_a) map_a[ea.name] = &ea;

    std::unordered_map<std::string, const GitTreeEntry *> map_b;
    map_b.reserve(list_b->size());
    for (const auto &eb : *list_b) map_b[eb.name] = &eb;

    for (const auto &ea : *list_a) {
        const std::string full = prefix.empty() ? ea.name : (prefix + "/" + ea.name);
        auto ib = map_b.find(ea.name);
        if (ib == map_b.end()) {
            if (ea.is_dir()) {
                int rc = diff_trees_rec(full, ea.sha_hex, "", out, missing_blobs_out);
                if (rc != 0) return rc;
            } else {
                out->push_back({TreeDiffKind::Deleted, full, ea.sha_hex, "", ea.mode, 0});
            }
            continue;
        }
        const GitTreeEntry &eb = *ib->second;
        if (ea.mode == eb.mode && ea.sha_hex == eb.sha_hex)
            continue;
        if (ea.is_dir() && eb.is_dir()) {
            int rc = diff_trees_rec(full, ea.sha_hex, eb.sha_hex, out, missing_blobs_out);
            if (rc != 0) return rc;
        } else if (ea.is_dir() && !eb.is_dir()) {
            int rc = diff_trees_rec(full, ea.sha_hex, "", out, missing_blobs_out);
            if (rc != 0) return rc;
            maybe_collect_missing(eb);
            out->push_back({TreeDiffKind::Added, full, "", eb.sha_hex, 0, eb.mode});
        } else if (!ea.is_dir() && eb.is_dir()) {
            out->push_back({TreeDiffKind::Deleted, full, ea.sha_hex, "", ea.mode, 0});
            int rc = diff_trees_rec(full, "", eb.sha_hex, out, missing_blobs_out);
            if (rc != 0) return rc;
        } else {
            maybe_collect_missing(eb);
            out->push_back({TreeDiffKind::Modified, full, ea.sha_hex, eb.sha_hex, ea.mode, eb.mode});
        }
    }
    for (const auto &eb : *list_b) {
        if (map_a.count(eb.name)) continue;
        const std::string full = prefix.empty() ? eb.name : (prefix + "/" + eb.name);
        if (eb.is_dir()) {
            int rc = diff_trees_rec(full, "", eb.sha_hex, out, missing_blobs_out);
            if (rc != 0) return rc;
        } else {
            maybe_collect_missing(eb);
            out->push_back({TreeDiffKind::Added, full, "", eb.sha_hex, 0, eb.mode});
        }
    }
    return 0;
}

int GitObjectStore::diff_trees(const std::string &tree_a, const std::string &tree_b,
                               std::vector<TreeDiffEntry> *out, std::string *err,
                               std::vector<std::string> *missing_blobs_out) {
    if (!out) {
        if (err) *err = "diff_trees output pointer null";
        return EINVAL;
    }
    out->clear();
    if (missing_blobs_out) missing_blobs_out->clear();
    if (!tree_a.empty() && !is_hex_sha(lower_hex(tree_a))) {
        if (err) *err = "invalid tree_a SHA";
        return EINVAL;
    }
    if (!tree_b.empty() && !is_hex_sha(lower_hex(tree_b))) {
        if (err) *err = "invalid tree_b SHA";
        return EINVAL;
    }
    int rc = diff_trees_rec("", tree_a, tree_b, out, missing_blobs_out);
    if (rc != 0) {
        if (err) *err = "diff_trees failed rc=" + std::to_string(rc);
        return rc;
    }
    std::sort(out->begin(), out->end(), [](const TreeDiffEntry &x, const TreeDiffEntry &y) {
        if (x.path != y.path) return x.path < y.path;
        return static_cast<int>(x.kind) < static_cast<int>(y.kind);
    });
    return 0;
}

int GitObjectStore::resolve_path(const std::wstring &path, GitPathResult *out,
                                  MissingBlobPolicy policy, uint64_t *detached_time) {
    std::string commit;
    int rc = resolve_head(&commit, detached_time);
    if (rc != 0)
        return rc;
    std::string root_tree;
    rc = commit_tree(commit, &root_tree);
    if (rc != 0)
        return rc;

    if (path.empty()) {
        out->type = GitObjectType::Tree;
        out->is_dir = true;
        out->sha_hex = std::move(root_tree);
        return 0;
    }

    // 按 \ 分段下探（git tree 天然分层）
    std::vector<std::wstring> segs;
    {
        std::wstring cur;
        for (wchar_t c : path) {
            if (c == L'\\' || c == L'/') {
                segs.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        segs.push_back(cur);
    }

    std::string cur = root_tree;
    for (size_t i = 0; i < segs.size(); i++) {
        std::shared_ptr<const TreeLookupData> lookup_ptr;
        rc = read_tree_indexed(cur, &lookup_ptr);
        if (rc != 0)
            return rc;
        // D3：O(1) 先精确（字节级区分大小写），无精确时大小写不敏感回退
        const GitTreeEntry *hit = lookup_segment(*lookup_ptr, segs[i]);
        if (!hit)
            return ENOENT;

        bool last = (i == segs.size() - 1);
        if (hit->is_dir()) {
            if (last) {
                out->type = GitObjectType::Tree;
                out->is_dir = true;
                out->sha_hex = hit->sha_hex;
                return 0;
            }
            cur = hit->sha_hex;
        } else {
            if (!last)
                return ENOTDIR;   // 中间段是文件
            // D4：gitlink（子模块）stat/read 报 ENOTSUP（readdir 仍列出）
            if (hit->is_gitlink())
                return ENOTSUP;
            out->type = GitObjectType::Blob;
            out->is_dir = false;
            out->sha_hex = hit->sha_hex;
            // size 从对象头取（不整解；stat/readdir 免大 blob 进内存）
            GitObjectType t;
            uint64_t sz = 0;
            rc = stat_object(hit->sha_hex, &t, &sz);
            if (rc == ENOENT && promisor_ && fetch_policy_ == ObjectFetchPolicy::AllowFetch &&
                policy == MissingBlobPolicy::FetchForAccess &&
                (hit->mode == 0100644 || hit->mode == 0100755 || hit->is_symlink()))
                rc = fetch_blob_metadata(hit->sha_hex, &t, &sz);
            if (rc != 0)
                return rc;
            out->size = sz;
            return 0;
        }
    }
    return ENOENT;
}

int GitObjectStore::gitlink_sha(const std::wstring &path, std::string *sha_hex) {
    // 与 resolve_path 共享"按段下探 + D3 大小写回退"骨架；仅命中
    // gitlink 才成功（ENOENT/ENOTDIR 语义一致，便于 enable 分流判定）
    std::string commit;
    int rc = resolve_head(&commit);
    if (rc != 0)
        return rc;
    std::string root_tree;
    rc = commit_tree(commit, &root_tree);
    if (rc != 0)
        return rc;

    std::vector<std::wstring> segs;
    {
        std::wstring cur;
        for (wchar_t c : path) {
            if (c == L'\\' || c == L'/') {
                segs.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        segs.push_back(cur);
    }

    std::string cur = root_tree;
    for (size_t i = 0; i < segs.size(); i++) {
        std::shared_ptr<const TreeLookupData> lookup_ptr;
        rc = read_tree_indexed(cur, &lookup_ptr);
        if (rc != 0)
            return rc;
        const GitTreeEntry *hit = lookup_segment(*lookup_ptr, segs[i]);
        if (!hit)
            return ENOENT;

        if (hit->is_dir()) {
            if (i == segs.size() - 1)
                return ENOENT;   // 目标是普通目录，非 gitlink
            cur = hit->sha_hex;
        } else {
            if (i != segs.size() - 1)
                return ENOTDIR;
            if (!hit->is_gitlink())
                return ENOENT;   // 普通 blob / symlink，非 gitlink
            *sha_hex = hit->sha_hex;
            return 0;
        }
    }
    return ENOENT;
}

} // namespace gitfs
