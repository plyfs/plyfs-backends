/**
 * @file squashfs_backend.cpp
 *
 * SquashFSBackend 实现。
 *
 * 使用 squashfuse (libsquash) 核心库读取 SquashFS 镜像。
 * 构建内存索引加速 stat/readdir，read 时使用 sqfs_read_range。
 */

#include "squashfs_backend.h"

extern "C" {
#include "squashfuse.h"
#include "nonstd.h"
}
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <algorithm>
#include <bcrypt.h>
#include <set>
#include <cerrno>

namespace {

class Sha256 {
public:
    Sha256() {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM,
                                        nullptr, 0) != 0)
            return;
        DWORD size = 0, unused = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH,
                              reinterpret_cast<PUCHAR>(&size), sizeof(size),
                              &unused, 0) != 0)
            return;
        object_.resize(size);
        if (BCryptCreateHash(algorithm_, &hash_, object_.data(),
                             static_cast<ULONG>(object_.size()), nullptr, 0,
                             0) != 0)
            return;
        ok_ = true;
    }
    ~Sha256() {
        if (hash_) BCryptDestroyHash(hash_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
    }
    bool append(const void *data, size_t size) {
        return ok_ && (size == 0 || BCryptHashData(hash_,
            const_cast<PUCHAR>(static_cast<const UCHAR *>(data)),
            static_cast<ULONG>(size), 0) == 0);
    }
    bool finish(std::array<uint8_t, 32> *out) {
        if (!ok_ || !out || BCryptFinishHash(hash_, out->data(),
                                             static_cast<ULONG>(out->size()), 0) != 0)
            return false;
        return true;
    }
private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<uint8_t> object_;
    bool ok_ = false;
};

template <typename T>
bool hash_le(Sha256 *hash, T value) {
    uint8_t bytes[sizeof(T)]{};
    for (size_t i = 0; i < sizeof(T); ++i)
        bytes[i] = static_cast<uint8_t>(static_cast<uint64_t>(value) >> (i * 8));
    return hash->append(bytes, sizeof(bytes));
}

bool hash_text(Sha256 *hash, const char *text) {
    return hash->append(text, strlen(text) + 1);
}

} // namespace

/* ================================================================ */
/*  辅助函数                                                         */
/* ================================================================ */

std::wstring SquashFSBackend::normalize(const std::wstring &path) {
    std::wstring result = path;
    for (auto &c : result) {
        if (c == L'\\') c = L'/';
    }
    while (!result.empty() && result[0] == L'/')
        result = result.substr(1);
    while (!result.empty() && result.back() == L'/')
        result.pop_back();
    return result;
}

uint64_t SquashFSBackend::mtime_to_ft(int64_t mtime) {
    if (mtime <= 0) return 0;
    return (uint64_t)((mtime + 11644473600LL) * 10000000LL);
}

static std::wstring parent_dir(const std::wstring &path) {
    auto slash = path.rfind(L'/');
    if (slash == std::wstring::npos) return L"";
    return path.substr(0, slash);
}

static std::wstring file_name(const std::wstring &path) {
    auto slash = path.rfind(L'/');
    if (slash == std::wstring::npos) return path;
    return path.substr(slash + 1);
}

/* ================================================================ */
/*  构造 / 析构                                                       */
/* ================================================================ */

SquashFSBackend::SquashFSBackend(const std::wstring &image_path)
    : image_path_(image_path)
{
    if (!open_image()) return;
    build_index();
}

SquashFSBackend::~SquashFSBackend() {
    if (sqfs_) {
        sqfs_destroy((struct sqfs*)sqfs_);
        delete (struct sqfs*)sqfs_;
        sqfs_ = nullptr;
    }
    if (file_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
    }
}

bool SquashFSBackend::open_image() {
    file_handle_ = CreateFileW(image_path_.c_str(), GENERIC_READ,
                               FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_handle_ == INVALID_HANDLE_VALUE) return false;

    struct sqfs *fs = new struct sqfs();
    memset(fs, 0, sizeof(*fs));

    sqfs_err err = sqfs_init(fs, file_handle_, 0);
    if (err != SQFS_OK) {
        delete fs;
        return false;
    }

    sqfs_ = fs;
    if (!capture_snapshot_evidence(&initial_evidence_)) {
        sqfs_destroy(fs);
        delete fs;
        sqfs_ = nullptr;
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
        return false;
    }
    return true;
}

bool SquashFSBackend::capture_snapshot_evidence(BackendSnapshotEvidence *out) const {
    if (!out || file_handle_ == INVALID_HANDLE_VALUE)
        return false;
    *out = {};
    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};
    if (!GetFileInformationByHandle(file_handle_, &info) ||
        !GetFileSizeEx(file_handle_, &size))
        return false;

    // 只使用同一 keeper HANDLE 的不可变对象身份和已解析 superblock。不能在
    // 每次查询时顺序重哈希整个镜像：这是一份 mount-local semantic evidence，
    // 不是 FA10A ObjectDigest 或内容寻址对象。
    const struct squashfs_super_block &sb =
        static_cast<const struct sqfs *>(sqfs_)->sb;

    Sha256 source;
    const uint64_t file_index = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
                                info.nFileIndexLow;
    const uint64_t byte_size = static_cast<uint64_t>(size.QuadPart);
    bool ok = hash_text(&source, "unionfs-win:mount-local-source:squashfs:v1") &&
         hash_le(&source, BackendSnapshotEvidence::kSchemaVersion) &&
         hash_le(&source, info.dwVolumeSerialNumber) && hash_le(&source, file_index) &&
         hash_le(&source, byte_size) &&
         hash_le(&source, sb.s_magic) && hash_le(&source, sb.inodes) &&
         hash_le(&source, sb.block_size) && hash_le(&source, sb.fragments) &&
         hash_le(&source, sb.compression) && hash_le(&source, sb.flags) &&
         hash_le(&source, sb.s_major) && hash_le(&source, sb.s_minor) &&
         hash_le(&source, sb.root_inode) && hash_le(&source, sb.bytes_used) &&
         hash_le(&source, sb.id_table_start) && hash_le(&source, sb.xattr_id_table_start) &&
         hash_le(&source, sb.inode_table_start) && hash_le(&source, sb.directory_table_start) &&
         hash_le(&source, sb.fragment_table_start) && hash_le(&source, sb.lookup_table_start) &&
         source.finish(&out->source_digest);
    Sha256 backend;
    ok = ok && hash_text(&backend, "unionfs-win:mount-local-reader:squashfs:v1") &&
         hash_le(&backend, BackendSnapshotEvidence::kSchemaVersion) &&
         hash_le(&backend, uint32_t{1}) && backend.finish(&out->backend_digest);
    out->schema_version = BackendSnapshotEvidence::kSchemaVersion;
    return ok && out->valid();
}

int SquashFSBackend::snapshot_evidence(BackendSnapshotEvidence *out) {
    if (!out) return EINVAL;
    BackendSnapshotEvidence current;
    if (!capture_snapshot_evidence(&current) || current != initial_evidence_) {
        *out = {};
        return EAGAIN;
    }
    *out = current;
    return 0;
}

/* ================================================================ */
/*  索引构建                                                         */
/* ================================================================ */

bool SquashFSBackend::build_index() {
    struct sqfs *fs = (struct sqfs *)sqfs_;
    if (!fs) return false;

    entries_.clear();

    // 递归遍历目录树
    struct DirStack {
        std::wstring path;  // 相对路径（/ 分隔）
        sqfs_inode_id iid;  // inode id
    };

    std::vector<DirStack> stack;

    // 获取根目录 inode
    sqfs_inode_id root_iid = sqfs_inode_root(fs);

    // 添加根目录
    SqfsEntry root_entry;
    root_entry.is_directory = true;
    entries_[L""] = root_entry;

    stack.push_back({L"", root_iid});

    // 递归遍历（PL01: 条目数安全诊断上限，防止病态镜像 OOM）
    constexpr size_t kSquashfsWarnEntries = 200000;
    constexpr size_t kSquashfsMaxEntries = 2000000;
    bool warned_large = false;
    char namebuf[256];
    while (!stack.empty()) {
        DirStack cur = stack.back();
        stack.pop_back();

        // 获取当前目录 inode
        sqfs_inode dir_inode;
        sqfs_err err = sqfs_inode_get(fs, &dir_inode, cur.iid);
        if (err != SQFS_OK) continue;

        // 打开目录
        sqfs_dir dir;
        err = sqfs_dir_open(fs, &dir_inode, &dir, 0);
        if (err != SQFS_OK) continue;

        // 遍历目录条目
        sqfs_dir_entry entry;
        sqfs_dentry_init(&entry, namebuf);

        sqfs_err dir_err;
        while (sqfs_dir_next(fs, &dir, &entry, &dir_err)) {
            const char *name = sqfs_dentry_name(&entry);
            bool is_dir = sqfs_dentry_is_dir(&entry);
            sqfs_inode_id iid = sqfs_dentry_inode(&entry);

            // 构建路径（按 UTF-8 解码，避免中文/日文/韩文等非 ASCII 文件名损坏）
            std::wstring wname;
            const int nbytes = static_cast<int>(strlen(name));
            if (nbytes > 0) {
                const int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, nbytes, nullptr, 0);
                if (wlen > 0) {
                    wname.resize(static_cast<size_t>(wlen));
                    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, nbytes, wname.data(), wlen);
                } else {
                    wname.assign(name, name + nbytes);
                }
            }
            std::wstring full = cur.path.empty() ? wname : cur.path + L"/" + wname;

            // 添加条目到索引
            SqfsEntry se;
            se.name = wname;
            se.is_directory = is_dir;
            se.inode_number = (uint64_t)iid;

            if (!is_dir) {
                // 获取文件大小
                sqfs_inode child_inode;
                if (sqfs_inode_get(fs, &child_inode, iid) == SQFS_OK) {
                    se.size = (uint64_t)child_inode.xtra.reg.file_size;
                }
            }

            if (entries_.size() >= kSquashfsMaxEntries) {
                fprintf(stderr,
                        "[squashfs] 索引条目达到安全上限 (%zu)，已中止索引构建以避免内存耗尽\n",
                        kSquashfsMaxEntries);
                entries_.clear();
                dir_children_.clear();
                index_built_ = false;
                return false;
            }
            auto ins = entries_.emplace(full, se);
            if (ins.second) {
                DirEntry de;
                de.name = se.name;
                de.file_size = se.size;
                de.attributes = FILE_ATTRIBUTE_NORMAL;
                if (se.is_directory) de.attributes |= FILE_ATTRIBUTE_DIRECTORY;
                de.last_write_time = mtime_to_ft((int64_t)se.mtime);
                de.last_access_time = de.last_write_time;
                de.creation_time = de.last_write_time;
                dir_children_[cur.path].push_back(std::move(de));
            }
            if (!warned_large && entries_.size() >= kSquashfsWarnEntries) {
                warned_large = true;
                fprintf(stderr,
                        "[squashfs] 警告: 镜像条目数已超过 %zu，全量目录树索引将占用较高内存\n",
                        kSquashfsWarnEntries);
            }

            // 如果是目录，加入栈继续遍历
            if (is_dir) {
                stack.push_back({full, iid});
            }
        }
    }

    index_built_ = true;
    return true;
}

/* ================================================================ */
/*  stat                                                             */
/* ================================================================ */

int SquashFSBackend::stat(const std::wstring &path, FileStat *out) {
    if (!index_built_ || !out) return EIO;
    std::wstring np = normalize(path);

    if (np.empty()) {
        memset(out, 0, sizeof(*out));
        out->is_directory = true;
        out->attributes = FILE_ATTRIBUTE_DIRECTORY;
        return 0;
    }

    auto it = entries_.find(np);
    if (it == entries_.end()) return ENOENT;

    const SqfsEntry &se = it->second;
    memset(out, 0, sizeof(*out));
    out->file_size = se.size;
    out->alloc_size = se.size;
    out->is_directory = se.is_directory;
    out->attributes = FILE_ATTRIBUTE_NORMAL;
    if (se.is_directory) out->attributes |= FILE_ATTRIBUTE_DIRECTORY;
    out->last_write_time = mtime_to_ft((int64_t)se.mtime);
    out->last_access_time = out->last_write_time;
    out->creation_time = out->last_write_time;
    return 0;
}

/* ================================================================ */
/*  open / read / close                                              */
/* ================================================================ */

namespace {

struct SqfsOpenHandle {
    sqfs_inode inode{};
    uint64_t size = 0;
};

} // namespace

int SquashFSBackend::open(const std::wstring &path, FileHandle *out, bool) {
    struct sqfs *fs = (struct sqfs *)sqfs_;
    if (!index_built_ || !out || !fs) return EIO;
    std::wstring np = normalize(path);
    if (np.empty()) return EIO;

    auto it = entries_.find(np);
    if (it == entries_.end()) return ENOENT;
    if (it->second.is_directory) return EISDIR;

    auto *h = new SqfsOpenHandle();
    h->size = it->second.size;
    {
        std::lock_guard<std::mutex> lk(sqfs_mu_);
        sqfs_err err = sqfs_inode_get(fs, &h->inode, (sqfs_inode_id)it->second.inode_number);
        if (err != SQFS_OK) {
            delete h;
            return EIO;
        }
    }
    *out = (FileHandle)h;
    return 0;
}

int SquashFSBackend::read(FileHandle fh, void *buf, size_t size,
                          uint64_t offset, size_t *bytes_read)
{
    struct sqfs *fs = (struct sqfs *)sqfs_;
    if (!fh || !bytes_read || !fs || (size > 0 && !buf)) return EIO;
    auto *h = static_cast<SqfsOpenHandle *>(fh);

    if (size == 0 || offset >= h->size) {
        *bytes_read = 0;
        return 0;
    }

    // libsquash 内部 cache 在非 SQFS_MULTITHREADED 构建下非线程安全，必须串行保护
    std::lock_guard<std::mutex> lk(sqfs_mu_);
    sqfs_off_t read_size = (sqfs_off_t)size;
    sqfs_err err = sqfs_read_range(fs, &h->inode, (sqfs_off_t)offset, &read_size, buf);
    if (err != SQFS_OK && read_size == 0) return EIO;

    *bytes_read = (size_t)read_size;
    return 0;
}

int SquashFSBackend::close(FileHandle fh) {
    if (fh) delete static_cast<SqfsOpenHandle *>(fh);
    return 0;
}

/* ================================================================ */
/*  readdir                                                          */
/* ================================================================ */

int SquashFSBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    if (!index_built_ || !out) return EIO;
    std::wstring np = normalize(path);
    list_dir(np, out);
    return 0;
}

void SquashFSBackend::list_dir(const std::wstring &parent,
                               std::vector<DirEntry> *out) const {
    auto it = dir_children_.find(parent);
    if (it == dir_children_.end()) return;
    out->insert(out->end(), it->second.begin(), it->second.end());
}
