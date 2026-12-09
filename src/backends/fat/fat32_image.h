#pragma once

#include "vfsbridge/backend.h"
#include "../common/block_image_port.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace fat_backend {

struct FatOpenHandle {
    bool is_directory = false;
    bool writeable = false;
    uint32_t first_cluster = 0;
    uint32_t file_size = 0;
    uint32_t dir_cluster = 0;      // 父目录起始簇（根目录为 root_cluster_）
    uint32_t sfn_entry_index = 0;  // SFN 条目在父目录中的索引（按 32B 计）
    uint32_t lfn_count = 0;        // 紧邻 SFN 之前的 LFN 条目数
    bool dirty = false;
};

/**
 * 纯 MIT 协议 FAT32（含 VFAT LFN）磁盘镜像读写引擎。
 *
 * 线程安全：所有镜像元数据与数据读写均在内部 mutex 保护下串行化，
 * 可安全供 WinFsp / Dokan 多线程回调并发调用。
 */
class Fat32Image {
public:
    explicit Fat32Image(const std::wstring &image_path, bool readonly = false);
    ~Fat32Image();

    Fat32Image(const Fat32Image &) = delete;
    Fat32Image &operator=(const Fat32Image &) = delete;

    bool is_loaded() const noexcept { return loaded_; }
    bool is_readonly() const noexcept { return readonly_; }
    const std::wstring &image_path() const noexcept { return image_path_; }

    /// 格式化一个新的标准 FAT32 镜像文件（供测试与工具使用）。
    /// size_bytes 建议 >= 34 MiB（满足 FAT32 最小簇数 65525）。
    static bool format_image(const std::wstring &image_path,
                             uint64_t size_bytes,
                             const std::string &volume_label = "FASTFS_FAT",
                             std::string *error_out = nullptr);

    /// 校验镜像 FAT1/FAT2 一致性、空闲簇计数与基础结构（测试用）。
    bool verify_consistency(std::string *error_out = nullptr);

    int stat(const std::wstring &path, FileStat *out);
    int open(const std::wstring &path, FatOpenHandle **out, bool writeable);
    int create(const std::wstring &path, uint32_t file_attributes, FatOpenHandle **out);
    int read(FatOpenHandle *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read);
    int write(FatOpenHandle *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written);
    int close(FatOpenHandle *fh);
    int readdir(const std::wstring &path, std::vector<DirEntry> *out);
    int mkdir(const std::wstring &path);
    int unlink(const std::wstring &path);
    int rmdir(const std::wstring &path);
    int rename(const std::wstring &from, const std::wstring &to);

    void flush();

private:
    struct DirEntryLoc {
        std::wstring name;
        uint8_t attr = 0;
        uint32_t first_cluster = 0;
        uint32_t file_size = 0;
        uint16_t crt_time = 0;
        uint16_t crt_date = 0;
        uint16_t acc_date = 0;
        uint16_t wrt_time = 0;
        uint16_t wrt_date = 0;
        uint32_t sfn_index = 0;
        uint32_t lfn_count = 0;
    };

    bool load_bpb();
    bool read_at(uint64_t offset, void *buf, size_t size);
    bool write_at(uint64_t offset, const void *buf, size_t size);
    uint64_t cluster_offset(uint32_t cluster) const noexcept;
    bool read_cluster(uint32_t cluster, std::vector<uint8_t> *out);
    bool write_cluster(uint32_t cluster, const void *data, size_t size);
    bool zero_cluster(uint32_t cluster);

    uint32_t read_fat_entry(uint32_t cluster);
    bool write_fat_entry(uint32_t cluster, uint32_t value);
    bool collect_cluster_chain(uint32_t start_cluster, size_t max_clusters, std::vector<uint32_t> *out);
    uint32_t alloc_cluster(uint32_t prev_cluster = 0);
    void free_chain(uint32_t start_cluster);
    void update_fsinfo();

    bool split_path(const std::wstring &path, std::vector<std::wstring> *parts) const;
    bool list_dir_raw(uint32_t dir_cluster, std::vector<DirEntryLoc> *entries);
    bool find_in_dir(uint32_t dir_cluster, const std::wstring &name, DirEntryLoc *out);
    int resolve_parent(const std::wstring &path, uint32_t *parent_cluster, std::wstring *leaf_name);
    int resolve_path(const std::wstring &path, uint32_t *parent_cluster, DirEntryLoc *entry);

    bool add_dir_entry(uint32_t dir_cluster,
                       const std::wstring &name,
                       uint8_t attr,
                       uint32_t first_cluster,
                       uint32_t file_size,
                       uint32_t *out_sfn_index,
                       uint32_t *out_lfn_count);
    bool mark_entry_deleted(uint32_t dir_cluster, uint32_t sfn_index, uint32_t lfn_count);
    bool update_sfn_entry(uint32_t dir_cluster,
                          uint32_t sfn_index,
                          uint32_t first_cluster,
                          uint32_t file_size);
    bool is_dir_empty(uint32_t dir_cluster);
    bool is_valid_fat_name(const std::wstring &name) const;

    std::wstring image_path_;
    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    uint64_t image_size_bytes_ = 0;
    bool loaded_ = false;
    bool readonly_ = false;
    mutable std::mutex mu_;

    uint16_t bytes_per_sector_ = 512;
    uint8_t sectors_per_cluster_ = 1;
    uint16_t reserved_sectors_ = 32;
    uint8_t num_fats_ = 2;
    uint32_t total_sectors_ = 0;
    uint32_t fat_size_sectors_ = 0;
    uint32_t root_cluster_ = 2;
    uint16_t fsinfo_sector_ = 1;
    uint32_t data_start_sector_ = 0;
    uint32_t cluster_count_ = 0;
    uint32_t cluster_bytes_ = 512;
    uint32_t free_count_ = 0xFFFFFFFFu;
    uint32_t next_free_ = 2;
};

} // namespace fat_backend
