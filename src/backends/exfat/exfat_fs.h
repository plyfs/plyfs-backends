#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace exfat_backend {

struct ExfatOpenHandle {
    bool writeable = false;
    bool no_fat_chain = true;
    uint32_t first_cluster = 0;
    uint64_t valid_data_length = 0;
    uint64_t data_length = 0;
    uint32_t parent_cluster = 0;
    bool parent_no_fat_chain = true;
    uint64_t parent_data_length = 0;
    uint32_t entry_index = 0;      // 0x85 File entry index in parent
    uint8_t secondary_count = 0;   // Stream + FileName entries count
    bool has_cached_chain = false;
    std::vector<uint32_t> cached_chain;
};

/**
 * 纯 MIT 协议 exFAT 读写文件系统引擎（基于 PosixFsOps + BlockImagePort）。
 *
 * 支持特性：
 *   - 主/备 Boot Region 与 Boot Checksum（sector 11 / 23）；
 *   - Allocation Bitmap（簇分配位图）与 FAT 表双路径；
 *   - NoFatChain 连续簇优化，碎片化时自动切换为 FAT 链；
 *   - File(0x85) + Stream(0xC0) + FileName(0xC1) 目录项集、SetChecksum 与 NameHash；
 *   - Up-case 大小写折叠、>4 GiB 64位长度字段、truncate、跨目录 rename 覆盖与并发线程安全。
 */
class ExfatFs final : public plyfs::PosixFsOps {
public:
    explicit ExfatFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~ExfatFs() override;

    bool is_loaded() const noexcept { return loaded_; }

    /// 格式化标准 exFAT 镜像（默认 512B 扇区，4 KiB 簇）。
    static bool format_image(const std::wstring &image_path,
                             uint64_t size_bytes,
                             const std::string &volume_label = "FASTFS_EXFAT",
                             std::string *error_out = nullptr);

    /// 校验 Boot Checksum 与结构一致性（测试用）。
    bool verify_consistency(std::string *error_out = nullptr);

    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int truncate(const char *path, uint64_t size) override;

    bool is_readonly() const override { return !port_ || port_->is_readonly(); }
    std::string root_utf8() const override { return root_utf8_; }

private:
    struct DirItem {
        std::string utf8_name;
        std::vector<uint16_t> utf16_name;
        uint16_t file_attr = 0;
        uint8_t secondary_count = 0;
        bool no_fat_chain = true;
        uint32_t first_cluster = 0;
        uint64_t valid_data_length = 0;
        uint64_t data_length = 0;
        uint32_t crt_ts = 0;
        uint32_t mod_ts = 0;
        uint32_t acc_ts = 0;
        uint32_t entry_index = 0;
    };

    bool load_boot_sector();
    uint64_t cluster_offset(uint32_t cluster) const noexcept;
    bool read_cluster(uint32_t cluster, std::vector<uint8_t> *out);
    bool write_cluster(uint32_t cluster, const void *data, size_t len);
    bool zero_cluster(uint32_t cluster);

    uint32_t read_fat(uint32_t cluster);
    bool write_fat(uint32_t cluster, uint32_t value);
    bool is_cluster_allocated(uint32_t cluster);
    bool set_cluster_bitmap(uint32_t cluster, bool used);
    uint32_t alloc_cluster(uint32_t prev_cluster, bool *contiguous_out);
    bool materialize_fat_chain(uint32_t first_cluster, uint32_t cluster_cnt);
    void free_clusters(uint32_t first_cluster, uint64_t data_len, bool no_fat_chain);

    std::vector<uint32_t> get_cluster_chain(uint32_t first_cluster,
                                            uint64_t data_len,
                                            bool no_fat_chain,
                                            size_t max_clusters = 1048576u,
                                            bool *truncated_or_cycle_out = nullptr);
    bool list_dir(uint32_t dir_clus, uint64_t dir_len, bool no_fat_chain, std::vector<DirItem> *out);
    bool find_in_dir(uint32_t dir_clus, uint64_t dir_len, bool no_fat_chain,
                     const std::string &utf8_name, DirItem *out);
    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_parent(const char *path, DirItem *parent_out, std::string *leaf_out);
    int resolve_path(const char *path, DirItem *parent_out, DirItem *item_out);

    bool add_dir_entry(DirItem *parent_dir,
                       const std::string &utf8_name,
                       uint16_t attr,
                       uint32_t first_cluster,
                       uint64_t valid_len,
                       uint64_t data_len,
                       bool no_fat_chain,
                       uint32_t *out_entry_idx,
                       uint8_t *out_sec_cnt);
    bool mark_entry_deleted(const DirItem &parent_dir, uint32_t entry_idx, uint8_t sec_cnt);
    bool update_entry_stream(uint32_t parent_clus, uint64_t parent_len, bool parent_nfc,
                             uint32_t entry_idx, uint8_t sec_cnt,
                             uint32_t first_cluster, uint64_t valid_len,
                             uint64_t data_len, bool no_fat_chain);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    mutable std::mutex mu_;

    uint32_t sector_size_ = 512;
    uint32_t sectors_per_cluster_ = 8;
    uint32_t cluster_bytes_ = 4096;
    uint32_t fat_offset_sec_ = 0;
    uint32_t fat_length_sec_ = 0;
    uint32_t cluster_heap_offset_sec_ = 0;
    uint32_t cluster_count_ = 0;
    uint32_t root_cluster_ = 0;
    uint32_t bitmap_cluster_ = 0;
    uint64_t bitmap_length_ = 0;
    uint32_t next_alloc_hint_ = 2;
};

} // namespace exfat_backend
