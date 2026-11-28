#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace udf_backend {

struct UdfExtent {
    uint64_t file_offset = 0;
    uint64_t length = 0;
    uint32_t lb_num = 0;
    uint16_t part_ref = 0;
    bool sparse = false;
};

struct UdfOpenHandle {
    uint64_t file_size = 0;
    bool is_inline = false;
    std::vector<uint8_t> inline_data;
    std::vector<UdfExtent> extents;
};

/**
 * 纯 MIT 协议 UDF 1.02～2.60 只读引擎（FA14.11）。
 *
 * 支持：
 *   - 512 / 2048 / 4096 扇区探测，VRS (BEA01/NSR02/NSR03/TEA01) 与 AVDP 多位置探测
 *   - Main / Reserve VDS（含 Tag 3 VDP 延续）、Partition Descriptor (Tag 5)、LVD (Tag 6)
 *   - Partition Map Type 1（物理分区）与 Type 2（*UDF Metadata Partition，UDF 2.50/2.60）
 *   - FSD (Tag 256)、FE (Tag 261) / EFE (Tag 266)、FID (Tag 257)、AED (Tag 258)
 *   - short_ad / long_ad / ext_ad / Inline Data 与 >4 GiB 大文件及稀疏未记录 extent
 *   - OSTA CS0 (Latin-1 / UTF-16BE -> UTF-8) 与 POSIX symlink (file_type == 12)
 */
class UdfFs final : public plyfs::PosixFsOps {
public:
    explicit UdfFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~UdfFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }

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
    int readlink(const char *path, std::string *target_out) override;

    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return root_utf8_; }

    // 供插件 probe_path 复用的轻量头探测接口
    static bool probe_port(unionfs_backends::BlockImagePort &port);

private:
    struct PhysicalPartition {
        uint16_t part_num = 0;
        uint32_t start_loc = 0; // 扇区号
        uint32_t len_sectors = 0;
    };

    struct MappedPartition {
        uint16_t map_type = 1; // 1=Physical, 2=Metadata
        uint16_t phys_part_num = 0;
        uint32_t meta_file_loc = 0;
        uint32_t meta_mirror_loc = 0;
        std::vector<UdfExtent> meta_extents;
        std::vector<uint8_t> meta_inline;
        bool meta_is_inline = false;
        uint64_t meta_file_size = 0;
    };

    struct LongAd {
        uint32_t len = 0;
        uint8_t type = 0;
        uint32_t lb_num = 0;
        uint16_t part_ref = 0;
    };

    struct ParsedIcb {
        uint64_t info_len = 0;
        uint64_t ino = 0;
        uint32_t mode = 0;
        uint32_t uid = 0;
        uint32_t gid = 0;
        uint16_t link_count = 1;
        int64_t atime_ns = 0;
        int64_t mtime_ns = 0;
        int64_t ctime_ns = 0;
        uint8_t file_type = 0;
        bool is_dir = false;
        bool is_symlink = false;
        bool is_inline = false;
        std::vector<uint8_t> inline_data;
        std::vector<UdfExtent> extents;
    };

    struct DirItem {
        std::string name;
        LongAd icb;
        bool is_dir = false;
    };

    bool load_volume();
    bool try_load_with_sector_size(uint32_t sec_size);
    bool scan_vds(uint32_t extent_loc,
                  uint32_t extent_len,
                  std::vector<PhysicalPartition> *pds,
                  std::vector<uint8_t> *lvd_sec_out);
    bool parse_lvd(const std::vector<uint8_t> &lvd,
                   const std::vector<PhysicalPartition> &pds,
                   LongAd *fsd_loc_out);
    bool init_metadata_partition(MappedPartition *mp);

    const PhysicalPartition *find_phys_partition(uint16_t part_num) const noexcept;
    bool read_phys_block(uint16_t phys_part_num,
                         uint32_t lb_num,
                         uint64_t offset_in_block,
                         void *buf,
                         size_t size) const;
    bool read_partition_bytes(uint16_t part_ref,
                              uint32_t lb_num,
                              uint64_t extra_offset,
                              void *buf,
                              size_t size) const;

    bool read_icb(const LongAd &loc, ParsedIcb *out, int depth = 0) const;
    bool parse_ad_stream(uint16_t ad_type,
                         uint16_t cur_part_ref,
                         const uint8_t *ad_bytes,
                         size_t ad_len,
                         ParsedIcb *out,
                         int aed_depth) const;
    bool read_icb_bytes(const ParsedIcb &icb, uint64_t offset, void *buf, size_t size, size_t *bytes_read) const;
    bool list_dir_icb(const ParsedIcb &dir_icb, std::vector<DirItem> *out) const;

    bool split_path(const char *path, std::vector<std::string> *parts) const;
    int resolve_path(const char *path, ParsedIcb *out) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    std::string root_utf8_;
    bool loaded_ = false;
    uint32_t sector_size_ = 2048;
    uint32_t logical_block_size_ = 2048;
    std::vector<PhysicalPartition> phys_parts_;
    std::vector<MappedPartition> mapped_parts_;
    LongAd root_icb_{};
    ParsedIcb root_dir_{};
    mutable std::mutex mu_;
};

} // namespace udf_backend
