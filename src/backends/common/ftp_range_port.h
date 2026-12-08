#pragma once

/**
 * @file ftp_range_port.h
 * @brief Pure-MIT cross-platform FTP random-access BlockImagePort (`REST` +
 *        `RETR` + `SIZE` + `EPSV`/`PASV`) sharing PlyFS's 3-tier cache policy
 *        (`HttpCacheMode::Sparse` / `None` / `Full`).
 */

#include "block_image_port.h"
#include "http_range_port.h"

#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace unionfs_backends {

struct FtpRangeStats {
    uint64_t range_requests = 0;
    uint64_t network_bytes_downloaded = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    uint64_t reconnects = 0;
    bool full_download_used = false;
};

class FtpRangeBlockImagePort final : public BlockImagePort {
public:
    explicit FtpRangeBlockImagePort(const std::wstring &url,
                                    const HttpRangeOptions &options = {});
    ~FtpRangeBlockImagePort() override;

    FtpRangeBlockImagePort(const FtpRangeBlockImagePort &) = delete;
    FtpRangeBlockImagePort &operator=(const FtpRangeBlockImagePort &) = delete;

    bool is_open() const noexcept override { return open_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return total_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    FtpRangeStats stats() const;
    std::string last_error() const;

private:
    struct L1Entry {
        uint64_t block_idx = 0;
        std::vector<uint8_t> data;
    };

    bool parse_url(const std::string &u8);
    bool connect_control_locked();
    void close_control_locked();
    bool send_cmd_locked(const std::string &cmd, int *code_out, std::string *reply_out);
    bool read_reply_locked(int *code_out, std::string *reply_out);
    bool open_passive_data_locked(int64_t *data_sock_out, int rcvbuf_bytes = 0);
    bool fetch_range_locked(uint64_t start, size_t expected_len, std::vector<uint8_t> *out);
    bool try_full_download_locked();
    void init_l2_cache();
    void close_l2_cache();
    bool read_l2_block_locked(uint64_t block_idx, std::vector<uint8_t> *out);
    void write_l2_block_locked(uint64_t block_idx, const std::vector<uint8_t> &data);
    void insert_l1_locked(uint64_t block_idx, std::vector<uint8_t> data);

    std::string host_;
    uint16_t port_ = 21;
    std::string user_ = "anonymous";
    std::string pass_ = "plyfs@localhost";
    std::string remote_path_;
    bool tls_requested_ = false;

    HttpRangeOptions opts_;
    uint32_t block_size_ = 256u * 1024u;
    uint64_t total_size_ = 0;
    bool open_ = false;
    bool full_downloaded_ = false;

    int64_t ctrl_sock_ = -1;
    std::string ctrl_buf_;

    // L1 LRU cache
    std::list<L1Entry> l1_lru_;
    std::unordered_map<uint64_t, std::list<L1Entry>::iterator> l1_map_;
    size_t l1_bytes_ = 0;

    // L2 sparse/full cache file
    std::wstring cache_path_;
    void *cache_file_ = nullptr; // FILE*
    std::vector<uint8_t> l2_bitmap_;

    mutable std::mutex mu_;
    FtpRangeStats stats_{};
    std::string last_error_;
};

} // namespace unionfs_backends
