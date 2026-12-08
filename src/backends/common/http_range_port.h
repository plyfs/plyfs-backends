#pragma once

#include "block_image_port.h"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace unionfs_backends {

/// 判断路径是否为 http:// 或 https:// 远程 URL（大小写不敏感）。
bool is_http_url(const std::wstring &path) noexcept;

enum class HttpCacheMode : uint8_t {
    Sparse = 0,
    None = 1,
    Full = 2,
};

struct HttpRangeOptions {
    uint32_t block_size = 64u * 1024u;
    size_t memory_cache_bytes = 32u * 1024u * 1024u;
    std::wstring sparse_cache_path;
    uint32_t connect_timeout_ms = 10000u;
    uint32_t read_timeout_ms = 30000u;

    // FA15.06：生产级并发、预读、鉴权、代理、重试与离线只读降级选项
    uint32_t max_concurrent_requests = 4u;
    uint32_t readahead_blocks = 4u;
    uint32_t max_retries = 3u;
    uint32_t retry_base_delay_ms = 100u;
    uint32_t retry_max_delay_ms = 5000u;
    std::vector<std::pair<std::string, std::string>> custom_headers;
    using HttpRequestSigner = std::function<std::vector<std::pair<std::string, std::string>>(
        const std::string &method,
        const std::string &url_utf8)>;
    HttpRequestSigner request_signer;
    std::wstring proxy_url;      // 空=系统自动代理(loopback 直连); "direct"/"none"=NO_PROXY; 或 "http://host:port" / "host:port"
    std::wstring proxy_bypass;
    bool allow_offline_cache_fallback = false;

    // v0.3.5 Phase 2：三档缓存策略、预算回收、Range 降级与一致性校验
    HttpCacheMode cache_mode = HttpCacheMode::Sparse;
    std::wstring cache_dir;
    uint64_t cache_budget_bytes = 0;
    bool fallback_download = false;
    bool adaptive_block_size = false;
    bool verify_fingerprint = true;
    uint32_t slow_rtt_warn_ms = 500u;
    bool fallback_on_slow_network = false;
};

struct HttpRangeStats {
    uint64_t range_requests = 0;
    uint64_t network_bytes_downloaded = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    uint64_t total_bytes_served = 0;

    // FA15.06 扩展观测字段
    uint64_t l1_cache_hits = 0;
    uint64_t l2_cache_hits = 0;
    uint64_t retry_attempts = 0;
    uint64_t readahead_blocks_fetched = 0;
    uint32_t peak_concurrent_requests = 0;
    bool offline_mode = false;
    bool l2_complete = false;

    // v0.3.5 Phase 2 扩展观测字段
    bool range_supported = true;
    bool remote_changed_detected = false;
    bool full_download_used = false;
    bool slow_network_detected = false;
    uint32_t probe_rtt_ms = 0;
    uint32_t effective_block_size = 0;
};

/**
 * 基于 HTTP/1.1 Range 请求的纯 MIT 只读 BlockImagePort（FA14.12 + FA15.06）。
 *
 * 特性：
 *   - 运行时动态加载系统 winhttp.dll，零外部静态/第三方 DLL 依赖
 *   - Fail-closed 探测与可配置鉴权头 / 代理 / 指数退避重试
 *   - 有界并发 Range 请求 + 顺序读检测触发后台 Read-ahead 预读
 *   - L1 内存 LRU + L2 NTFS 稀疏缓存（支持 100% 完备性检验与显式离线只读降级）
 */
class HttpRangeBlockImagePort final : public BlockImagePort {
public:
    explicit HttpRangeBlockImagePort(const std::wstring &url,
                                     const HttpRangeOptions &options = {});
    ~HttpRangeBlockImagePort() override;

    HttpRangeBlockImagePort(const HttpRangeBlockImagePort &) = delete;
    HttpRangeBlockImagePort &operator=(const HttpRangeBlockImagePort &) = delete;

    static HttpRangeOptions default_options_from_env();
    static bool inspect_l2_cache_completeness(const std::wstring &sparse_cache_path,
                                              uint64_t *total_size_out = nullptr,
                                              uint64_t *cached_blocks_out = nullptr,
                                              uint64_t *total_blocks_out = nullptr);
    static bool punch_sparse_hole(const std::wstring &path, uint64_t offset, uint64_t length);
    static uint64_t evict_cache_dir_to_budget(const std::wstring &cache_dir,
                                              uint64_t max_bytes,
                                              const std::wstring &keep_path = {});
    static std::wstring default_cache_directory();
    static bool parse_cache_mode(const std::string &mode_str, HttpCacheMode *out) noexcept;

    bool is_open() const noexcept override { return open_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return total_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    HttpRangeStats stats() const;
    std::string last_error() const;
    uint64_t content_fingerprint() const noexcept { return content_fingerprint_; }
    const std::wstring &effective_cache_path() const noexcept { return resolved_cache_path_; }
    bool is_offline_mode() const noexcept { return offline_mode_; }
    bool is_l2_complete() const noexcept;
    const std::string &etag() const noexcept { return etag_; }
    const std::string &last_modified() const noexcept { return last_modified_; }
    const std::wstring &url() const noexcept { return url_; }

private:
    struct L1Entry {
        uint64_t block_idx = 0;
        std::vector<uint8_t> data;
    };

    struct InFlightBlock {
        bool done = false;
        bool ok = false;
    };

    bool probe_remote();
    bool compute_remote_fingerprint(uint64_t *fp_out);
    bool try_full_download_or_reuse();
    void init_l2_sparse_cache();
    bool init_l2_offline_fallback(bool verify_expected_validator = false);
    void close_l2_sparse_cache();
    bool read_block(uint64_t block_idx, uint8_t *copy_out, size_t intra, size_t chunk);
    bool ensure_block_loaded_sync(uint64_t block_idx, bool is_readahead);
    bool fetch_range_exact(uint64_t start,
                           size_t expected_len,
                           std::vector<uint8_t> *out,
                           uint64_t *retries_used_out);
    void insert_l1_locked(uint64_t block_idx, std::vector<uint8_t> data);
    void schedule_readahead_locked(uint64_t start_blk, uint64_t count);
    void ensure_prefetch_workers_locked();
    void stop_prefetch_workers();
    void prefetch_worker_loop();
    bool sleep_retry_backoff(uint32_t delay_ms);

    std::wstring url_;
    HttpRangeOptions opts_;
    std::wstring resolved_cache_path_;
    std::wstring sanitized_headers_w_;
    std::string etag_;
    std::string last_modified_;
    std::string last_error_;
    uint64_t total_size_ = 0;
    uint64_t content_fingerprint_ = 0;
    uint32_t block_size_ = 64u * 1024u;
    uint32_t max_concurrent_ = 4u;
    uint32_t readahead_blocks_ = 4u;
    uint32_t max_retries_ = 3u;
    uint32_t probe_rtt_ms_ = 0;
    uint64_t num_blocks_ = 0;
    uint64_t cached_blocks_count_ = 0;
    bool open_ = false;
    bool offline_mode_ = false;
    bool range_supported_ = true;
    bool remote_changed_detected_ = false;
    bool full_download_used_ = false;
    bool slow_network_detected_ = false;
    bool probe_server_responded_ = false;
    bool probe_has_explicit_length_ = false;

    mutable std::mutex mu_;
    std::condition_variable in_flight_cv_;
    std::unordered_map<uint64_t, std::shared_ptr<InFlightBlock>> in_flight_;
    uint32_t active_http_requests_ = 0;

    std::list<L1Entry> l1_lru_;
    std::unordered_map<uint64_t, std::list<L1Entry>::iterator> l1_map_;
    size_t l1_bytes_ = 0;

    bool has_last_read_ = false;
    uint64_t last_read_end_ = 0;
    uint64_t seq_bytes_ = 0;
    uint32_t seq_streak_ = 0;

    bool closing_ = false;
    std::condition_variable prefetch_cv_;
    std::deque<uint64_t> prefetch_queue_;
    std::unordered_set<uint64_t> prefetch_queued_set_;
    std::vector<std::thread> prefetch_workers_;

    void *sparse_file_ = nullptr;
    void *bitmap_file_ = nullptr;
    size_t bitmap_header_size_ = 44u;
    std::vector<uint8_t> disk_bitmap_;
    HttpRangeStats stats_{};
};

/// 流式全量下载 URL 到本地文件（仅接受 HTTP 200，支持自定义请求头、代理与指数退避重试，原子落盘）。
bool download_http_url_to_file(const std::wstring &url,
                               const std::wstring &dest_path,
                               uint64_t *bytes_written_out = nullptr,
                               std::string *etag_out = nullptr,
                               int *http_status_out = nullptr,
                               const HttpRangeOptions *options = nullptr);

} // namespace unionfs_backends
