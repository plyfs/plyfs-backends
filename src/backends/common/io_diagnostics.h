#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace unionfs_backends {

struct IoDiagnosticsSnapshot {
    uint64_t logical_bytes_read = 0;
    uint64_t backend_bytes_fetched = 0;
    uint64_t l1_hits = 0;
    uint64_t l2_hits = 0;
    uint64_t misses = 0;
    uint64_t decompressed_clusters = 0;
    uint64_t decompression_ns = 0;
    uint64_t http_range_requests = 0;
    uint64_t http_bytes_downloaded = 0;
    uint64_t readahead_prefetched = 0;

    double cache_hit_rate() const noexcept;
    double read_amplification() const noexcept;
};

// 无锁原子 I/O 诊断聚合器（纯 MIT，供块容器、虚拟磁盘与 HTTP Range 共享）
class GlobalIoDiagnostics {
public:
    void record_logical_read(uint64_t bytes) noexcept {
        logical_bytes_read_.fetch_add(bytes, std::memory_order_relaxed);
    }
    void record_backend_fetch(uint64_t bytes) noexcept {
        backend_bytes_fetched_.fetch_add(bytes, std::memory_order_relaxed);
    }
    void record_l1_hit(uint64_t count = 1) noexcept {
        l1_hits_.fetch_add(count, std::memory_order_relaxed);
    }
    void record_l2_hit(uint64_t count = 1) noexcept {
        l2_hits_.fetch_add(count, std::memory_order_relaxed);
    }
    void record_miss(uint64_t count = 1) noexcept {
        misses_.fetch_add(count, std::memory_order_relaxed);
    }
    void record_decompression(uint64_t duration_ns, uint64_t clusters = 1) noexcept {
        decompressed_clusters_.fetch_add(clusters, std::memory_order_relaxed);
        decompression_ns_.fetch_add(duration_ns, std::memory_order_relaxed);
    }
    void record_http_range_fetch(uint64_t bytes_downloaded, bool is_readahead = false) noexcept {
        http_range_requests_.fetch_add(1, std::memory_order_relaxed);
        http_bytes_downloaded_.fetch_add(bytes_downloaded, std::memory_order_relaxed);
        if (is_readahead) {
            readahead_prefetched_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    IoDiagnosticsSnapshot snapshot() const noexcept;
    void reset() noexcept;

private:
    std::atomic<uint64_t> logical_bytes_read_{0};
    std::atomic<uint64_t> backend_bytes_fetched_{0};
    std::atomic<uint64_t> l1_hits_{0};
    std::atomic<uint64_t> l2_hits_{0};
    std::atomic<uint64_t> misses_{0};
    std::atomic<uint64_t> decompressed_clusters_{0};
    std::atomic<uint64_t> decompression_ns_{0};
    std::atomic<uint64_t> http_range_requests_{0};
    std::atomic<uint64_t> http_bytes_downloaded_{0};
    std::atomic<uint64_t> readahead_prefetched_{0};
};

GlobalIoDiagnostics &global_io_diagnostics() noexcept;

// 线程局部重入守卫：保证 PartitionSlice -> VHDX -> File 等嵌套链仅由最外层 pread
// 累加 logical_bytes_read，内层 pread 不重复记账。
class ScopedLogicalReadTracker {
public:
    ScopedLogicalReadTracker() noexcept;
    ~ScopedLogicalReadTracker() noexcept;

    ScopedLogicalReadTracker(const ScopedLogicalReadTracker &) = delete;
    ScopedLogicalReadTracker &operator=(const ScopedLogicalReadTracker &) = delete;

    void commit(uint64_t bytes) noexcept;
    static uint32_t current_depth() noexcept;

private:
    bool is_outermost_ = false;
    bool committed_ = false;
};

std::string format_io_diagnostics_json(const IoDiagnosticsSnapshot &snap);
std::string format_io_diagnostics_summary(const IoDiagnosticsSnapshot &snap);

} // namespace unionfs_backends
