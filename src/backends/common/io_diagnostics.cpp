#include "backends/common/io_diagnostics.h"

#include <iomanip>
#include <sstream>

namespace unionfs_backends {

namespace {

thread_local uint32_t g_logical_read_depth = 0;

} // namespace

double IoDiagnosticsSnapshot::cache_hit_rate() const noexcept {
    const uint64_t total_lookups = l1_hits + l2_hits + misses;
    if (total_lookups == 0) {
        return 0.0;
    }
    return static_cast<double>(l1_hits + l2_hits) / static_cast<double>(total_lookups);
}

double IoDiagnosticsSnapshot::read_amplification() const noexcept {
    if (logical_bytes_read == 0) {
        return 0.0;
    }
    return static_cast<double>(backend_bytes_fetched) / static_cast<double>(logical_bytes_read);
}

IoDiagnosticsSnapshot GlobalIoDiagnostics::snapshot() const noexcept {
    IoDiagnosticsSnapshot out;
    out.logical_bytes_read = logical_bytes_read_.load(std::memory_order_relaxed);
    out.backend_bytes_fetched = backend_bytes_fetched_.load(std::memory_order_relaxed);
    out.l1_hits = l1_hits_.load(std::memory_order_relaxed);
    out.l2_hits = l2_hits_.load(std::memory_order_relaxed);
    out.misses = misses_.load(std::memory_order_relaxed);
    out.decompressed_clusters = decompressed_clusters_.load(std::memory_order_relaxed);
    out.decompression_ns = decompression_ns_.load(std::memory_order_relaxed);
    out.http_range_requests = http_range_requests_.load(std::memory_order_relaxed);
    out.http_bytes_downloaded = http_bytes_downloaded_.load(std::memory_order_relaxed);
    out.readahead_prefetched = readahead_prefetched_.load(std::memory_order_relaxed);
    return out;
}

void GlobalIoDiagnostics::reset() noexcept {
    logical_bytes_read_.store(0, std::memory_order_relaxed);
    backend_bytes_fetched_.store(0, std::memory_order_relaxed);
    l1_hits_.store(0, std::memory_order_relaxed);
    l2_hits_.store(0, std::memory_order_relaxed);
    misses_.store(0, std::memory_order_relaxed);
    decompressed_clusters_.store(0, std::memory_order_relaxed);
    decompression_ns_.store(0, std::memory_order_relaxed);
    http_range_requests_.store(0, std::memory_order_relaxed);
    http_bytes_downloaded_.store(0, std::memory_order_relaxed);
    readahead_prefetched_.store(0, std::memory_order_relaxed);
}

GlobalIoDiagnostics &global_io_diagnostics() noexcept {
    static GlobalIoDiagnostics instance;
    return instance;
}

ScopedLogicalReadTracker::ScopedLogicalReadTracker() noexcept
    : is_outermost_(g_logical_read_depth == 0) {
    ++g_logical_read_depth;
}

ScopedLogicalReadTracker::~ScopedLogicalReadTracker() noexcept {
    if (g_logical_read_depth > 0) {
        --g_logical_read_depth;
    }
}

void ScopedLogicalReadTracker::commit(uint64_t bytes) noexcept {
    if (!committed_ && is_outermost_ && bytes > 0) {
        global_io_diagnostics().record_logical_read(bytes);
    }
    committed_ = true;
}

uint32_t ScopedLogicalReadTracker::current_depth() noexcept {
    return g_logical_read_depth;
}

std::string format_io_diagnostics_json(const IoDiagnosticsSnapshot &snap) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(4)
        << "{"
        << "\"logical_bytes_read\":" << snap.logical_bytes_read << ","
        << "\"backend_bytes_fetched\":" << snap.backend_bytes_fetched << ","
        << "\"l1_hits\":" << snap.l1_hits << ","
        << "\"l2_hits\":" << snap.l2_hits << ","
        << "\"misses\":" << snap.misses << ","
        << "\"decompressed_clusters\":" << snap.decompressed_clusters << ","
        << "\"decompression_ns\":" << snap.decompression_ns << ","
        << "\"http_range_requests\":" << snap.http_range_requests << ","
        << "\"http_bytes_downloaded\":" << snap.http_bytes_downloaded << ","
        << "\"readahead_prefetched\":" << snap.readahead_prefetched << ","
        << "\"cache_hit_rate\":" << snap.cache_hit_rate() << ","
        << "\"read_amplification\":" << snap.read_amplification()
        << "}";
    return oss.str();
}

std::string format_io_diagnostics_summary(const IoDiagnosticsSnapshot &snap) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2)
        << "IO Diagnostics:\n"
        << "  logical_bytes_read   : " << snap.logical_bytes_read << " B\n"
        << "  backend_bytes_fetched: " << snap.backend_bytes_fetched << " B\n"
        << "  read_amplification   : " << snap.read_amplification() << "x\n"
        << "  cache_lookups        : L1=" << snap.l1_hits
        << ", L2=" << snap.l2_hits
        << ", Miss=" << snap.misses
        << " (hit_rate=" << (snap.cache_hit_rate() * 100.0) << "%)\n"
        << "  qcow2_decompression  : clusters=" << snap.decompressed_clusters
        << ", time=" << (static_cast<double>(snap.decompression_ns) / 1e6) << " ms\n"
        << "  http_range           : requests=" << snap.http_range_requests
        << ", downloaded=" << snap.http_bytes_downloaded << " B"
        << ", readahead_prefetched=" << snap.readahead_prefetched << "\n";
    return oss.str();
}

} // namespace unionfs_backends
