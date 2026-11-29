#include "http_range_port.h"
#include "io_diagnostics.h"

#include <cstddef>
#include <cstdint>

namespace unionfs_backends {
namespace {

constexpr uint64_t kMaxHttpRemoteImageBytes = (16ULL << 40);
constexpr size_t kMaxHttpBitmapBytes = (64u << 20);
constexpr size_t kMaxHttpResponseBodyBytes = (16u << 20);
constexpr uint64_t kMaxHttpDownloadFileBytes = (512ULL << 20);

inline bool compute_http_block_bitmap_layout(uint64_t total_size,
                                             uint32_t block_size,
                                             uint64_t *num_blocks_out,
                                             size_t *bitmap_bytes_out) noexcept {
    if (total_size == 0 || total_size > kMaxHttpRemoteImageBytes || block_size == 0)
        return false;
    const uint64_t blocks = ((total_size - 1ULL) / block_size) + 1ULL;
    const uint64_t bm64 = ((blocks - 1ULL) / 8ULL) + 1ULL;
    if (bm64 > kMaxHttpBitmapBytes)
        return false;
    if (num_blocks_out)
        *num_blocks_out = blocks;
    if (bitmap_bytes_out)
        *bitmap_bytes_out = static_cast<size_t>(bm64);
    return true;
}

} // namespace
} // namespace unionfs_backends

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <winioctl.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif
#ifndef WINHTTP_OPTION_REDIRECT_POLICY
#define WINHTTP_OPTION_REDIRECT_POLICY 88
#endif
#ifndef WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS
#define WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS 2
#endif
#ifndef WINHTTP_QUERY_RETRY_AFTER
#define WINHTTP_QUERY_RETRY_AFTER 46
#endif

namespace unionfs_backends {
namespace {

struct WinHttpApi {
    HMODULE dll = nullptr;
    bool loaded = false;

    decltype(&::WinHttpOpen) open = nullptr;
    decltype(&::WinHttpConnect) connect = nullptr;
    decltype(&::WinHttpOpenRequest) open_request = nullptr;
    decltype(&::WinHttpAddRequestHeaders) add_headers = nullptr;
    decltype(&::WinHttpSendRequest) send_request = nullptr;
    decltype(&::WinHttpReceiveResponse) receive_response = nullptr;
    decltype(&::WinHttpQueryHeaders) query_headers = nullptr;
    decltype(&::WinHttpQueryDataAvailable) query_data_available = nullptr;
    decltype(&::WinHttpReadData) read_data = nullptr;
    decltype(&::WinHttpCloseHandle) close_handle = nullptr;
    decltype(&::WinHttpCrackUrl) crack_url = nullptr;
    decltype(&::WinHttpSetOption) set_option = nullptr;
    decltype(&::WinHttpSetTimeouts) set_timeouts = nullptr;

    static const WinHttpApi &get() {
        static WinHttpApi api;
        return api;
    }

private:
    WinHttpApi() {
        dll = LoadLibraryW(L"winhttp.dll");
        if (!dll)
            return;
        auto load_sym = [this](auto &fn, const char *name) -> bool {
            fn = reinterpret_cast<std::decay_t<decltype(fn)>>(GetProcAddress(dll, name));
            return fn != nullptr;
        };
        loaded =
            load_sym(open, "WinHttpOpen") &&
            load_sym(connect, "WinHttpConnect") &&
            load_sym(open_request, "WinHttpOpenRequest") &&
            load_sym(add_headers, "WinHttpAddRequestHeaders") &&
            load_sym(send_request, "WinHttpSendRequest") &&
            load_sym(receive_response, "WinHttpReceiveResponse") &&
            load_sym(query_headers, "WinHttpQueryHeaders") &&
            load_sym(query_data_available, "WinHttpQueryDataAvailable") &&
            load_sym(read_data, "WinHttpReadData") &&
            load_sym(close_handle, "WinHttpCloseHandle") &&
            load_sym(crack_url, "WinHttpCrackUrl") &&
            load_sym(set_option, "WinHttpSetOption") &&
            load_sym(set_timeouts, "WinHttpSetTimeouts");
    }
};

struct ParsedUrl {
    bool https = false;
    std::wstring host;
    INTERNET_PORT port = 80;
    std::wstring path_and_query;
};

bool is_loopback_host(const std::wstring &host) noexcept {
    return _wcsicmp(host.c_str(), L"127.0.0.1") == 0 ||
           _wcsicmp(host.c_str(), L"localhost") == 0 ||
           _wcsicmp(host.c_str(), L"::1") == 0 ||
           _wcsicmp(host.c_str(), L"[::1]") == 0;
}

bool crack_http_url(const std::wstring &url, ParsedUrl *out) {
    const auto &api = WinHttpApi::get();
    if (!api.loaded || url.empty() || !out)
        return false;

    std::wstring scheme(16, L'\0');
    std::wstring host(512, L'\0');
    std::wstring path(4096, L'\0');
    std::wstring extra(4096, L'\0');

    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszScheme = scheme.data();
    uc.dwSchemeLength = static_cast<DWORD>(scheme.size());
    uc.lpszHostName = host.data();
    uc.dwHostNameLength = static_cast<DWORD>(host.size());
    uc.lpszUrlPath = path.data();
    uc.dwUrlPathLength = static_cast<DWORD>(path.size());
    uc.lpszExtraInfo = extra.data();
    uc.dwExtraInfoLength = static_cast<DWORD>(extra.size());

    if (!api.crack_url(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc))
        return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS)
        return false;
    if (uc.dwHostNameLength == 0)
        return false;

    out->https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    out->host.assign(uc.lpszHostName, uc.dwHostNameLength);
    out->port = uc.nPort;
    out->path_and_query.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0)
        out->path_and_query.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (out->path_and_query.empty())
        out->path_and_query = L"/";
    return true;
}

std::string wide_to_ascii_lower(const std::wstring &ws) {
    std::string s;
    s.reserve(ws.size());
    for (wchar_t ch : ws)
        s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch & 0xFF))));
    return s;
}

std::string wide_to_utf8_ascii(const std::wstring &ws) {
    if (ws.empty())
        return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0)
        return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

bool utf8_to_wide_strict(const std::string &s, std::wstring *out) {
    out->clear();
    if (s.empty())
        return true;
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                      static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0)
        return false;
    out->assign(static_cast<size_t>(n), L'\0');
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                               static_cast<int>(s.size()), out->data(), n) == n;
}

std::wstring build_sanitized_headers_w(
    const std::vector<std::pair<std::string, std::string>> &headers) {
    std::wstring combined;
    for (const auto &kv : headers) {
        if (kv.first.empty())
            continue;
        bool bad = false;
        for (unsigned char c : kv.first) {
            if (c < 0x21u || c == ':' || c == '\r' || c == '\n') {
                bad = true;
                break;
            }
        }
        if (!bad) {
            for (unsigned char c : kv.second) {
                if (c == '\r' || c == '\n' || c == '\0') {
                    bad = true;
                    break;
                }
            }
        }
        if (bad)
            continue;
        std::wstring k_w, v_w;
        if (!utf8_to_wide_strict(kv.first, &k_w) || !utf8_to_wide_strict(kv.second, &v_w))
            continue;
        combined.append(k_w);
        combined.append(L": ");
        combined.append(v_w);
        combined.append(L"\r\n");
    }
    return combined;
}

std::wstring normalize_proxy_string(const std::wstring &raw, bool *force_direct) {
    *force_direct = false;
    if (raw.empty())
        return {};
    std::wstring trimmed = raw;
    while (!trimmed.empty() && (trimmed.front() == L' ' || trimmed.front() == L'\t'))
        trimmed.erase(trimmed.begin());
    while (!trimmed.empty() && (trimmed.back() == L' ' || trimmed.back() == L'\t' || trimmed.back() == L'/'))
        trimmed.pop_back();
    if (trimmed.empty())
        return {};
    if (_wcsicmp(trimmed.c_str(), L"direct") == 0 ||
        _wcsicmp(trimmed.c_str(), L"none") == 0) {
        *force_direct = true;
        return {};
    }
    if (trimmed.size() >= 7 && _wcsnicmp(trimmed.c_str(), L"http://", 7) == 0) {
        trimmed.erase(0, 7);
    } else if (trimmed.size() >= 8 && _wcsnicmp(trimmed.c_str(), L"https://", 8) == 0) {
        trimmed.erase(0, 8);
    }
    const size_t slash = trimmed.find(L'/');
    if (slash != std::wstring::npos)
        trimmed.resize(slash);
    return trimmed;
}

bool query_header_str(const WinHttpApi &api, HINTERNET req, DWORD query_id, std::wstring *out) {
    out->clear();
    DWORD len = 0;
    api.query_headers(req, query_id, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &len, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || len == 0)
        return false;
    std::wstring buf(len / sizeof(wchar_t) + 1u, L'\0');
    if (!api.query_headers(req, query_id, WINHTTP_HEADER_NAME_BY_INDEX, buf.data(), &len, WINHTTP_NO_HEADER_INDEX))
        return false;
    size_t actual_chars = len / sizeof(wchar_t);
    while (actual_chars > 0 && buf[actual_chars - 1] == L'\0')
        --actual_chars;
    buf.resize(actual_chars);
    *out = std::move(buf);
    return true;
}

bool query_status_code(const WinHttpApi &api, HINTERNET req, DWORD *status_out) {
    DWORD status = 0;
    DWORD sz = sizeof(status);
    if (!api.query_headers(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                           WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX))
        return false;
    *status_out = status;
    return true;
}

bool parse_u64_strict(const std::string &s, uint64_t *out) noexcept {
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
        ++i;
    size_t end = s.size();
    while (end > i && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n'))
        --end;
    if (i >= end)
        return false;
    uint64_t val = 0;
    for (size_t p = i; p < end; ++p) {
        const unsigned char c = static_cast<unsigned char>(s[p]);
        if (c < '0' || c > '9')
            return false;
        const uint64_t d = c - '0';
        if (val > ((std::numeric_limits<uint64_t>::max)() - d) / 10ULL)
            return false;
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

bool parse_content_range_total(const std::wstring &hdr_w,
                               uint64_t expected_start,
                               uint64_t expected_end,
                               uint64_t *total_out) noexcept {
    const std::string s = wide_to_ascii_lower(hdr_w);
    const size_t pos = s.find("bytes ");
    if (pos == std::string::npos)
        return false;
    const size_t dash = s.find('-', pos + 6);
    const size_t slash = s.find('/', pos + 6);
    if (dash == std::string::npos || slash == std::string::npos || slash < dash)
        return false;
    uint64_t got_start = 0;
    uint64_t got_end = 0;
    uint64_t got_total = 0;
    if (!parse_u64_strict(s.substr(pos + 6, dash - (pos + 6)), &got_start) ||
        !parse_u64_strict(s.substr(dash + 1, slash - (dash + 1)), &got_end) ||
        !parse_u64_strict(s.substr(slash + 1), &got_total))
        return false;
    if (got_start != expected_start || got_end != expected_end || got_total == 0)
        return false;
    *total_out = got_total;
    return true;
}

bool is_retryable_status(DWORD status) noexcept {
    return status == 408 || status == 429 || status == 500 ||
           status == 502 || status == 503 || status == 504;
}

uint32_t compute_retry_delay_ms(const HttpRangeOptions &opts,
                                uint32_t attempt,
                                const std::wstring &retry_after_w,
                                bool have_retry_after) noexcept {
    const uint32_t max_ms = std::clamp<uint32_t>(opts.retry_max_delay_ms, 0u, 60000u);
    const uint32_t base_ms = std::clamp<uint32_t>(opts.retry_base_delay_ms, 0u, max_ms);
    if (have_retry_after) {
        uint64_t secs = 0;
        if (parse_u64_strict(wide_to_ascii_lower(retry_after_w), &secs)) {
            if (secs == 0)
                return 0u;
            const uint64_t ra_ms = (secs > 60ULL) ? 60000ULL : secs * 1000ULL;
            return static_cast<uint32_t>(std::min<uint64_t>(ra_ms, max_ms));
        }
    }
    const uint32_t shift = std::min<uint32_t>(attempt, 10u);
    const uint64_t backoff = static_cast<uint64_t>(base_ms) << shift;
    return static_cast<uint32_t>(std::min<uint64_t>(backoff, max_ms));
}

uint64_t fnv1a_64(const std::string &s) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t count_bitmap_bits(const std::vector<uint8_t> &bm, uint64_t num_blocks) noexcept {
    uint64_t total = 0;
    const uint64_t full_bytes = num_blocks / 8ULL;
    const size_t limit = std::min<size_t>(static_cast<size_t>(full_bytes), bm.size());
    for (size_t i = 0; i < limit; ++i) {
        uint8_t v = bm[i];
        while (v != 0) {
            v &= static_cast<uint8_t>(v - 1u);
            ++total;
        }
    }
    const uint32_t rem = static_cast<uint32_t>(num_blocks % 8ULL);
    if (rem > 0 && full_bytes < bm.size()) {
        const uint8_t mask = static_cast<uint8_t>((1u << rem) - 1u);
        uint8_t v = static_cast<uint8_t>(bm[static_cast<size_t>(full_bytes)] & mask);
        while (v != 0) {
            v &= static_cast<uint8_t>(v - 1u);
            ++total;
        }
    }
    return total;
}

struct ScopedWinHttp {
    const WinHttpApi &api;
    HINTERNET h = nullptr;
    ScopedWinHttp(const WinHttpApi &a, HINTERNET handle) : api(a), h(handle) {}
    ~ScopedWinHttp() {
        if (h && api.close_handle)
            api.close_handle(h);
    }
    operator HINTERNET() const noexcept { return h; }
};

bool perform_http_request(const std::wstring &url,
                          const wchar_t *verb,
                          const std::wstring &extra_headers,
                          const HttpRangeOptions &opts,
                          DWORD *status_out,
                          std::wstring *content_length_w,
                          std::wstring *accept_ranges_w,
                          std::wstring *content_range_w,
                          std::wstring *etag_w,
                          std::wstring *last_mod_w,
                          std::wstring *retry_after_w,
                          bool *have_retry_after,
                          std::vector<uint8_t> *body_out,
                          DWORD required_status_for_body = 0,
                          size_t max_body_bytes = kMaxHttpResponseBodyBytes) {
    ParsedUrl pu{};
    if (!crack_http_url(url, &pu))
        return false;

    const auto &api = WinHttpApi::get();
    bool force_direct = false;
    const std::wstring named_proxy = normalize_proxy_string(opts.proxy_url, &force_direct);

    DWORD proxy_type = WINHTTP_ACCESS_TYPE_NO_PROXY;
    LPCWSTR proxy_name = WINHTTP_NO_PROXY_NAME;
    LPCWSTR proxy_bypass = WINHTTP_NO_PROXY_BYPASS;
    if (!force_direct) {
        if (!named_proxy.empty()) {
            proxy_type = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
            proxy_name = named_proxy.c_str();
            if (!opts.proxy_bypass.empty())
                proxy_bypass = opts.proxy_bypass.c_str();
        } else if (!is_loopback_host(pu.host)) {
            proxy_type = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
        }
    }

    ScopedWinHttp session(api, api.open(L"FastFS-HttpRange/2.0", proxy_type,
                                        proxy_name, proxy_bypass, 0));
    if (!session)
        return false;
    api.set_timeouts(session, static_cast<int>(opts.connect_timeout_ms),
                     static_cast<int>(opts.connect_timeout_ms),
                     static_cast<int>(opts.read_timeout_ms),
                     static_cast<int>(opts.read_timeout_ms));

    ScopedWinHttp conn(api, api.connect(session, pu.host.c_str(), pu.port, 0));
    if (!conn)
        return false;

    const DWORD flags = pu.https ? WINHTTP_FLAG_SECURE : 0u;
    ScopedWinHttp req(api, api.open_request(conn, verb, pu.path_and_query.c_str(),
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
    if (!req)
        return false;

    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    api.set_option(req, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    if (!extra_headers.empty()) {
        if (!api.add_headers(req, extra_headers.c_str(),
                             static_cast<DWORD>(extra_headers.size()),
                             WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE))
            return false;
    }

    if (!api.send_request(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                          WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !api.receive_response(req, nullptr))
        return false;

    DWORD status = 0;
    if (!query_status_code(api, req, &status))
        return false;
    if (status_out)
        *status_out = status;

    if (content_length_w)
        query_header_str(api, req, WINHTTP_QUERY_CONTENT_LENGTH, content_length_w);
    if (accept_ranges_w)
        query_header_str(api, req, WINHTTP_QUERY_ACCEPT_RANGES, accept_ranges_w);
    if (content_range_w)
        query_header_str(api, req, WINHTTP_QUERY_CONTENT_RANGE, content_range_w);
    if (etag_w)
        query_header_str(api, req, WINHTTP_QUERY_ETAG, etag_w);
    if (last_mod_w)
        query_header_str(api, req, WINHTTP_QUERY_LAST_MODIFIED, last_mod_w);
    if (retry_after_w && have_retry_after)
        *have_retry_after = query_header_str(api, req, WINHTTP_QUERY_RETRY_AFTER, retry_after_w);

    if (body_out && std::wcscmp(verb, L"HEAD") != 0 &&
        (required_status_for_body == 0 || status == required_status_for_body)) {
        body_out->clear();
        for (;;) {
            DWORD avail = 0;
            if (!api.query_data_available(req, &avail))
                return false;
            if (avail == 0)
                break;
            const size_t prev = body_out->size();
            if (avail > max_body_bytes || prev > max_body_bytes - avail)
                return false;
            body_out->resize(prev + avail);
            DWORD rd = 0;
            if (!api.read_data(req, body_out->data() + prev, avail, &rd))
                return false;
            body_out->resize(prev + rd);
            if (rd == 0)
                break;
        }
    }
    return true;
}

#pragma pack(push, 1)
struct DiskBitmapHeader {
    char magic[8];
    uint64_t total_size;
    uint32_t block_size;
    uint64_t validator_hash;
    uint64_t num_blocks;
};
#pragma pack(pop)
static_assert(sizeof(DiskBitmapHeader) == 36, "DiskBitmapHeader size");

bool write_handle_at(HANDLE h, uint64_t offset, const void *buf, DWORD len) {
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD written = 0;
    return WriteFile(h, buf, len, &written, &ov) != FALSE && written == len;
}

bool read_handle_at(HANDLE h, uint64_t offset, void *buf, DWORD len) {
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD rd = 0;
    return ReadFile(h, buf, len, &rd, &ov) != FALSE && rd == len;
}

bool read_env_wstring(const wchar_t *name, std::wstring *out) {
    wchar_t buf[32768]{};
    const DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    if (n == 0 || n >= 32768) return false;
    out->assign(buf, n);
    return true;
}

bool read_env_u32(const wchar_t *name, uint32_t *out) {
    std::wstring val;
    if (!read_env_wstring(name, &val)) return false;
    uint64_t parsed = 0;
    if (!parse_u64_strict(wide_to_ascii_lower(val), &parsed) || parsed > 0xFFFFFFFFULL)
        return false;
    *out = static_cast<uint32_t>(parsed);
    return true;
}

} // namespace

bool is_http_url(const std::wstring &path) noexcept {
    if (path.size() >= 7 && _wcsnicmp(path.c_str(), L"http://", 7) == 0)
        return true;
    if (path.size() >= 8 && _wcsnicmp(path.c_str(), L"https://", 8) == 0)
        return true;
    return false;
}

HttpRangeOptions HttpRangeBlockImagePort::default_options_from_env() {
    HttpRangeOptions opts;
    uint32_t uval = 0;
    if (read_env_u32(L"UNIONFS_HTTP_MAX_CONCURRENCY", &uval)) {
        opts.max_concurrent_requests = std::clamp<uint32_t>(uval, 1u, 16u);
    }
    if (read_env_u32(L"UNIONFS_HTTP_READAHEAD_BLOCKS", &uval)) {
        opts.readahead_blocks = std::clamp<uint32_t>(uval, 0u, 64u);
    }
    if (read_env_u32(L"UNIONFS_HTTP_MAX_RETRIES", &uval)) {
        opts.max_retries = std::clamp<uint32_t>(uval, 0u, 10u);
    }
    std::wstring val_w;
    if (read_env_wstring(L"UNIONFS_HTTP_PROXY", &val_w) ||
        read_env_wstring(L"HTTPS_PROXY", &val_w) ||
        read_env_wstring(L"HTTP_PROXY", &val_w)) {
        opts.proxy_url = val_w;
    }
    if (read_env_wstring(L"UNIONFS_HTTP_PROXY_BYPASS", &val_w)) {
        opts.proxy_bypass = val_w;
    }
    if (read_env_wstring(L"UNIONFS_HTTP_OFFLINE_CACHE", &val_w)) {
        const std::string low = wide_to_ascii_lower(val_w);
        opts.allow_offline_cache_fallback = (low == "1" || low == "true" || low == "yes");
    }
    if (read_env_wstring(L"UNIONFS_HTTP_BEARER_TOKEN", &val_w)) {
        const std::string tok = wide_to_utf8_ascii(val_w);
        if (!tok.empty()) {
            opts.custom_headers.emplace_back("Authorization", "Bearer " + tok);
        }
    }
    if (read_env_wstring(L"UNIONFS_HTTP_HEADERS", &val_w)) {
        const std::string hdrs = wide_to_utf8_ascii(val_w);
        size_t pos = 0;
        while (pos < hdrs.size()) {
            size_t next = hdrs.find(';', pos);
            if (next == std::string::npos) next = hdrs.size();
            const std::string item = hdrs.substr(pos, next - pos);
            const size_t colon = item.find(':');
            if (colon != std::string::npos && colon > 0) {
                std::string k = item.substr(0, colon);
                std::string v = item.substr(colon + 1);
                while (!k.empty() && k.front() == ' ') k.erase(k.begin());
                while (!k.empty() && k.back() == ' ') k.pop_back();
                while (!v.empty() && v.front() == ' ') v.erase(v.begin());
                if (!k.empty()) opts.custom_headers.emplace_back(std::move(k), std::move(v));
            }
            pos = next + 1;
        }
    }
    return opts;
}

bool HttpRangeBlockImagePort::inspect_l2_cache_completeness(
    const std::wstring &sparse_cache_path,
    uint64_t *total_size_out,
    uint64_t *cached_blocks_out,
    uint64_t *total_blocks_out) {
    if (total_size_out) *total_size_out = 0;
    if (cached_blocks_out) *cached_blocks_out = 0;
    if (total_blocks_out) *total_blocks_out = 0;
    if (sparse_cache_path.empty())
        return false;

    const std::wstring bmp_path = sparse_cache_path + L".bmp";
    HANDLE sf = CreateFileW(sparse_cache_path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sf == INVALID_HANDLE_VALUE)
        return false;
    HANDLE bf = CreateFileW(bmp_path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (bf == INVALID_HANDLE_VALUE) {
        CloseHandle(sf);
        return false;
    }

    DiskBitmapHeader hdr{};
    LARGE_INTEGER sf_sz{}, bf_sz{};
    bool ok = false;
    if (GetFileSizeEx(sf, &sf_sz) && GetFileSizeEx(bf, &bf_sz) &&
        static_cast<uint64_t>(bf_sz.QuadPart) >= sizeof(DiskBitmapHeader) &&
        read_handle_at(bf, 0, &hdr, sizeof(hdr))) {
        if (std::memcmp(hdr.magic, "UFSHTTP1", 8) == 0 &&
            hdr.block_size >= 4096u &&
            hdr.block_size <= 4u * 1024u * 1024u &&
            static_cast<uint64_t>(sf_sz.QuadPart) == hdr.total_size) {
            uint64_t exp_blocks = 0;
            size_t bitmap_bytes = 0;
            if (compute_http_block_bitmap_layout(hdr.total_size, hdr.block_size, &exp_blocks, &bitmap_bytes) &&
                hdr.num_blocks == exp_blocks &&
                exp_blocks > 0 &&
                static_cast<uint64_t>(bf_sz.QuadPart) == sizeof(DiskBitmapHeader) + bitmap_bytes) {
                std::vector<uint8_t> bm(bitmap_bytes, 0);
                if (bitmap_bytes == 0 ||
                    read_handle_at(bf, sizeof(DiskBitmapHeader), bm.data(),
                                   static_cast<DWORD>(bitmap_bytes))) {
                    const uint64_t cached = count_bitmap_bits(bm, exp_blocks);
                    if (total_size_out) *total_size_out = hdr.total_size;
                    if (cached_blocks_out) *cached_blocks_out = cached;
                    if (total_blocks_out) *total_blocks_out = exp_blocks;
                    ok = (cached == exp_blocks);
                }
            }
        }
    }

    CloseHandle(bf);
    CloseHandle(sf);
    return ok;
}

HttpRangeBlockImagePort::HttpRangeBlockImagePort(const std::wstring &url,
                                                 const HttpRangeOptions &options)
    : url_(url), opts_(options) {
    block_size_ = std::clamp<uint32_t>(opts_.block_size, 4096u, 4u * 1024u * 1024u);
    max_concurrent_ = std::clamp<uint32_t>(opts_.max_concurrent_requests, 1u, 16u);
    readahead_blocks_ = std::clamp<uint32_t>(opts_.readahead_blocks, 0u, 64u);
    max_retries_ = std::clamp<uint32_t>(opts_.max_retries, 0u, 10u);
    sanitized_headers_w_ = build_sanitized_headers_w(opts_.custom_headers);

    if (!is_http_url(url_))
        return;

    if (probe_remote()) {
        uint64_t blocks = 0;
        if (!compute_http_block_bitmap_layout(total_size_, block_size_, &blocks, nullptr)) {
            total_size_ = 0;
            return;
        }
        num_blocks_ = blocks;
        init_l2_sparse_cache();
        open_ = true;
        return;
    }

    if (opts_.allow_offline_cache_fallback && init_l2_offline_fallback()) {
        offline_mode_ = true;
        open_ = true;
    }
}

HttpRangeBlockImagePort::~HttpRangeBlockImagePort() {
    stop_prefetch_workers();
    close_l2_sparse_cache();
}

void HttpRangeBlockImagePort::stop_prefetch_workers() {
    std::vector<std::thread> workers;
    {
        std::lock_guard<std::mutex> lk(mu_);
        closing_ = true;
        prefetch_queue_.clear();
        prefetch_queued_set_.clear();
        workers.swap(prefetch_workers_);
    }
    prefetch_cv_.notify_all();
    in_flight_cv_.notify_all();
    for (auto &t : workers) {
        if (t.joinable()) t.join();
    }
}

bool HttpRangeBlockImagePort::sleep_retry_backoff(uint32_t delay_ms) {
    if (delay_ms == 0u) return !closing_;
    std::unique_lock<std::mutex> lk(mu_);
    return !prefetch_cv_.wait_for(lk, std::chrono::milliseconds(delay_ms),
                                  [this]() { return closing_; });
}

bool HttpRangeBlockImagePort::probe_remote() {
    for (uint32_t attempt = 0; attempt <= max_retries_; ++attempt) {
        DWORD status = 0;
        std::wstring cl_w, ar_w, etag_w, lm_w, ra_w;
        bool has_ra = false;
        const bool head_ok = perform_http_request(
            url_, L"HEAD", sanitized_headers_w_, opts_,
            &status, &cl_w, &ar_w, nullptr, &etag_w, &lm_w, &ra_w, &has_ra, nullptr);

        if (head_ok && status == 200) {
            etag_ = wide_to_utf8_ascii(etag_w);
            last_modified_ = wide_to_utf8_ascii(lm_w);
            uint64_t sz = 0;
            const std::string ar = wide_to_ascii_lower(ar_w);
            const std::string cl = wide_to_ascii_lower(cl_w);
            if (ar.find("bytes") != std::string::npos && parse_u64_strict(cl, &sz) &&
                sz > 0 && sz <= kMaxHttpRemoteImageBytes) {
                total_size_ = sz;
                return true;
            }
            break; // HEAD 200 但未声明 Accept-Ranges: bytes，进入 0-0 Range 回退
        }
        if (head_ok && !is_retryable_status(status)) {
            if (status == 405 || status == 501) break; // 不支持 HEAD，转 Range 0-0
            return false; // 401/403/404 等直接快速失败
        }
        if (attempt < max_retries_) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                ++stats_.retry_attempts;
            }
            if (!sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, ra_w, has_ra)))
                return false;
        } else if (!head_ok) {
            // 最后一次连接失败也可能是站点关闭后进入离线探测
            return false;
        }
    }

    // 回退单字节 Range: bytes=0-0 探测
    std::wstring range_hdr = sanitized_headers_w_ + L"Range: bytes=0-0\r\n";
    for (uint32_t attempt = 0; attempt <= max_retries_; ++attempt) {
        DWORD rstatus = 0;
        std::wstring r_cr, r_etag, r_lm, r_ra;
        bool has_ra = false;
        std::vector<uint8_t> r_body;
        const bool ok = perform_http_request(
            url_, L"GET", range_hdr, opts_,
            &rstatus, nullptr, nullptr, &r_cr, &r_etag, &r_lm, &r_ra, &has_ra, &r_body, 206);
        if (ok && rstatus == 206 && r_body.size() == 1u) {
            uint64_t total = 0;
            if (!parse_content_range_total(r_cr, 0, 0, &total) || total > kMaxHttpRemoteImageBytes)
                return false;
            total_size_ = total;
            if (etag_.empty() && !r_etag.empty())
                etag_ = wide_to_utf8_ascii(r_etag);
            if (last_modified_.empty() && !r_lm.empty())
                last_modified_ = wide_to_utf8_ascii(r_lm);
            return true;
        }
        if (ok && !is_retryable_status(rstatus))
            return false;
        if (attempt < max_retries_) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                ++stats_.retry_attempts;
            }
            if (!sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, r_ra, has_ra)))
                return false;
        }
    }
    return false;
}

void HttpRangeBlockImagePort::init_l2_sparse_cache() {
    if (opts_.sparse_cache_path.empty() || total_size_ == 0)
        return;

    HANDLE sf = CreateFileW(opts_.sparse_cache_path.c_str(),
                            GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ,
                            nullptr,
                            OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL,
                            nullptr);
    if (sf == INVALID_HANDLE_VALUE)
        return;

    DWORD tmp_bytes = 0;
    DeviceIoControl(sf, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &tmp_bytes, nullptr);

    LARGE_INTEGER target_li{};
    target_li.QuadPart = static_cast<LONGLONG>(total_size_);
    LARGE_INTEGER cur_li{};
    const bool size_matches = GetFileSizeEx(sf, &cur_li) &&
                              cur_li.QuadPart == target_li.QuadPart;
    if (!size_matches) {
        if (!SetFilePointerEx(sf, target_li, nullptr, FILE_BEGIN) || !SetEndOfFile(sf)) {
            CloseHandle(sf);
            return;
        }
    }

    const std::wstring bmp_path = opts_.sparse_cache_path + L".bmp";
    HANDLE bf = CreateFileW(bmp_path.c_str(),
                            GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ,
                            nullptr,
                            OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL,
                            nullptr);
    if (bf == INVALID_HANDLE_VALUE) {
        CloseHandle(sf);
        return;
    }

    uint64_t num_blocks = 0;
    size_t bitmap_bytes = 0;
    if (!compute_http_block_bitmap_layout(total_size_, block_size_, &num_blocks, &bitmap_bytes)) {
        CloseHandle(bf);
        CloseHandle(sf);
        return;
    }
    const uint64_t val_hash = fnv1a_64(etag_ + "|" + last_modified_);

    DiskBitmapHeader hdr{};
    bool valid_existing = false;
    LARGE_INTEGER bf_sz{};
    if (size_matches &&
        GetFileSizeEx(bf, &bf_sz) &&
        static_cast<uint64_t>(bf_sz.QuadPart) == sizeof(DiskBitmapHeader) + bitmap_bytes &&
        read_handle_at(bf, 0, &hdr, sizeof(hdr))) {
        if (std::memcmp(hdr.magic, "UFSHTTP1", 8) == 0 &&
            hdr.total_size == total_size_ &&
            hdr.block_size == block_size_ &&
            hdr.validator_hash == val_hash &&
            hdr.num_blocks == num_blocks) {
            disk_bitmap_.resize(bitmap_bytes, 0);
            if (bitmap_bytes == 0 ||
                read_handle_at(bf, sizeof(DiskBitmapHeader), disk_bitmap_.data(),
                               static_cast<DWORD>(bitmap_bytes))) {
                valid_existing = true;
            }
        }
    }

    if (!valid_existing) {
        std::memcpy(hdr.magic, "UFSHTTP1", 8);
        hdr.total_size = total_size_;
        hdr.block_size = block_size_;
        hdr.validator_hash = val_hash;
        hdr.num_blocks = num_blocks;
        disk_bitmap_.assign(bitmap_bytes, 0);

        LARGE_INTEGER zero_li{};
        SetFilePointerEx(bf, zero_li, nullptr, FILE_BEGIN);
        SetEndOfFile(bf);
        if (!write_handle_at(bf, 0, &hdr, sizeof(hdr)) ||
            (bitmap_bytes > 0 &&
             !write_handle_at(bf, sizeof(DiskBitmapHeader), disk_bitmap_.data(),
                              static_cast<DWORD>(bitmap_bytes)))) {
            disk_bitmap_.clear();
            CloseHandle(bf);
            CloseHandle(sf);
            return;
        }
    }

    num_blocks_ = num_blocks;
    cached_blocks_count_ = count_bitmap_bits(disk_bitmap_, num_blocks_);
    sparse_file_ = sf;
    bitmap_file_ = bf;
}

bool HttpRangeBlockImagePort::init_l2_offline_fallback() {
    uint64_t t_size = 0, c_blocks = 0, t_blocks = 0;
    if (!inspect_l2_cache_completeness(opts_.sparse_cache_path, &t_size, &c_blocks, &t_blocks))
        return false;

    const std::wstring bmp_path = opts_.sparse_cache_path + L".bmp";
    HANDLE sf = CreateFileW(opts_.sparse_cache_path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sf == INVALID_HANDLE_VALUE)
        return false;
    HANDLE bf = CreateFileW(bmp_path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (bf == INVALID_HANDLE_VALUE) {
        CloseHandle(sf);
        return false;
    }

    DiskBitmapHeader hdr{};
    const size_t bitmap_bytes = static_cast<size_t>((t_blocks + 7ULL) / 8ULL);
    std::vector<uint8_t> bm(bitmap_bytes, 0);
    if (!read_handle_at(bf, 0, &hdr, sizeof(hdr)) ||
        (bitmap_bytes > 0 &&
         !read_handle_at(bf, sizeof(DiskBitmapHeader), bm.data(),
                         static_cast<DWORD>(bitmap_bytes)))) {
        CloseHandle(bf);
        CloseHandle(sf);
        return false;
    }

    total_size_ = hdr.total_size;
    block_size_ = hdr.block_size;
    num_blocks_ = t_blocks;
    cached_blocks_count_ = c_blocks;
    disk_bitmap_ = std::move(bm);
    sparse_file_ = sf;
    bitmap_file_ = bf;
    return true;
}

void HttpRangeBlockImagePort::close_l2_sparse_cache() {
    if (bitmap_file_ && bitmap_file_ != INVALID_HANDLE_VALUE) {
        CloseHandle(static_cast<HANDLE>(bitmap_file_));
        bitmap_file_ = nullptr;
    }
    if (sparse_file_ && sparse_file_ != INVALID_HANDLE_VALUE) {
        CloseHandle(static_cast<HANDLE>(sparse_file_));
        sparse_file_ = nullptr;
    }
}

bool HttpRangeBlockImagePort::is_l2_complete() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return sparse_file_ != nullptr && num_blocks_ > 0 && cached_blocks_count_ == num_blocks_;
}

void HttpRangeBlockImagePort::insert_l1_locked(uint64_t block_idx, std::vector<uint8_t> data) {
    if (opts_.memory_cache_bytes == 0)
        return;
    auto it = l1_map_.find(block_idx);
    if (it != l1_map_.end()) {
        l1_bytes_ -= it->second->data.size();
        l1_lru_.erase(it->second);
        l1_map_.erase(it);
    }
    if (data.size() > opts_.memory_cache_bytes)
        return;
    while (l1_bytes_ + data.size() > opts_.memory_cache_bytes && !l1_lru_.empty()) {
        const auto victim_idx = l1_lru_.back().block_idx;
        l1_bytes_ -= l1_lru_.back().data.size();
        l1_map_.erase(victim_idx);
        l1_lru_.pop_back();
    }
    l1_bytes_ += data.size();
    l1_lru_.push_front(L1Entry{block_idx, std::move(data)});
    l1_map_[block_idx] = l1_lru_.begin();
}

bool HttpRangeBlockImagePort::fetch_range_exact(uint64_t start,
                                                size_t expected_len,
                                                std::vector<uint8_t> *out,
                                                uint64_t *retries_used_out) {
    if (retries_used_out) *retries_used_out = 0;
    if (expected_len == 0) {
        out->clear();
        return true;
    }
    if (expected_len > kMaxHttpResponseBodyBytes)
        return false;
    if (offline_mode_)
        return false;

    const uint64_t end = start + expected_len - 1ULL;
    const std::wstring hdr = sanitized_headers_w_ + L"Range: bytes=" +
                             std::to_wstring(start) + L"-" + std::to_wstring(end) + L"\r\n";

    for (uint32_t attempt = 0; attempt <= max_retries_; ++attempt) {
        DWORD status = 0;
        std::wstring cr, ra;
        bool has_ra = false;
        std::vector<uint8_t> body;
        const bool ok = perform_http_request(
            url_, L"GET", hdr, opts_,
            &status, nullptr, nullptr, &cr, nullptr, nullptr, &ra, &has_ra, &body, 206);

        if (ok && status == 206 && body.size() == expected_len) {
            uint64_t cr_total = 0;
            if (!cr.empty() &&
                (!parse_content_range_total(cr, start, end, &cr_total) || cr_total != total_size_))
                return false;
            *out = std::move(body);
            return true;
        }
        if (ok && !is_retryable_status(status))
            return false;

        if (attempt < max_retries_) {
            if (retries_used_out) ++(*retries_used_out);
            if (!sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, ra, has_ra)))
                return false;
        }
    }
    return false;
}

bool HttpRangeBlockImagePort::ensure_block_loaded_sync(uint64_t block_idx, bool is_readahead) {
    const uint64_t block_start = block_idx * block_size_;
    if (block_start >= total_size_)
        return false;
    const size_t expected_len = static_cast<size_t>(
        std::min<uint64_t>(block_size_, total_size_ - block_start));

    std::shared_ptr<InFlightBlock> my_inflight;
    std::shared_ptr<InFlightBlock> wait_inflight;

    {
        std::unique_lock<std::mutex> lk(mu_);
        if (closing_) return false;
        if (l1_map_.find(block_idx) != l1_map_.end())
            return true;

        if (sparse_file_ != nullptr) {
            const size_t byte_i = static_cast<size_t>(block_idx >> 3);
            const uint8_t bit_mask = static_cast<uint8_t>(1u << (block_idx & 7u));
            if (byte_i < disk_bitmap_.size() && (disk_bitmap_[byte_i] & bit_mask) != 0) {
                if (is_readahead) return true; // L2 已存在，预读无需拉网络
                std::vector<uint8_t> buf(expected_len);
                if (read_handle_at(static_cast<HANDLE>(sparse_file_), block_start,
                                   buf.data(), static_cast<DWORD>(expected_len))) {
                    insert_l1_locked(block_idx, std::move(buf));
                    return true;
                }
            }
        }

        if (offline_mode_)
            return false;

        auto inf_it = in_flight_.find(block_idx);
        if (inf_it != in_flight_.end()) {
            wait_inflight = inf_it->second;
            in_flight_cv_.wait(lk, [&]() { return closing_ || wait_inflight->done; });
            return !closing_ && wait_inflight->ok;
        }

        my_inflight = std::make_shared<InFlightBlock>();
        in_flight_[block_idx] = my_inflight;
        const uint32_t cur = ++active_http_requests_;
        if (cur > stats_.peak_concurrent_requests) {
            stats_.peak_concurrent_requests = cur;
        }
    }

    std::vector<uint8_t> fetched;
    uint64_t retries_used = 0;
    const bool ok = fetch_range_exact(block_start, expected_len, &fetched, &retries_used);

    {
        std::lock_guard<std::mutex> lk(mu_);
        --active_http_requests_;
        stats_.retry_attempts += retries_used;

        if (ok) {
            ++stats_.cache_misses;
            ++stats_.range_requests;
            stats_.network_bytes_downloaded += fetched.size();
            if (is_readahead) {
                ++stats_.readahead_blocks_fetched;
            }
            auto &diag = global_io_diagnostics();
            diag.record_miss(1);
            diag.record_backend_fetch(fetched.size());
            diag.record_http_range_fetch(fetched.size(), is_readahead);
            if (!offline_mode_ && sparse_file_ != nullptr && bitmap_file_ != nullptr) {
                const size_t byte_i = static_cast<size_t>(block_idx >> 3);
                const uint8_t bit_mask = static_cast<uint8_t>(1u << (block_idx & 7u));
                if (byte_i < disk_bitmap_.size() &&
                    write_handle_at(static_cast<HANDLE>(sparse_file_), block_start,
                                    fetched.data(), static_cast<DWORD>(fetched.size()))) {
                    if ((disk_bitmap_[byte_i] & bit_mask) == 0) {
                        disk_bitmap_[byte_i] |= bit_mask;
                        ++cached_blocks_count_;
                    }
                    write_handle_at(static_cast<HANDLE>(bitmap_file_),
                                    sizeof(DiskBitmapHeader) + byte_i,
                                    &disk_bitmap_[byte_i], 1);
                }
            }
            insert_l1_locked(block_idx, std::move(fetched));
        }

        my_inflight->ok = ok;
        my_inflight->done = true;
        in_flight_.erase(block_idx);
        in_flight_cv_.notify_all();
    }
    return ok;
}

bool HttpRangeBlockImagePort::read_block(uint64_t block_idx,
                                         uint8_t *copy_out,
                                         size_t intra,
                                         size_t chunk) {
    const uint64_t block_start = block_idx * block_size_;
    if (block_start >= total_size_)
        return false;
    const size_t expected_len = static_cast<size_t>(
        std::min<uint64_t>(block_size_, total_size_ - block_start));
    if (intra + chunk > expected_len)
        return false;

    std::shared_ptr<InFlightBlock> my_inflight;

    {
        std::unique_lock<std::mutex> lk(mu_);
        for (;;) {
            if (closing_) return false;

            auto it = l1_map_.find(block_idx);
            if (it != l1_map_.end()) {
                l1_lru_.splice(l1_lru_.begin(), l1_lru_, it->second);
                ++stats_.cache_hits;
                ++stats_.l1_cache_hits;
                global_io_diagnostics().record_l1_hit(1);
                std::memcpy(copy_out, it->second->data.data() + intra, chunk);
                return true;
            }

            if (sparse_file_ != nullptr) {
                const size_t byte_i = static_cast<size_t>(block_idx >> 3);
                const uint8_t bit_mask = static_cast<uint8_t>(1u << (block_idx & 7u));
                if (byte_i < disk_bitmap_.size() && (disk_bitmap_[byte_i] & bit_mask) != 0) {
                    std::vector<uint8_t> buf(expected_len);
                    if (read_handle_at(static_cast<HANDLE>(sparse_file_), block_start,
                                       buf.data(), static_cast<DWORD>(expected_len))) {
                        ++stats_.cache_hits;
                        ++stats_.l2_cache_hits;
                        global_io_diagnostics().record_l2_hit(1);
                        std::memcpy(copy_out, buf.data() + intra, chunk);
                        insert_l1_locked(block_idx, std::move(buf));
                        return true;
                    }
                }
            }

            if (offline_mode_)
                return false;

            auto inf_it = in_flight_.find(block_idx);
            if (inf_it != in_flight_.end()) {
                auto wait_inf = inf_it->second;
                in_flight_cv_.wait(lk, [&]() { return closing_ || wait_inf->done; });
                if (closing_ || !wait_inf->ok) return false;
                continue; // 唤醒后直接从 L1 读取并计入 cache_hits
            }

            my_inflight = std::make_shared<InFlightBlock>();
            in_flight_[block_idx] = my_inflight;
            const uint32_t cur = ++active_http_requests_;
            if (cur > stats_.peak_concurrent_requests) {
                stats_.peak_concurrent_requests = cur;
            }
            break;
        }
    }

    std::vector<uint8_t> fetched;
    uint64_t retries_used = 0;
    const bool ok = fetch_range_exact(block_start, expected_len, &fetched, &retries_used);

    {
        std::lock_guard<std::mutex> lk(mu_);
        --active_http_requests_;
        stats_.retry_attempts += retries_used;

        if (ok) {
            ++stats_.cache_misses;
            ++stats_.range_requests;
            stats_.network_bytes_downloaded += fetched.size();
            auto &diag = global_io_diagnostics();
            diag.record_miss(1);
            diag.record_backend_fetch(fetched.size());
            diag.record_http_range_fetch(fetched.size(), false);
            if (sparse_file_ != nullptr && bitmap_file_ != nullptr) {
                const size_t byte_i = static_cast<size_t>(block_idx >> 3);
                const uint8_t bit_mask = static_cast<uint8_t>(1u << (block_idx & 7u));
                if (byte_i < disk_bitmap_.size() &&
                    write_handle_at(static_cast<HANDLE>(sparse_file_), block_start,
                                    fetched.data(), static_cast<DWORD>(fetched.size()))) {
                    if ((disk_bitmap_[byte_i] & bit_mask) == 0) {
                        disk_bitmap_[byte_i] |= bit_mask;
                        ++cached_blocks_count_;
                    }
                    write_handle_at(static_cast<HANDLE>(bitmap_file_),
                                    sizeof(DiskBitmapHeader) + byte_i,
                                    &disk_bitmap_[byte_i], 1);
                }
            }
            std::memcpy(copy_out, fetched.data() + intra, chunk);
            insert_l1_locked(block_idx, std::move(fetched));
        }

        my_inflight->ok = ok;
        my_inflight->done = true;
        in_flight_.erase(block_idx);
        in_flight_cv_.notify_all();
    }
    return ok;
}

void HttpRangeBlockImagePort::ensure_prefetch_workers_locked() {
    if (!prefetch_workers_.empty() || closing_) return;
    const uint32_t nw = std::min<uint32_t>(max_concurrent_, 4u);
    prefetch_workers_.reserve(nw);
    for (uint32_t i = 0; i < nw; ++i) {
        prefetch_workers_.emplace_back([this]() { prefetch_worker_loop(); });
    }
}

void HttpRangeBlockImagePort::schedule_readahead_locked(uint64_t start_blk, uint64_t count) {
    if (closing_ || offline_mode_ || readahead_blocks_ == 0 || opts_.memory_cache_bytes == 0)
        return;
    ensure_prefetch_workers_locked();
    const uint64_t end_blk = std::min<uint64_t>(num_blocks_, start_blk + count);
    bool pushed = false;
    for (uint64_t b = start_blk; b < end_blk; ++b) {
        if (l1_map_.find(b) != l1_map_.end()) continue;
        if (in_flight_.find(b) != in_flight_.end()) continue;
        if (sparse_file_ != nullptr) {
            const size_t byte_i = static_cast<size_t>(b >> 3);
            const uint8_t bit_mask = static_cast<uint8_t>(1u << (b & 7u));
            if (byte_i < disk_bitmap_.size() && (disk_bitmap_[byte_i] & bit_mask) != 0)
                continue;
        }
        if (prefetch_queue_.size() >= 128u) break;
        if (prefetch_queued_set_.insert(b).second) {
            prefetch_queue_.push_back(b);
            pushed = true;
        }
    }
    if (pushed) {
        prefetch_cv_.notify_all();
    }
}

void HttpRangeBlockImagePort::prefetch_worker_loop() {
    for (;;) {
        uint64_t bidx = 0;
        {
            std::unique_lock<std::mutex> lk(mu_);
            prefetch_cv_.wait(lk, [this]() { return closing_ || !prefetch_queue_.empty(); });
            if (closing_) return;
            bidx = prefetch_queue_.front();
            prefetch_queue_.pop_front();
            prefetch_queued_set_.erase(bidx);
        }
        ensure_block_loaded_sync(bidx, true);
    }
}

bool HttpRangeBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!open_)
        return false;
    if (size == 0)
        return true;
    if (!buf)
        return false;
    if (offset > total_size_ || size > total_size_ - offset)
        return false;

    ScopedLogicalReadTracker io_tracker;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    const uint64_t first_blk = offset / block_size_;
    const uint64_t last_blk = (offset + size - 1ULL) / block_size_;

    // 更新字节级顺序流探测：仅当严格/近邻顺序推进且累计读取超过整块大小时才触发后台 Read-ahead，
    // 避免固定小头部或跨越单块边界的元数据探测误触发预读流量。
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (has_last_read_ && offset >= last_read_end_ &&
            (offset - last_read_end_) <= 4096ULL) {
            ++seq_streak_;
            seq_bytes_ += size;
        } else {
            seq_streak_ = 1u;
            seq_bytes_ = size;
        }
        has_last_read_ = true;
        last_read_end_ = offset + size;

        if (!offline_mode_ && readahead_blocks_ > 0 &&
            seq_bytes_ > static_cast<uint64_t>(block_size_) &&
            (seq_streak_ >= 2u || size > static_cast<size_t>(block_size_))) {
            schedule_readahead_locked(last_blk + 1ULL, readahead_blocks_);
        }
    }

    // 跨越多块且并发度 > 1 时，先按有界并发度预取所有未缓存块
    if (last_blk > first_blk && !offline_mode_ && max_concurrent_ > 1u &&
        opts_.memory_cache_bytes > 0) {
        std::vector<uint64_t> missing;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (uint64_t b = first_blk; b <= last_blk; ++b) {
                if (l1_map_.find(b) == l1_map_.end() &&
                    in_flight_.find(b) == in_flight_.end()) {
                    missing.push_back(b);
                }
            }
        }
        if (missing.size() > 1u) {
            std::atomic<size_t> cursor{0};
            std::atomic<bool> all_ok{true};
            const size_t nthreads = std::min<size_t>(max_concurrent_, missing.size());
            auto worker = [&]() {
                for (;;) {
                    const size_t idx = cursor.fetch_add(1u);
                    if (idx >= missing.size()) break;
                    if (!ensure_block_loaded_sync(missing[idx], false)) {
                        all_ok.store(false);
                    }
                }
            };
            std::vector<std::thread> threads;
            threads.reserve(nthreads - 1u);
            for (size_t t = 1; t < nthreads; ++t) {
                threads.emplace_back(worker);
            }
            worker();
            for (auto &th : threads) {
                if (th.joinable()) th.join();
            }
            if (!all_ok.load())
                return false;
        }
    }

    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const uint64_t bidx = cur / block_size_;
        const size_t intra = static_cast<size_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(size - done, block_size_ - intra);

        if (opts_.memory_cache_bytes == 0) {
            if (offline_mode_)
                return false;
            std::vector<uint8_t> tmp;
            uint64_t retries_used = 0;
            const uint64_t bstart = bidx * block_size_;
            const size_t blen = static_cast<size_t>(
                std::min<uint64_t>(block_size_, total_size_ - bstart));
            if (!fetch_range_exact(bstart, blen, &tmp, &retries_used))
                return false;
            std::lock_guard<std::mutex> lk(mu_);
            stats_.retry_attempts += retries_used;
            ++stats_.cache_misses;
            ++stats_.range_requests;
            stats_.network_bytes_downloaded += tmp.size();
            auto &diag = global_io_diagnostics();
            diag.record_miss(1);
            diag.record_backend_fetch(tmp.size());
            diag.record_http_range_fetch(tmp.size(), false);
            std::memcpy(dst + done, tmp.data() + intra, chunk);
        } else {
            if (!read_block(bidx, dst + done, intra, chunk))
                return false;
        }
        done += chunk;
    }

    std::lock_guard<std::mutex> lk(mu_);
    stats_.total_bytes_served += size;
    io_tracker.commit(size);
    return true;
}

HttpRangeStats HttpRangeBlockImagePort::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    HttpRangeStats copy = stats_;
    copy.offline_mode = offline_mode_;
    copy.l2_complete = (sparse_file_ != nullptr && num_blocks_ > 0 &&
                        cached_blocks_count_ == num_blocks_);
    return copy;
}

bool download_http_url_to_file(const std::wstring &url,
                               const std::wstring &dest_path,
                               uint64_t *bytes_written_out,
                               std::string *etag_out,
                               int *http_status_out,
                               const HttpRangeOptions *options) {
    if (bytes_written_out)
        *bytes_written_out = 0;
    if (http_status_out)
        *http_status_out = 0;
    if (!is_http_url(url) || dest_path.empty())
        return false;

    ParsedUrl pu{};
    if (!crack_http_url(url, &pu))
        return false;

    const HttpRangeOptions effective_opts = options ? *options : HttpRangeOptions{};
    const uint32_t max_retries = std::clamp<uint32_t>(effective_opts.max_retries, 0u, 10u);
    const std::wstring custom_hdr_w = build_sanitized_headers_w(effective_opts.custom_headers);

    const auto &api = WinHttpApi::get();
    bool force_direct = false;
    const std::wstring named_proxy = normalize_proxy_string(effective_opts.proxy_url, &force_direct);

    for (uint32_t attempt = 0; attempt <= max_retries; ++attempt) {
        DWORD proxy_type = WINHTTP_ACCESS_TYPE_NO_PROXY;
        LPCWSTR proxy_name = WINHTTP_NO_PROXY_NAME;
        LPCWSTR proxy_bypass = WINHTTP_NO_PROXY_BYPASS;
        if (!force_direct) {
            if (!named_proxy.empty()) {
                proxy_type = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
                proxy_name = named_proxy.c_str();
                if (!effective_opts.proxy_bypass.empty())
                    proxy_bypass = effective_opts.proxy_bypass.c_str();
            } else if (!is_loopback_host(pu.host)) {
                proxy_type = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
            }
        }

        ScopedWinHttp session(api, api.open(L"FastFS-HttpDownload/2.0", proxy_type,
                                            proxy_name, proxy_bypass, 0));
        if (!session) return false;
        api.set_timeouts(session,
                         static_cast<int>(effective_opts.connect_timeout_ms),
                         static_cast<int>(effective_opts.connect_timeout_ms),
                         static_cast<int>(effective_opts.read_timeout_ms),
                         static_cast<int>(effective_opts.read_timeout_ms));

        ScopedWinHttp conn(api, api.connect(session, pu.host.c_str(), pu.port, 0));
        if (!conn) continue;

        const DWORD flags = pu.https ? WINHTTP_FLAG_SECURE : 0u;
        ScopedWinHttp req(api, api.open_request(conn, L"GET", pu.path_and_query.c_str(),
                                                nullptr, WINHTTP_NO_REFERER,
                                                WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
        if (!req) continue;

        DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        api.set_option(req, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

        if (!custom_hdr_w.empty()) {
            if (!api.add_headers(req, custom_hdr_w.c_str(),
                                 static_cast<DWORD>(custom_hdr_w.size()),
                                 WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE))
                return false;
        }

        std::wstring ra_w;
        bool has_ra = false;
        if (!api.send_request(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                              WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
            !api.receive_response(req, nullptr)) {
            if (attempt < max_retries) {
                Sleep(compute_retry_delay_ms(effective_opts, attempt, ra_w, false));
                continue;
            }
            return false;
        }

        DWORD status = 0;
        if (!query_status_code(api, req, &status))
            return false;
        if (http_status_out)
            *http_status_out = static_cast<int>(status);
        has_ra = query_header_str(api, req, WINHTTP_QUERY_RETRY_AFTER, &ra_w);

        if (status != 200) {
            if (is_retryable_status(status) && attempt < max_retries) {
                Sleep(compute_retry_delay_ms(effective_opts, attempt, ra_w, has_ra));
                continue;
            }
            return false;
        }

        if (etag_out) {
            std::wstring etag_w;
            if (query_header_str(api, req, WINHTTP_QUERY_ETAG, &etag_w))
                *etag_out = wide_to_utf8_ascii(etag_w);
        }

        const std::wstring tmp_path = dest_path + L".tmp." + std::to_wstring(GetCurrentProcessId());
        HANDLE out_f = CreateFileW(tmp_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (out_f == INVALID_HANDLE_VALUE)
            return false;

        uint64_t total_written = 0;
        bool ok = true;
        std::vector<uint8_t> buf(64u * 1024u);
        for (;;) {
            DWORD avail = 0;
            if (!api.query_data_available(req, &avail)) {
                ok = false;
                break;
            }
            if (avail == 0)
                break;
            DWORD remaining = avail;
            while (remaining > 0) {
                const DWORD want = std::min<DWORD>(remaining, static_cast<DWORD>(buf.size()));
                DWORD rd = 0;
                if (!api.read_data(req, buf.data(), want, &rd)) {
                    ok = false;
                    break;
                }
                if (rd == 0)
                    break;
                if (rd > kMaxHttpDownloadFileBytes || total_written > kMaxHttpDownloadFileBytes - rd) {
                    ok = false;
                    break;
                }
                DWORD wr = 0;
                if (!WriteFile(out_f, buf.data(), rd, &wr, nullptr) || wr != rd) {
                    ok = false;
                    break;
                }
                total_written += wr;
                remaining -= rd;
            }
            if (!ok)
                break;
        }

        if (ok)
            FlushFileBuffers(out_f);
        CloseHandle(out_f);

        if (!ok) {
            DeleteFileW(tmp_path.c_str());
            if (attempt < max_retries) {
                Sleep(compute_retry_delay_ms(effective_opts, attempt, ra_w, false));
                continue;
            }
            return false;
        }

        if (!MoveFileExW(tmp_path.c_str(), dest_path.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tmp_path.c_str());
            return false;
        }

        if (bytes_written_out)
            *bytes_written_out = total_written;
        return true;
    }
    return false;
}

#else // POSIX / Linux (FA15.11：libcurl.so 动态加载优先 + 纯 MIT BSD Socket HTTP/1.1 回退 + POSIX 稀疏 L2 缓存)

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>

namespace unionfs_backends {
namespace {

inline bool parse_u64_strict(const std::string &s, uint64_t *out) noexcept {
    if (s.empty() || !out) return false;
    uint64_t val = 0;
    for (unsigned char ch : s) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t d = static_cast<uint64_t>(ch - '0');
        if (val > ((std::numeric_limits<uint64_t>::max)() - d) / 10ULL) return false;
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

std::string to_lower_ascii(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim_ascii(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
        s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
    return s;
}

std::string wstring_to_utf8_posix(const std::wstring &ws) {
    std::string out;
    out.reserve(ws.size());
    for (wchar_t ch : ws) {
        const uint32_t cp = static_cast<uint32_t>(ch);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

std::wstring utf8_to_wstring_posix(const std::string &s) {
    std::wstring ws;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = b0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
        ws.push_back(static_cast<wchar_t>(cp));
        i += adv;
    }
    return ws;
}

bool contains_crlf(const std::string &s) noexcept {
    return s.find('\r') != std::string::npos || s.find('\n') != std::string::npos || s.find('\0') != std::string::npos;
}

std::vector<std::pair<std::string, std::string>> sanitize_headers(
    const std::vector<std::pair<std::string, std::string>> &hdrs) {
    std::vector<std::pair<std::string, std::string>> out;
    for (const auto &kv : hdrs) {
        if (kv.first.empty() || contains_crlf(kv.first) || contains_crlf(kv.second)) continue;
        if (kv.first.find(':') != std::string::npos) continue;
        out.push_back(kv);
    }
    return out;
}

bool is_retryable_status(long status) noexcept {
    return status == 429 || status == 500 || status == 502 || status == 503 || status == 504;
}

uint32_t compute_retry_delay_ms(const HttpRangeOptions &opts,
                                uint32_t attempt,
                                const std::string &retry_after,
                                bool has_ra) noexcept {
    if (has_ra) {
        uint64_t secs = 0;
        if (parse_u64_strict(trim_ascii(retry_after), &secs)) {
            uint64_t ms = secs * 1000ULL;
            if (ms > opts.retry_max_delay_ms) ms = opts.retry_max_delay_ms;
            if (ms > 0) return static_cast<uint32_t>(ms);
        }
    }
    const uint64_t base = std::max<uint64_t>(10ULL, opts.retry_base_delay_ms);
    const uint32_t shift = std::min<uint32_t>(attempt, 10u);
    const uint64_t cap = std::max<uint64_t>(base, opts.retry_max_delay_ms);
    return static_cast<uint32_t>(std::min<uint64_t>(cap, base << shift));
}

bool parse_http_url_posix(const std::string &url,
                          bool *https_out,
                          std::string *host_out,
                          uint16_t *port_out,
                          std::string *path_out) {
    if (contains_crlf(url)) return false;
    const std::string low = to_lower_ascii(url);
    bool https = false;
    size_t pos = 0;
    if (low.rfind("http://", 0) == 0) {
        https = false;
        pos = 7;
    } else if (low.rfind("https://", 0) == 0) {
        https = true;
        pos = 8;
    } else {
        return false;
    }
    const size_t slash = url.find('/', pos);
    const std::string hostport = (slash == std::string::npos) ? url.substr(pos) : url.substr(pos, slash - pos);
    std::string path = (slash == std::string::npos) ? "/" : url.substr(slash);
    if (hostport.empty()) return false;

    std::string host;
    uint16_t port = https ? 443u : 80u;
    if (hostport.front() == '[') {
        const size_t rb = hostport.find(']');
        if (rb == std::string::npos) return false;
        host = hostport.substr(1, rb - 1);
        if (rb + 1 < hostport.size() && hostport[rb + 1] == ':') {
            uint64_t p = 0;
            if (!parse_u64_strict(hostport.substr(rb + 2), &p) || p == 0 || p > 65535u) return false;
            port = static_cast<uint16_t>(p);
        }
    } else {
        const size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            uint64_t p = 0;
            if (!parse_u64_strict(hostport.substr(colon + 1), &p) || p == 0 || p > 65535u) return false;
            port = static_cast<uint16_t>(p);
            host = hostport.substr(0, colon);
        } else {
            host = hostport;
        }
    }
    if (host.empty()) return false;
    *https_out = https;
    *host_out = host;
    *port_out = port;
    *path_out = path;
    return true;
}

bool parse_content_range_total(const std::string &val, uint64_t *total_out) {
    const size_t slash = val.find('/');
    if (slash == std::string::npos) return false;
    const std::string tot_str = trim_ascii(val.substr(slash + 1));
    if (tot_str == "*") return false;
    return parse_u64_strict(tot_str, total_out);
}

#pragma pack(push, 1)
struct DiskBitmapHeader {
    char magic[8];
    uint64_t total_size;
    uint32_t block_size;
    uint64_t validator_hash;
    uint64_t num_blocks;
};
#pragma pack(pop)
static_assert(sizeof(DiskBitmapHeader) == 36, "DiskBitmapHeader size");

uint64_t fnv1a_64(const std::string &s) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

bool pread_exact_fd(int fd, void *buf, size_t len, uint64_t off) noexcept {
    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(fd, dst + done, len - done, static_cast<off_t>(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool pwrite_exact_fd(int fd, const void *buf, size_t len, uint64_t off) noexcept {
    const auto *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pwrite(fd, src + done, len - done, static_cast<off_t>(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

struct CurlApi {
    using CurlEasyInit = void *(*)(void);
    using CurlEasyCleanup = void (*)(void *);
    using CurlEasySetopt = int (*)(void *, int, ...);
    using CurlEasyPerform = int (*)(void *);
    using CurlEasyGetinfo = int (*)(void *, int, ...);
    using CurlSlistAppend = void *(*)(void *, const char *);
    using CurlSlistFreeAll = void (*)(void *);

    bool loaded = false;
    CurlEasyInit easy_init = nullptr;
    CurlEasyCleanup easy_cleanup = nullptr;
    CurlEasySetopt easy_setopt = nullptr;
    CurlEasyPerform easy_perform = nullptr;
    CurlEasyGetinfo easy_getinfo = nullptr;
    CurlSlistAppend slist_append = nullptr;
    CurlSlistFreeAll slist_free_all = nullptr;

    static const CurlApi &get() {
        static CurlApi api;
        static std::once_flag once;
        std::call_once(once, []() {
#ifdef __APPLE__
            void *h = ::dlopen("libcurl.4.dylib", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("libcurl.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
            void *h = ::dlopen("libcurl.so.4", RTLD_LAZY | RTLD_LOCAL);
            if (!h) h = ::dlopen("libcurl.so", RTLD_LAZY | RTLD_LOCAL);
#endif
            if (!h) return;
            api.easy_init = reinterpret_cast<CurlEasyInit>(::dlsym(h, "curl_easy_init"));
            api.easy_cleanup = reinterpret_cast<CurlEasyCleanup>(::dlsym(h, "curl_easy_cleanup"));
            api.easy_setopt = reinterpret_cast<CurlEasySetopt>(::dlsym(h, "curl_easy_setopt"));
            api.easy_perform = reinterpret_cast<CurlEasyPerform>(::dlsym(h, "curl_easy_perform"));
            api.easy_getinfo = reinterpret_cast<CurlEasyGetinfo>(::dlsym(h, "curl_easy_getinfo"));
            api.slist_append = reinterpret_cast<CurlSlistAppend>(::dlsym(h, "curl_slist_append"));
            api.slist_free_all = reinterpret_cast<CurlSlistFreeAll>(::dlsym(h, "curl_slist_free_all"));
            api.loaded = api.easy_init && api.easy_cleanup && api.easy_setopt &&
                         api.easy_perform && api.easy_getinfo &&
                         api.slist_append && api.slist_free_all;
        });
        return api;
    }
};

struct HttpResponsePosix {
    long status = 0;
    size_t max_body_bytes = kMaxHttpResponseBodyBytes;
    std::vector<uint8_t> body;
    std::string content_range;
    std::string content_length;
    std::string accept_ranges;
    std::string etag;
    std::string last_modified;
    std::string retry_after;
};

size_t curl_write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    auto *resp = static_cast<HttpResponsePosix *>(userdata);
    if (!resp) return 0;
    const size_t cap = resp->max_body_bytes;
    if (size != 0 && nmemb > cap / size) return 0;
    const size_t n = size * nmemb;
    if (n > cap || resp->body.size() > cap - n) return 0;
    const auto *p = static_cast<const uint8_t *>(ptr);
    resp->body.insert(resp->body.end(), p, p + n);
    return n;
}

void record_header_line(const std::string &line, HttpResponsePosix *resp) {
    const size_t colon = line.find(':');
    if (colon == std::string::npos) return;
    const std::string k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
    const std::string v = trim_ascii(line.substr(colon + 1));
    if (k == "content-range") resp->content_range = v;
    else if (k == "content-length") resp->content_length = v;
    else if (k == "accept-ranges") resp->accept_ranges = v;
    else if (k == "etag") resp->etag = v;
    else if (k == "last-modified") resp->last_modified = v;
    else if (k == "retry-after") resp->retry_after = v;
}

size_t curl_header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    const size_t n = size * nitems;
    auto *resp = static_cast<HttpResponsePosix *>(userdata);
    std::string line(buffer, n);
    if (line.rfind("HTTP/", 0) == 0) {
        resp->content_range.clear();
        resp->content_length.clear();
        resp->accept_ranges.clear();
        resp->etag.clear();
        resp->last_modified.clear();
        resp->retry_after.clear();
    } else {
        record_header_line(line, resp);
    }
    return n;
}

bool perform_posix_socket_http(const std::string &url,
                               bool is_head,
                               const std::string &range_hdr,
                               const HttpRangeOptions &opts,
                               HttpResponsePosix *resp) {
    bool https = false;
    std::string host, path;
    uint16_t port = 80;
    if (!parse_http_url_posix(url, &https, &host, &port, &path) || https) {
        return false;
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const std::string port_s = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }

    int fd = -1;
    for (struct addrinfo *p = res; p != nullptr; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv{};
        tv.tv_sec = static_cast<time_t>(std::max<uint32_t>(1000u, opts.read_timeout_ms) / 1000u);
        tv.tv_usec = static_cast<suseconds_t>((std::max<uint32_t>(1000u, opts.read_timeout_ms) % 1000u) * 1000u);
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) return false;

    std::string req = std::string(is_head ? "HEAD " : "GET ") + path + " HTTP/1.1\r\n" +
                      "Host: " + host + ":" + port_s + "\r\n" +
                      "Connection: close\r\n";
    if (!range_hdr.empty()) req += "Range: " + range_hdr + "\r\n";
    for (const auto &kv : sanitize_headers(opts.custom_headers)) {
        req += kv.first + ": " + kv.second + "\r\n";
    }
    req += "\r\n";

    size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, 0);
        if (n <= 0) {
            ::close(fd);
            return false;
        }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[16384];
    for (;;) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        raw.append(buf, static_cast<size_t>(n));
        const size_t cap = is_head ? size_t(1u << 20)
                                   : std::max<size_t>(resp->max_body_bytes, size_t(1u << 20));
        if (raw.size() > cap) {
            ::close(fd);
            return false;
        }
    }
    ::close(fd);

    const size_t hdr_end = raw.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;
    const std::string hdr_block = raw.substr(0, hdr_end);
    size_t line_start = 0;
    bool first_line = true;
    while (line_start < hdr_block.size()) {
        size_t le = hdr_block.find("\r\n", line_start);
        if (le == std::string::npos) le = hdr_block.size();
        const std::string line = hdr_block.substr(line_start, le - line_start);
        line_start = le + 2;
        if (first_line) {
            first_line = false;
            const size_t sp = line.find(' ');
            if (sp == std::string::npos) return false;
            uint64_t st = 0;
            size_t code_end = sp + 1;
            while (code_end < line.size() && line[code_end] >= '0' && line[code_end] <= '9') ++code_end;
            if (!parse_u64_strict(line.substr(sp + 1, code_end - (sp + 1)), &st)) return false;
            resp->status = static_cast<long>(st);
        } else {
            record_header_line(line, resp);
        }
    }
    if (!is_head) {
        const size_t body_off = hdr_end + 4;
        resp->body.assign(raw.begin() + body_off, raw.end());
    }
    return true;
}

bool perform_http_posix(const std::string &url,
                        bool is_head,
                        const std::string &range_hdr,
                        const HttpRangeOptions &opts,
                        HttpResponsePosix *resp) {
    const size_t cap = (resp->max_body_bytes > 0) ? resp->max_body_bytes : kMaxHttpResponseBodyBytes;
    *resp = HttpResponsePosix{};
    resp->max_body_bytes = cap;
    const auto &curl = CurlApi::get();
    if (curl.loaded) {
        void *c = curl.easy_init();
        if (!c) return false;

        constexpr int kCurloptWritedata = 10001;
        constexpr int kCurloptUrl = 10002;
        constexpr int kCurloptProxy = 10004;
        constexpr int kCurloptRange = 10007;
        constexpr int kCurloptHttpheader = 10023;
        constexpr int kCurloptHeaderdata = 10029;
        constexpr int kCurloptNobody = 44;
        constexpr int kCurloptFollowlocation = 52;
        constexpr int kCurloptTimeoutMs = 155;
        constexpr int kCurloptConnectTimeoutMs = 156;
        constexpr int kCurloptNoproxy = 10177;
        constexpr int kCurloptWritefunction = 20011;
        constexpr int kCurloptHeaderfunction = 20079;
        constexpr int kCurlinfoResponseCode = 0x200002;

        curl.easy_setopt(c, kCurloptUrl, url.c_str());
        curl.easy_setopt(c, kCurloptFollowlocation, 1L);
        curl.easy_setopt(c, kCurloptConnectTimeoutMs, static_cast<long>(opts.connect_timeout_ms));
        curl.easy_setopt(c, kCurloptTimeoutMs, static_cast<long>(opts.read_timeout_ms));
        curl.easy_setopt(c, kCurloptWritefunction, reinterpret_cast<void *>(&curl_write_cb));
        curl.easy_setopt(c, kCurloptWritedata, resp);
        curl.easy_setopt(c, kCurloptHeaderfunction, reinterpret_cast<void *>(&curl_header_cb));
        curl.easy_setopt(c, kCurloptHeaderdata, resp);
        if (is_head) curl.easy_setopt(c, kCurloptNobody, 1L);

        std::string rval;
        if (!range_hdr.empty() && range_hdr.rfind("bytes=", 0) == 0) {
            rval = range_hdr.substr(6);
            curl.easy_setopt(c, kCurloptRange, rval.c_str());
        }

        const std::string proxy_utf8 = to_lower_ascii(trim_ascii(wstring_to_utf8_posix(opts.proxy_url)));
        if (proxy_utf8 == "direct" || proxy_utf8 == "none") {
            curl.easy_setopt(c, kCurloptProxy, "");
        } else if (!opts.proxy_url.empty()) {
            const std::string orig_p = trim_ascii(wstring_to_utf8_posix(opts.proxy_url));
            curl.easy_setopt(c, kCurloptProxy, orig_p.c_str());
        }
        const std::string bypass_utf8 = trim_ascii(wstring_to_utf8_posix(opts.proxy_bypass));
        if (!bypass_utf8.empty()) {
            curl.easy_setopt(c, kCurloptNoproxy, bypass_utf8.c_str());
        }

        void *slist = nullptr;
        for (const auto &kv : sanitize_headers(opts.custom_headers)) {
            const std::string hline = kv.first + ": " + kv.second;
            slist = curl.slist_append(slist, hline.c_str());
        }
        if (slist) curl.easy_setopt(c, kCurloptHttpheader, slist);

        const int rc = curl.easy_perform(c);
        long code = 0;
        if (rc == 0) curl.easy_getinfo(c, kCurlinfoResponseCode, &code);
        if (slist) curl.slist_free_all(slist);
        curl.easy_cleanup(c);
        if (rc == 0 && code > 0) {
            resp->status = code;
            return true;
        }
        return false;
    }
    return perform_posix_socket_http(url, is_head, range_hdr, opts, resp);
}

int fd_from_ptr(void *p) noexcept {
    if (!p) return -1;
    return static_cast<int>(reinterpret_cast<intptr_t>(p) - 1);
}

void *ptr_from_fd(int fd) noexcept {
    if (fd < 0) return nullptr;
    return reinterpret_cast<void *>(static_cast<intptr_t>(fd) + 1);
}

} // namespace

bool is_http_url(const std::wstring &path) noexcept {
    const std::string u = to_lower_ascii(wstring_to_utf8_posix(path));
    return u.rfind("http://", 0) == 0 || u.rfind("https://", 0) == 0;
}

HttpRangeOptions HttpRangeBlockImagePort::default_options_from_env() {
    HttpRangeOptions opts;
    auto read_u32 = [](const char *name, uint32_t *out) -> bool {
        const char *v = std::getenv(name);
        if (!v || !*v) return false;
        uint64_t parsed = 0;
        if (!parse_u64_strict(v, &parsed) || parsed > 0xFFFFFFFFULL) return false;
        *out = static_cast<uint32_t>(parsed);
        return true;
    };
    uint32_t uval = 0;
    if (read_u32("UNIONFS_HTTP_MAX_CONCURRENCY", &uval))
        opts.max_concurrent_requests = std::clamp<uint32_t>(uval, 1u, 16u);
    if (read_u32("UNIONFS_HTTP_READAHEAD_BLOCKS", &uval))
        opts.readahead_blocks = std::clamp<uint32_t>(uval, 0u, 64u);
    if (read_u32("UNIONFS_HTTP_MAX_RETRIES", &uval))
        opts.max_retries = std::clamp<uint32_t>(uval, 0u, 10u);

    if (const char *p = std::getenv("UNIONFS_HTTP_PROXY")) opts.proxy_url = utf8_to_wstring_posix(p);
    else if (const char *hp = std::getenv("HTTPS_PROXY")) opts.proxy_url = utf8_to_wstring_posix(hp);
    else if (const char *lp = std::getenv("HTTP_PROXY")) opts.proxy_url = utf8_to_wstring_posix(lp);

    if (const char *pb = std::getenv("UNIONFS_HTTP_PROXY_BYPASS")) opts.proxy_bypass = utf8_to_wstring_posix(pb);
    if (const char *oc = std::getenv("UNIONFS_HTTP_OFFLINE_CACHE")) {
        const std::string low = to_lower_ascii(oc);
        opts.allow_offline_cache_fallback = (low == "1" || low == "true" || low == "yes");
    }
    if (const char *bt = std::getenv("UNIONFS_HTTP_BEARER_TOKEN")) {
        if (*bt) opts.custom_headers.emplace_back("Authorization", std::string("Bearer ") + bt);
    }
    if (const char *hs = std::getenv("UNIONFS_HTTP_HEADERS")) {
        const std::string hdrs(hs);
        size_t pos = 0;
        while (pos < hdrs.size()) {
            size_t next = hdrs.find(';', pos);
            if (next == std::string::npos) next = hdrs.size();
            const std::string item = hdrs.substr(pos, next - pos);
            const size_t colon = item.find(':');
            if (colon != std::string::npos && colon > 0) {
                std::string k = trim_ascii(item.substr(0, colon));
                std::string v = trim_ascii(item.substr(colon + 1));
                if (!k.empty()) opts.custom_headers.emplace_back(std::move(k), std::move(v));
            }
            pos = next + 1;
        }
    }
    return opts;
}

bool HttpRangeBlockImagePort::inspect_l2_cache_completeness(
    const std::wstring &sparse_cache_path,
    uint64_t *total_size_out,
    uint64_t *cached_blocks_out,
    uint64_t *total_blocks_out) {
    if (total_size_out) *total_size_out = 0;
    if (cached_blocks_out) *cached_blocks_out = 0;
    if (total_blocks_out) *total_blocks_out = 0;
    if (sparse_cache_path.empty()) return false;

    const std::string sp = wstring_to_utf8_posix(sparse_cache_path);
    const std::string bp = sp + ".bmp";
    const int sf = ::open(sp.c_str(), O_RDONLY);
    if (sf < 0) return false;
    const int bf = ::open(bp.c_str(), O_RDONLY);
    if (bf < 0) {
        ::close(sf);
        return false;
    }

    DiskBitmapHeader hdr{};
    struct stat sst{}, bst{};
    bool complete = false;
    if (::fstat(sf, &sst) == 0 && ::fstat(bf, &bst) == 0 &&
        static_cast<uint64_t>(bst.st_size) >= sizeof(DiskBitmapHeader) &&
        pread_exact_fd(bf, &hdr, sizeof(hdr), 0) &&
        std::memcmp(hdr.magic, "UFSHTTP1", 8) == 0 &&
        hdr.block_size >= 4096u && hdr.block_size <= (4u << 20) &&
        static_cast<uint64_t>(sst.st_size) == hdr.total_size) {
        uint64_t exp_blocks = 0;
        size_t bm_bytes = 0;
        if (compute_http_block_bitmap_layout(hdr.total_size, hdr.block_size, &exp_blocks, &bm_bytes) &&
            hdr.num_blocks == exp_blocks && exp_blocks > 0 &&
            static_cast<uint64_t>(bst.st_size) == sizeof(DiskBitmapHeader) + bm_bytes) {
            std::vector<uint8_t> bm(bm_bytes, 0);
            if (bm_bytes == 0 || pread_exact_fd(bf, bm.data(), bm.size(), sizeof(DiskBitmapHeader))) {
                uint64_t cached = 0;
                for (uint64_t b = 0; b < exp_blocks; ++b) {
                    if ((bm[b / 8u] & (1u << (b % 8u))) != 0) ++cached;
                }
                if (total_size_out) *total_size_out = hdr.total_size;
                if (cached_blocks_out) *cached_blocks_out = cached;
                if (total_blocks_out) *total_blocks_out = exp_blocks;
                complete = (cached == exp_blocks);
            }
        }
    }
    ::close(bf);
    ::close(sf);
    return complete;
}

HttpRangeBlockImagePort::HttpRangeBlockImagePort(const std::wstring &url,
                                                 const HttpRangeOptions &options)
    : url_(url), opts_(options) {
    block_size_ = std::clamp<uint32_t>(opts_.block_size, 4096u, 4u * 1024u * 1024u);
    max_concurrent_ = std::clamp<uint32_t>(opts_.max_concurrent_requests, 1u, 16u);
    readahead_blocks_ = std::clamp<uint32_t>(opts_.readahead_blocks, 0u, 64u);
    max_retries_ = std::clamp<uint32_t>(opts_.max_retries, 0u, 10u);

    if (!is_http_url(url_)) return;
    if (probe_remote()) {
        init_l2_sparse_cache();
        open_ = true;
    } else if (opts_.allow_offline_cache_fallback && init_l2_offline_fallback()) {
        offline_mode_ = true;
        open_ = true;
    }
}

HttpRangeBlockImagePort::~HttpRangeBlockImagePort() {
    stop_prefetch_workers();
    close_l2_sparse_cache();
}

void HttpRangeBlockImagePort::stop_prefetch_workers() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        closing_ = true;
        prefetch_queue_.clear();
        prefetch_queued_set_.clear();
    }
    prefetch_cv_.notify_all();
    for (auto &th : prefetch_workers_) {
        if (th.joinable()) th.join();
    }
    prefetch_workers_.clear();
}

bool HttpRangeBlockImagePort::probe_remote() {
    const std::string url_u8 = wstring_to_utf8_posix(url_);
    for (uint32_t attempt = 0; attempt <= max_retries_; ++attempt) {
        if (attempt > 0) stats_.retry_attempts++;
        HttpResponsePosix r;
        if (perform_http_posix(url_u8, true, "", opts_, &r)) {
            if (r.status == 200 || r.status == 206) {
                uint64_t sz = 0;
                uint64_t blocks = 0;
                if (parse_u64_strict(r.content_length, &sz) &&
                    compute_http_block_bitmap_layout(sz, block_size_, &blocks, nullptr)) {
                    const std::string ar = to_lower_ascii(r.accept_ranges);
                    if (ar != "none") {
                        // 验证服务器真正支持 bytes=0-0 Range
                        HttpResponsePosix rp;
                        if (perform_http_posix(url_u8, false, "bytes=0-0", opts_, &rp) &&
                            rp.status == 206 && rp.body.size() == 1u) {
                            total_size_ = sz;
                            etag_ = r.etag;
                            last_modified_ = r.last_modified;
                            num_blocks_ = blocks;
                            return true;
                        }
                    }
                }
            } else if (is_retryable_status(r.status) && attempt < max_retries_) {
                sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, r.retry_after, !r.retry_after.empty()));
                continue;
            }
        }
        // Fallback: GET bytes=0-0 directly
        HttpResponsePosix r0;
        if (perform_http_posix(url_u8, false, "bytes=0-0", opts_, &r0)) {
            if (r0.status == 206 && r0.body.size() == 1u) {
                uint64_t tot = 0;
                uint64_t blocks = 0;
                if (parse_content_range_total(r0.content_range, &tot) &&
                    compute_http_block_bitmap_layout(tot, block_size_, &blocks, nullptr)) {
                    total_size_ = tot;
                    etag_ = r0.etag;
                    last_modified_ = r0.last_modified;
                    num_blocks_ = blocks;
                    return true;
                }
            } else if (is_retryable_status(r0.status) && attempt < max_retries_) {
                sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, r0.retry_after, !r0.retry_after.empty()));
                continue;
            }
        }
        return false;
    }
    return false;
}

bool HttpRangeBlockImagePort::sleep_retry_backoff(uint32_t delay_ms) {
    if (delay_ms == 0) return true;
    ::poll(nullptr, 0, static_cast<int>(delay_ms));
    return !closing_;
}

bool HttpRangeBlockImagePort::fetch_range_exact(uint64_t start,
                                                size_t expected_len,
                                                std::vector<uint8_t> *out,
                                                uint64_t *retries_used_out) {
    if (retries_used_out) *retries_used_out = 0;
    if (expected_len == 0) {
        out->clear();
        return true;
    }
    if (expected_len > kMaxHttpResponseBodyBytes)
        return false;
    const std::string url_u8 = wstring_to_utf8_posix(url_);
    const std::string rhdr = "bytes=" + std::to_string(start) + "-" +
                             std::to_string(start + expected_len - 1ULL);
    for (uint32_t attempt = 0; attempt <= max_retries_; ++attempt) {
        if (attempt > 0 && retries_used_out) (*retries_used_out)++;
        HttpResponsePosix r;
        if (!perform_http_posix(url_u8, false, rhdr, opts_, &r)) {
            if (attempt < max_retries_) {
                sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, "", false));
                continue;
            }
            return false;
        }
        if (r.status == 206 && r.body.size() == expected_len) {
            uint64_t cr_total = 0;
            if (!r.content_range.empty() &&
                (!parse_content_range_total(r.content_range, &cr_total) || cr_total != total_size_)) {
                return false;
            }
            *out = std::move(r.body);
            return true;
        }
        if (is_retryable_status(r.status) && attempt < max_retries_) {
            sleep_retry_backoff(compute_retry_delay_ms(opts_, attempt, r.retry_after, !r.retry_after.empty()));
            continue;
        }
        return false;
    }
    return false;
}

void HttpRangeBlockImagePort::init_l2_sparse_cache() {
    if (opts_.sparse_cache_path.empty() || total_size_ == 0) return;
    uint64_t blocks = 0;
    size_t bm_bytes = 0;
    if (!compute_http_block_bitmap_layout(total_size_, block_size_, &blocks, &bm_bytes) ||
        blocks != num_blocks_) return;
    const std::string sp = wstring_to_utf8_posix(opts_.sparse_cache_path);
    const std::string bp = sp + ".bmp";
    const uint64_t vhash = fnv1a_64(etag_ + "|" + last_modified_ + "|" + std::to_string(total_size_));

    const int sf = ::open(sp.c_str(), O_CREAT | O_RDWR, 0600);
    if (sf < 0) return;
    const int bf = ::open(bp.c_str(), O_CREAT | O_RDWR, 0600);
    if (bf < 0) {
        ::close(sf);
        return;
    }

    DiskBitmapHeader hdr{};
    struct stat sst{}, bst{};
    bool valid_existing =
        (::fstat(sf, &sst) == 0 && ::fstat(bf, &bst) == 0 &&
         static_cast<uint64_t>(sst.st_size) == total_size_ &&
         static_cast<uint64_t>(bst.st_size) == sizeof(DiskBitmapHeader) + bm_bytes &&
         pread_exact_fd(bf, &hdr, sizeof(hdr), 0) &&
         std::memcmp(hdr.magic, "UFSHTTP1", 8) == 0 &&
         hdr.total_size == total_size_ && hdr.block_size == block_size_ &&
         hdr.validator_hash == vhash && hdr.num_blocks == num_blocks_);

    disk_bitmap_.assign(bm_bytes, 0);
    if (valid_existing && bm_bytes > 0 && pread_exact_fd(bf, disk_bitmap_.data(), bm_bytes, sizeof(DiskBitmapHeader))) {
        uint64_t cnt = 0;
        for (uint64_t b = 0; b < num_blocks_; ++b) {
            if ((disk_bitmap_[b / 8u] & (1u << (b % 8u))) != 0) ++cnt;
        }
        cached_blocks_count_ = cnt;
    } else {
        if (::ftruncate(sf, static_cast<off_t>(total_size_)) != 0 ||
            ::ftruncate(bf, static_cast<off_t>(sizeof(DiskBitmapHeader) + bm_bytes)) != 0) {
            ::close(bf);
            ::close(sf);
            disk_bitmap_.clear();
            return;
        }
        std::memcpy(hdr.magic, "UFSHTTP1", 8);
        hdr.total_size = total_size_;
        hdr.block_size = block_size_;
        hdr.validator_hash = vhash;
        hdr.num_blocks = num_blocks_;
        pwrite_exact_fd(bf, &hdr, sizeof(hdr), 0);
        if (bm_bytes > 0) pwrite_exact_fd(bf, disk_bitmap_.data(), bm_bytes, sizeof(DiskBitmapHeader));
        cached_blocks_count_ = 0;
    }
    sparse_file_ = ptr_from_fd(sf);
    bitmap_file_ = ptr_from_fd(bf);
}

bool HttpRangeBlockImagePort::init_l2_offline_fallback() {
    uint64_t tot = 0, cached = 0, blocks = 0;
    if (!inspect_l2_cache_completeness(opts_.sparse_cache_path, &tot, &cached, &blocks) || tot == 0) {
        return false;
    }
    const std::string sp = wstring_to_utf8_posix(opts_.sparse_cache_path);
    const std::string bp = sp + ".bmp";
    const int sf = ::open(sp.c_str(), O_RDONLY);
    const int bf = ::open(bp.c_str(), O_RDONLY);
    if (sf < 0 || bf < 0) {
        if (sf >= 0) ::close(sf);
        if (bf >= 0) ::close(bf);
        return false;
    }
    DiskBitmapHeader hdr{};
    if (!pread_exact_fd(bf, &hdr, sizeof(hdr), 0)) {
        ::close(sf);
        ::close(bf);
        return false;
    }
    const size_t bm_bytes = static_cast<size_t>((blocks + 7ULL) / 8ULL);
    disk_bitmap_.assign(bm_bytes, 0);
    if (bm_bytes > 0) pread_exact_fd(bf, disk_bitmap_.data(), bm_bytes, sizeof(DiskBitmapHeader));
    total_size_ = hdr.total_size;
    block_size_ = hdr.block_size;
    num_blocks_ = hdr.num_blocks;
    cached_blocks_count_ = cached;
    sparse_file_ = ptr_from_fd(sf);
    bitmap_file_ = ptr_from_fd(bf);
    return true;
}

void HttpRangeBlockImagePort::close_l2_sparse_cache() {
    const int sf = fd_from_ptr(sparse_file_);
    const int bf = fd_from_ptr(bitmap_file_);
    sparse_file_ = nullptr;
    bitmap_file_ = nullptr;
    if (sf >= 0) ::close(sf);
    if (bf >= 0) ::close(bf);
}

void HttpRangeBlockImagePort::insert_l1_locked(uint64_t block_idx, std::vector<uint8_t> data) {
    if (opts_.memory_cache_bytes == 0) return;
    auto old = l1_map_.find(block_idx);
    if (old != l1_map_.end()) {
        l1_bytes_ -= old->second->data.size();
        l1_lru_.erase(old->second);
        l1_map_.erase(old);
    }
    while (l1_bytes_ + data.size() > opts_.memory_cache_bytes && !l1_lru_.empty()) {
        const auto &tail = l1_lru_.back();
        l1_bytes_ -= tail.data.size();
        l1_map_.erase(tail.block_idx);
        l1_lru_.pop_back();
    }
    if (data.size() <= opts_.memory_cache_bytes) {
        l1_bytes_ += data.size();
        l1_lru_.push_front(L1Entry{block_idx, std::move(data)});
        l1_map_[block_idx] = l1_lru_.begin();
    }
}

void HttpRangeBlockImagePort::ensure_prefetch_workers_locked() {
    if (readahead_blocks_ == 0 || !prefetch_workers_.empty() || closing_) return;
    const uint32_t nw = std::max<uint32_t>(1u, std::min<uint32_t>(max_concurrent_, 4u));
    for (uint32_t i = 0; i < nw; ++i) {
        prefetch_workers_.emplace_back(&HttpRangeBlockImagePort::prefetch_worker_loop, this);
    }
}

void HttpRangeBlockImagePort::schedule_readahead_locked(uint64_t start_blk, uint64_t count) {
    if (offline_mode_ || readahead_blocks_ == 0 || closing_) return;
    ensure_prefetch_workers_locked();
    for (uint64_t i = 0; i < count; ++i) {
        const uint64_t b = start_blk + i;
        if (b >= num_blocks_) break;
        if (l1_map_.find(b) != l1_map_.end()) continue;
        if (b / 8u < disk_bitmap_.size() && (disk_bitmap_[b / 8u] & (1u << (b % 8u))) != 0) continue;
        if (in_flight_.find(b) != in_flight_.end()) continue;
        if (prefetch_queued_set_.insert(b).second) {
            prefetch_queue_.push_back(b);
        }
    }
    prefetch_cv_.notify_all();
}

void HttpRangeBlockImagePort::prefetch_worker_loop() {
    for (;;) {
        uint64_t blk = 0;
        {
            std::unique_lock<std::mutex> lk(mu_);
            prefetch_cv_.wait(lk, [&]() { return closing_ || !prefetch_queue_.empty(); });
            if (closing_) break;
            blk = prefetch_queue_.front();
            prefetch_queue_.pop_front();
            prefetch_queued_set_.erase(blk);
        }
        ensure_block_loaded_sync(blk, true);
    }
}

bool HttpRangeBlockImagePort::ensure_block_loaded_sync(uint64_t block_idx, bool is_readahead) {
    if (block_idx >= num_blocks_) return false;
    const uint64_t start = block_idx * block_size_;
    const size_t blk_len = static_cast<size_t>(std::min<uint64_t>(block_size_, total_size_ - start));

    std::shared_ptr<InFlightBlock> inflight;
    bool creator = false;
    {
        std::unique_lock<std::mutex> lk(mu_);
        auto l1 = l1_map_.find(block_idx);
        if (l1 != l1_map_.end()) {
            l1_lru_.splice(l1_lru_.begin(), l1_lru_, l1->second);
            return true;
        }
        if (sparse_file_ && (block_idx / 8u) < disk_bitmap_.size() &&
            (disk_bitmap_[block_idx / 8u] & (1u << (block_idx % 8u))) != 0) {
            std::vector<uint8_t> disk_data(blk_len);
            if (pread_exact_fd(fd_from_ptr(sparse_file_), disk_data.data(), blk_len, start)) {
                insert_l1_locked(block_idx, std::move(disk_data));
                return true;
            }
        }
        if (offline_mode_) return false;

        auto inf = in_flight_.find(block_idx);
        if (inf != in_flight_.end()) {
            inflight = inf->second;
        } else {
            inflight = std::make_shared<InFlightBlock>();
            in_flight_.emplace(block_idx, inflight);
            creator = true;
            while (active_http_requests_ >= max_concurrent_ && !closing_) {
                in_flight_cv_.wait(lk);
            }
            if (!closing_) {
                ++active_http_requests_;
                if (active_http_requests_ > stats_.peak_concurrent_requests) {
                    stats_.peak_concurrent_requests = active_http_requests_;
                }
            }
        }
    }

    if (!creator) {
        std::unique_lock<std::mutex> lk(mu_);
        in_flight_cv_.wait(lk, [&]() { return inflight->done || closing_; });
        return inflight->ok;
    }

    std::vector<uint8_t> fetched;
    uint64_t retries_used = 0;
    const bool ok = !closing_ && fetch_range_exact(start, blk_len, &fetched, &retries_used);

    {
        std::lock_guard<std::mutex> lk(mu_);
        if (active_http_requests_ > 0) --active_http_requests_;
        stats_.range_requests++;
        stats_.retry_attempts += retries_used;
        if (ok) {
            stats_.network_bytes_downloaded += fetched.size();
            global_io_diagnostics().record_backend_fetch(fetched.size());
            if (is_readahead) stats_.readahead_blocks_fetched++;
            if (sparse_file_ && bitmap_file_ && (block_idx / 8u) < disk_bitmap_.size()) {
                if (pwrite_exact_fd(fd_from_ptr(sparse_file_), fetched.data(), fetched.size(), start)) {
                    const size_t bbyte = static_cast<size_t>(block_idx / 8u);
                    const uint8_t bmask = static_cast<uint8_t>(1u << (block_idx % 8u));
                    if ((disk_bitmap_[bbyte] & bmask) == 0) {
                        disk_bitmap_[bbyte] |= bmask;
                        cached_blocks_count_++;
                        pwrite_exact_fd(fd_from_ptr(bitmap_file_), &disk_bitmap_[bbyte], 1u,
                                        sizeof(DiskBitmapHeader) + bbyte);
                    }
                }
            }
            insert_l1_locked(block_idx, std::move(fetched));
        }
        inflight->done = true;
        inflight->ok = ok;
        in_flight_.erase(block_idx);
    }
    in_flight_cv_.notify_all();
    return ok;
}

bool HttpRangeBlockImagePort::read_block(uint64_t block_idx, uint8_t *copy_out, size_t intra, size_t chunk) {
    if (block_idx >= num_blocks_) return false;
    const uint64_t start = block_idx * block_size_;
    const size_t blk_len = static_cast<size_t>(std::min<uint64_t>(block_size_, total_size_ - start));
    if (intra + chunk > blk_len) return false;

    for (;;) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto l1 = l1_map_.find(block_idx);
            if (l1 != l1_map_.end()) {
                l1_lru_.splice(l1_lru_.begin(), l1_lru_, l1->second);
                std::memcpy(copy_out, l1->second->data.data() + intra, chunk);
                stats_.cache_hits++;
                stats_.l1_cache_hits++;
                global_io_diagnostics().record_l1_hit(1);
                return true;
            }
            if (sparse_file_ && (block_idx / 8u) < disk_bitmap_.size() &&
                (disk_bitmap_[block_idx / 8u] & (1u << (block_idx % 8u))) != 0) {
                std::vector<uint8_t> d(blk_len);
                if (pread_exact_fd(fd_from_ptr(sparse_file_), d.data(), blk_len, start)) {
                    std::memcpy(copy_out, d.data() + intra, chunk);
                    insert_l1_locked(block_idx, std::move(d));
                    stats_.cache_hits++;
                    stats_.l2_cache_hits++;
                    global_io_diagnostics().record_l2_hit(1);
                    return true;
                }
            }
        }
        if (offline_mode_) return false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            stats_.cache_misses++;
            global_io_diagnostics().record_miss(1);
        }
        if (!ensure_block_loaded_sync(block_idx, false)) return false;
    }
}

bool HttpRangeBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!open_) return false;
    if (size == 0) return true;
    if (!buf || offset > total_size_ || size > total_size_ - offset) return false;

    ScopedLogicalReadTracker io_tracker;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (has_last_read_ && offset == last_read_end_) {
            seq_bytes_ += size;
            ++seq_streak_;
        } else {
            seq_bytes_ = size;
            seq_streak_ = 1u;
        }
        last_read_end_ = offset + size;
        has_last_read_ = true;
        if (!offline_mode_ && readahead_blocks_ > 0 && seq_streak_ >= 2u) {
            const uint64_t next_blk = ((offset + size - 1ULL) / block_size_) + 1ULL;
            schedule_readahead_locked(next_blk, readahead_blocks_);
        }
    }

    auto *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const uint64_t bidx = cur / block_size_;
        const size_t intra = static_cast<size_t>(cur % block_size_);
        const size_t chunk = std::min<size_t>(size - done, block_size_ - intra);
        if (!read_block(bidx, dst + done, intra, chunk)) return false;
        done += chunk;
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        stats_.total_bytes_served += size;
    }
    io_tracker.commit(size);
    return true;
}

HttpRangeStats HttpRangeBlockImagePort::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    HttpRangeStats st = stats_;
    st.offline_mode = offline_mode_;
    st.l2_complete = (num_blocks_ > 0 && cached_blocks_count_ == num_blocks_);
    return st;
}

bool HttpRangeBlockImagePort::is_l2_complete() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return num_blocks_ > 0 && cached_blocks_count_ == num_blocks_;
}

bool download_http_url_to_file(const std::wstring &url,
                               const std::wstring &dest_path,
                               uint64_t *bytes_written_out,
                               std::string *etag_out,
                               int *http_status_out,
                               const HttpRangeOptions *options) {
    if (bytes_written_out) *bytes_written_out = 0;
    if (etag_out) etag_out->clear();
    if (http_status_out) *http_status_out = 0;
    if (!is_http_url(url) || dest_path.empty()) return false;

    const HttpRangeOptions opts = options ? *options : HttpRangeBlockImagePort::default_options_from_env();
    const uint32_t max_retries = std::clamp<uint32_t>(opts.max_retries, 0u, 10u);
    const std::string url_u8 = wstring_to_utf8_posix(url);
    const std::string dest_u8 = wstring_to_utf8_posix(dest_path);

    for (uint32_t attempt = 0; attempt <= max_retries; ++attempt) {
        HttpResponsePosix r;
        r.max_body_bytes = static_cast<size_t>(std::min<uint64_t>(
            kMaxHttpDownloadFileBytes, (std::numeric_limits<size_t>::max)()));
        if (!perform_http_posix(url_u8, false, "", opts, &r)) {
            if (attempt < max_retries) {
                ::poll(nullptr, 0, static_cast<int>(compute_retry_delay_ms(opts, attempt, "", false)));
                continue;
            }
            return false;
        }
        if (http_status_out) *http_status_out = static_cast<int>(r.status);
        if (r.status != 200) {
            if (is_retryable_status(r.status) && attempt < max_retries) {
                ::poll(nullptr, 0, static_cast<int>(compute_retry_delay_ms(opts, attempt, r.retry_after, !r.retry_after.empty())));
                continue;
            }
            return false;
        }
        if (etag_out) *etag_out = r.etag;
        const std::string tmp = dest_u8 + ".tmp." + std::to_string(::getpid());
        const int fd = ::open(tmp.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (fd < 0) return false;
        const bool wok = r.body.empty() || pwrite_exact_fd(fd, r.body.data(), r.body.size(), 0);
        if (wok) ::fsync(fd);
        ::close(fd);
        if (!wok || ::rename(tmp.c_str(), dest_u8.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        if (bytes_written_out) *bytes_written_out = r.body.size();
        return true;
    }
    return false;
}

#endif // _WIN32

} // namespace unionfs_backends
