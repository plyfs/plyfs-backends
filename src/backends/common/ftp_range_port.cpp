#include "ftp_range_port.h"
#include "network_url_auth.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace unionfs_backends {

namespace {

#ifdef _WIN32
struct WsaInit {
    WsaInit() {
        WSADATA wd{};
        (void)WSAStartup(MAKEWORD(2, 2), &wd);
    }
};
void ensure_sockets_init() {
    static WsaInit init;
    (void)init;
}
void close_sock(int64_t s) {
    if (s >= 0) ::closesocket(static_cast<SOCKET>(s));
}
void set_sock_timeouts(int64_t s, uint32_t ms) {
    DWORD tv = ms > 0 ? ms : 10000u;
    ::setsockopt(static_cast<SOCKET>(s), SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char *>(&tv), sizeof(tv));
    ::setsockopt(static_cast<SOCKET>(s), SOL_SOCKET, SO_SNDTIMEO,
                 reinterpret_cast<const char *>(&tv), sizeof(tv));
}
int64_t connect_tcp(const std::string &host, uint16_t port, uint32_t timeout_ms, int rcvbuf_bytes = 0) {
    ensure_sockets_init();
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const std::string port_s = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (auto *ai = res; ai != nullptr; ai = ai->ai_next) {
        SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        set_sock_timeouts(static_cast<int64_t>(s), timeout_ms);
        if (rcvbuf_bytes > 0) {
            ::setsockopt(s, SOL_SOCKET, SO_RCVBUF,
                         reinterpret_cast<const char *>(&rcvbuf_bytes), sizeof(rcvbuf_bytes));
        }
        if (::connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
            fd = static_cast<int64_t>(s);
            break;
        }
        ::closesocket(s);
    }
    ::freeaddrinfo(res);
    return fd;
}
int recv_some(int64_t s, void *buf, size_t len) {
    return ::recv(static_cast<SOCKET>(s), static_cast<char *>(buf), static_cast<int>(len), 0);
}
bool send_all(int64_t s, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(static_cast<SOCKET>(s), buf + sent, static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
#else
void ensure_sockets_init() {}
void close_sock(int64_t s) {
    if (s >= 0) ::close(static_cast<int>(s));
}
void set_sock_timeouts(int64_t s, uint32_t ms) {
    struct timeval tv{};
    const uint32_t eff = ms > 0 ? ms : 10000u;
    tv.tv_sec = static_cast<time_t>(eff / 1000u);
    tv.tv_usec = static_cast<suseconds_t>((eff % 1000u) * 1000u);
    ::setsockopt(static_cast<int>(s), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(static_cast<int>(s), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}
int64_t connect_tcp(const std::string &host, uint16_t port, uint32_t timeout_ms, int rcvbuf_bytes = 0) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    const std::string port_s = std::to_string(port);
    if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (auto *ai = res; ai != nullptr; ai = ai->ai_next) {
        int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        set_sock_timeouts(s, timeout_ms);
        if (rcvbuf_bytes > 0) {
            ::setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes, sizeof(rcvbuf_bytes));
        }
        if (::connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        ::close(s);
    }
    ::freeaddrinfo(res);
    return fd;
}
int recv_some(int64_t s, void *buf, size_t len) {
    for (;;) {
        ssize_t n = ::recv(static_cast<int>(s), buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return static_cast<int>(n);
    }
}
bool send_all(int64_t s, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(static_cast<int>(s), buf + sent, len - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}
#endif

std::string ws_to_u8(const std::wstring &ws) {
    std::string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) out.push_back(static_cast<char>(wc & 0x7Fu));
    return out;
}

std::wstring u8_to_ws(const std::string &s) {
    return std::wstring(s.begin(), s.end());
}

std::string pct_decode(const std::string &s) {
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hv(s[i + 1]), lo = hv(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

FILE *open_cache_file_rw(const std::wstring &path) {
#ifdef _WIN32
    FILE *f = _wfopen(path.c_str(), L"w+b");
    if (f) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD br = 0;
            DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &br, nullptr);
            CloseHandle(h);
        }
    }
    return f;
#else
    const std::string p = ws_to_u8(path);
    return std::fopen(p.c_str(), "w+b");
#endif
}

bool seek_file64(FILE *f, uint64_t off) {
#ifdef _WIN32
    return _fseeki64(f, static_cast<__int64>(off), SEEK_SET) == 0;
#else
    return fseeko(f, static_cast<off_t>(off), SEEK_SET) == 0;
#endif
}

} // namespace

FtpRangeBlockImagePort::FtpRangeBlockImagePort(const std::wstring &url,
                                               const HttpRangeOptions &options)
    : opts_(options) {
    block_size_ = (opts_.block_size >= 4096u && opts_.block_size <= 4u * 1024u * 1024u)
        ? opts_.block_size
        : (256u * 1024u);

    const std::string u8 = ws_to_u8(url);
    if (!parse_url(u8)) {
        return;
    }
    if (tls_requested_) {
        last_error_ = "ftps:// TLS transport is not yet enabled in pure-socket mode; use ftp:// or https://";
        return;
    }

    std::lock_guard<std::mutex> lk(mu_);
    if (!connect_control_locked()) {
        return;
    }
    int code = 0;
    std::string reply;
    if (!send_cmd_locked("SIZE " + remote_path_, &code, &reply) || code != 213) {
        last_error_ = "FTP SIZE failed (" + std::to_string(code) + "): " + reply;
        close_control_locked();
        return;
    }
    // Reply format: "213 123456"
    size_t sp = reply.find(' ');
    if (sp == std::string::npos) {
        last_error_ = "malformed FTP SIZE reply: " + reply;
        close_control_locked();
        return;
    }
    char *end = nullptr;
    const unsigned long long sz = std::strtoull(reply.c_str() + sp + 1, &end, 10);
    if (sz == 0) {
        last_error_ = "FTP remote file has zero size or invalid SIZE";
        close_control_locked();
        return;
    }
    total_size_ = static_cast<uint64_t>(sz);

    if (opts_.cache_mode == HttpCacheMode::Full) {
        init_l2_cache();
        if (!try_full_download_locked()) {
            close_l2_cache();
            close_control_locked();
            return;
        }
        full_downloaded_ = true;
        stats_.full_download_used = true;
    } else if (opts_.cache_mode == HttpCacheMode::Sparse) {
        init_l2_cache();
    }

    open_ = true;
}

FtpRangeBlockImagePort::~FtpRangeBlockImagePort() {
    std::lock_guard<std::mutex> lk(mu_);
    close_control_locked();
    close_l2_cache();
}

bool FtpRangeBlockImagePort::parse_url(const std::string &u8) {
    size_t pos = 0;
    if (u8.size() >= 6 && (u8.compare(0, 6, "ftp://") == 0 || u8.compare(0, 6, "FTP://") == 0)) {
        pos = 6;
        tls_requested_ = false;
    } else if (u8.size() >= 7 && (u8.compare(0, 7, "ftps://") == 0 || u8.compare(0, 7, "FTPS://") == 0)) {
        pos = 7;
        tls_requested_ = true;
    } else {
        last_error_ = "not an ftp:// URL";
        return false;
    }
    const size_t slash = u8.find('/', pos);
    if (slash == std::string::npos || slash + 1 >= u8.size()) {
        last_error_ = "FTP URL missing remote file path";
        return false;
    }
    std::string authority = u8.substr(pos, slash - pos);
    remote_path_ = pct_decode(u8.substr(slash));

    const size_t at = authority.find('@');
    if (at != std::string::npos) {
        const std::string cred = authority.substr(0, at);
        authority = authority.substr(at + 1);
        const size_t colon = cred.find(':');
        if (colon != std::string::npos) {
            user_ = pct_decode(cred.substr(0, colon));
            pass_ = pct_decode(cred.substr(colon + 1));
        } else {
            user_ = pct_decode(cred);
            pass_.clear();
        }
    }
    const size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']') == std::string::npos) {
        host_ = authority.substr(0, colon);
        port_ = static_cast<uint16_t>(std::strtoul(authority.substr(colon + 1).c_str(), nullptr, 10));
    } else {
        host_ = authority;
        port_ = 21;
    }
    if (host_.empty() || port_ == 0) {
        last_error_ = "FTP URL invalid host or port";
        return false;
    }
    return true;
}

void FtpRangeBlockImagePort::close_control_locked() {
    if (ctrl_sock_ >= 0) {
        send_all(ctrl_sock_, "QUIT\r\n", 6);
        close_sock(ctrl_sock_);
        ctrl_sock_ = -1;
    }
    ctrl_buf_.clear();
}

bool FtpRangeBlockImagePort::read_reply_locked(int *code_out, std::string *reply_out) {
    if (ctrl_sock_ < 0) return false;
    int target_code = -1;
    std::string full;
    char tmp[1024];
    for (;;) {
        size_t nl = ctrl_buf_.find('\n');
        while (nl == std::string::npos) {
            int n = recv_some(ctrl_sock_, tmp, sizeof(tmp));
            if (n <= 0) return false;
            ctrl_buf_.append(tmp, static_cast<size_t>(n));
            if (ctrl_buf_.size() > 65536u) return false;
            nl = ctrl_buf_.find('\n');
        }
        std::string line = ctrl_buf_.substr(0, nl);
        ctrl_buf_.erase(0, nl + 1);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!full.empty()) full.push_back('\n');
        full += line;

        if (line.size() >= 4 &&
            line[0] >= '0' && line[0] <= '9' &&
            line[1] >= '0' && line[1] <= '9' &&
            line[2] >= '0' && line[2] <= '9') {
            int c = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
            if (target_code < 0 && line[3] == '-') {
                target_code = c;
            } else if (line[3] == ' ' && (target_code < 0 || c == target_code)) {
                if (code_out) *code_out = c;
                if (reply_out) *reply_out = full;
                return true;
            }
        }
    }
}

bool FtpRangeBlockImagePort::send_cmd_locked(const std::string &cmd, int *code_out, std::string *reply_out) {
    if (ctrl_sock_ < 0) return false;
    const std::string wire = cmd + "\r\n";
    if (!send_all(ctrl_sock_, wire.data(), wire.size())) {
        close_control_locked();
        return false;
    }
    if (!read_reply_locked(code_out, reply_out)) {
        close_control_locked();
        return false;
    }
    return true;
}

bool FtpRangeBlockImagePort::connect_control_locked() {
    close_control_locked();
    ctrl_sock_ = connect_tcp(host_, port_, opts_.connect_timeout_ms);
    if (ctrl_sock_ < 0) {
        last_error_ = "FTP connect failed to " + host_ + ":" + std::to_string(port_);
        return false;
    }
    int code = 0;
    std::string reply;
    if (!read_reply_locked(&code, &reply) || code != 220) {
        last_error_ = "FTP greeting failed (" + std::to_string(code) + ")";
        close_control_locked();
        return false;
    }
    if (!send_cmd_locked("USER " + user_, &code, &reply)) {
        last_error_ = "FTP USER failed";
        return false;
    }
    if (code == 331) {
        if (!send_cmd_locked("PASS " + pass_, &code, &reply) || (code != 230 && code != 202)) {
            last_error_ = "FTP authentication rejected (" + std::to_string(code) + ")";
            close_control_locked();
            return false;
        }
    } else if (code != 230) {
        last_error_ = "FTP USER rejected (" + std::to_string(code) + ")";
        close_control_locked();
        return false;
    }
    if (!send_cmd_locked("TYPE I", &code, &reply) || code != 200) {
        last_error_ = "FTP TYPE I failed (" + std::to_string(code) + ")";
        close_control_locked();
        return false;
    }
    return true;
}

bool FtpRangeBlockImagePort::open_passive_data_locked(int64_t *data_sock_out, int rcvbuf_bytes) {
    *data_sock_out = -1;
    int code = 0;
    std::string reply;
    uint16_t data_port = 0;
    std::string data_host = host_;

    if (send_cmd_locked("EPSV", &code, &reply) && code == 229) {
        // Format: 229 Entering Extended Passive Mode (|||port|)
        size_t p1 = reply.find("|||");
        if (p1 != std::string::npos) {
            size_t p2 = reply.find('|', p1 + 3);
            if (p2 != std::string::npos) {
                data_port = static_cast<uint16_t>(std::strtoul(reply.substr(p1 + 3, p2 - (p1 + 3)).c_str(), nullptr, 10));
            }
        }
    }
    if (data_port == 0) {
        if (!send_cmd_locked("PASV", &code, &reply) || code != 227) {
            last_error_ = "FTP EPSV/PASV failed (" + std::to_string(code) + ")";
            return false;
        }
        size_t lp = reply.find('(');
        size_t rp = reply.find(')', lp == std::string::npos ? 0 : lp);
        if (lp == std::string::npos || rp == std::string::npos) return false;
        unsigned int h1 = 0, h2 = 0, h3 = 0, h4 = 0, p1 = 0, p2 = 0;
        if (std::sscanf(reply.c_str() + lp + 1, "%u,%u,%u,%u,%u,%u",
                        &h1, &h2, &h3, &h4, &p1, &p2) != 6) {
            return false;
        }
        data_host = std::to_string(h1) + "." + std::to_string(h2) + "." +
                    std::to_string(h3) + "." + std::to_string(h4);
        data_port = static_cast<uint16_t>((p1 << 8) | p2);
    }
    int64_t ds = connect_tcp(data_host, data_port, opts_.read_timeout_ms, rcvbuf_bytes);
    if (ds < 0) {
        last_error_ = "FTP passive data connect failed";
        return false;
    }
    *data_sock_out = ds;
    return true;
}

bool FtpRangeBlockImagePort::fetch_range_locked(uint64_t start,
                                                size_t expected_len,
                                                std::vector<uint8_t> *out) {
    out->clear();
    if (expected_len == 0) return true;

    for (uint32_t attempt = 0; attempt <= opts_.max_retries; ++attempt) {
        if (ctrl_sock_ < 0) {
            if (!connect_control_locked()) continue;
            ++stats_.reconnects;
        } else {
            // Lightweight NOOP keep-alive check if control socket dropped remotely
            int nc = 0;
            std::string nr;
            if (!send_cmd_locked("NOOP", &nc, &nr) || nc != 200) {
                if (!connect_control_locked()) continue;
                ++stats_.reconnects;
            }
        }

        int64_t ds = -1;
        // Bound TCP receive window so remote FTP servers do not blast megabytes past expected_len
        // before early data-socket close takes effect.
        const int rcv_cap = static_cast<int>((std::min<size_t>)(expected_len, 65536u));
        if (!open_passive_data_locked(&ds, rcv_cap)) {
            close_control_locked();
            continue;
        }

        int code = 0;
        std::string reply;
        if (start > 0) {
            if (!send_cmd_locked("REST " + std::to_string(start), &code, &reply) || code != 350) {
                close_sock(ds);
                last_error_ = "FTP REST unsupported (" + std::to_string(code) + ")";
                close_control_locked();
                return false;
            }
        }
        if (!send_cmd_locked("RETR " + remote_path_, &code, &reply) || (code != 150 && code != 125)) {
            close_sock(ds);
            close_control_locked();
            continue;
        }

        std::vector<uint8_t> buf(expected_len);
        size_t got = 0;
        bool ok = true;
        while (got < expected_len) {
            int n = recv_some(ds, buf.data() + got, expected_len - got);
            if (n <= 0) {
                ok = false;
                break;
            }
            got += static_cast<size_t>(n);
        }
        close_sock(ds);
        ++stats_.range_requests;
        stats_.network_bytes_downloaded += got;

        // Drain server completion reply (226 or 426 when we closed early)
        int end_code = 0;
        std::string end_reply;
        if (!read_reply_locked(&end_code, &end_reply)) {
            close_control_locked();
        }
        if (ok && got == expected_len) {
            *out = std::move(buf);
            return true;
        }
        close_control_locked();
    }
    return false;
}

bool FtpRangeBlockImagePort::try_full_download_locked() {
    if (!cache_file_) return false;
    int64_t ds = -1;
    if (!open_passive_data_locked(&ds)) return false;
    int code = 0;
    std::string reply;
    if (!send_cmd_locked("RETR " + remote_path_, &code, &reply) || (code != 150 && code != 125)) {
        close_sock(ds);
        return false;
    }
    FILE *f = static_cast<FILE *>(cache_file_);
    seek_file64(f, 0);
    std::vector<uint8_t> chunk(65536);
    uint64_t total = 0;
    while (total < total_size_) {
        const size_t want = static_cast<size_t>((std::min<uint64_t>)(chunk.size(), total_size_ - total));
        int n = recv_some(ds, chunk.data(), want);
        if (n <= 0) break;
        if (std::fwrite(chunk.data(), 1, static_cast<size_t>(n), f) != static_cast<size_t>(n)) {
            close_sock(ds);
            return false;
        }
        total += static_cast<uint64_t>(n);
    }
    std::fflush(f);
    close_sock(ds);
    int end_code = 0;
    std::string end_reply;
    (void)read_reply_locked(&end_code, &end_reply);
    ++stats_.range_requests;
    stats_.network_bytes_downloaded += total;
    return total == total_size_;
}

void FtpRangeBlockImagePort::init_l2_cache() {
    if (opts_.cache_mode == HttpCacheMode::None) return;
    if (!opts_.sparse_cache_path.empty()) {
        cache_path_ = opts_.sparse_cache_path;
    } else {
        std::wstring dir = !opts_.cache_dir.empty()
            ? opts_.cache_dir
            : HttpRangeBlockImagePort::default_cache_directory();
        if (dir.empty()) return;
        const std::string key = sha256_hex(host_ + ":" + std::to_string(port_) + remote_path_).substr(0, 16);
        cache_path_ = dir + L"/plyfs_ftp_" + u8_to_ws(key) + L".cache";
    }
    cache_file_ = open_cache_file_rw(cache_path_);
    if (cache_file_) {
        const uint64_t n_blocks = (total_size_ + block_size_ - 1ULL) / block_size_;
        l2_bitmap_.assign(static_cast<size_t>((n_blocks + 7ULL) / 8ULL), 0u);
    }
}

void FtpRangeBlockImagePort::close_l2_cache() {
    if (cache_file_) {
        std::fclose(static_cast<FILE *>(cache_file_));
        cache_file_ = nullptr;
    }
    l2_bitmap_.clear();
}

bool FtpRangeBlockImagePort::read_l2_block_locked(uint64_t block_idx, std::vector<uint8_t> *out) {
    if (!cache_file_) return false;
    const size_t byte_i = static_cast<size_t>(block_idx >> 3);
    const uint8_t bit = static_cast<uint8_t>(1u << (block_idx & 7u));
    if (!full_downloaded_ && (byte_i >= l2_bitmap_.size() || (l2_bitmap_[byte_i] & bit) == 0)) {
        return false;
    }
    const uint64_t off = block_idx * block_size_;
    const size_t len = static_cast<size_t>((std::min<uint64_t>)(block_size_, total_size_ - off));
    out->resize(len);
    FILE *f = static_cast<FILE *>(cache_file_);
    if (!seek_file64(f, off)) return false;
    return std::fread(out->data(), 1, len, f) == len;
}

void FtpRangeBlockImagePort::write_l2_block_locked(uint64_t block_idx, const std::vector<uint8_t> &data) {
    if (!cache_file_ || full_downloaded_) return;
    const uint64_t off = block_idx * block_size_;
    FILE *f = static_cast<FILE *>(cache_file_);
    if (!seek_file64(f, off)) return;
    if (std::fwrite(data.data(), 1, data.size(), f) == data.size()) {
        std::fflush(f);
        const size_t byte_i = static_cast<size_t>(block_idx >> 3);
        if (byte_i < l2_bitmap_.size()) {
            l2_bitmap_[byte_i] |= static_cast<uint8_t>(1u << (block_idx & 7u));
        }
    }
}

void FtpRangeBlockImagePort::insert_l1_locked(uint64_t block_idx, std::vector<uint8_t> data) {
    if (opts_.cache_mode == HttpCacheMode::None || opts_.memory_cache_bytes == 0) return;
    auto it = l1_map_.find(block_idx);
    if (it != l1_map_.end()) {
        l1_bytes_ -= it->second->data.size();
        l1_lru_.erase(it->second);
        l1_map_.erase(it);
    }
    while (!l1_lru_.empty() && l1_bytes_ + data.size() > opts_.memory_cache_bytes) {
        const auto &back = l1_lru_.back();
        l1_bytes_ -= back.data.size();
        l1_map_.erase(back.block_idx);
        l1_lru_.pop_back();
    }
    l1_bytes_ += data.size();
    l1_lru_.push_front(L1Entry{block_idx, std::move(data)});
    l1_map_[block_idx] = l1_lru_.begin();
}

bool FtpRangeBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!open_) return false;
    if (size == 0) return true;
    if (!buf || offset > total_size_ || size > total_size_ - offset) return false;

    std::lock_guard<std::mutex> lk(mu_);
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;

    if (opts_.cache_mode == HttpCacheMode::None) {
        std::vector<uint8_t> raw;
        if (!fetch_range_locked(offset, size, &raw)) return false;
        ++stats_.cache_misses;
        std::memcpy(dst, raw.data(), size);
        return true;
    }

    while (done < size) {
        const uint64_t cur = offset + done;
        const uint64_t bidx = cur / block_size_;
        const size_t intra = static_cast<size_t>(cur % block_size_);
        const size_t want = (std::min)(size - done, static_cast<size_t>(block_size_) - intra);

        auto it = l1_map_.find(bidx);
        if (it != l1_map_.end()) {
            l1_lru_.splice(l1_lru_.begin(), l1_lru_, it->second);
            std::memcpy(dst + done, it->second->data.data() + intra, want);
            ++stats_.cache_hits;
            done += want;
            continue;
        }

        std::vector<uint8_t> blk;
        if (read_l2_block_locked(bidx, &blk)) {
            std::memcpy(dst + done, blk.data() + intra, want);
            insert_l1_locked(bidx, std::move(blk));
            ++stats_.cache_hits;
            done += want;
            continue;
        }

        const uint64_t bstart = bidx * block_size_;
        const size_t blen = static_cast<size_t>((std::min<uint64_t>)(block_size_, total_size_ - bstart));
        if (!fetch_range_locked(bstart, blen, &blk)) return false;
        ++stats_.cache_misses;
        write_l2_block_locked(bidx, blk);
        std::memcpy(dst + done, blk.data() + intra, want);
        insert_l1_locked(bidx, std::move(blk));
        done += want;
    }
    return true;
}

FtpRangeStats FtpRangeBlockImagePort::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return stats_;
}

std::string FtpRangeBlockImagePort::last_error() const {
    std::lock_guard<std::mutex> lk(mu_);
    return last_error_;
}

} // namespace unionfs_backends
