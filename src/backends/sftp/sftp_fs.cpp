/**
 * @file sftp_fs.cpp
 * @brief Pure MIT SFTP read-only PosixFsOps backend powered by libssh2.
 */

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#else
#  include <arpa/inet.h>
#  include <fcntl.h>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/select.h>
#  include <sys/socket.h>
#  include <sys/stat.h>
#  include <sys/types.h>
#  include <unistd.h>
#endif

#include <libssh2.h>
#include <libssh2_sftp.h>

#include "sftp_fs.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <list>
#include <mutex>
#include <unordered_map>

namespace sftp_backend {
namespace {

constexpr size_t kMaxStatCacheEntries = 16384;
constexpr size_t kMaxDirCacheEntries = 2048;
constexpr size_t kMaxOpenSftpHandlesPerSession = 4;

std::once_flag g_libssh2_init_once;
int g_libssh2_init_rc = -1;
std::mutex g_known_hosts_mu;

void ensure_runtime_init() {
    std::call_once(g_libssh2_init_once, []() {
#ifdef _WIN32
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            g_libssh2_init_rc = -1;
            return;
        }
#endif
        g_libssh2_init_rc = libssh2_init(0);
    });
}

uint64_t monotonic_ms() noexcept {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t fnv1a_64(const std::string &s) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h == 0 ? 1ULL : h;
}

void close_socket(libssh2_socket_t sock) noexcept {
    if (sock == LIBSSH2_INVALID_SOCKET) return;
#ifdef _WIN32
    closesocket(sock);
#else
    ::close(sock);
#endif
}

bool set_socket_nonblocking(libssh2_socket_t sock, bool nb) noexcept {
#ifdef _WIN32
    u_long mode = nb ? 1UL : 0UL;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) return false;
    if (nb) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(sock, F_SETFL, flags) == 0;
#endif
}

libssh2_socket_t connect_tcp_with_timeout(const std::string &host,
                                          uint16_t port,
                                          uint32_t timeout_sec,
                                          std::string *error_out) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    const std::string port_str = std::to_string(port);
    struct addrinfo *res = nullptr;
    const int gai = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        if (error_out) {
            *error_out = "DNS resolution failed for host '" + host + "'";
        }
        return LIBSSH2_INVALID_SOCKET;
    }

    libssh2_socket_t connected = LIBSSH2_INVALID_SOCKET;
    std::string last_err = "TCP connect failed";

    for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
        libssh2_socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock == LIBSSH2_INVALID_SOCKET) continue;

        set_socket_nonblocking(sock, true);
        int rc = connect(sock, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        bool ok = false;
        if (rc == 0) {
            ok = true;
        } else {
#ifdef _WIN32
            const int werr = WSAGetLastError();
            const bool in_progress = (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS);
#else
            const bool in_progress = (errno == EINPROGRESS || errno == EWOULDBLOCK);
#endif
            if (in_progress) {
                fd_set wfds;
                fd_set efds;
                FD_ZERO(&wfds);
                FD_ZERO(&efds);
                FD_SET(sock, &wfds);
                FD_SET(sock, &efds);
                struct timeval tv{};
                tv.tv_sec = static_cast<long>(timeout_sec);
                tv.tv_usec = 0;
#ifdef _WIN32
                const int sel = select(0, nullptr, &wfds, &efds, &tv);
#else
                const int sel = select(sock + 1, nullptr, &wfds, &efds, &tv);
#endif
                if (sel > 0) {
                    int so_err = 0;
                    socklen_t len = sizeof(so_err);
                    if (getsockopt(sock, SOL_SOCKET, SO_ERROR,
                                   reinterpret_cast<char *>(&so_err), &len) == 0 &&
                        so_err == 0 && FD_ISSET(sock, &wfds)) {
                        ok = true;
                    } else {
                        last_err = "TCP connect refused/failed (so_err=" + std::to_string(so_err) + ")";
                    }
                } else if (sel == 0) {
                    last_err = "TCP connect timed out after " + std::to_string(timeout_sec) + "s";
                }
            }
        }

        if (ok) {
            set_socket_nonblocking(sock, false);
            int flag = 1;
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY,
                       reinterpret_cast<const char *>(&flag), sizeof(flag));
            setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE,
                       reinterpret_cast<const char *>(&flag), sizeof(flag));
            connected = sock;
            break;
        }
        close_socket(sock);
    }

    freeaddrinfo(res);
    if (connected == LIBSSH2_INVALID_SOCKET && error_out) {
        *error_out = last_err + " (" + host + ":" + port_str + ")";
    }
    return connected;
}

bool file_exists_utf8(const std::string &path) {
    if (path.empty()) return false;
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, path.data(), static_cast<int>(path.size()),
                                   nullptr, 0);
    if (wlen <= 0) return false;
    std::wstring wp(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, path.data(), static_cast<int>(path.size()), &wp[0], wlen);
    const DWORD attrs = GetFileAttributesW(wp.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
#else
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

void ensure_parent_dir_exists(const std::string &file_path) {
    const size_t sep = file_path.find_last_of("/\\");
    if (sep == std::string::npos || sep == 0) return;
    const std::string dir = file_path.substr(0, sep);
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, dir.data(), static_cast<int>(dir.size()),
                                   nullptr, 0);
    if (wlen <= 0) return;
    std::wstring wd(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, dir.data(), static_cast<int>(dir.size()), &wd[0], wlen);
    CreateDirectoryW(wd.c_str(), nullptr);
#else
    ::mkdir(dir.c_str(), 0700);
#endif
}

int map_hostkey_type_to_knownhost_bit(int hk_type) noexcept {
    switch (hk_type) {
    case LIBSSH2_HOSTKEY_TYPE_RSA:       return LIBSSH2_KNOWNHOST_KEY_SSHRSA;
    case LIBSSH2_HOSTKEY_TYPE_DSS:       return LIBSSH2_KNOWNHOST_KEY_SSHDSS;
    case LIBSSH2_HOSTKEY_TYPE_ECDSA_256: return LIBSSH2_KNOWNHOST_KEY_ECDSA_256;
    case LIBSSH2_HOSTKEY_TYPE_ECDSA_384: return LIBSSH2_KNOWNHOST_KEY_ECDSA_384;
    case LIBSSH2_HOSTKEY_TYPE_ECDSA_521: return LIBSSH2_KNOWNHOST_KEY_ECDSA_521;
    case LIBSSH2_HOSTKEY_TYPE_ED25519:   return LIBSSH2_KNOWNHOST_KEY_ED25519;
    default:                             return LIBSSH2_KNOWNHOST_KEY_UNKNOWN;
    }
}

bool is_null_device_path(const std::string &p) {
    return p == "/dev/null" || p == "NUL" || p == "nul" || p == "Nul";
}

bool verify_host_key(LIBSSH2_SESSION *session,
                     const SftpUriSpec &spec,
                     std::string *error_out) {
    if (spec.strict_host_key == "no") {
        return true;
    }

    size_t key_len = 0;
    int key_type = LIBSSH2_HOSTKEY_TYPE_UNKNOWN;
    const char *hostkey = libssh2_session_hostkey(session, &key_len, &key_type);
    if (!hostkey || key_len == 0) {
        if (error_out) *error_out = "SFTP host key unavailable from server";
        return false;
    }

    std::lock_guard<std::mutex> lock(g_known_hosts_mu);
    LIBSSH2_KNOWNHOSTS *kh = libssh2_knownhost_init(session);
    if (!kh) {
        if (error_out) *error_out = "libssh2_knownhost_init failed";
        return false;
    }

    const bool has_kh_path = !spec.known_hosts_path.empty() &&
                             !is_null_device_path(spec.known_hosts_path);
    if (has_kh_path && file_exists_utf8(spec.known_hosts_path)) {
        libssh2_knownhost_readfile(kh, spec.known_hosts_path.c_str(),
                                   LIBSSH2_KNOWNHOST_FILE_OPENSSH);
    }

    const int key_bit = map_hostkey_type_to_knownhost_bit(key_type);
    const int typemask = LIBSSH2_KNOWNHOST_TYPE_PLAIN |
                         LIBSSH2_KNOWNHOST_KEYENC_RAW |
                         key_bit;

    struct libssh2_knownhost *found = nullptr;
    const int check = libssh2_knownhost_checkp(
        kh, spec.host.c_str(), static_cast<int>(spec.port),
        hostkey, key_len, typemask, &found);

    bool ok = false;
    if (check == LIBSSH2_KNOWNHOST_CHECK_MATCH) {
        ok = true;
    } else if (check == LIBSSH2_KNOWNHOST_CHECK_MISMATCH) {
        if (error_out) {
            *error_out = "HOST KEY VERIFICATION FAILED (MISMATCH) for " +
                         spec.host + ":" + std::to_string(spec.port) +
                         " in " + (has_kh_path ? spec.known_hosts_path : "<known_hosts>");
        }
        ok = false;
    } else if (check == LIBSSH2_KNOWNHOST_CHECK_NOTFOUND) {
        if (spec.strict_host_key == "accept-new") {
            ok = true;
            if (has_kh_path && key_bit != LIBSSH2_KNOWNHOST_KEY_UNKNOWN) {
                ensure_parent_dir_exists(spec.known_hosts_path);
                std::string kh_host = (spec.port == 22)
                    ? spec.host
                    : ("[" + spec.host + "]:" + std::to_string(spec.port));
                if (libssh2_knownhost_addc(kh, kh_host.c_str(), nullptr,
                                           hostkey, key_len, nullptr, 0,
                                           typemask, nullptr) == 0) {
                    // Best-effort persist; read-only known_hosts does not fail accept-new
                    libssh2_knownhost_writefile(kh, spec.known_hosts_path.c_str(),
                                                LIBSSH2_KNOWNHOST_FILE_OPENSSH);
                }
            }
        } else {
            if (error_out) {
                *error_out = "Unknown SSH host key for " + spec.host + ":" +
                             std::to_string(spec.port) +
                             " (strict_host_key=yes; add to known_hosts or use --opt strict_host_key=accept-new)";
            }
            ok = false;
        }
    } else {
        if (error_out) *error_out = "SSH known_hosts verification error";
        ok = false;
    }

    libssh2_knownhost_free(kh);
    return ok;
}

void kbdint_password_callback(const char * /*name*/, int /*name_len*/,
                              const char * /*instruction*/, int /*instruction_len*/,
                              int num_prompts,
                              const LIBSSH2_USERAUTH_KBDINT_PROMPT * /*prompts*/,
                              LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                              void **abstract) {
    if (!abstract || !*abstract || num_prompts <= 0) return;
    const auto *pw = static_cast<const std::string *>(*abstract);
    for (int i = 0; i < num_prompts; ++i) {
        char *copy = static_cast<char *>(std::malloc(pw->size() + 1));
        if (copy) {
            std::memcpy(copy, pw->data(), pw->size());
            copy[pw->size()] = '\0';
            responses[i].text = copy;
            responses[i].length = static_cast<unsigned int>(pw->size());
        }
    }
}

bool try_agent_auth(LIBSSH2_SESSION *session, const std::string &user) {
    LIBSSH2_AGENT *agent = libssh2_agent_init(session);
    if (!agent) return false;
    bool authed = false;
    if (libssh2_agent_connect(agent) == 0) {
        if (libssh2_agent_list_identities(agent) == 0) {
            struct libssh2_agent_publickey *id = nullptr;
            struct libssh2_agent_publickey *prev = nullptr;
            while (libssh2_agent_get_identity(agent, &id, prev) == 0) {
                if (libssh2_agent_userauth(agent, user.c_str(), id) == 0) {
                    authed = true;
                    break;
                }
                prev = id;
            }
        }
        libssh2_agent_disconnect(agent);
    }
    libssh2_agent_free(agent);
    return authed;
}

bool authenticate_session(LIBSSH2_SESSION *session,
                          const SftpUriSpec &spec,
                          std::string *error_out) {
    if (spec.user.empty()) {
        if (error_out) *error_out = "SFTP username is empty";
        return false;
    }

    const char *methods_c = libssh2_userauth_list(
        session, spec.user.c_str(), static_cast<unsigned int>(spec.user.size()));
    if (libssh2_userauth_authenticated(session)) {
        return true;
    }
    const std::string methods = methods_c ? std::string(methods_c) : std::string("publickey,password,keyboard-interactive");
    const bool allow_pubkey = (methods.find("publickey") != std::string::npos);
    const bool allow_pw = (methods.find("password") != std::string::npos);
    const bool allow_kbdint = (methods.find("keyboard-interactive") != std::string::npos);

    const char *passphrase_ptr = spec.passphrase.empty() ? nullptr : spec.passphrase.c_str();

    // 1. Explicit private key file
    if (allow_pubkey && !spec.key_path.empty()) {
        const std::string pub_candidate = spec.key_path + ".pub";
        const char *pub_ptr = file_exists_utf8(pub_candidate) ? pub_candidate.c_str() : nullptr;
        if (libssh2_userauth_publickey_fromfile_ex(
                session, spec.user.c_str(), static_cast<unsigned int>(spec.user.size()),
                pub_ptr, spec.key_path.c_str(), passphrase_ptr) == 0) {
            return true;
        }
        // Retry deriving pubkey from private key if .pub failed/mismatched
        if (pub_ptr != nullptr &&
            libssh2_userauth_publickey_fromfile_ex(
                session, spec.user.c_str(), static_cast<unsigned int>(spec.user.size()),
                nullptr, spec.key_path.c_str(), passphrase_ptr) == 0) {
            return true;
        }
    }

    // 2. ssh-agent (Windows OpenSSH named pipe / Pageant / SSH_AUTH_SOCK)
    if (allow_pubkey && spec.use_agent) {
        if (try_agent_auth(session, spec.user)) {
            return true;
        }
    }

    // 3. Default keys under ~/.ssh/ when no explicit key was requested
    if (allow_pubkey && !spec.key_explicit) {
        const std::string home = detect_user_home_dir();
        if (!home.empty()) {
            const char *defaults[] = {"id_ed25519", "id_ecdsa", "id_rsa"};
            for (const char *leaf : defaults) {
#ifdef _WIN32
                const std::string kpath = home + "\\.ssh\\" + leaf;
#else
                const std::string kpath = home + "/.ssh/" + leaf;
#endif
                if (!file_exists_utf8(kpath)) continue;
                const std::string pub = kpath + ".pub";
                const char *pub_ptr = file_exists_utf8(pub) ? pub.c_str() : nullptr;
                if (libssh2_userauth_publickey_fromfile_ex(
                        session, spec.user.c_str(), static_cast<unsigned int>(spec.user.size()),
                        pub_ptr, kpath.c_str(), passphrase_ptr) == 0) {
                    return true;
                }
            }
        }
    }

    // 4. Password / keyboard-interactive (only when user explicitly supplied password)
    if (!spec.password.empty()) {
        if (allow_pw &&
            libssh2_userauth_password_ex(
                session,
                spec.user.c_str(), static_cast<unsigned int>(spec.user.size()),
                spec.password.c_str(), static_cast<unsigned int>(spec.password.size()),
                nullptr) == 0) {
            return true;
        }
        if (allow_kbdint) {
            void **abs = libssh2_session_abstract(session);
            void *prev = abs ? *abs : nullptr;
            if (abs) *abs = const_cast<std::string *>(&spec.password);
            const int rc = libssh2_userauth_keyboard_interactive_ex(
                session,
                spec.user.c_str(), static_cast<unsigned int>(spec.user.size()),
                kbdint_password_callback);
            if (abs) *abs = prev;
            if (rc == 0) return true;
        }
    }

    if (error_out) {
        *error_out = "SFTP authentication failed for user '" + spec.user +
                     "'@" + spec.host + ":" + std::to_string(spec.port) +
                     " (server methods: " + methods + ")";
    }
    return false;
}

bool normalize_rel_path(const char *path, std::string *out) {
    if (!out) return false;
    out->clear();
    if (!path || path[0] == '\0') return true;

    std::string raw(path);
    for (char &c : raw) {
        if (c == '\\') c = '/';
    }

    std::vector<std::string> parts;
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && raw[i] == '/') ++i;
        if (i >= raw.size()) break;
        size_t j = raw.find('/', i);
        if (j == std::string::npos) j = raw.size();
        const std::string seg = raw.substr(i, j - i);
        if (seg == ".") {
            // skip
        } else if (seg == "..") {
            return false; // never escape remote mount root
        } else if (!seg.empty()) {
            parts.push_back(seg);
        }
        i = j;
    }

    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out->push_back('/');
        *out += parts[k];
    }
    return true;
}

std::string join_remote_path(const std::string &root, const std::string &rel) {
    if (rel.empty()) return root.empty() ? std::string("/") : root;
    if (root.empty() || root == "/") return "/" + rel;
    if (root.back() == '/') return root + rel;
    return root + "/" + rel;
}

std::string parent_rel_path(const std::string &rel) {
    const size_t slash = rel.rfind('/');
    if (slash == std::string::npos) return {};
    return rel.substr(0, slash);
}

bool matches_rel_or_descendant(const std::string &candidate, const std::string &prefix) {
    if (prefix.empty()) return true;
    return candidate == prefix ||
           (candidate.size() > prefix.size() &&
            candidate.compare(0, prefix.size(), prefix) == 0 &&
            candidate[prefix.size()] == '/');
}

int map_sftp_fx_to_errno(unsigned long fx) noexcept {
    switch (fx) {
    case LIBSSH2_FX_OK:
    case LIBSSH2_FX_EOF:                  return 0;
    case LIBSSH2_FX_NO_SUCH_FILE:
    case LIBSSH2_FX_NO_SUCH_PATH:
    case LIBSSH2_FX_INVALID_FILENAME:     return ENOENT;
    case LIBSSH2_FX_PERMISSION_DENIED:
    case LIBSSH2_FX_LOCK_CONFLICT:        return EACCES;
    case LIBSSH2_FX_WRITE_PROTECT:        return EROFS;
    case LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM:
    case LIBSSH2_FX_QUOTA_EXCEEDED:       return ENOSPC;
    case LIBSSH2_FX_DIR_NOT_EMPTY:        return ENOTEMPTY;
    case LIBSSH2_FX_NOT_A_DIRECTORY:      return ENOTDIR;
    case LIBSSH2_FX_OP_UNSUPPORTED:       return ENOTSUP;
    case LIBSSH2_FX_FILE_ALREADY_EXISTS:  return EEXIST;
    case LIBSSH2_FX_LINK_LOOP:            return ELOOP;
    default:                              return EIO;
    }
}

bool is_transport_libssh2_error(int rc) noexcept {
    switch (rc) {
    case LIBSSH2_ERROR_SOCKET_NONE:
    case LIBSSH2_ERROR_SOCKET_SEND:
    case LIBSSH2_ERROR_SOCKET_TIMEOUT:
    case LIBSSH2_ERROR_SOCKET_RECV:
    case LIBSSH2_ERROR_SOCKET_DISCONNECT:
    case LIBSSH2_ERROR_TIMEOUT:
    case LIBSSH2_ERROR_EAGAIN:
    case LIBSSH2_ERROR_CHANNEL_CLOSED:
    case LIBSSH2_ERROR_CHANNEL_EOF_SENT:
    case LIBSSH2_ERROR_CHANNEL_FAILURE:
    case LIBSSH2_ERROR_BAD_SOCKET:
        return true;
    default:
        return false;
    }
}

void fill_posix_stat(const std::string &rel_path,
                     const LIBSSH2_SFTP_ATTRIBUTES &attrs,
                     plyfs::PosixStat *out) {
    *out = plyfs::PosixStat{};
    out->ino = fnv1a_64(rel_path);
    out->nlink = 1;
    if (attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) {
        out->size = attrs.filesize;
        out->blocks = (attrs.filesize + 511ULL) / 512ULL;
    }
    if (attrs.flags & LIBSSH2_SFTP_ATTR_UIDGID) {
        out->uid = static_cast<uint32_t>(attrs.uid);
        out->gid = static_cast<uint32_t>(attrs.gid);
    }
    if (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) {
        out->mode = static_cast<uint32_t>(attrs.permissions);
        out->is_dir = LIBSSH2_SFTP_S_ISDIR(attrs.permissions);
        out->is_symlink = LIBSSH2_SFTP_S_ISLNK(attrs.permissions);
    } else {
        out->mode = 0100444;
    }
    if (attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) {
        out->atime_ns = static_cast<int64_t>(attrs.atime) * 1000000000LL;
        out->mtime_ns = static_cast<int64_t>(attrs.mtime) * 1000000000LL;
        out->ctime_ns = out->mtime_ns;
    }
    if (out->is_dir) {
        out->size = 0;
    }
}

// ------------------------------------------------------------------
// Single SSH + SFTP Session (exclusive owner while leased)
// ------------------------------------------------------------------
struct SftpSession {
    libssh2_socket_t sock = LIBSSH2_INVALID_SOCKET;
    LIBSSH2_SESSION *session = nullptr;
    LIBSSH2_SFTP *sftp = nullptr;
    uint64_t last_used_ms = 0;
    bool dead = false;

    // Small per-session open file handle LRU so sequential block reads avoid OPEN/CLOSE RTTs
    struct CachedHandle {
        LIBSSH2_SFTP_HANDLE *handle = nullptr;
        std::list<std::string>::iterator lru_it;
    };
    std::list<std::string> handle_lru;
    std::unordered_map<std::string, CachedHandle> handle_map;

    ~SftpSession() {
        close_all_handles();
        if (sftp) {
            libssh2_sftp_shutdown(sftp);
            sftp = nullptr;
        }
        if (session) {
            if (!dead) {
                libssh2_session_disconnect(session, "PlyFS SFTP disconnect");
            }
            libssh2_session_free(session);
            session = nullptr;
        }
        close_socket(sock);
        sock = LIBSSH2_INVALID_SOCKET;
    }

    void close_all_handles() {
        for (auto &kv : handle_map) {
            if (kv.second.handle) {
                libssh2_sftp_close_handle(kv.second.handle);
            }
        }
        handle_map.clear();
        handle_lru.clear();
    }

    void evict_handle(const std::string &remote_path) {
        auto it = handle_map.find(remote_path);
        if (it == handle_map.end()) return;
        if (it->second.handle) {
            libssh2_sftp_close_handle(it->second.handle);
        }
        handle_lru.erase(it->second.lru_it);
        handle_map.erase(it);
    }

    LIBSSH2_SFTP_HANDLE *acquire_file_handle(const std::string &remote_path,
                                             int *libssh2_err_out,
                                             unsigned long *sftp_fx_out) {
        if (libssh2_err_out) *libssh2_err_out = 0;
        if (sftp_fx_out) *sftp_fx_out = LIBSSH2_FX_OK;

        auto it = handle_map.find(remote_path);
        if (it != handle_map.end()) {
            handle_lru.splice(handle_lru.begin(), handle_lru, it->second.lru_it);
            return it->second.handle;
        }

        if (handle_map.size() >= kMaxOpenSftpHandlesPerSession && !handle_lru.empty()) {
            const std::string victim = handle_lru.back();
            evict_handle(victim);
        }

        LIBSSH2_SFTP_HANDLE *h = libssh2_sftp_open_ex(
            sftp, remote_path.c_str(), static_cast<unsigned int>(remote_path.size()),
            LIBSSH2_FXF_READ, 0, LIBSSH2_SFTP_OPENFILE);
        if (!h) {
            if (libssh2_err_out) *libssh2_err_out = libssh2_session_last_errno(session);
            if (sftp_fx_out) *sftp_fx_out = libssh2_sftp_last_error(sftp);
            return nullptr;
        }

        handle_lru.push_front(remote_path);
        handle_map.emplace(remote_path, CachedHandle{h, handle_lru.begin()});
        return h;
    }

    int last_libssh2_error() const noexcept {
        return session ? libssh2_session_last_errno(session) : LIBSSH2_ERROR_SOCKET_NONE;
    }

    unsigned long last_sftp_error() const noexcept {
        return sftp ? libssh2_sftp_last_error(sftp) : LIBSSH2_FX_NO_CONNECTION;
    }
};

struct BlockKey {
    std::string rel_path;
    uint64_t block_index = 0;
    bool operator==(const BlockKey &o) const noexcept {
        return block_index == o.block_index && rel_path == o.rel_path;
    }
};

struct BlockKeyHash {
    size_t operator()(const BlockKey &k) const noexcept {
        const size_t h1 = std::hash<std::string>{}(k.rel_path);
        const size_t h2 = std::hash<uint64_t>{}(k.block_index);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

} // namespace

struct SftpFs::Impl {
    SftpUriSpec spec;
    std::string resolved_root;
    std::string last_error;
    bool open_ok = false;

    size_t block_size = 64 * 1024;
    size_t max_block_cache_bytes = 32ULL * 1024ULL * 1024ULL;
    uint64_t meta_ttl_ms = 10000;
    uint64_t neg_ttl_ms = 2000;

    // Connection pool
    std::mutex pool_mu;
    std::condition_variable pool_cv;
    std::deque<std::unique_ptr<SftpSession>> idle_sessions;
    size_t total_sessions = 0;
    bool closing = false;

    // Metadata & directory TTL caches
    struct StatCacheEntry {
        plyfs::PosixStat st{};
        bool not_found = false;
        uint64_t expires_ms = 0;
        uint64_t last_access_ms = 0;
        std::list<std::string>::iterator lru_it;
    };
    struct DirCacheEntry {
        std::vector<plyfs::PosixDirEntry> entries;
        uint64_t expires_ms = 0;
        uint64_t last_access_ms = 0;
        std::list<std::string>::iterator lru_it;
    };
    struct BlockCacheEntry {
        std::vector<uint8_t> bytes;
        uint64_t file_size = 0;
        int64_t mtime_ns = 0;
        uint64_t last_access_ms = 0;
        std::list<BlockKey>::iterator lru_it;
    };

    mutable std::mutex cache_mu;
    std::list<std::string> stat_lru;
    std::unordered_map<std::string, StatCacheEntry> stat_map;

    std::list<std::string> dir_lru;
    std::unordered_map<std::string, DirCacheEntry> dir_map;

    std::list<BlockKey> block_lru;
    std::unordered_map<BlockKey, BlockCacheEntry, BlockKeyHash> block_map;
    size_t block_cache_bytes = 0;

    // Open VFS handles (lightweight metadata; no server handle pinned)
    struct OpenFile {
        std::string rel_path;
        std::string remote_path;
        mutable std::mutex mu;
        uint64_t size = 0;
        int64_t mtime_ns = 0;
        bool writeable = false;
    };

    // Telemetry counters
    std::atomic<uint64_t> connections_opened{0};
    std::atomic<uint64_t> reconnects{0};
    std::atomic<uint64_t> stat_hits{0};
    std::atomic<uint64_t> stat_misses{0};
    std::atomic<uint64_t> dir_hits{0};
    std::atomic<uint64_t> dir_misses{0};
    std::atomic<uint64_t> block_hits{0};
    std::atomic<uint64_t> block_misses{0};
    std::atomic<uint64_t> remote_bytes_read{0};

    explicit Impl(const SftpUriSpec &s) : spec(s) {
        block_size = static_cast<size_t>(std::max<uint32_t>(4, spec.block_kb)) * 1024ULL;
        max_block_cache_bytes = static_cast<size_t>(spec.cache_mb) * 1024ULL * 1024ULL;
        meta_ttl_ms = static_cast<uint64_t>(spec.meta_ttl_sec) * 1000ULL;
        neg_ttl_ms = std::min<uint64_t>(meta_ttl_ms, 2000ULL);
    }

    ~Impl() {
        std::unique_lock<std::mutex> lk(pool_mu);
        closing = true;
        pool_cv.notify_all();
        idle_sessions.clear();
    }

    std::unique_ptr<SftpSession> create_session(std::string *err_out) {
        ensure_runtime_init();
        if (g_libssh2_init_rc != 0) {
            if (err_out) *err_out = "libssh2_init failed";
            return nullptr;
        }

        auto sess = std::make_unique<SftpSession>();
        sess->sock = connect_tcp_with_timeout(spec.host, spec.port, spec.timeout_sec, err_out);
        if (sess->sock == LIBSSH2_INVALID_SOCKET) {
            return nullptr;
        }

        sess->session = libssh2_session_init();
        if (!sess->session) {
            if (err_out) *err_out = "libssh2_session_init failed";
            return nullptr;
        }

        libssh2_session_set_blocking(sess->session, 1);
        libssh2_session_set_timeout(sess->session, static_cast<long>(spec.timeout_sec) * 1000L);

        const int hs = libssh2_session_handshake(sess->session, sess->sock);
        if (hs != 0) {
            char *msg = nullptr;
            libssh2_session_last_error(sess->session, &msg, nullptr, 0);
            if (err_out) {
                *err_out = "SSH handshake failed (rc=" + std::to_string(hs) +
                           (msg && msg[0] ? std::string(": ") + msg : "") + ")";
            }
            sess->dead = true;
            return nullptr;
        }

        if (!verify_host_key(sess->session, spec, err_out)) {
            sess->dead = true;
            return nullptr;
        }

        if (!authenticate_session(sess->session, spec, err_out)) {
            sess->dead = true;
            return nullptr;
        }

        if (spec.keepalive_sec > 0) {
            libssh2_keepalive_config(sess->session, 1, spec.keepalive_sec);
        }

        sess->sftp = libssh2_sftp_init(sess->session);
        if (!sess->sftp) {
            if (err_out) *err_out = "libssh2_sftp_init failed (SFTP subsystem unavailable)";
            sess->dead = true;
            return nullptr;
        }

        sess->last_used_ms = monotonic_ms();
        connections_opened.fetch_add(1, std::memory_order_relaxed);
        return sess;
    }

    std::unique_ptr<SftpSession> borrow_session(std::string *err_out) {
        std::unique_lock<std::mutex> lk(pool_mu);
        for (;;) {
            if (closing) {
                if (err_out) *err_out = "SFTP filesystem is closing";
                return nullptr;
            }
            if (!idle_sessions.empty()) {
                auto s = std::move(idle_sessions.back());
                idle_sessions.pop_back();
                return s;
            }
            if (total_sessions < spec.pool_size) {
                ++total_sessions;
                lk.unlock();
                auto s = create_session(err_out);
                if (!s) {
                    lk.lock();
                    --total_sessions;
                    pool_cv.notify_one();
                }
                return s;
            }
            pool_cv.wait(lk);
        }
    }

    void return_session(std::unique_ptr<SftpSession> s) {
        std::lock_guard<std::mutex> lk(pool_mu);
        if (!s || s->dead || closing) {
            if (total_sessions > 0) --total_sessions;
            s.reset();
        } else {
            s->last_used_ms = monotonic_ms();
            idle_sessions.push_back(std::move(s));
        }
        pool_cv.notify_one();
    }

    // Executes an SFTP op against a pooled session; optionally reconnects once on transport failure.
    // Callback returns {errno_code, transport_failed}. Non-idempotent mutations must pass allow_retry=false.
    template <typename Fn>
    int run_once_or_reconnect(Fn &&fn, bool allow_retry) {
        std::string err;
        auto sess = borrow_session(&err);
        if (!sess) return EIO;

        auto res = fn(*sess);
        if (!res.second) {
            return_session(std::move(sess));
            return res.first;
        }

        // Discard broken session
        sess->dead = true;
        return_session(std::move(sess));

        if (!allow_retry) {
            return res.first ? res.first : EIO;
        }

        // Attempt 1 fresh reconnect (only for idempotent ops)
        reconnects.fetch_add(1, std::memory_order_relaxed);
        auto fresh = borrow_session(&err);
        if (!fresh) return EIO;

        auto retry_res = fn(*fresh);
        if (retry_res.second) {
            fresh->dead = true;
        }
        return_session(std::move(fresh));
        return retry_res.first;
    }

    template <typename Fn>
    int run_with_reconnect(Fn &&fn) {
        return run_once_or_reconnect(std::forward<Fn>(fn), true);
    }

    void evict_idle_handles_for(const std::string &remote_path) {
        std::lock_guard<std::mutex> lk(pool_mu);
        for (auto &sess : idle_sessions) {
            if (sess) {
                sess->evict_handle(remote_path);
            }
        }
    }

    void invalidate_meta_caches(const std::string &rel_path) {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (auto sit = stat_map.find(rel_path); sit != stat_map.end()) {
            stat_lru.erase(sit->second.lru_it);
            stat_map.erase(sit);
        }
        const std::string parent = parent_rel_path(rel_path);
        if (auto dit = dir_map.find(parent); dit != dir_map.end()) {
            dir_lru.erase(dit->second.lru_it);
            dir_map.erase(dit);
        }
    }

    void invalidate_path_caches(const std::string &rel_path, bool is_tree = false) {
        std::lock_guard<std::mutex> lk(cache_mu);
        const std::string parent = parent_rel_path(rel_path);
        if (auto pdit = dir_map.find(parent); pdit != dir_map.end()) {
            dir_lru.erase(pdit->second.lru_it);
            dir_map.erase(pdit);
        }

        if (!is_tree) {
            if (auto sit = stat_map.find(rel_path); sit != stat_map.end()) {
                stat_lru.erase(sit->second.lru_it);
                stat_map.erase(sit);
            }
            if (auto dit = dir_map.find(rel_path); dit != dir_map.end()) {
                dir_lru.erase(dit->second.lru_it);
                dir_map.erase(dit);
            }
            for (auto bit = block_map.begin(); bit != block_map.end();) {
                if (bit->first.rel_path == rel_path) {
                    block_cache_bytes -= bit->second.bytes.size();
                    block_lru.erase(bit->second.lru_it);
                    bit = block_map.erase(bit);
                } else {
                    ++bit;
                }
            }
            return;
        }

        if (rel_path.empty()) {
            stat_map.clear();
            stat_lru.clear();
            dir_map.clear();
            dir_lru.clear();
            block_map.clear();
            block_lru.clear();
            block_cache_bytes = 0;
            return;
        }

        for (auto sit = stat_map.begin(); sit != stat_map.end();) {
            if (matches_rel_or_descendant(sit->first, rel_path)) {
                stat_lru.erase(sit->second.lru_it);
                sit = stat_map.erase(sit);
            } else {
                ++sit;
            }
        }
        for (auto dit = dir_map.begin(); dit != dir_map.end();) {
            if (matches_rel_or_descendant(dit->first, rel_path)) {
                dir_lru.erase(dit->second.lru_it);
                dit = dir_map.erase(dit);
            } else {
                ++dit;
            }
        }
        for (auto bit = block_map.begin(); bit != block_map.end();) {
            if (matches_rel_or_descendant(bit->first.rel_path, rel_path)) {
                block_cache_bytes -= bit->second.bytes.size();
                block_lru.erase(bit->second.lru_it);
                bit = block_map.erase(bit);
            } else {
                ++bit;
            }
        }
    }

    void invalidate_write_caches(const std::string &rel_path, uint64_t offset, size_t size) {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (auto sit = stat_map.find(rel_path); sit != stat_map.end()) {
            stat_lru.erase(sit->second.lru_it);
            stat_map.erase(sit);
        }
        const std::string parent = parent_rel_path(rel_path);
        if (auto dit = dir_map.find(parent); dit != dir_map.end()) {
            dir_lru.erase(dit->second.lru_it);
            dir_map.erase(dit);
        }
        if (size == 0 || block_map.empty()) return;

        const uint64_t bsz = static_cast<uint64_t>(block_size);
        const uint64_t first_blk = offset / bsz;
        const uint64_t end_off = offset + static_cast<uint64_t>(size) - 1ULL;
        const uint64_t last_blk = (end_off >= offset) ? (end_off / bsz) : (UINT64_MAX / bsz);

        if (last_blk - first_blk < block_map.size()) {
            for (uint64_t blk = first_blk;; ++blk) {
                auto bit = block_map.find(BlockKey{rel_path, blk});
                if (bit != block_map.end()) {
                    block_cache_bytes -= bit->second.bytes.size();
                    block_lru.erase(bit->second.lru_it);
                    block_map.erase(bit);
                }
                if (blk == last_blk) break;
            }
        } else {
            for (auto bit = block_map.begin(); bit != block_map.end();) {
                if (bit->first.rel_path == rel_path &&
                    bit->first.block_index >= first_blk &&
                    bit->first.block_index <= last_blk) {
                    block_cache_bytes -= bit->second.bytes.size();
                    block_lru.erase(bit->second.lru_it);
                    bit = block_map.erase(bit);
                } else {
                    ++bit;
                }
            }
        }
    }

    bool init_connection() {
        std::string err;
        auto sess = borrow_session(&err);
        if (!sess) {
            last_error = err.empty() ? "SFTP connection failed" : err;
            return false;
        }

        // Resolve remote root path (handles "", "~", "~/sub", and absolute paths)
        std::string target_root = spec.remote_path;
        if (target_root.empty() || target_root == "." || target_root == "~" ||
            target_root.rfind("~/", 0) == 0) {
            char realbuf[4096]{};
            const int rlen = libssh2_sftp_realpath(sess->sftp, ".", realbuf, sizeof(realbuf) - 1);
            if (rlen <= 0) {
                last_error = "SFTP realpath('.') failed for home directory";
                sess->dead = true;
                return_session(std::move(sess));
                return false;
            }
            std::string home_remote(realbuf, static_cast<size_t>(rlen));
            while (home_remote.size() > 1 && home_remote.back() == '/') {
                home_remote.pop_back();
            }
            if (target_root.rfind("~/", 0) == 0) {
                const std::string suffix = target_root.substr(2);
                target_root = join_remote_path(home_remote, suffix);
            } else {
                target_root = home_remote;
            }
        } else if (target_root[0] != '/') {
            target_root = "/" + target_root;
        }

        // Verify remote root exists and is a directory
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        const int rc = libssh2_sftp_stat_ex(
            sess->sftp, target_root.c_str(), static_cast<unsigned int>(target_root.size()),
            LIBSSH2_SFTP_STAT, &attrs);
        if (rc != 0) {
            const unsigned long fx = sess->last_sftp_error();
            last_error = "SFTP remote root '" + target_root +
                         "' stat failed (fx=" + std::to_string(fx) + ")";
            return_session(std::move(sess));
            return false;
        }
        if ((attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) != 0 &&
            !LIBSSH2_SFTP_S_ISDIR(attrs.permissions)) {
            last_error = "SFTP remote root '" + target_root + "' is not a directory";
            return_session(std::move(sess));
            return false;
        }

        resolved_root = target_root;
        return_session(std::move(sess));
        open_ok = true;
        return true;
    }

    // Cache helpers
    void put_stat_cache_locked(const std::string &rel,
                               const plyfs::PosixStat &st,
                               bool not_found,
                               uint64_t now_ms) {
        if (meta_ttl_ms == 0) return;
        const uint64_t ttl = not_found ? neg_ttl_ms : meta_ttl_ms;
        auto it = stat_map.find(rel);
        if (it != stat_map.end()) {
            it->second.st = st;
            it->second.not_found = not_found;
            it->second.expires_ms = now_ms + ttl;
            it->second.last_access_ms = now_ms;
            stat_lru.splice(stat_lru.begin(), stat_lru, it->second.lru_it);
            return;
        }
        while (stat_map.size() >= kMaxStatCacheEntries && !stat_lru.empty()) {
            stat_map.erase(stat_lru.back());
            stat_lru.pop_back();
        }
        stat_lru.push_front(rel);
        stat_map.emplace(rel, StatCacheEntry{st, not_found, now_ms + ttl, now_ms, stat_lru.begin()});
    }

    void put_dir_cache_locked(const std::string &rel,
                              const std::vector<plyfs::PosixDirEntry> &entries,
                              uint64_t now_ms) {
        if (meta_ttl_ms == 0) return;
        auto it = dir_map.find(rel);
        if (it != dir_map.end()) {
            it->second.entries = entries;
            it->second.expires_ms = now_ms + meta_ttl_ms;
            it->second.last_access_ms = now_ms;
            dir_lru.splice(dir_lru.begin(), dir_lru, it->second.lru_it);
            return;
        }
        while (dir_map.size() >= kMaxDirCacheEntries && !dir_lru.empty()) {
            dir_map.erase(dir_lru.back());
            dir_lru.pop_back();
        }
        dir_lru.push_front(rel);
        dir_map.emplace(rel, DirCacheEntry{entries, now_ms + meta_ttl_ms, now_ms, dir_lru.begin()});
    }

    void put_block_cache_locked(const BlockKey &key,
                                std::vector<uint8_t> data,
                                uint64_t file_size,
                                int64_t mtime_ns,
                                uint64_t now_ms) {
        if (max_block_cache_bytes == 0 || data.size() > max_block_cache_bytes) return;
        auto it = block_map.find(key);
        if (it != block_map.end()) {
            block_cache_bytes -= it->second.bytes.size();
            it->second.bytes = std::move(data);
            it->second.file_size = file_size;
            it->second.mtime_ns = mtime_ns;
            it->second.last_access_ms = now_ms;
            block_cache_bytes += it->second.bytes.size();
            block_lru.splice(block_lru.begin(), block_lru, it->second.lru_it);
        } else {
            while (block_cache_bytes + data.size() > max_block_cache_bytes && !block_lru.empty()) {
                const BlockKey victim = block_lru.back();
                auto vit = block_map.find(victim);
                if (vit != block_map.end()) {
                    block_cache_bytes -= vit->second.bytes.size();
                    block_map.erase(vit);
                }
                block_lru.pop_back();
            }
            const size_t sz = data.size();
            block_lru.push_front(key);
            block_map.emplace(key, BlockCacheEntry{std::move(data), file_size, mtime_ns, now_ms, block_lru.begin()});
            block_cache_bytes += sz;
        }
    }

    int stat_rel(const std::string &rel, plyfs::PosixStat *out) {
        const uint64_t now = monotonic_ms();
        if (meta_ttl_ms > 0) {
            std::lock_guard<std::mutex> lk(cache_mu);
            auto it = stat_map.find(rel);
            if (it != stat_map.end()) {
                if (now < it->second.expires_ms) {
                    it->second.last_access_ms = now;
                    stat_lru.splice(stat_lru.begin(), stat_lru, it->second.lru_it);
                    stat_hits.fetch_add(1, std::memory_order_relaxed);
                    if (it->second.not_found) return ENOENT;
                    *out = it->second.st;
                    return 0;
                }
                stat_lru.erase(it->second.lru_it);
                stat_map.erase(it);
            }
        }
        stat_misses.fetch_add(1, std::memory_order_relaxed);

        const std::string remote = join_remote_path(resolved_root, rel);
        const int stat_type = spec.follow_symlinks ? LIBSSH2_SFTP_STAT : LIBSSH2_SFTP_LSTAT;
        plyfs::PosixStat st{};
        int rc_errno = run_with_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            int rc = libssh2_sftp_stat_ex(
                sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
                stat_type, &attrs);
            if (rc != 0 && stat_type == LIBSSH2_SFTP_STAT) {
                // Broken symlink fallback: try LSTAT if STAT returned NO_SUCH_FILE
                const unsigned long fx = sess.last_sftp_error();
                if (fx == LIBSSH2_FX_NO_SUCH_FILE) {
                    rc = libssh2_sftp_stat_ex(
                        sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
                        LIBSSH2_SFTP_LSTAT, &attrs);
                }
            }
            if (rc == 0) {
                fill_posix_stat(rel, attrs, &st);
                return {0, false};
            }
            const int lerr = sess.last_libssh2_error();
            if (is_transport_libssh2_error(lerr)) {
                return {EIO, true};
            }
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        });

        const uint64_t after = monotonic_ms();
        if (rc_errno == 0) {
            std::lock_guard<std::mutex> lk(cache_mu);
            put_stat_cache_locked(rel, st, false, after);
            *out = st;
        } else if (rc_errno == ENOENT) {
            std::lock_guard<std::mutex> lk(cache_mu);
            put_stat_cache_locked(rel, plyfs::PosixStat{}, true, after);
        }
        return rc_errno;
    }

    int fetch_block(const std::string &rel_path,
                    const std::string &remote_path,
                    uint64_t file_size,
                    int64_t mtime_ns,
                    uint64_t block_idx,
                    std::vector<uint8_t> *out_block) {
        const BlockKey key{rel_path, block_idx};
        const uint64_t now = monotonic_ms();
        {
            std::lock_guard<std::mutex> lk(cache_mu);
            if (max_block_cache_bytes > 0) {
                auto it = block_map.find(key);
                if (it != block_map.end() &&
                    it->second.file_size == file_size &&
                    it->second.mtime_ns == mtime_ns) {
                    it->second.last_access_ms = now;
                    block_lru.splice(block_lru.begin(), block_lru, it->second.lru_it);
                    block_hits.fetch_add(1, std::memory_order_relaxed);
                    *out_block = it->second.bytes;
                    return 0;
                }
            }
        }

        block_misses.fetch_add(1, std::memory_order_relaxed);
        const uint64_t block_offset = block_idx * static_cast<uint64_t>(block_size);
        std::vector<uint8_t> buf(block_size);
        size_t filled = 0;

        int rc_errno = run_with_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
            for (int handle_try = 0; handle_try < 2; ++handle_try) {
                int lerr = 0;
                unsigned long fx = LIBSSH2_FX_OK;
                LIBSSH2_SFTP_HANDLE *h = sess.acquire_file_handle(remote_path, &lerr, &fx);
                if (!h) {
                    if (is_transport_libssh2_error(lerr)) return {EIO, true};
                    return {map_sftp_fx_to_errno(fx), false};
                }

                libssh2_sftp_seek64(h, block_offset);
                filled = 0;
                bool stale_handle = false;
                while (filled < block_size) {
                    const ssize_t got = libssh2_sftp_read(
                        h, reinterpret_cast<char *>(buf.data() + filled), block_size - filled);
                    if (got > 0) {
                        filled += static_cast<size_t>(got);
                        continue;
                    }
                    if (got == 0) {
                        break; // EOF
                    }
                    const int rerr = sess.last_libssh2_error();
                    if (is_transport_libssh2_error(rerr)) {
                        return {EIO, true};
                    }
                    // Possibly stale cached handle; evict and reopen once
                    if (handle_try == 0) {
                        sess.evict_handle(remote_path);
                        stale_handle = true;
                        break;
                    }
                    return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
                }
                if (stale_handle) continue;
                return {0, false};
            }
            return {EIO, false};
        });

        if (rc_errno != 0) return rc_errno;
        buf.resize(filled);
        remote_bytes_read.fetch_add(filled, std::memory_order_relaxed);

        {
            std::lock_guard<std::mutex> lk(cache_mu);
            put_block_cache_locked(key, buf, file_size, mtime_ns, monotonic_ms());
        }
        *out_block = std::move(buf);
        return 0;
    }
};

// ------------------------------------------------------------------
// SftpFs public methods
// ------------------------------------------------------------------

SftpFs::SftpFs(const SftpUriSpec &spec)
    : impl_(std::make_unique<Impl>(spec)) {
    impl_->init_connection();
}

SftpFs::~SftpFs() = default;

bool SftpFs::is_open() const noexcept {
    return impl_ && impl_->open_ok;
}

const std::string &SftpFs::last_error() const noexcept {
    return impl_->last_error;
}

SftpStats SftpFs::stats() const {
    SftpStats s;
    s.connections_opened = impl_->connections_opened.load(std::memory_order_relaxed);
    s.reconnects = impl_->reconnects.load(std::memory_order_relaxed);
    s.stat_hits = impl_->stat_hits.load(std::memory_order_relaxed);
    s.stat_misses = impl_->stat_misses.load(std::memory_order_relaxed);
    s.dir_hits = impl_->dir_hits.load(std::memory_order_relaxed);
    s.dir_misses = impl_->dir_misses.load(std::memory_order_relaxed);
    s.block_hits = impl_->block_hits.load(std::memory_order_relaxed);
    s.block_misses = impl_->block_misses.load(std::memory_order_relaxed);
    s.remote_bytes_read = impl_->remote_bytes_read.load(std::memory_order_relaxed);
    return s;
}

void SftpFs::clear_caches() {
    std::lock_guard<std::mutex> lk(impl_->cache_mu);
    impl_->stat_map.clear();
    impl_->stat_lru.clear();
    impl_->dir_map.clear();
    impl_->dir_lru.clear();
    impl_->block_map.clear();
    impl_->block_lru.clear();
    impl_->block_cache_bytes = 0;
}

void SftpFs::drop_idle_sessions() {
    std::lock_guard<std::mutex> lk(impl_->pool_mu);
    while (!impl_->idle_sessions.empty()) {
        impl_->idle_sessions.pop_back();
        if (impl_->total_sessions > 0) --impl_->total_sessions;
    }
    impl_->pool_cv.notify_all();
}

int SftpFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!out) return EINVAL;
    if (!is_open()) return EIO;
    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    return impl_->stat_rel(rel, out);
}

int SftpFs::open(const char *path, bool writeable, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (!is_open()) return EIO;
    if (writeable && is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;

    plyfs::PosixStat st{};
    const int rc = impl_->stat_rel(rel, &st);
    if (rc != 0) return rc;
    if (st.is_dir) return EISDIR;

    auto *handle = new Impl::OpenFile();
    handle->rel_path = rel;
    handle->remote_path = join_remote_path(impl_->resolved_root, rel);
    handle->size = st.size;
    handle->mtime_ns = st.mtime_ns;
    handle->writeable = writeable;
    *fh_out = handle;
    return 0;
}

int SftpFs::create(const char *path, uint32_t mode, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    if (rel.empty()) return EISDIR;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    const long open_mode = static_cast<long>((mode & 0777u) ? (mode & 0777u) : 0644u);
    impl_->evict_idle_handles_for(remote);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        sess.evict_handle(remote);
        LIBSSH2_SFTP_HANDLE *h = libssh2_sftp_open_ex(
            sess.sftp,
            remote.c_str(),
            static_cast<unsigned int>(remote.size()),
            LIBSSH2_FXF_WRITE | LIBSSH2_FXF_CREAT | LIBSSH2_FXF_TRUNC,
            open_mode,
            LIBSSH2_SFTP_OPENFILE);
        if (!h) {
            const int lerr = sess.last_libssh2_error();
            if (is_transport_libssh2_error(lerr)) return {EIO, true};
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        }
        libssh2_sftp_close_handle(h);
        return {0, false};
    }, /*allow_retry=*/false);

    if (rc_errno != 0) return rc_errno;
    impl_->invalidate_path_caches(rel);

    auto *handle = new Impl::OpenFile();
    handle->rel_path = rel;
    handle->remote_path = remote;
    handle->size = 0;
    handle->mtime_ns = 0;
    handle->writeable = true;
    *fh_out = handle;
    return 0;
}

int SftpFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh || (!buf && size > 0)) return EINVAL;
    if (!is_open()) return EIO;
    if (size == 0) return 0;

    auto *file = static_cast<Impl::OpenFile *>(fh);
    uint64_t cur_size = 0;
    int64_t cur_mtime_ns = 0;
    if (!is_readonly()) {
        plyfs::PosixStat st{};
        const int src = impl_->stat_rel(file->rel_path, &st);
        if (src != 0) return src;
        cur_size = st.size;
        cur_mtime_ns = st.mtime_ns;
        std::lock_guard<std::mutex> flk(file->mu);
        file->size = cur_size;
        file->mtime_ns = cur_mtime_ns;
    } else {
        std::lock_guard<std::mutex> flk(file->mu);
        cur_size = file->size;
        cur_mtime_ns = file->mtime_ns;
    }

    if (offset >= cur_size) return 0;

    const size_t want = static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(size), cur_size - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t copied = 0;

    while (copied < want) {
        const uint64_t cur_off = offset + copied;
        const uint64_t blk_idx = cur_off / static_cast<uint64_t>(impl_->block_size);
        const size_t blk_in = static_cast<size_t>(cur_off % static_cast<uint64_t>(impl_->block_size));

        std::vector<uint8_t> blk;
        const int rc = impl_->fetch_block(
            file->rel_path, file->remote_path, cur_size, cur_mtime_ns, blk_idx, &blk);
        if (rc != 0) {
            if (bytes_read) *bytes_read = copied;
            return copied > 0 ? 0 : rc;
        }
        if (blk_in >= blk.size()) {
            break; // remote file shorter than cached stat size
        }
        const size_t take = std::min<size_t>(want - copied, blk.size() - blk_in);
        std::memcpy(dst + copied, blk.data() + blk_in, take);
        copied += take;
        if (blk.size() < impl_->block_size) {
            break; // hit EOF block
        }
    }

    if (bytes_read) *bytes_read = copied;
    return 0;
}

int SftpFs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (!fh || (!buf && size > 0)) return EINVAL;
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    auto *file = static_cast<Impl::OpenFile *>(fh);
    if (!file->writeable) return EBADF;
    if (size == 0) return 0;

    impl_->evict_idle_handles_for(file->remote_path);

    size_t written_total = 0;
    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        written_total = 0;
        sess.evict_handle(file->remote_path);
        LIBSSH2_SFTP_HANDLE *h = libssh2_sftp_open_ex(
            sess.sftp,
            file->remote_path.c_str(),
            static_cast<unsigned int>(file->remote_path.size()),
            LIBSSH2_FXF_WRITE,
            0,
            LIBSSH2_SFTP_OPENFILE);
        if (!h) {
            const int lerr = sess.last_libssh2_error();
            if (is_transport_libssh2_error(lerr)) return {EIO, true};
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        }

        libssh2_sftp_seek64(h, offset);
        const char *src = static_cast<const char *>(buf);
        size_t sent = 0;
        while (sent < size) {
            const ssize_t w = libssh2_sftp_write(h, src + sent, size - sent);
            if (w > 0) {
                sent += static_cast<size_t>(w);
                continue;
            }
            if (w == LIBSSH2_ERROR_EAGAIN) {
                continue;
            }
            const int werr = sess.last_libssh2_error();
            const unsigned long fx = sess.last_sftp_error();
            libssh2_sftp_close_handle(h);
            written_total = sent;
            if (is_transport_libssh2_error(werr)) {
                return {EIO, true};
            }
            return {map_sftp_fx_to_errno(fx), false};
        }

        const int close_rc = libssh2_sftp_close_handle(h);
        written_total = sent;
        if (close_rc != 0) {
            const int cerr = sess.last_libssh2_error();
            if (is_transport_libssh2_error(cerr)) return {EIO, true};
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        }
        return {0, false};
    }, /*allow_retry=*/true);

    if (written_total > 0) {
        {
            std::lock_guard<std::mutex> flk(file->mu);
            file->size = std::max<uint64_t>(file->size, offset + static_cast<uint64_t>(written_total));
        }
        impl_->invalidate_write_caches(file->rel_path, offset, written_total);
    }
    if (rc_errno != 0) {
        if (bytes_written) *bytes_written = written_total;
        return rc_errno;
    }

    if (bytes_written) *bytes_written = written_total;
    return 0;
}

int SftpFs::close(void *fh) {
    if (!fh) return 0;
    delete static_cast<Impl::OpenFile *>(fh);
    return 0;
}

int SftpFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    if (!is_open()) return EIO;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;

    const uint64_t now = monotonic_ms();
    if (impl_->meta_ttl_ms > 0) {
        std::lock_guard<std::mutex> lk(impl_->cache_mu);
        auto it = impl_->dir_map.find(rel);
        if (it != impl_->dir_map.end()) {
            if (now < it->second.expires_ms) {
                it->second.last_access_ms = now;
                impl_->dir_lru.splice(impl_->dir_lru.begin(), impl_->dir_lru, it->second.lru_it);
                impl_->dir_hits.fetch_add(1, std::memory_order_relaxed);
                *out = it->second.entries;
                return 0;
            }
            impl_->dir_lru.erase(it->second.lru_it);
            impl_->dir_map.erase(it);
        }
    }
    impl_->dir_misses.fetch_add(1, std::memory_order_relaxed);

    const std::string remote_dir = join_remote_path(impl_->resolved_root, rel);
    std::vector<plyfs::PosixDirEntry> entries;
    std::vector<std::pair<std::string, plyfs::PosixStat>> child_stats;

    int rc_errno = impl_->run_with_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        entries.clear();
        child_stats.clear();

        LIBSSH2_SFTP_HANDLE *dh = libssh2_sftp_open_ex(
            sess.sftp, remote_dir.c_str(), static_cast<unsigned int>(remote_dir.size()),
            0, 0, LIBSSH2_SFTP_OPENDIR);
        if (!dh) {
            const int lerr = sess.last_libssh2_error();
            if (is_transport_libssh2_error(lerr)) return {EIO, true};
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        }

        char fname[1024]{};
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        for (;;) {
            const int rc = libssh2_sftp_readdir_ex(
                dh, fname, sizeof(fname) - 1, nullptr, 0, &attrs);
            if (rc > 0) {
                fname[rc] = '\0';
                if (std::strcmp(fname, ".") == 0 || std::strcmp(fname, "..") == 0) {
                    continue;
                }
                const std::string child_name(fname, static_cast<size_t>(rc));
                const std::string child_rel = rel.empty() ? child_name : (rel + "/" + child_name);

                LIBSSH2_SFTP_ATTRIBUTES effective = attrs;
                if (impl_->spec.follow_symlinks &&
                    (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) != 0 &&
                    LIBSSH2_SFTP_S_ISLNK(attrs.permissions)) {
                    const std::string child_remote = join_remote_path(impl_->resolved_root, child_rel);
                    LIBSSH2_SFTP_ATTRIBUTES target_attrs{};
                    if (libssh2_sftp_stat_ex(
                            sess.sftp, child_remote.c_str(),
                            static_cast<unsigned int>(child_remote.size()),
                            LIBSSH2_SFTP_STAT, &target_attrs) == 0) {
                        effective = target_attrs;
                    }
                }

                plyfs::PosixStat pst{};
                fill_posix_stat(child_rel, effective, &pst);

                plyfs::PosixDirEntry de{};
                de.name = child_name;
                de.ino = pst.ino;
                de.mode = pst.mode;
                de.size = pst.size;
                de.atime_ns = pst.atime_ns;
                de.mtime_ns = pst.mtime_ns;
                de.ctime_ns = pst.ctime_ns;
                de.is_dir = pst.is_dir;
                entries.push_back(std::move(de));
                child_stats.emplace_back(child_rel, pst);
                continue;
            }
            if (rc == 0) {
                break;
            }
            const int lerr = sess.last_libssh2_error();
            libssh2_sftp_closedir(dh);
            if (is_transport_libssh2_error(lerr)) return {EIO, true};
            return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
        }

        libssh2_sftp_closedir(dh);
        return {0, false};
    });

    if (rc_errno != 0) return rc_errno;

    const uint64_t after = monotonic_ms();
    {
        std::lock_guard<std::mutex> lk(impl_->cache_mu);
        impl_->put_dir_cache_locked(rel, entries, after);
        for (const auto &cs : child_stats) {
            impl_->put_stat_cache_locked(cs.first, cs.second, false, after);
        }
    }
    *out = std::move(entries);
    return 0;
}

int SftpFs::mkdir(const char *path, uint32_t mode) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    if (rel.empty()) return EEXIST;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    const long dir_mode = static_cast<long>((mode & 0777u) ? (mode & 0777u) : 0755u);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        const int rc = libssh2_sftp_mkdir_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()), dir_mode);
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/false);

    if (rc_errno == 0) {
        impl_->invalidate_path_caches(rel);
    }
    return rc_errno;
}

int SftpFs::unlink(const char *path) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    if (rel.empty()) return EISDIR;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    impl_->evict_idle_handles_for(remote);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        sess.evict_handle(remote);
        const int rc = libssh2_sftp_unlink_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()));
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/false);

    if (rc_errno == 0) {
        impl_->invalidate_path_caches(rel);
    }
    return rc_errno;
}

int SftpFs::rmdir(const char *path) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    if (rel.empty()) return EBUSY;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        const int rc = libssh2_sftp_rmdir_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()));
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        const unsigned long fx = sess.last_sftp_error();
        if (fx == LIBSSH2_FX_FAILURE) {
            LIBSSH2_SFTP_ATTRIBUTES attrs{};
            if (libssh2_sftp_stat_ex(
                    sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
                    LIBSSH2_SFTP_LSTAT, &attrs) == 0 &&
                (attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) != 0) {
                return {LIBSSH2_SFTP_S_ISDIR(attrs.permissions) ? ENOTEMPTY : ENOTDIR, false};
            }
        }
        return {map_sftp_fx_to_errno(fx), false};
    }, /*allow_retry=*/false);

    if (rc_errno == 0) {
        impl_->invalidate_path_caches(rel);
    }
    return rc_errno;
}

int SftpFs::rename(const char *from, const char *to) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel_from;
    std::string rel_to;
    if (!normalize_rel_path(from, &rel_from) || !normalize_rel_path(to, &rel_to)) {
        return ENOENT;
    }
    if (rel_from.empty() || rel_to.empty()) return EINVAL;
    if (rel_from == rel_to) {
        plyfs::PosixStat st{};
        return impl_->stat_rel(rel_from, &st);
    }

    const std::string remote_from = join_remote_path(impl_->resolved_root, rel_from);
    const std::string remote_to = join_remote_path(impl_->resolved_root, rel_to);
    impl_->evict_idle_handles_for(remote_from);
    impl_->evict_idle_handles_for(remote_to);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        sess.evict_handle(remote_from);
        sess.evict_handle(remote_to);
        constexpr long kRenameFlags =
            LIBSSH2_SFTP_RENAME_OVERWRITE | LIBSSH2_SFTP_RENAME_ATOMIC | LIBSSH2_SFTP_RENAME_NATIVE;
        int rc = libssh2_sftp_rename_ex(
            sess.sftp,
            remote_from.c_str(), static_cast<unsigned int>(remote_from.size()),
            remote_to.c_str(), static_cast<unsigned int>(remote_to.size()),
            kRenameFlags);
        if (rc == 0) return {0, false};

        int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        unsigned long fx = sess.last_sftp_error();

        if (fx == LIBSSH2_FX_FAILURE || fx == LIBSSH2_FX_FILE_ALREADY_EXISTS) {
            LIBSSH2_SFTP_ATTRIBUTES dst_attrs{};
            const int dst_rc = libssh2_sftp_stat_ex(
                sess.sftp, remote_to.c_str(), static_cast<unsigned int>(remote_to.size()),
                LIBSSH2_SFTP_LSTAT, &dst_attrs);
            if (dst_rc == 0 &&
                ((dst_attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) == 0 ||
                 !LIBSSH2_SFTP_S_ISDIR(dst_attrs.permissions))) {
                LIBSSH2_SFTP_ATTRIBUTES src_attrs{};
                const int src_rc = libssh2_sftp_stat_ex(
                    sess.sftp, remote_from.c_str(), static_cast<unsigned int>(remote_from.size()),
                    LIBSSH2_SFTP_LSTAT, &src_attrs);
                if (src_rc == 0 &&
                    ((src_attrs.flags & LIBSSH2_SFTP_ATTR_PERMISSIONS) == 0 ||
                     !LIBSSH2_SFTP_S_ISDIR(src_attrs.permissions))) {
                    if (libssh2_sftp_unlink_ex(
                            sess.sftp, remote_to.c_str(),
                            static_cast<unsigned int>(remote_to.size())) == 0) {
                        rc = libssh2_sftp_rename_ex(
                            sess.sftp,
                            remote_from.c_str(), static_cast<unsigned int>(remote_from.size()),
                            remote_to.c_str(), static_cast<unsigned int>(remote_to.size()),
                            kRenameFlags);
                        if (rc == 0) return {0, false};
                        lerr = sess.last_libssh2_error();
                        if (is_transport_libssh2_error(lerr)) return {EIO, true};
                        fx = sess.last_sftp_error();
                    } else {
                        lerr = sess.last_libssh2_error();
                        if (is_transport_libssh2_error(lerr)) return {EIO, true};
                        fx = sess.last_sftp_error();
                    }
                }
            }
        }
        return {map_sftp_fx_to_errno(fx), false};
    }, /*allow_retry=*/false);

    if (rc_errno == 0) {
        impl_->invalidate_path_caches(rel_from, /*is_tree=*/true);
        impl_->invalidate_path_caches(rel_to, /*is_tree=*/true);
    }
    return rc_errno;
}

int SftpFs::truncate(const char *path, uint64_t size) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;
    if (rel.empty()) return EISDIR;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    impl_->evict_idle_handles_for(remote);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        sess.evict_handle(remote);
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_SIZE;
        attrs.filesize = size;
        const int rc = libssh2_sftp_stat_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
            LIBSSH2_SFTP_SETSTAT, &attrs);
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/true);

    if (rc_errno == 0) {
        impl_->invalidate_path_caches(rel);
    }
    return rc_errno;
}

int SftpFs::ftruncate(void *fh, uint64_t size) {
    if (!fh) return EINVAL;
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    auto *file = static_cast<Impl::OpenFile *>(fh);
    if (!file->writeable) return EBADF;

    impl_->evict_idle_handles_for(file->remote_path);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        sess.evict_handle(file->remote_path);
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_SIZE;
        attrs.filesize = size;
        const int rc = libssh2_sftp_stat_ex(
            sess.sftp,
            file->remote_path.c_str(),
            static_cast<unsigned int>(file->remote_path.size()),
            LIBSSH2_SFTP_SETSTAT,
            &attrs);
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/true);

    if (rc_errno == 0) {
        {
            std::lock_guard<std::mutex> flk(file->mu);
            file->size = size;
        }
        impl_->invalidate_path_caches(file->rel_path);
    }
    return rc_errno;
}

int SftpFs::flush(void *fh) {
    (void)fh;
    return 0;
}

int SftpFs::fsync(void *fh, bool datasync) {
    (void)fh;
    (void)datasync;
    return 0;
}

int SftpFs::chmod(const char *path, uint32_t mode) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_PERMISSIONS;
        attrs.permissions = static_cast<unsigned long>(mode & 07777u);
        const int rc = libssh2_sftp_stat_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
            LIBSSH2_SFTP_SETSTAT, &attrs);
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/true);

    if (rc_errno == 0) {
        impl_->invalidate_meta_caches(rel);
    }
    return rc_errno;
}

int SftpFs::utimens(const char *path, int64_t atime_ns, int64_t mtime_ns) {
    if (!is_open()) return EIO;
    if (is_readonly()) return EROFS;

    std::string rel;
    if (!normalize_rel_path(path, &rel)) return ENOENT;

    plyfs::PosixStat existing{};
    if (atime_ns == plyfs::kPosixUtimeOmit || mtime_ns == plyfs::kPosixUtimeOmit) {
        const int src = impl_->stat_rel(rel, &existing);
        if (src != 0) return src;
        if (atime_ns == plyfs::kPosixUtimeOmit && mtime_ns == plyfs::kPosixUtimeOmit) {
            return 0;
        }
    }

    auto resolve_sec = [](int64_t ns, int64_t fallback_ns) -> unsigned long {
        const int64_t chosen = (ns == plyfs::kPosixUtimeOmit) ? fallback_ns : ns;
        if (chosen == plyfs::kPosixUtimeNow) {
            const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            return now_s > 0 ? static_cast<unsigned long>(now_s) : 0UL;
        }
        return chosen > 0 ? static_cast<unsigned long>(chosen / 1000000000LL) : 0UL;
    };

    const unsigned long target_atime = resolve_sec(atime_ns, existing.atime_ns);
    const unsigned long target_mtime = resolve_sec(mtime_ns, existing.mtime_ns);
    const std::string remote = join_remote_path(impl_->resolved_root, rel);

    const int rc_errno = impl_->run_once_or_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        attrs.flags = LIBSSH2_SFTP_ATTR_ACMODTIME;
        attrs.atime = target_atime;
        attrs.mtime = target_mtime;
        const int rc = libssh2_sftp_stat_ex(
            sess.sftp, remote.c_str(), static_cast<unsigned int>(remote.size()),
            LIBSSH2_SFTP_SETSTAT, &attrs);
        if (rc == 0) return {0, false};
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    }, /*allow_retry=*/true);

    if (rc_errno == 0) {
        impl_->invalidate_meta_caches(rel);
    }
    return rc_errno;
}

int SftpFs::readlink(const char *path, std::string *target_out) {
    if (!target_out) return EINVAL;
    target_out->clear();
    if (!is_open()) return EIO;
    std::string rel;
    if (!normalize_rel_path(path, &rel) || rel.empty()) return EINVAL;

    const std::string remote = join_remote_path(impl_->resolved_root, rel);
    return impl_->run_with_reconnect([&](SftpSession &sess) -> std::pair<int, bool> {
        char target[4096]{};
        const int rc = libssh2_sftp_readlink(
            sess.sftp, remote.c_str(), target, sizeof(target) - 1);
        if (rc >= 0) {
            target_out->assign(target, static_cast<size_t>(rc));
            return {0, false};
        }
        const int lerr = sess.last_libssh2_error();
        if (is_transport_libssh2_error(lerr)) return {EIO, true};
        return {map_sftp_fx_to_errno(sess.last_sftp_error()), false};
    });
}

bool SftpFs::is_readonly() const {
    return impl_ ? impl_->spec.read_only : true;
}

std::string SftpFs::root_utf8() const {
    return "sftp://" + impl_->spec.user + "@" + impl_->spec.host + ":" +
           std::to_string(impl_->spec.port) + impl_->resolved_root;
}

void SftpFs::configure_cache(const BackendCacheHints &hints) {
    std::lock_guard<std::mutex> lk(impl_->cache_mu);
    if (hints.prefer_zero_data_cache) {
        impl_->max_block_cache_bytes = 0;
        impl_->block_map.clear();
        impl_->block_lru.clear();
        impl_->block_cache_bytes = 0;
    } else if (hints.has_data_cache_mb) {
        const size_t cap = hints.data_cache_mb * 1024ULL * 1024ULL;
        impl_->max_block_cache_bytes = cap;
        if (cap == 0) {
            impl_->block_map.clear();
            impl_->block_lru.clear();
            impl_->block_cache_bytes = 0;
        } else {
            while (impl_->block_cache_bytes > cap && !impl_->block_lru.empty()) {
                const BlockKey victim = impl_->block_lru.back();
                auto vit = impl_->block_map.find(victim);
                if (vit != impl_->block_map.end()) {
                    impl_->block_cache_bytes -= vit->second.bytes.size();
                    impl_->block_map.erase(vit);
                }
                impl_->block_lru.pop_back();
            }
        }
    }
}

void SftpFs::trim_idle_caches(uint64_t idle_sec) {
    if (idle_sec == 0) {
        clear_caches();
        drop_idle_sessions();
        return;
    }
    const uint64_t now = monotonic_ms();
    const uint64_t threshold_ms = idle_sec * 1000ULL;

    // 1. Evict expired/idle metadata, dir, and data block entries
    {
        std::lock_guard<std::mutex> lk(impl_->cache_mu);
        for (auto it = impl_->stat_map.begin(); it != impl_->stat_map.end();) {
            if (now >= it->second.expires_ms || now - it->second.last_access_ms >= threshold_ms) {
                impl_->stat_lru.erase(it->second.lru_it);
                it = impl_->stat_map.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = impl_->dir_map.begin(); it != impl_->dir_map.end();) {
            if (now >= it->second.expires_ms || now - it->second.last_access_ms >= threshold_ms) {
                impl_->dir_lru.erase(it->second.lru_it);
                it = impl_->dir_map.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = impl_->block_map.begin(); it != impl_->block_map.end();) {
            if (now - it->second.last_access_ms >= threshold_ms) {
                impl_->block_cache_bytes -= it->second.bytes.size();
                impl_->block_lru.erase(it->second.lru_it);
                it = impl_->block_map.erase(it);
            } else {
                ++it;
            }
        }
    }

    // 2. Close idle SSH sessions past threshold to release remote sshd slots
    {
        std::lock_guard<std::mutex> lk(impl_->pool_mu);
        for (auto it = impl_->idle_sessions.begin(); it != impl_->idle_sessions.end();) {
            if (*it && (now - (*it)->last_used_ms >= threshold_ms)) {
                it = impl_->idle_sessions.erase(it);
                if (impl_->total_sessions > 0) --impl_->total_sessions;
            } else {
                ++it;
            }
        }
        impl_->pool_cv.notify_all();
    }
}

} // namespace sftp_backend
