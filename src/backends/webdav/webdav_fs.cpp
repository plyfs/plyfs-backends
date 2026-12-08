#include "webdav_fs.h"
#include "../common/network_url_auth.h"
#include "vfsbridge/plyfs_path.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#else
#include <dlfcn.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <sys/stat.h>

#ifndef S_IFDIR
#define S_IFDIR 0040000
#endif
#ifndef S_IFREG
#define S_IFREG 0100000
#endif

namespace unionfs_backends {
namespace webdav_backend {

namespace {

struct SimpleHttpResp {
    long status = 0;
    std::vector<uint8_t> body;
};

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string percent_decode_url(const std::string &s) {
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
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

std::string percent_encode_path(const std::string &rel) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(rel.size());
    for (unsigned char c : rel) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '/' || c == '-' ||
                        c == '_' || c == '.' || c == '~';
        if (ok) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xFu]);
            out.push_back(kHex[c & 0xFu]);
        }
    }
    return out;
}

std::string xml_unescape(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            if (s.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 4; continue; }
            if (s.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 3; continue; }
            if (s.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 3; continue; }
            if (s.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 5; continue; }
            if (s.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 5; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string extract_path_from_href(const std::string &href) {
    std::string h = xml_unescape(href);
    size_t scheme = h.find("://");
    if (scheme != std::string::npos) {
        size_t slash = h.find('/', scheme + 3);
        h = (slash == std::string::npos) ? std::string("/") : h.substr(slash);
    }
    size_t q = h.find('?');
    if (q != std::string::npos) h.resize(q);
    return percent_decode_url(h);
}

#ifdef _WIN32
std::wstring u8_to_w(const std::string &s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring(s.begin(), s.end());
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

bool dav_http_call(const std::string &method,
                   const std::string &url,
                   const std::vector<std::pair<std::string, std::string>> &headers,
                   const void *req_body,
                   size_t req_body_len,
                   const HttpRangeOptions &opts,
                   SimpleHttpResp *out) {
    HMODULE mod = LoadLibraryW(L"winhttp.dll");
    if (!mod) return false;
    using FnOpen = HINTERNET(WINAPI *)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    using FnConnect = HINTERNET(WINAPI *)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
    using FnOpenReq = HINTERNET(WINAPI *)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    using FnAddHdr = BOOL(WINAPI *)(HINTERNET, LPCWSTR, DWORD, DWORD);
    using FnSend = BOOL(WINAPI *)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
    using FnRecv = BOOL(WINAPI *)(HINTERNET, LPVOID);
    using FnQuery = BOOL(WINAPI *)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
    using FnRead = BOOL(WINAPI *)(HINTERNET, LPVOID, DWORD, LPDWORD);
    using FnClose = BOOL(WINAPI *)(HINTERNET);
    using FnCrack = BOOL(WINAPI *)(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTS);
    using FnTimeouts = BOOL(WINAPI *)(HINTERNET, int, int, int, int);

    auto pOpen = reinterpret_cast<FnOpen>(GetProcAddress(mod, "WinHttpOpen"));
    auto pConnect = reinterpret_cast<FnConnect>(GetProcAddress(mod, "WinHttpConnect"));
    auto pOpenReq = reinterpret_cast<FnOpenReq>(GetProcAddress(mod, "WinHttpOpenRequest"));
    auto pAddHdr = reinterpret_cast<FnAddHdr>(GetProcAddress(mod, "WinHttpAddRequestHeaders"));
    auto pSend = reinterpret_cast<FnSend>(GetProcAddress(mod, "WinHttpSendRequest"));
    auto pRecv = reinterpret_cast<FnRecv>(GetProcAddress(mod, "WinHttpReceiveResponse"));
    auto pQuery = reinterpret_cast<FnQuery>(GetProcAddress(mod, "WinHttpQueryHeaders"));
    auto pRead = reinterpret_cast<FnRead>(GetProcAddress(mod, "WinHttpReadData"));
    auto pClose = reinterpret_cast<FnClose>(GetProcAddress(mod, "WinHttpCloseHandle"));
    auto pCrack = reinterpret_cast<FnCrack>(GetProcAddress(mod, "WinHttpCrackUrl"));
    auto pTimeouts = reinterpret_cast<FnTimeouts>(GetProcAddress(mod, "WinHttpSetTimeouts"));
    if (!pOpen || !pConnect || !pOpenReq || !pAddHdr || !pSend || !pRecv || !pQuery || !pRead || !pClose || !pCrack) {
        return false;
    }

    const std::wstring wurl = u8_to_w(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[4096]{};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 4096;
    if (!pCrack(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return false;

    HINTERNET hSess = pOpen(L"PlyFS-WebDAV/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!hSess) return false;
    if (pTimeouts) {
        pTimeouts(hSess, static_cast<int>(opts.connect_timeout_ms),
                  static_cast<int>(opts.connect_timeout_ms),
                  static_cast<int>(opts.read_timeout_ms),
                  static_cast<int>(opts.read_timeout_ms));
    }
    HINTERNET hConn = pConnect(hSess, host, uc.nPort, 0);
    if (!hConn) { pClose(hSess); return false; }

    const DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0u;
    const std::wstring wmethod = u8_to_w(method);
    HINTERNET hReq = pOpenReq(hConn, wmethod.c_str(), path[0] ? path : L"/",
                              nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) { pClose(hConn); pClose(hSess); return false; }

    std::wstring hdr_block;
    for (const auto &kv : opts.custom_headers) {
        hdr_block += u8_to_w(kv.first + ": " + kv.second + "\r\n");
    }
    for (const auto &kv : headers) {
        hdr_block += u8_to_w(kv.first + ": " + kv.second + "\r\n");
    }
    if (!hdr_block.empty()) {
        pAddHdr(hReq, hdr_block.c_str(), static_cast<DWORD>(hdr_block.size()),
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    const BOOL sent = pSend(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            const_cast<void *>(req_body),
                            static_cast<DWORD>(req_body_len),
                            static_cast<DWORD>(req_body_len), 0);
    bool ok = false;
    if (sent && pRecv(hReq, nullptr)) {
        DWORD status = 0;
        DWORD sz = sizeof(status);
        if (pQuery(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                   WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX)) {
            out->status = static_cast<long>(status);
            out->body.clear();
            uint8_t buf[16384];
            for (;;) {
                DWORD got = 0;
                if (!pRead(hReq, buf, sizeof(buf), &got) || got == 0) break;
                out->body.insert(out->body.end(), buf, buf + got);
                if (out->body.size() > 64u * 1024u * 1024u) break;
            }
            ok = true;
        }
    }
    pClose(hReq);
    pClose(hConn);
    pClose(hSess);
    return ok;
}
#else
bool dav_http_call(const std::string &method,
                   const std::string &url,
                   const std::vector<std::pair<std::string, std::string>> &headers,
                   const void *req_body,
                   size_t req_body_len,
                   const HttpRangeOptions &opts,
                   SimpleHttpResp *out) {
    // Pure POSIX HTTP/1.1 socket path for http:// (supports PROPFIND/GET/PUT/MKCOL/DELETE/MOVE)
    if (url.rfind("http://", 0) != 0) return false;
    const size_t host_start = 7;
    const size_t slash = url.find('/', host_start);
    const std::string authority = (slash == std::string::npos) ? url.substr(host_start) : url.substr(host_start, slash - host_start);
    const std::string path = (slash == std::string::npos) ? std::string("/") : url.substr(slash);

    std::string host = authority;
    std::string port = "80";
    const size_t colon = authority.rfind(':');
    if (colon != std::string::npos) {
        host = authority.substr(0, colon);
        port = authority.substr(colon + 1);
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return false;
    int fd = -1;
    for (auto *ai = res; ai != nullptr; ai = ai->ai_next) {
        int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        struct timeval tv{};
        const uint32_t ms = opts.read_timeout_ms ? opts.read_timeout_ms : 15000u;
        tv.tv_sec = static_cast<time_t>(ms / 1000u);
        tv.tv_usec = static_cast<suseconds_t>((ms % 1000u) * 1000u);
        ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        ::close(s);
    }
    ::freeaddrinfo(res);
    if (fd < 0) return false;

    std::string req = method + " " + path + " HTTP/1.1\r\n" +
                      "Host: " + authority + "\r\n" +
                      "Connection: close\r\n" +
                      "Content-Length: " + std::to_string(req_body_len) + "\r\n";
    for (const auto &kv : opts.custom_headers) {
        req += kv.first + ": " + kv.second + "\r\n";
    }
    for (const auto &kv : headers) {
        req += kv.first + ": " + kv.second + "\r\n";
    }
    req += "\r\n";
    if (req_body && req_body_len > 0) {
        req.append(static_cast<const char *>(req_body), req_body_len);
    }

    size_t sent = 0;
    while (sent < req.size()) {
        ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ::close(fd); return false; }
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[16384];
    for (;;) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        if (raw.size() > 64u * 1024u * 1024u) break;
    }
    ::close(fd);

    const size_t hend = raw.find("\r\n\r\n");
    if (hend == std::string::npos) return false;
    const size_t sp1 = raw.find(' ');
    if (sp1 == std::string::npos || sp1 > hend) return false;
    out->status = std::strtol(raw.c_str() + sp1 + 1, nullptr, 10);
    out->body.assign(raw.begin() + static_cast<std::ptrdiff_t>(hend + 4), raw.end());
    return out->status > 0;
}
#endif

// Find inner text of a tag ignoring XML namespace prefix (e.g. <D:href> or <href>)
bool find_xml_tag_value(const std::string &block, const std::string &local_name, std::string *val_out) {
    const std::string low = to_lower_ascii(block);
    const std::string lname = to_lower_ascii(local_name);
    size_t pos = 0;
    while ((pos = low.find('<', pos)) != std::string::npos) {
        if (pos + 1 < low.size() && low[pos + 1] == '/') { pos += 2; continue; }
        size_t gt = low.find('>', pos + 1);
        if (gt == std::string::npos) break;
        std::string tag = low.substr(pos + 1, gt - (pos + 1));
        size_t sp = tag.find_first_of(" \t\r\n/");
        if (sp != std::string::npos) tag.resize(sp);
        size_t colon = tag.rfind(':');
        const std::string local = (colon == std::string::npos) ? tag : tag.substr(colon + 1);
        if (local == lname) {
            if (gt > pos && low[gt - 1] == '/') {
                if (val_out) val_out->clear();
                return true;
            }
            // Find matching closing tag </...:local_name> or </local_name>
            size_t close_pos = gt + 1;
            while ((close_pos = low.find("</", close_pos)) != std::string::npos) {
                size_t cgt = low.find('>', close_pos + 2);
                if (cgt == std::string::npos) break;
                std::string ctag = low.substr(close_pos + 2, cgt - (close_pos + 2));
                size_t cc = ctag.rfind(':');
                const std::string clocal = (cc == std::string::npos) ? ctag : ctag.substr(cc + 1);
                if (clocal == lname) {
                    if (val_out) *val_out = block.substr(gt + 1, close_pos - (gt + 1));
                    return true;
                }
                close_pos = cgt + 1;
            }
            return false;
        }
        pos = gt + 1;
    }
    return false;
}

} // namespace

WebDavFs::WebDavFs(const std::string &url_utf8,
                   bool read_only,
                   const HttpRangeOptions *http_opts)
    : read_only_(read_only) {
    opts_ = http_opts ? *http_opts : HttpRangeBlockImagePort::default_options_from_env();
    std::wstring wspec(url_utf8.begin(), url_utf8.end());
    std::wstring resolved_w;
    std::string err;
    if (!resolve_http_family_url(wspec, &resolved_w, &opts_, &err)) {
        last_error_ = err.empty() ? "invalid WebDAV URL" : err;
        return;
    }
    root_url_.assign(resolved_w.begin(), resolved_w.end());
    while (root_url_.size() > 8 && root_url_.back() == '/') root_url_.pop_back();

    const size_t scheme = root_url_.find("://");
    const size_t slash = root_url_.find('/', scheme + 3);
    base_path_ = (slash == std::string::npos) ? std::string() : percent_decode_url(root_url_.substr(slash));
    while (!base_path_.empty() && base_path_.back() == '/') base_path_.pop_back();

    // Verify root collection via PROPFIND Depth: 0
    std::vector<DavItem> items;
    const int rc = do_propfind("", 0, &items);
    if (rc != 0) {
        last_error_ = "WebDAV root PROPFIND failed (errno " + std::to_string(rc) + ")";
        return;
    }
    loaded_ = true;
}

std::string WebDavFs::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

std::string WebDavFs::build_item_url(const std::string &rel, bool trailing_slash) const {
    std::string url = root_url_;
    if (!rel.empty()) {
        url += "/" + percent_encode_path(rel);
    }
    if (trailing_slash && (url.empty() || url.back() != '/')) {
        url.push_back('/');
    }
    return url;
}

std::vector<WebDavFs::DavItem> WebDavFs::parse_multistatus_xml(const std::string &xml) {
    std::vector<DavItem> items;
    const std::string low = to_lower_ascii(xml);
    size_t pos = 0;
    while ((pos = low.find('<', pos)) != std::string::npos) {
        if (pos + 1 < low.size() && low[pos + 1] == '/') { pos += 2; continue; }
        size_t gt = low.find('>', pos + 1);
        if (gt == std::string::npos) break;
        std::string tag = low.substr(pos + 1, gt - (pos + 1));
        size_t sp = tag.find_first_of(" \t\r\n");
        if (sp != std::string::npos) tag.resize(sp);
        size_t colon = tag.rfind(':');
        const std::string local = (colon == std::string::npos) ? tag : tag.substr(colon + 1);
        if (local == "response") {
            size_t end_pos = gt + 1;
            size_t block_end = std::string::npos;
            while ((end_pos = low.find("</", end_pos)) != std::string::npos) {
                size_t cgt = low.find('>', end_pos + 2);
                if (cgt == std::string::npos) break;
                std::string ctag = low.substr(end_pos + 2, cgt - (end_pos + 2));
                size_t cc = ctag.rfind(':');
                const std::string clocal = (cc == std::string::npos) ? ctag : ctag.substr(cc + 1);
                if (clocal == "response") {
                    block_end = end_pos;
                    pos = cgt + 1;
                    break;
                }
                end_pos = cgt + 1;
            }
            if (block_end == std::string::npos) break;
            const std::string block = xml.substr(gt + 1, block_end - (gt + 1));

            std::string href;
            if (find_xml_tag_value(block, "href", &href)) {
                DavItem item;
                item.href_path = extract_path_from_href(href);
                std::string rt;
                if (find_xml_tag_value(block, "resourcetype", &rt)) {
                    std::string dummy;
                    if (find_xml_tag_value(rt, "collection", &dummy)) {
                        item.is_dir = true;
                    }
                }
                if (!item.href_path.empty() && item.href_path.back() == '/') {
                    item.is_dir = true;
                }
                std::string cl;
                if (find_xml_tag_value(block, "getcontentlength", &cl)) {
                    item.size = static_cast<uint64_t>(std::strtoull(cl.c_str(), nullptr, 10));
                }
                items.push_back(std::move(item));
            }
            continue;
        }
        pos = gt + 1;
    }
    return items;
}

int WebDavFs::do_propfind(const std::string &rel, int depth, std::vector<DavItem> *items_out) const {
    static const char kPropfindBody[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<d:propfind xmlns:d=\"DAV:\"><d:prop>"
        "<d:resourcetype/><d:getcontentlength/><d:getlastmodified/>"
        "</d:prop></d:propfind>";
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {"Depth", std::to_string(depth)},
        {"Content-Type", "application/xml; charset=utf-8"},
    };
    SimpleHttpResp resp{};
    const std::string url = build_item_url(rel, rel.empty());
    if (!dav_http_call("PROPFIND", url, hdrs, kPropfindBody, sizeof(kPropfindBody) - 1, opts_, &resp)) {
        return EIO;
    }
    if (resp.status == 404) return ENOENT;
    if (resp.status == 401 || resp.status == 403) return EACCES;
    if (resp.status != 207 && resp.status != 200) return EIO;
    const std::string xml(reinterpret_cast<const char *>(resp.body.data()), resp.body.size());
    if (items_out) *items_out = parse_multistatus_xml(xml);
    return 0;
}

int WebDavFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!out) return EINVAL;
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false)) return EINVAL;
    std::vector<DavItem> items;
    const int rc = do_propfind(rel, 0, &items);
    if (rc != 0) return rc;
    if (items.empty()) return ENOENT;

    const DavItem &it = items.front();
    *out = plyfs::PosixStat{};
    out->is_dir = it.is_dir || rel.empty();
    out->mode = out->is_dir ? (S_IFDIR | (read_only_ ? 0555u : 0755u))
                            : (S_IFREG | (read_only_ ? 0444u : 0644u));
    out->nlink = out->is_dir ? 2u : 1u;
    out->size = out->is_dir ? 0ULL : it.size;
    out->blocks = (out->size + 511ULL) / 512ULL;
    out->ino = static_cast<uint64_t>(std::hash<std::string>{}(rel.empty() ? "/" : rel)) | 1ULL;
    return 0;
}

int WebDavFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!out) return EINVAL;
    out->clear();
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false)) return EINVAL;
    std::vector<DavItem> items;
    const int rc = do_propfind(rel, 1, &items);
    if (rc != 0) return rc;

    std::string expected_prefix = base_path_;
    if (!rel.empty()) expected_prefix += "/" + rel;
    while (!expected_prefix.empty() && expected_prefix.back() == '/') expected_prefix.pop_back();

    for (const auto &it : items) {
        std::string p = it.href_path;
        while (p.size() > 1 && p.back() == '/') p.pop_back();
        if (p == expected_prefix || (expected_prefix.empty() && p == "/")) continue;
        if (!expected_prefix.empty()) {
            if (p.size() <= expected_prefix.size() + 1 ||
                p.compare(0, expected_prefix.size(), expected_prefix) != 0 ||
                p[expected_prefix.size()] != '/') {
                continue;
            }
            p = p.substr(expected_prefix.size() + 1);
        } else if (!p.empty() && p[0] == '/') {
            p = p.substr(1);
        }
        if (p.empty() || p.find('/') != std::string::npos) continue;
        if (!plyfs::is_safe_vfs_entry_name(p, false)) continue;

        plyfs::PosixDirEntry de{};
        de.name = p;
        de.is_dir = it.is_dir;
        de.mode = it.is_dir ? (S_IFDIR | (read_only_ ? 0555u : 0755u))
                            : (S_IFREG | (read_only_ ? 0444u : 0644u));
        de.size = it.is_dir ? 0ULL : it.size;
        de.ino = static_cast<uint64_t>(std::hash<std::string>{}(rel + "/" + p)) | 1ULL;
        out->push_back(std::move(de));
    }
    return 0;
}

int WebDavFs::open(const char *path, bool writeable, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (writeable && read_only_) return EROFS;
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false)) return EINVAL;
    plyfs::PosixStat st{};
    const int rc = stat(path, &st);
    if (rc != 0) return rc;
    if (st.is_dir) return EISDIR;
    auto *h = new DavHandle();
    h->rel_path = std::move(rel);
    h->writable = writeable;
    *fh_out = h;
    return 0;
}

int WebDavFs::create(const char *path, uint32_t /*mode*/, void **fh_out) {
    if (!fh_out) return EINVAL;
    *fh_out = nullptr;
    if (read_only_) return EROFS;
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false) || rel.empty()) return EINVAL;
    SimpleHttpResp resp{};
    if (!dav_http_call("PUT", build_item_url(rel), {}, "", 0, opts_, &resp) ||
        (resp.status != 200 && resp.status != 201 && resp.status != 204)) {
        return EIO;
    }
    auto *h = new DavHandle();
    h->rel_path = std::move(rel);
    h->writable = true;
    *fh_out = h;
    return 0;
}

int WebDavFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!fh || (!buf && size > 0)) return EINVAL;
    if (size == 0) return 0;
    auto *h = static_cast<DavHandle *>(fh);
    const uint64_t end = offset + size - 1ULL;
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {"Range", "bytes=" + std::to_string(offset) + "-" + std::to_string(end)},
    };
    SimpleHttpResp resp{};
    if (!dav_http_call("GET", build_item_url(h->rel_path), hdrs, nullptr, 0, opts_, &resp)) {
        return EIO;
    }
    if (resp.status == 416) {
        if (bytes_read) *bytes_read = 0;
        return 0;
    }
    if (resp.status == 404) return ENOENT;
    if (resp.status == 206) {
        const size_t n = (std::min)(size, resp.body.size());
        if (n > 0) std::memcpy(buf, resp.body.data(), n);
        if (bytes_read) *bytes_read = n;
        return 0;
    }
    if (resp.status == 200) {
        if (offset >= resp.body.size()) {
            if (bytes_read) *bytes_read = 0;
            return 0;
        }
        const size_t n = (std::min)(size, resp.body.size() - static_cast<size_t>(offset));
        if (n > 0) std::memcpy(buf, resp.body.data() + offset, n);
        if (bytes_read) *bytes_read = n;
        return 0;
    }
    return EIO;
}

int WebDavFs::write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    if (bytes_written) *bytes_written = 0;
    if (read_only_) return EROFS;
    if (!fh || (!buf && size > 0)) return EINVAL;
    auto *h = static_cast<DavHandle *>(fh);
    if (!h->writable) return EBADF;
    const size_t end = static_cast<size_t>(offset) + size;
    if (end > h->write_buf.size()) h->write_buf.resize(end, 0u);
    if (size > 0) std::memcpy(h->write_buf.data() + offset, buf, size);
    h->dirty = true;
    if (bytes_written) *bytes_written = size;
    return 0;
}

int WebDavFs::close(void *fh) {
    if (!fh) return 0;
    auto *h = static_cast<DavHandle *>(fh);
    int rc = 0;
    if (h->dirty && !read_only_) {
        SimpleHttpResp resp{};
        if (!dav_http_call("PUT", build_item_url(h->rel_path), {},
                           h->write_buf.data(), h->write_buf.size(), opts_, &resp) ||
            (resp.status != 200 && resp.status != 201 && resp.status != 204)) {
            rc = EIO;
        }
    }
    delete h;
    return rc;
}

int WebDavFs::mkdir(const char *path, uint32_t /*mode*/) {
    if (read_only_) return EROFS;
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false) || rel.empty()) return EINVAL;
    SimpleHttpResp resp{};
    if (!dav_http_call("MKCOL", build_item_url(rel, true), {}, nullptr, 0, opts_, &resp)) return EIO;
    if (resp.status == 201 || resp.status == 200 || resp.status == 204) return 0;
    if (resp.status == 405) return EEXIST;
    return EIO;
}

int WebDavFs::unlink(const char *path) {
    if (read_only_) return EROFS;
    std::string rel;
    if (!path || !plyfs::sanitize_relative_vfs_path(path, &rel, false) || rel.empty()) return EINVAL;
    SimpleHttpResp resp{};
    if (!dav_http_call("DELETE", build_item_url(rel), {}, nullptr, 0, opts_, &resp)) return EIO;
    if (resp.status == 200 || resp.status == 204) return 0;
    if (resp.status == 404) return ENOENT;
    return EIO;
}

int WebDavFs::rmdir(const char *path) {
    return unlink(path);
}

int WebDavFs::rename(const char *from, const char *to) {
    if (read_only_) return EROFS;
    std::string rf, rt;
    if (!from || !to ||
        !plyfs::sanitize_relative_vfs_path(from, &rf, false) ||
        !plyfs::sanitize_relative_vfs_path(to, &rt, false) ||
        rf.empty() || rt.empty()) {
        return EINVAL;
    }
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {"Destination", build_item_url(rt)},
        {"Overwrite", "T"},
    };
    SimpleHttpResp resp{};
    if (!dav_http_call("MOVE", build_item_url(rf), hdrs, nullptr, 0, opts_, &resp)) return EIO;
    if (resp.status == 201 || resp.status == 204 || resp.status == 200) return 0;
    if (resp.status == 404) return ENOENT;
    return EIO;
}

} // namespace webdav_backend
} // namespace unionfs_backends
