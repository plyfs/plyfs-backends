/**
 * @file sftp_uri.cpp
 * @brief Pure MIT SFTP URI / OpenSSH config / sshfs-target parser & redactor.
 */

#include "sftp_uri.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace sftp_backend {
namespace {

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string trim_ascii(const std::string &s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

bool has_control_chars(const std::string &s) noexcept {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool percent_decode(const std::string &in, std::string *out) {
    std::string res;
    res.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%') {
            if (i + 2 >= in.size()) return false;
            const int hi = hex_val(in[i + 1]);
            const int lo = hex_val(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            const unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
            if (byte == 0) return false; // reject NUL
            res.push_back(static_cast<char>(byte));
            i += 2;
        } else {
            res.push_back(in[i]);
        }
    }
    *out = std::move(res);
    return true;
}

bool parse_u32_range(const std::string &val, uint32_t min_v, uint32_t max_v, uint32_t *out) {
    if (val.empty()) return false;
    uint64_t acc = 0;
    for (char c : val) {
        if (c < '0' || c > '9') return false;
        acc = acc * 10 + static_cast<uint64_t>(c - '0');
        if (acc > max_v) return false;
    }
    if (acc < min_v || acc > max_v) return false;
    *out = static_cast<uint32_t>(acc);
    return true;
}

bool parse_bool_str(const std::string &val, bool *out) {
    const std::string lv = to_lower_ascii(val);
    if (lv == "1" || lv == "true" || lv == "yes" || lv == "on") {
        *out = true;
        return true;
    }
    if (lv == "0" || lv == "false" || lv == "no" || lv == "off") {
        *out = false;
        return true;
    }
    return false;
}

std::string get_env_utf8(const char *name) {
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, name, -1, nullptr, 0);
    if (wlen <= 1) return {};
    std::wstring wname(static_cast<size_t>(wlen - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, name, -1, &wname[0], wlen);
    DWORD need = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
    if (need == 0) return {};
    std::wstring wval(need, L'\0');
    DWORD got = GetEnvironmentVariableW(wname.c_str(), &wval[0], need);
    if (got == 0 || got >= need) return {};
    wval.resize(got);
    int ulen = WideCharToMultiByte(CP_UTF8, 0, wval.data(), static_cast<int>(wval.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) return {};
    std::string out(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wval.data(), static_cast<int>(wval.size()),
                        &out[0], ulen, nullptr, nullptr);
    return out;
#else
    const char *v = std::getenv(name);
    return v ? std::string(v) : std::string();
#endif
}

bool wildcard_match_ci(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') ++pat;
            if (!*pat) return true;
            while (*str) {
                if (wildcard_match_ci(pat, str)) return true;
                ++str;
            }
            return false;
        }
        if (*pat == '?') {
            if (!*str) return false;
            ++pat;
            ++str;
            continue;
        }
        if (std::tolower(static_cast<unsigned char>(*pat)) !=
            std::tolower(static_cast<unsigned char>(*str))) {
            return false;
        }
        ++pat;
        ++str;
    }
    return *str == '\0';
}

bool host_matches_patterns(const std::vector<std::string> &patterns, const std::string &host) {
    bool matched = false;
    for (const auto &raw_pat : patterns) {
        if (raw_pat.empty()) continue;
        if (raw_pat[0] == '!') {
            if (wildcard_match_ci(raw_pat.c_str() + 1, host.c_str())) {
                return false; // Negated pattern vetoes block
            }
        } else {
            if (wildcard_match_ci(raw_pat.c_str(), host.c_str())) {
                matched = true;
            }
        }
    }
    return matched;
}

std::string unquote_value(const std::string &v) {
    if (v.size() >= 2 && ((v.front() == '"' && v.back() == '"') ||
                          (v.front() == '\'' && v.back() == '\''))) {
        return v.substr(1, v.size() - 2);
    }
    return v;
}

std::string expand_ssh_tokens(const std::string &val,
                              const std::string &home_dir,
                              const std::string &raw_host,
                              const std::string &remote_user,
                              const std::string &local_user) {
    std::string expanded = expand_user_tilde(val, home_dir);
    std::string out;
    out.reserve(expanded.size() + 16);
    for (size_t i = 0; i < expanded.size(); ++i) {
        if (expanded[i] == '%' && i + 1 < expanded.size()) {
            const char t = expanded[i + 1];
            if (t == '%') { out.push_back('%'); ++i; continue; }
            if (t == 'h') { out += raw_host; ++i; continue; }
            if (t == 'r') { out += remote_user; ++i; continue; }
            if (t == 'u') { out += local_user; ++i; continue; }
            if (t == 'd') { out += home_dir; ++i; continue; }
        }
        out.push_back(expanded[i]);
    }
    return out;
}

std::string normalize_strict_host_key(const std::string &raw, bool *ok) {
    const std::string v = to_lower_ascii(trim_ascii(raw));
    if (v == "yes" || v == "true" || v == "1") {
        *ok = true;
        return "yes";
    }
    if (v == "accept-new" || v == "ask") {
        // Non-interactive VFS daemon maps interactive "ask" to "accept-new"
        *ok = true;
        return "accept-new";
    }
    if (v == "no" || v == "false" || v == "0" || v == "off") {
        *ok = true;
        return "no";
    }
    *ok = false;
    return {};
}

bool apply_option_kv(const std::string &raw_key,
                     const std::string &val,
                     SftpUriSpec *out,
                     std::string *error_out) {
    const std::string key = to_lower_ascii(raw_key);
    if (has_control_chars(key) || has_control_chars(val)) {
        if (error_out) *error_out = "sftp uri: control character rejected in option '" + key + "'";
        return false;
    }

    if (key == "key" || key == "identity_file" || key == "identityfile") {
        out->key_path = val;
        out->key_explicit = true;
    } else if (key == "passphrase") {
        out->passphrase = val;
    } else if (key == "password") {
        out->password = val;
    } else if (key == "known_hosts" || key == "userknownhostsfile") {
        out->known_hosts_path = val;
        out->known_hosts_explicit = true;
    } else if (key == "strict_host_key" || key == "stricthostkeychecking") {
        bool ok = false;
        const std::string norm = normalize_strict_host_key(val, &ok);
        if (!ok) {
            if (error_out) {
                *error_out = "sftp uri: strict_host_key must be yes|accept-new|no";
            }
            return false;
        }
        out->strict_host_key = norm;
        out->strict_host_key_explicit = true;
    } else if (key == "ssh_config") {
        out->ssh_config_path = val;
    } else if (key == "port") {
        uint32_t p = 0;
        if (!parse_u32_range(val, 1, 65535, &p)) {
            if (error_out) *error_out = "sftp uri: port out of range (1..65535)";
            return false;
        }
        out->port = static_cast<uint16_t>(p);
        out->port_explicit = true;
    } else if (key == "user") {
        if (val.empty()) {
            if (error_out) *error_out = "sftp uri: empty user option";
            return false;
        }
        out->user = val;
        out->user_explicit = true;
    } else if (key == "agent") {
        if (!parse_bool_str(val, &out->use_agent)) {
            if (error_out) *error_out = "sftp uri: agent must be boolean";
            return false;
        }
    } else if (key == "follow_symlinks") {
        if (!parse_bool_str(val, &out->follow_symlinks)) {
            if (error_out) *error_out = "sftp uri: follow_symlinks must be boolean";
            return false;
        }
    } else if (key == "rw") {
        bool rw = false;
        if (!parse_bool_str(val, &rw)) {
            if (error_out) *error_out = "sftp uri: rw must be boolean";
            return false;
        }
        out->read_only = !rw;
    } else if (key == "ro") {
        bool ro = true;
        if (!parse_bool_str(val, &ro)) {
            if (error_out) *error_out = "sftp uri: ro must be boolean";
            return false;
        }
        out->read_only = ro;
    } else if (key == "mode") {
        const std::string lv = to_lower_ascii(trim_ascii(val));
        if (lv == "rw" || lv == "readwrite") {
            out->read_only = false;
        } else if (lv == "ro" || lv == "readonly") {
            out->read_only = true;
        } else {
            if (error_out) *error_out = "sftp uri: mode must be ro|readonly|rw|readwrite";
            return false;
        }
    } else if (key == "pool_size") {
        if (!parse_u32_range(val, 1, 8, &out->pool_size)) {
            if (error_out) *error_out = "sftp uri: pool_size must be in [1, 8]";
            return false;
        }
    } else if (key == "meta_ttl_sec") {
        if (!parse_u32_range(val, 0, 3600, &out->meta_ttl_sec)) {
            if (error_out) *error_out = "sftp uri: meta_ttl_sec must be in [0, 3600]";
            return false;
        }
    } else if (key == "block_kb") {
        if (!parse_u32_range(val, 4, 1024, &out->block_kb)) {
            if (error_out) *error_out = "sftp uri: block_kb must be in [4, 1024]";
            return false;
        }
    } else if (key == "cache_mb") {
        if (!parse_u32_range(val, 0, 512, &out->cache_mb)) {
            if (error_out) *error_out = "sftp uri: cache_mb must be in [0, 512]";
            return false;
        }
    } else if (key == "timeout_sec" || key == "connecttimeout") {
        if (!parse_u32_range(val, 2, 120, &out->timeout_sec)) {
            if (error_out) *error_out = "sftp uri: timeout_sec must be in [2, 120]";
            return false;
        }
        out->timeout_explicit = true;
    } else if (key == "keepalive_sec" || key == "serveraliveinterval") {
        if (!parse_u32_range(val, 0, 600, &out->keepalive_sec)) {
            if (error_out) *error_out = "sftp uri: keepalive_sec must be in [0, 600]";
            return false;
        }
        out->keepalive_explicit = true;
    } else {
        if (error_out) *error_out = "sftp uri: unknown option '" + key + "'";
        return false;
    }
    return true;
}

std::string join_path_native(const std::string &dir, const std::string &leaf) {
    if (dir.empty()) return leaf;
    const char last = dir.back();
#ifdef _WIN32
    const char sep = '\\';
#else
    const char sep = '/';
#endif
    if (last == '/' || last == '\\') return dir + leaf;
    return dir + sep + leaf;
}

bool is_secret_opt_key(const std::string &k) {
    const std::string lk = to_lower_ascii(k);
    return lk == "password" || lk == "passphrase";
}

} // namespace

bool is_sftp_uri(const std::string &spec) noexcept {
    if (spec.size() < 7) return false;
    return std::tolower(static_cast<unsigned char>(spec[0])) == 's' &&
           std::tolower(static_cast<unsigned char>(spec[1])) == 'f' &&
           std::tolower(static_cast<unsigned char>(spec[2])) == 't' &&
           std::tolower(static_cast<unsigned char>(spec[3])) == 'p' &&
           spec[4] == ':' && spec[5] == '/' && spec[6] == '/';
}

bool is_sftp_uri_w(const std::wstring &spec) noexcept {
    if (spec.size() < 7) return false;
    auto lower_w = [](wchar_t c) -> wchar_t {
        return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
    };
    return lower_w(spec[0]) == L's' &&
           lower_w(spec[1]) == L'f' &&
           lower_w(spec[2]) == L't' &&
           lower_w(spec[3]) == L'p' &&
           spec[4] == L':' && spec[5] == L'/' && spec[6] == L'/';
}

std::string detect_user_home_dir() {
#ifdef _WIN32
    std::string home = get_env_utf8("USERPROFILE");
    if (!home.empty()) return home;
    std::string drive = get_env_utf8("HOMEDRIVE");
    std::string path = get_env_utf8("HOMEPATH");
    if (!drive.empty() && !path.empty()) return drive + path;
    return get_env_utf8("HOME");
#else
    return get_env_utf8("HOME");
#endif
}

std::string detect_current_username() {
#ifdef _WIN32
    std::string u = get_env_utf8("USERNAME");
    if (!u.empty()) return u;
    return get_env_utf8("USER");
#else
    std::string u = get_env_utf8("USER");
    if (!u.empty()) return u;
    return get_env_utf8("LOGNAME");
#endif
}

std::string expand_user_tilde(const std::string &path, const std::string &home_dir) {
    if (path.empty() || path[0] != '~') return path;
    if (path.size() > 1 && path[1] != '/' && path[1] != '\\') return path;
    const std::string home = home_dir.empty() ? detect_user_home_dir() : home_dir;
    if (home.empty()) return path;
    if (path.size() == 1) return home;
    std::string rest = path.substr(2);
#ifdef _WIN32
    for (char &c : rest) {
        if (c == '/') c = '\\';
    }
#endif
    return join_path_native(home, rest);
}

bool normalize_sshfs_target_to_sftp_uri(
    const std::string &target,
    std::string *out_uri,
    std::string *error_out) {
    if (target.empty() || has_control_chars(target)) {
        if (error_out) *error_out = "sshfs target is empty or contains control characters";
        return false;
    }
    if (is_sftp_uri(target)) {
        if (out_uri) *out_uri = target;
        return true;
    }
    // Reject other URL schemes (http://, file://, etc.)
    if (target.find("://") != std::string::npos) {
        if (error_out) *error_out = "unsupported URI scheme (expected sftp:// or [user@]host:/path)";
        return false;
    }
    // Reject Windows drive paths like "C:\foo" or "C:/foo" or UNC "\\server\share"
    if (target.size() >= 2 &&
        std::isalpha(static_cast<unsigned char>(target[0])) &&
        target[1] == ':' &&
        (target.size() == 2 || target[2] == '\\' || target[2] == '/')) {
        if (error_out) *error_out = "target looks like a local Windows path, not an SSH host";
        return false;
    }
    if (target[0] == '/' || target[0] == '\\') {
        if (error_out) *error_out = "target looks like a local path, not an SSH host";
        return false;
    }

    // Split [user@]host[:path] where IPv6 is enclosed in [...]
    std::string authority;
    std::string path_part;
    size_t colon_pos = std::string::npos;
    const size_t at_pos = target.find('@');
    const size_t host_start = (at_pos == std::string::npos) ? 0 : at_pos + 1;
    if (host_start < target.size() && target[host_start] == '[') {
        const size_t rbr = target.find(']', host_start);
        if (rbr == std::string::npos) {
            if (error_out) *error_out = "unterminated IPv6 bracket in sshfs target";
            return false;
        }
        if (rbr + 1 < target.size() && target[rbr + 1] == ':') {
            colon_pos = rbr + 1;
        }
    } else {
        colon_pos = target.find(':', host_start);
    }

    if (colon_pos == std::string::npos) {
        // Bare "user@host" or "host" -> remote home
        authority = target;
        path_part = "";
    } else {
        authority = target.substr(0, colon_pos);
        path_part = target.substr(colon_pos + 1);
    }

    if (authority.empty() || authority.size() == host_start) {
        if (error_out) *error_out = "missing host in sshfs target";
        return false;
    }

    std::string uri = "sftp://" + authority;
    if (!path_part.empty()) {
        if (path_part[0] == '/') {
            uri += path_part;
        } else if (path_part == "~" || path_part.rfind("~/", 0) == 0) {
            uri += "/" + path_part;
        } else {
            // Relative to remote home, same as sshfs "host:subdir"
            uri += "/~/" + path_part;
        }
    }
    if (out_uri) *out_uri = std::move(uri);
    return true;
}

void apply_ssh_config_text(
    const std::string &config_text,
    const std::string &home_dir,
    SftpUriSpec *spec) {
    if (!spec || spec->raw_host.empty()) return;

    const std::string local_user = detect_current_username();
    std::istringstream iss(config_text);
    std::string line;
    bool in_matching_block = true; // Directives before any Host apply globally in OpenSSH
    bool set_hostname = false;
    bool set_user = spec->user_explicit;
    bool set_port = spec->port_explicit;
    bool set_identity = spec->key_explicit;
    bool set_known_hosts = spec->known_hosts_explicit;
    bool set_strict = spec->strict_host_key_explicit;
    bool set_timeout = spec->timeout_explicit;
    bool set_keepalive = spec->keepalive_explicit;

    size_t line_count = 0;
    while (std::getline(iss, line) && ++line_count <= 10000) {
        std::string trimmed = trim_ascii(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;

        // Split keyword and argument (supports "Key Value" or "Key=Value")
        size_t sep = 0;
        while (sep < trimmed.size() &&
               trimmed[sep] != ' ' && trimmed[sep] != '\t' && trimmed[sep] != '=') {
            ++sep;
        }
        const std::string key = to_lower_ascii(trimmed.substr(0, sep));
        size_t val_pos = sep;
        while (val_pos < trimmed.size() &&
               (trimmed[val_pos] == ' ' || trimmed[val_pos] == '\t' || trimmed[val_pos] == '=')) {
            ++val_pos;
        }
        std::string val = trim_ascii(trimmed.substr(val_pos));
        if (key.empty() || val.empty()) continue;

        if (key == "host") {
            std::vector<std::string> patterns;
            std::istringstream pss(val);
            std::string tok;
            while (pss >> tok) {
                if (!tok.empty() && tok[0] == '#') break;
                patterns.push_back(unquote_value(tok));
            }
            in_matching_block = host_matches_patterns(patterns, spec->raw_host);
            continue;
        }
        if (key == "match") {
            // Conservative: stop matching on complex Match blocks
            in_matching_block = false;
            continue;
        }
        if (!in_matching_block) continue;

        val = unquote_value(val);
        if (key == "hostname" && !set_hostname) {
            const std::string resolved = expand_ssh_tokens(
                val, home_dir, spec->raw_host,
                spec->user.empty() ? local_user : spec->user, local_user);
            if (!resolved.empty() && !has_control_chars(resolved)) {
                spec->host = resolved;
                set_hostname = true;
            }
        } else if (key == "user" && !set_user) {
            if (!has_control_chars(val)) {
                spec->user = val;
                set_user = true;
            }
        } else if (key == "port" && !set_port) {
            uint32_t p = 0;
            if (parse_u32_range(val, 1, 65535, &p)) {
                spec->port = static_cast<uint16_t>(p);
                set_port = true;
            }
        } else if (key == "identityfile" && !set_identity) {
            const std::string expanded = expand_ssh_tokens(
                val, home_dir, spec->raw_host,
                spec->user.empty() ? local_user : spec->user, local_user);
            if (!expanded.empty() && !has_control_chars(expanded)) {
                spec->key_path = expanded;
                set_identity = true;
            }
        } else if (key == "userknownhostsfile" && !set_known_hosts) {
            // Take first path token if multiple space-separated paths are listed
            std::istringstream vss(val);
            std::string first_kh;
            if (vss >> first_kh) {
                const std::string expanded = expand_ssh_tokens(
                    unquote_value(first_kh), home_dir, spec->raw_host,
                    spec->user.empty() ? local_user : spec->user, local_user);
                if (!expanded.empty() && !has_control_chars(expanded)) {
                    spec->known_hosts_path = expanded;
                    set_known_hosts = true;
                }
            }
        } else if (key == "stricthostkeychecking" && !set_strict) {
            bool ok = false;
            const std::string norm = normalize_strict_host_key(val, &ok);
            if (ok) {
                spec->strict_host_key = norm;
                set_strict = true;
            }
        } else if (key == "connecttimeout" && !set_timeout) {
            uint32_t t = 0;
            if (parse_u32_range(val, 2, 120, &t)) {
                spec->timeout_sec = t;
                set_timeout = true;
            }
        } else if (key == "serveraliveinterval" && !set_keepalive) {
            uint32_t ka = 0;
            if (parse_u32_range(val, 0, 600, &ka)) {
                spec->keepalive_sec = ka;
                set_keepalive = true;
            }
        }
    }
}

bool parse_sftp_uri(
    const std::string &spec,
    SftpUriSpec *out,
    std::string *error_out,
    bool apply_env_and_ssh_config) {
    if (!out) return false;
    *out = SftpUriSpec{};

    if (!is_sftp_uri(spec)) {
        if (error_out) *error_out = "sftp uri: must start with sftp://";
        return false;
    }
    if (has_control_chars(spec)) {
        if (error_out) *error_out = "sftp uri: control characters rejected";
        return false;
    }

    // 1. Strip trailing PlyFS #backend= / #opt=k=v specifiers (reverse order, matching format_probe)
    std::string base = spec;
    std::vector<std::pair<std::string, std::string>> hash_opts;
    for (;;) {
        const size_t hash_pos = base.rfind('#');
        if (hash_pos == std::string::npos || hash_pos < 7) break;
        const std::string frag = base.substr(hash_pos + 1);
        if (frag.rfind("opt=", 0) == 0) {
            const std::string kv = frag.substr(4);
            const size_t eq = kv.find('=');
            if (eq == std::string::npos || eq == 0) {
                if (error_out) *error_out = "sftp uri: malformed #opt= specifier";
                return false;
            }
            hash_opts.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
            base.resize(hash_pos);
        } else if (frag.rfind("backend=", 0) == 0) {
            const std::string bk = to_lower_ascii(frag.substr(8));
            if (bk != "sftp") {
                if (error_out) *error_out = "sftp uri: incompatible #backend=" + bk;
                return false;
            }
            base.resize(hash_pos);
        } else {
            break;
        }
    }
    std::reverse(hash_opts.begin(), hash_opts.end());

    // 2. Strip optional query string (?k=v&...)
    std::vector<std::pair<std::string, std::string>> query_opts;
    const size_t qpos = base.find('?', 7);
    if (qpos != std::string::npos) {
        const std::string qstr = base.substr(qpos + 1);
        base.resize(qpos);
        size_t pos = 0;
        while (pos < qstr.size()) {
            size_t amp = qstr.find('&', pos);
            if (amp == std::string::npos) amp = qstr.size();
            const std::string pair = qstr.substr(pos, amp - pos);
            if (!pair.empty()) {
                const size_t eq = pair.find('=');
                if (eq == std::string::npos || eq == 0) {
                    if (error_out) *error_out = "sftp uri: malformed query option";
                    return false;
                }
                std::string k, v;
                if (!percent_decode(pair.substr(0, eq), &k) ||
                    !percent_decode(pair.substr(eq + 1), &v)) {
                    if (error_out) *error_out = "sftp uri: invalid percent-encoding in query";
                    return false;
                }
                query_opts.emplace_back(std::move(k), std::move(v));
            }
            pos = amp + 1;
        }
    }

    // 3. Split authority and path after "sftp://"
    const std::string rest = base.substr(7);
    const size_t slash = rest.find('/');
    const std::string authority = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    std::string raw_path = (slash == std::string::npos) ? std::string() : rest.substr(slash);

    if (authority.empty()) {
        if (error_out) *error_out = "sftp uri: missing host";
        return false;
    }

    // 4. Parse [user[:password]@]host[:port]
    std::string hostport = authority;
    const size_t at = authority.rfind('@');
    if (at != std::string::npos) {
        const std::string userinfo = authority.substr(0, at);
        hostport = authority.substr(at + 1);
        const size_t colon = userinfo.find(':');
        std::string enc_user = (colon == std::string::npos) ? userinfo : userinfo.substr(0, colon);
        if (!percent_decode(enc_user, &out->user) || out->user.empty()) {
            if (error_out) *error_out = "sftp uri: invalid or empty username";
            return false;
        }
        out->user_explicit = true;
        if (colon != std::string::npos) {
            if (!percent_decode(userinfo.substr(colon + 1), &out->password)) {
                if (error_out) *error_out = "sftp uri: invalid percent-encoding in password";
                return false;
            }
        }
    }

    if (hostport.empty()) {
        if (error_out) *error_out = "sftp uri: missing host";
        return false;
    }

    std::string host_raw;
    std::string port_str;
    if (hostport[0] == '[') {
        const size_t rbr = hostport.find(']');
        if (rbr == std::string::npos) {
            if (error_out) *error_out = "sftp uri: unterminated IPv6 literal";
            return false;
        }
        host_raw = hostport.substr(1, rbr - 1);
        if (rbr + 1 < hostport.size()) {
            if (hostport[rbr + 1] != ':') {
                if (error_out) *error_out = "sftp uri: unexpected characters after IPv6 literal";
                return false;
            }
            port_str = hostport.substr(rbr + 2);
        }
    } else {
        const size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            host_raw = hostport.substr(0, colon);
            port_str = hostport.substr(colon + 1);
        } else {
            host_raw = hostport;
        }
    }

    if (!percent_decode(host_raw, &out->raw_host) || out->raw_host.empty()) {
        if (error_out) *error_out = "sftp uri: empty or invalid host";
        return false;
    }
    if (out->raw_host.find('/') != std::string::npos ||
        out->raw_host.find('\\') != std::string::npos ||
        out->raw_host.find(' ') != std::string::npos) {
        if (error_out) *error_out = "sftp uri: invalid characters in host";
        return false;
    }
    out->host = out->raw_host;

    if (!port_str.empty()) {
        uint32_t p = 0;
        if (!parse_u32_range(port_str, 1, 65535, &p)) {
            if (error_out) *error_out = "sftp uri: invalid port '" + port_str + "' (must be 1..65535)";
            return false;
        }
        out->port = static_cast<uint16_t>(p);
        out->port_explicit = true;
    }

    // 5. Decode and normalize remote path
    if (!raw_path.empty()) {
        std::string decoded_path;
        if (!percent_decode(raw_path, &decoded_path)) {
            if (error_out) *error_out = "sftp uri: invalid percent-encoding in path";
            return false;
        }
        if (has_control_chars(decoded_path)) {
            if (error_out) *error_out = "sftp uri: control characters in path";
            return false;
        }
        // "/~" or "/~/sub" maps to remote home "~" or "~/sub" (OpenSSH sftp URL convention)
        if (decoded_path == "/~" || decoded_path == "/~/") {
            out->remote_path = "~";
        } else if (decoded_path.rfind("/~/", 0) == 0) {
            out->remote_path = "~/" + decoded_path.substr(3);
        } else {
            // Collapse redundant trailing slashes (keep single "/")
            while (decoded_path.size() > 1 && decoded_path.back() == '/') {
                decoded_path.pop_back();
            }
            out->remote_path = std::move(decoded_path);
        }
    }

    // 6. Apply query options, then #opt= options (#opt= takes precedence)
    for (const auto &kv : query_opts) {
        if (!apply_option_kv(kv.first, kv.second, out, error_out)) return false;
    }
    for (const auto &kv : hash_opts) {
        if (!apply_option_kv(kv.first, kv.second, out, error_out)) return false;
    }

    // 7. Apply ~/.ssh/config and environment defaults (user/key/password/known_hosts)
    if (apply_env_and_ssh_config) {
        const std::string home = detect_user_home_dir();

        // Read ~/.ssh/config unless explicitly disabled ("none")
        if (to_lower_ascii(out->ssh_config_path) != "none") {
            std::string cfg_path = out->ssh_config_path.empty()
                ? (!home.empty() ? join_path_native(join_path_native(home, ".ssh"), "config") : "")
                : expand_user_tilde(out->ssh_config_path, home);
            if (!cfg_path.empty()) {
                std::ifstream ifs(cfg_path, std::ios::binary);
                if (ifs.is_open()) {
                    ifs.seekg(0, std::ios::end);
                    const std::streamoff sz = ifs.tellg();
                    if (sz > 0 && sz <= 1024 * 1024) {
                        ifs.seekg(0, std::ios::beg);
                        std::string text(static_cast<size_t>(sz), '\0');
                        if (ifs.read(&text[0], sz)) {
                            apply_ssh_config_text(text, home, out);
                        }
                    }
                }
            }
        }

        if (out->user.empty()) {
            out->user = detect_current_username();
        }
        if (out->key_path.empty()) {
            const std::string env_key = get_env_utf8("PLYFS_SFTP_KEY");
            if (!env_key.empty()) out->key_path = env_key;
        }
        if (!out->key_path.empty()) {
            out->key_path = expand_user_tilde(out->key_path, home);
        }
        if (out->passphrase.empty()) {
            out->passphrase = get_env_utf8("PLYFS_SFTP_PASSPHRASE");
        }
        if (out->password.empty()) {
            out->password = get_env_utf8("PLYFS_SFTP_PASSWORD");
        }
        if (out->known_hosts_path.empty() && !home.empty()) {
            out->known_hosts_path = join_path_native(join_path_native(home, ".ssh"), "known_hosts");
        } else if (!out->known_hosts_path.empty()) {
            out->known_hosts_path = expand_user_tilde(out->known_hosts_path, home);
        }
    }

    return true;
}

std::string redact_sftp_spec(const std::string &spec) {
    if (!is_sftp_uri(spec)) return spec;
    std::string out = spec;

    // 1. Redact user:password@ in authority
    const size_t auth_start = 7;
    size_t auth_end = out.find_first_of("/?#", auth_start);
    if (auth_end == std::string::npos) auth_end = out.size();
    const size_t at = out.rfind('@', auth_end - 1);
    if (at != std::string::npos && at >= auth_start) {
        const size_t colon = out.find(':', auth_start);
        if (colon != std::string::npos && colon < at) {
            out.replace(colon + 1, at - colon - 1, "***");
        }
    }

    // 2. Redact #opt=password=... and #opt=passphrase=...
    size_t pos = 0;
    while ((pos = out.find("#opt=", pos)) != std::string::npos) {
        const size_t key_start = pos + 5;
        size_t next_hash = out.find('#', key_start);
        if (next_hash == std::string::npos) next_hash = out.size();
        const size_t eq = out.find('=', key_start);
        if (eq != std::string::npos && eq < next_hash) {
            const std::string k = out.substr(key_start, eq - key_start);
            if (is_secret_opt_key(k)) {
                out.replace(eq + 1, next_hash - eq - 1, "***");
                pos = eq + 4;
                continue;
            }
        }
        pos = next_hash;
    }

    // 3. Redact ?password=... / &passphrase=...
    const size_t qpos = out.find('?', 7);
    if (qpos != std::string::npos) {
        size_t qend = out.find('#', qpos);
        if (qend == std::string::npos) qend = out.size();
        size_t cur = qpos + 1;
        while (cur < qend) {
            size_t amp = out.find('&', cur);
            if (amp == std::string::npos || amp > qend) amp = qend;
            const size_t eq = out.find('=', cur);
            if (eq != std::string::npos && eq < amp) {
                const std::string k = out.substr(cur, eq - cur);
                if (is_secret_opt_key(k)) {
                    const size_t old_len = amp - eq - 1;
                    out.replace(eq + 1, old_len, "***");
                    qend = qend - old_len + 3;
                    cur = eq + 4;
                    if (cur < qend && out[cur] == '&') ++cur;
                    continue;
                }
            }
            cur = amp + 1;
        }
    }

    return out;
}

std::wstring redact_sftp_spec_w(const std::wstring &spec) {
    if (!is_sftp_uri_w(spec)) return spec;
#ifdef _WIN32
    int ulen = WideCharToMultiByte(CP_UTF8, 0, spec.data(), static_cast<int>(spec.size()),
                                   nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) return spec;
    std::string utf8(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, spec.data(), static_cast<int>(spec.size()),
                        &utf8[0], ulen, nullptr, nullptr);
    const std::string redacted = redact_sftp_spec(utf8);
    int wlen = MultiByteToWideChar(CP_UTF8, 0, redacted.data(), static_cast<int>(redacted.size()),
                                   nullptr, 0);
    if (wlen <= 0) return spec;
    std::wstring out(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, redacted.data(), static_cast<int>(redacted.size()),
                        &out[0], wlen);
    return out;
#else
    std::string ascii(spec.begin(), spec.end());
    std::string r = redact_sftp_spec(ascii);
    return std::wstring(r.begin(), r.end());
#endif
}

} // namespace sftp_backend
