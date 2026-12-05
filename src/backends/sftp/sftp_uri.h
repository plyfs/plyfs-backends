/**
 * @file sftp_uri.h
 * @brief Pure MIT SFTP URI / OpenSSH config / sshfs-target parser & redactor.
 *
 * Zero network or libssh2 dependencies — safe to link into CLI, format_probe,
 * and unit tests without pulling libssh2.
 */

#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace sftp_backend {

struct SftpUriSpec {
    std::string raw_host;        // Host/alias as written in URI
    std::string host;            // Effective TCP hostname (after ~/.ssh/config HostName)
    uint16_t port = 22;
    bool port_explicit = false;
    std::string user;
    bool user_explicit = false;
    std::string remote_path;     // Normalized POSIX path ("" or "~" = remote home, "/..." = absolute)

    // Credentials & SSH options (never echoed in logs/errors)
    std::string password;
    std::string key_path;
    std::string passphrase;
    std::string known_hosts_path;
    std::string strict_host_key = "accept-new"; // "yes" | "accept-new" | "no"
    std::string ssh_config_path;                // empty = default ~/.ssh/config, "none" = disable

    bool use_agent = true;
    bool follow_symlinks = true;
    bool read_only = true;       // Read-only by default; enabled via #opt=rw=1 or #opt=mode=rw
    uint32_t pool_size = 4;       // 1..8
    uint32_t meta_ttl_sec = 10;   // 0..3600
    uint32_t block_kb = 64;       // 4..1024
    uint32_t cache_mb = 32;       // 0..512
    uint32_t timeout_sec = 15;    // 2..120
    uint32_t keepalive_sec = 30;  // 0..600

    // Tracks which fields were explicitly overridden by CLI/URI options so ~/.ssh/config won't clobber them
    bool key_explicit = false;
    bool known_hosts_explicit = false;
    bool strict_host_key_explicit = false;
    bool timeout_explicit = false;
    bool keepalive_explicit = false;
};

/// Case-insensitive check for "sftp://" prefix (UTF-8).
bool is_sftp_uri(const std::string &spec) noexcept;

/// Case-insensitive check for L"sftp://" prefix (UTF-16).
bool is_sftp_uri_w(const std::wstring &spec) noexcept;

/// Normalize sshfs-style target ("user@host:/path", "host:/path", "[::1]:/path")
/// or existing "sftp://..." into a canonical "sftp://..." URI.
/// Returns false for local paths (e.g. "C:\foo", "/tmp/foo") or malformed specs.
bool normalize_sshfs_target_to_sftp_uri(
    const std::string &target,
    std::string *out_uri,
    std::string *error_out = nullptr);

/// Parse "sftp://[user[:pass]@]host[:port][/path][?k=v][#opt=k=v...]" and optional
/// extra options, optionally applying ~/.ssh/config and environment defaults.
bool parse_sftp_uri(
    const std::string &spec,
    SftpUriSpec *out,
    std::string *error_out = nullptr,
    bool apply_env_and_ssh_config = true);

/// Apply OpenSSH config content (already read into string) to an SftpUriSpec
/// using OpenSSH first-match-wins semantics. Exposed for deterministic unit testing.
void apply_ssh_config_text(
    const std::string &config_text,
    const std::string &home_dir,
    SftpUriSpec *spec);

/// Expand leading "~" or "~/" using home_dir (or current user's home if empty).
std::string expand_user_tilde(const std::string &path, const std::string &home_dir = "");

/// Return current user's home directory in UTF-8 (USERPROFILE / HOME).
std::string detect_user_home_dir();

/// Return current OS username in UTF-8 (USERNAME / USER).
std::string detect_current_username();

/// Redact password / passphrase from an SFTP URI or #opt= string for safe logging.
std::string redact_sftp_spec(const std::string &spec);
std::wstring redact_sftp_spec_w(const std::wstring &spec);

} // namespace sftp_backend
