/**
 * @file sftp_backend_plugin.cpp
 * @brief sftp-backend.dll plugin — Pure MIT / BSD-3-Clause libssh2 SFTP read-only backend.
 */

#include "sftp/sftp_fs.h"
#include "sftp/sftp_uri.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <cstdio>
#include <memory>
#include <string>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace {

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
#ifdef _WIN32
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &out[0], len, nullptr, nullptr);
    return out;
#else
    return std::string(w.begin(), w.end());
#endif
}

std::unique_ptr<Backend> create_sftp_backend(const std::wstring &path) {
    const std::string uri = wide_to_utf8(path);
    sftp_backend::SftpUriSpec spec;
    std::string parse_err;
    if (!sftp_backend::parse_sftp_uri(uri, &spec, &parse_err, true)) {
        std::fprintf(stderr, "sftp-backend: invalid URI (%s): %s\n",
                     sftp_backend::redact_sftp_spec(uri).c_str(),
                     parse_err.c_str());
        return nullptr;
    }

    auto fs = std::make_unique<sftp_backend::SftpFs>(spec);
    if (!fs->is_open()) {
        std::fprintf(stderr, "sftp-backend: connect failed (%s): %s\n",
                     sftp_backend::redact_sftp_spec(uri).c_str(),
                     fs->last_error().c_str());
        return nullptr;
    }

    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_sftp_uri(const std::wstring &path) {
    return sftp_backend::is_sftp_uri_w(path);
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "sftp";
    desc.plugin_dll = L"sftp-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_WRITABLE | BACKEND_CAP_REMOTE_SFTP;
    desc.creator = create_sftp_backend;
    desc.probe_path = probe_sftp_uri;
    desc.extensions = {};
    desc.probe_tier = ProbeTier::Transport;
    desc.probe_priority = 220;
    desc.options = {
        {"rw", BackendOptionType::Boolean, false, false, "false", {}, 0, 0, false,
         "Enable read-write SFTP mount (default false = read-only)"},
        {"ro", BackendOptionType::Boolean, false, false, "true", {}, 0, 0, false,
         "Force read-only SFTP mount (default true)"},
        {"mode", BackendOptionType::Enum, false, false, "ro",
         {"ro", "readonly", "rw", "readwrite"}, 0, 0, false,
         "Access mode (ro|readonly|rw|readwrite; default ro)"},
        {"key", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Path to SSH private key (OpenSSH IdentityFile)"},
        {"passphrase", BackendOptionType::Secret, false, true, "", {}, 0, 0, false,
         "Private key passphrase (or set PLYFS_SFTP_PASSPHRASE)"},
        {"password", BackendOptionType::Secret, false, true, "", {}, 0, 0, false,
         "SSH password (or set PLYFS_SFTP_PASSWORD)"},
        {"known_hosts", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Path to OpenSSH known_hosts file (default: ~/.ssh/known_hosts)"},
        {"strict_host_key", BackendOptionType::Enum, false, false, "accept-new",
         {"yes", "accept-new", "no"}, 0, 0, false,
         "Host key verification mode (yes|accept-new|no)"},
        {"ssh_config", BackendOptionType::String, false, false, "", {}, 0, 0, false,
         "Path to OpenSSH config file (default: ~/.ssh/config; 'none' to disable)"},
        {"agent", BackendOptionType::Boolean, false, false, "true", {}, 0, 0, false,
         "Enable ssh-agent authentication (OpenSSH named pipe / Pageant / SSH_AUTH_SOCK)"},
        {"follow_symlinks", BackendOptionType::Boolean, false, false, "true", {}, 0, 0, false,
         "Follow remote symlinks on stat/readdir"},
        {"pool_size", BackendOptionType::Integer, false, false, "4", {}, 1, 8, true,
         "Maximum concurrent SSH/SFTP sessions in pool (1..8)"},
        {"meta_ttl_sec", BackendOptionType::Integer, false, false, "10", {}, 0, 3600, true,
         "Directory/stat metadata cache TTL in seconds (0..3600)"},
        {"block_kb", BackendOptionType::Integer, false, false, "64", {}, 4, 1024, true,
         "Ranged read cache block size in KiB (4..1024)"},
        {"cache_mb", BackendOptionType::Integer, false, false, "32", {}, 0, 512, true,
         "In-memory block cache budget in MiB (0..512)"},
        {"timeout_sec", BackendOptionType::Integer, false, false, "15", {}, 2, 120, true,
         "TCP/SSH connect and I/O timeout in seconds (2..120)"},
        {"keepalive_sec", BackendOptionType::Integer, false, false, "30", {}, 0, 600, true,
         "SSH keepalive interval in seconds (0..600)"},
    };
    vfsbridge_register_backend_desc(desc);
}
