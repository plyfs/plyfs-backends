#pragma once

/**
 * @file network_url_auth.h
 * @brief Pure-MIT multi-protocol URL detection, Basic/Bearer WebDAV auth, and
 *        self-contained RFC 6234 SHA-256 / RFC 2104 HMAC-SHA256 / AWS SigV4
 *        request signing for unified 3-tier HTTP sparse cache reuse.
 */

#include "http_range_port.h"

#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace unionfs_backends {

bool is_webdav_url(const std::wstring &path) noexcept;
bool is_webdav_url_utf8(const std::string &path) noexcept;

bool is_s3_url(const std::wstring &path) noexcept;
bool is_s3_url_utf8(const std::string &path) noexcept;

bool is_ftp_url(const std::wstring &path) noexcept;
bool is_ftp_url_utf8(const std::string &path) noexcept;

bool is_remote_network_url(const std::wstring &path) noexcept;
bool is_remote_network_url_utf8(const std::string &path) noexcept;

/// Self-contained RFC 6234 SHA-256 & RFC 2104 HMAC-SHA256 + Base64 helpers.
std::array<uint8_t, 32> sha256_bytes(const void *data, size_t len) noexcept;
std::string sha256_hex(const std::string &data);
std::array<uint8_t, 32> hmac_sha256(const void *key, size_t key_len,
                                    const void *data, size_t data_len) noexcept;
std::string base64_encode(const std::string &raw);

struct S3SigV4Config {
    std::string access_key;
    std::string secret_key;
    std::string session_token;
    std::string region = "us-east-1";
    std::string service = "s3";
    std::string override_amz_date; // Optional fixed "YYYYMMDDTHHMMSSZ" for deterministic tests
};

/// Compute AWS Signature Version 4 headers (`x-amz-date`, `x-amz-content-sha256`,
/// optional `x-amz-security-token`, and `Authorization`) for an HTTP(S) URL.
std::vector<std::pair<std::string, std::string>> sign_aws_sigv4_request(
    const std::string &method,
    const std::string &http_url,
    const S3SigV4Config &cfg,
    const std::string &payload_sha256 = "UNSIGNED-PAYLOAD");

/// Resolve `http(s)://`, `dav(s)://`, `webdav(s)://`, or `s3://` into a concrete
/// HTTP(S) URL + populated `HttpRangeOptions` (Basic/Bearer auth or per-request
/// AWS SigV4 signer). Returns true on success.
bool resolve_http_family_url(const std::wstring &spec,
                             std::wstring *http_url_out,
                             HttpRangeOptions *opts_inout,
                             std::string *error_out = nullptr);

} // namespace unionfs_backends
