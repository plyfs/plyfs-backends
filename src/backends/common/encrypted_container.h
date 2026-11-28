#pragma once

/**
 * @file encrypted_container.h
 * @brief FA15.10 纯 MIT 加密块容器适配器（LUKS2 / VeraCrypt / BitLocker，只读解密，Windows CNG bcrypt.dll）。
 *
 * 密钥仅存放在 RAII 内存缓冲区 SecureKeyBuffer 中，清零采用 SecureZeroMemory，绝不落盘。
 */

#include "block_image_port.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace unionfs_backends {

/// 安全密钥缓冲区：析构或移动赋值后立即使用 SecureZeroMemory 擦除明文密钥材料。
class SecureKeyBuffer {
public:
    SecureKeyBuffer() noexcept = default;
    explicit SecureKeyBuffer(size_t len);
    SecureKeyBuffer(const uint8_t *data, size_t len);
    explicit SecureKeyBuffer(const std::string &utf8_secret);
    ~SecureKeyBuffer();

    SecureKeyBuffer(const SecureKeyBuffer &) = delete;
    SecureKeyBuffer &operator=(const SecureKeyBuffer &) = delete;

    SecureKeyBuffer(SecureKeyBuffer &&other) noexcept;
    SecureKeyBuffer &operator=(SecureKeyBuffer &&other) noexcept;

    void assign(const uint8_t *data, size_t len);
    void assign(const std::string &utf8_secret);
    void clear() noexcept;

    uint8_t *data() noexcept { return buf_.data(); }
    const uint8_t *data() const noexcept { return buf_.data(); }
    size_t size() const noexcept { return buf_.size(); }
    bool empty() const noexcept { return buf_.empty(); }

private:
    std::vector<uint8_t> buf_;
};

namespace crypto {

bool sha256(const uint8_t *data, size_t len, uint8_t out32[32]);
bool sha512(const uint8_t *data, size_t len, uint8_t out64[64]);

bool pbkdf2_hmac_sha256(const uint8_t *passphrase, size_t pass_len,
                        const uint8_t *salt, size_t salt_len,
                        uint64_t iterations,
                        uint8_t *out, size_t out_len);

bool pbkdf2_hmac_sha512(const uint8_t *passphrase, size_t pass_len,
                        const uint8_t *salt, size_t salt_len,
                        uint64_t iterations,
                        uint8_t *out, size_t out_len);

// AES-256-XTS (64-byte key: K1 || K2)，按 sector_size 分块并以 64-bit LE tweak_index 递增
bool aes_xts_256_crypt(const uint8_t key64[64],
                       bool encrypt,
                       uint64_t initial_tweak,
                       uint32_t sector_size,
                       const uint8_t *in,
                       uint8_t *out,
                       size_t len);

// AES-CBC (key_len = 16 or 32)
bool aes_cbc_crypt(const uint8_t *key, size_t key_len,
                   const uint8_t iv16[16],
                   bool encrypt,
                   const uint8_t *in,
                   uint8_t *out,
                   size_t len);

// AES-CCM AEAD (key_len = 16 or 32, nonce_len = 12, tag_len = 16)
bool aes_ccm_encrypt(const uint8_t *key, size_t key_len,
                     const uint8_t *nonce, size_t nonce_len,
                     const uint8_t *plain, size_t plain_len,
                     std::vector<uint8_t> *cipher_out,
                     uint8_t tag16[16]);

bool aes_ccm_decrypt(const uint8_t *key, size_t key_len,
                     const uint8_t *nonce, size_t nonce_len,
                     const uint8_t *cipher, size_t cipher_len,
                     const uint8_t tag16[16],
                     std::vector<uint8_t> *plain_out);

// LUKS1/LUKS2 Anti-Forensic Splitter / Merger（SHA-256 / SHA-512）
bool af_split(const uint8_t *master_key, size_t key_len,
              uint32_t stripes, bool use_sha512,
              const uint8_t *random_stripes,
              std::vector<uint8_t> *split_out);

bool af_merge(const uint8_t *split_data, size_t key_len,
              uint32_t stripes, bool use_sha512,
              std::vector<uint8_t> *master_out);

} // namespace crypto

// =========================================================================
// 1. LUKS2 只读解密块端口（PBKDF2-SHA256/512 + AF-Merge + AES-256-XTS）
// =========================================================================
class Luks2BlockImagePort final : public BlockImagePort {
public:
    Luks2BlockImagePort(std::unique_ptr<BlockImagePort> inner,
                        const SecureKeyBuffer &passphrase,
                        std::string *error_out = nullptr);
    ~Luks2BlockImagePort() override = default;

    static bool is_luks2(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && unlocked_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return payload_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    uint32_t sector_size() const noexcept { return sector_size_; }
    const std::string &uuid() const noexcept { return uuid_; }

private:
    std::unique_ptr<BlockImagePort> inner_;
    SecureKeyBuffer master_key_;
    uint64_t payload_offset_ = 0;
    uint64_t payload_size_ = 0;
    uint64_t initial_iv_tweak_ = 0;
    uint32_t sector_size_ = 512;
    std::string uuid_;
    std::mutex mu_;
    bool unlocked_ = false;
};

// =========================================================================
// 2. VeraCrypt 只读解密块端口（AES-256-XTS + PBKDF2-HMAC-SHA512/SHA256）
// =========================================================================
struct VeraCryptOptions {
    uint32_t pim = 0;
    std::string hash = "sha512";        // "sha512" | "sha256"
    uint32_t iterations_override = 0;   // 0 => 使用 VeraCrypt 标准 PIM/默认迭代次数
};

class VeraCryptBlockImagePort final : public BlockImagePort {
public:
    VeraCryptBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                            const SecureKeyBuffer &passphrase,
                            const VeraCryptOptions &opts = {},
                            std::string *error_out = nullptr);
    ~VeraCryptBlockImagePort() override = default;

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && unlocked_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return encrypted_area_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    uint32_t sector_size() const noexcept { return sector_size_; }

private:
    std::unique_ptr<BlockImagePort> inner_;
    SecureKeyBuffer master_key_;
    uint64_t encrypted_area_start_ = 0;
    uint64_t encrypted_area_size_ = 0;
    uint32_t sector_size_ = 512;
    std::mutex mu_;
    bool unlocked_ = false;
};

// =========================================================================
// 3. BitLocker (-FVE-FS-) 只读解密块端口（AES-CCM VMK/FVEK + AES-XTS-256 / AES-CBC）
// =========================================================================
class BitLockerBlockImagePort final : public BlockImagePort {
public:
    BitLockerBlockImagePort(std::unique_ptr<BlockImagePort> inner,
                            const SecureKeyBuffer &recovery_or_passphrase,
                            std::string *error_out = nullptr);
    ~BitLockerBlockImagePort() override = default;

    static bool is_bitlocker(BlockImagePort *inner);

    bool is_open() const noexcept override { return inner_ && inner_->is_open() && unlocked_; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return volume_size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

    uint32_t sector_size() const noexcept { return sector_size_; }

private:
    std::unique_ptr<BlockImagePort> inner_;
    SecureKeyBuffer fvek_;
    uint32_t fvek_cipher_ = 0x8004u; // 0x8004 = AES-XTS-256, 0x8003 = AES-256-CBC
    uint64_t payload_offset_ = 0;
    uint64_t volume_size_ = 0;
    uint32_t sector_size_ = 512;
    std::mutex mu_;
    bool unlocked_ = false;
};

} // namespace unionfs_backends
