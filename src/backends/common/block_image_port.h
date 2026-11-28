#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace unionfs_backends {

/**
 * 跨平台可写块/镜像随机读写端口（FA14.04）。
 *
 * 为用户态 Linux 文件系统移植（ext2 / btrfs 等）提供统一的 pread / pwrite / flush / size
 * 原语，屏蔽 Win32 HANDLE 与 POSIX fd 差异。
 */
class BlockImagePort {
public:
    virtual ~BlockImagePort() = default;

    virtual bool is_open() const noexcept = 0;
    virtual bool is_readonly() const noexcept = 0;
    virtual uint64_t size() const noexcept = 0;
    virtual bool pread(void *buf, size_t size, uint64_t offset) = 0;
    virtual bool pwrite(const void *buf, size_t size, uint64_t offset) = 0;
    virtual bool flush() = 0;
};

class FileBlockImagePort final : public BlockImagePort {
public:
    explicit FileBlockImagePort(const std::wstring &path, bool readonly = false);
    explicit FileBlockImagePort(const std::string &utf8_path, bool readonly = false);
    ~FileBlockImagePort() override;

    FileBlockImagePort(const FileBlockImagePort &) = delete;
    FileBlockImagePort &operator=(const FileBlockImagePort &) = delete;

    bool is_open() const noexcept override { return open_; }
    bool is_readonly() const noexcept override { return readonly_; }
    uint64_t size() const noexcept override { return size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override;

    const std::string &utf8_path() const noexcept { return utf8_path_; }

private:
    std::string utf8_path_;
    bool readonly_ = false;
    bool open_ = false;
    uint64_t size_ = 0;
#ifdef _WIN32
    void *handle_ = nullptr;
#else
    int fd_ = -1;
#endif
    std::mutex mu_;
};

/**
 * FA14.05：基于预打开只读 Windows Section 句柄的内存映射块端口。
 *
 * 严格保持只读（is_readonly() == true，pwrite 明确返回 false），
 * 调用方在端口销毁前负责保持 Section 句柄生命周期；绝不按路径回退。
 */
class SectionBlockImagePort final : public BlockImagePort {
public:
    SectionBlockImagePort(void *verified_readonly_section,
                          uint64_t size,
                          std::string debug_name = {});
    ~SectionBlockImagePort() override;

    SectionBlockImagePort(const SectionBlockImagePort &) = delete;
    SectionBlockImagePort &operator=(const SectionBlockImagePort &) = delete;

    bool is_open() const noexcept override { return view_ != nullptr; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return size_; }
    bool pread(void *buf, size_t size, uint64_t offset) override;
    bool pwrite(const void *buf, size_t size, uint64_t offset) override;
    bool flush() override { return true; }

    const std::string &debug_name() const noexcept { return debug_name_; }

private:
    const uint8_t *view_ = nullptr;
    uint64_t size_ = 0;
    std::string debug_name_;
};

} // namespace unionfs_backends
