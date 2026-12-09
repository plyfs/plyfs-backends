#include "block_image_port.h"
#include "io_diagnostics.h"

#include <algorithm>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace unionfs_backends {

namespace {

std::string wstring_to_utf8(const std::wstring &ws) {
    std::string out;
#ifdef _WIN32
    if (ws.empty()) return out;
    int len = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len > 0) {
        out.resize(static_cast<size_t>(len));
        WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                            out.data(), len, nullptr, nullptr);
    }
#else
    for (wchar_t ch : ws) {
        uint32_t cp = static_cast<uint32_t>(ch);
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
#endif
    return out;
}

} // namespace

FileBlockImagePort::FileBlockImagePort(const std::wstring &path, bool readonly)
    : utf8_path_(wstring_to_utf8(path)), readonly_(readonly) {
#ifdef _WIN32
    const DWORD access = readonly_ ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE);
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    HANDLE h = CreateFileW(path.c_str(), access, share, nullptr,
                           OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(h, &sz) && sz.QuadPart >= 0) {
            handle_ = h;
            size_ = static_cast<uint64_t>(sz.QuadPart);
            open_ = true;
        } else {
            CloseHandle(h);
        }
    }
#else
    const int flags = (readonly_ ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    fd_ = ::open(utf8_path_.c_str(), flags);
    if (fd_ >= 0) {
        struct stat st{};
        if (::fstat(fd_, &st) == 0 && st.st_size >= 0) {
            size_ = static_cast<uint64_t>(st.st_size);
            open_ = true;
        } else {
            ::close(fd_);
            fd_ = -1;
        }
    }
#endif
}

FileBlockImagePort::FileBlockImagePort(const std::string &utf8_path, bool readonly)
    : utf8_path_(utf8_path), readonly_(readonly) {
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8_path.data(),
                                   static_cast<int>(utf8_path.size()), nullptr, 0);
    std::wstring wp(static_cast<size_t>(std::max(0, wlen)), L'\0');
    if (wlen > 0) {
        MultiByteToWideChar(CP_UTF8, 0, utf8_path.data(),
                            static_cast<int>(utf8_path.size()), wp.data(), wlen);
    }
    const DWORD access = readonly_ ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE);
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    HANDLE h = CreateFileW(wp.c_str(), access, share, nullptr,
                           OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(h, &sz) && sz.QuadPart >= 0) {
            handle_ = h;
            size_ = static_cast<uint64_t>(sz.QuadPart);
            open_ = true;
        } else {
            CloseHandle(h);
        }
    }
#else
    const int flags = (readonly_ ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    fd_ = ::open(utf8_path_.c_str(), flags);
    if (fd_ >= 0) {
        struct stat st{};
        if (::fstat(fd_, &st) == 0 && st.st_size >= 0) {
            size_ = static_cast<uint64_t>(st.st_size);
            open_ = true;
        } else {
            ::close(fd_);
            fd_ = -1;
        }
    }
#endif
}

FileBlockImagePort::~FileBlockImagePort() {
    std::lock_guard<std::mutex> lk(mu_);
#ifdef _WIN32
    if (handle_) {
        if (open_ && !readonly_)
            FlushFileBuffers(static_cast<HANDLE>(handle_));
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
#else
    if (fd_ >= 0) {
        if (open_ && !readonly_)
            ::fsync(fd_);
        ::close(fd_);
        fd_ = -1;
    }
#endif
    open_ = false;
}

bool FileBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!open_) return false;
    if (size == 0) return true;
    ScopedLogicalReadTracker io_tracker;
#ifdef _WIN32
    std::lock_guard<std::mutex> lk(mu_);
    HANDLE h = static_cast<HANDLE>(handle_);
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN))
        return false;
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, 64u * 1024u * 1024u));
        DWORD rd = 0;
        if (!ReadFile(h, dst + done, chunk, &rd, nullptr) || rd == 0)
            return false;
        done += rd;
    }
    global_io_diagnostics().record_backend_fetch(done);
    io_tracker.commit(size);
    return true;
#else
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        ssize_t n = ::pread(fd_, dst + done, size - done, static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    global_io_diagnostics().record_backend_fetch(done);
    io_tracker.commit(size);
    return true;
#endif
}

bool FileBlockImagePort::pwrite(const void *buf, size_t size, uint64_t offset) {
    if (!open_ || readonly_) return false;
    if (size == 0) return true;
    std::lock_guard<std::mutex> lk(mu_);
#ifdef _WIN32
    HANDLE h = static_cast<HANDLE>(handle_);
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN))
        return false;
    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, 64u * 1024u * 1024u));
        DWORD wr = 0;
        if (!WriteFile(h, src + done, chunk, &wr, nullptr) || wr != chunk)
            return false;
        done += wr;
    }
    if (offset + done > size_) size_ = offset + done;
    return true;
#else
    const uint8_t *src = static_cast<const uint8_t *>(buf);
    size_t done = 0;
    while (done < size) {
        ssize_t n = ::pwrite(fd_, src + done, size - done, static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    if (offset + done > size_) size_ = offset + done;
    return true;
#endif
}

bool FileBlockImagePort::flush() {
    if (!open_) return false;
    if (readonly_) return true;
    std::lock_guard<std::mutex> lk(mu_);
#ifdef _WIN32
    return FlushFileBuffers(static_cast<HANDLE>(handle_)) != FALSE;
#else
    return ::fsync(fd_) == 0;
#endif
}

SectionBlockImagePort::SectionBlockImagePort(void *verified_readonly_section,
                                             uint64_t size,
                                             std::string debug_name)
    : debug_name_(std::move(debug_name)) {
#ifdef _WIN32
    if (!verified_readonly_section || size == 0)
        return;
    const SIZE_T map_bytes = static_cast<SIZE_T>(size);
    if (static_cast<uint64_t>(map_bytes) != size)
        return;
    void *mapped = MapViewOfFile(static_cast<HANDLE>(verified_readonly_section),
                                 FILE_MAP_READ, 0, 0, map_bytes);
    if (!mapped)
        return;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(mapped, &mbi, sizeof(mbi)) == 0 || mbi.RegionSize < map_bytes) {
        UnmapViewOfFile(mapped);
        return;
    }
    view_ = static_cast<const uint8_t *>(mapped);
    size_ = size;
#else
    (void)verified_readonly_section;
    (void)size;
#endif
}

SectionBlockImagePort::~SectionBlockImagePort() {
#ifdef _WIN32
    if (view_) {
        UnmapViewOfFile(view_);
        view_ = nullptr;
    }
#endif
    size_ = 0;
}

bool SectionBlockImagePort::pread(void *buf, size_t size, uint64_t offset) {
    if (!view_) return false;
    if (size == 0) return true;
    if (offset > size_ || size > size_ - offset)
        return false;
    ScopedLogicalReadTracker io_tracker;
    std::memcpy(buf, view_ + offset, size);
    global_io_diagnostics().record_backend_fetch(size);
    io_tracker.commit(size);
    return true;
}

bool SectionBlockImagePort::pwrite(const void *, size_t, uint64_t) {
    return false;
}

} // namespace unionfs_backends
