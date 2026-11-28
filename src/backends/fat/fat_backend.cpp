#include "fat_backend.h"

FatBackend::FatBackend(const std::wstring &image_path, bool readonly)
    : image_(std::make_unique<fat_backend::Fat32Image>(image_path, readonly)) {}

FatBackend::~FatBackend() = default;

bool FatBackend::is_loaded() const noexcept {
    return image_ && image_->is_loaded();
}

int FatBackend::stat(const std::wstring &path, FileStat *out) {
    return image_->stat(path, out);
}

int FatBackend::open(const std::wstring &path, FileHandle *out, bool writeable) {
    fat_backend::FatOpenHandle *h = nullptr;
    int rc = image_->open(path, &h, writeable);
    if (rc == 0 && out) {
        *out = static_cast<FileHandle>(h);
    }
    return rc;
}

int FatBackend::create(const std::wstring &path, uint32_t file_attributes, FileHandle *out) {
    fat_backend::FatOpenHandle *h = nullptr;
    int rc = image_->create(path, file_attributes, &h);
    if (rc == 0 && out) {
        *out = static_cast<FileHandle>(h);
    }
    return rc;
}

int FatBackend::read(FileHandle fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    return image_->read(static_cast<fat_backend::FatOpenHandle *>(fh), buf, size, offset, bytes_read);
}

int FatBackend::write(FileHandle fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) {
    return image_->write(static_cast<fat_backend::FatOpenHandle *>(fh), buf, size, offset, bytes_written);
}

int FatBackend::close(FileHandle fh) {
    return image_->close(static_cast<fat_backend::FatOpenHandle *>(fh));
}

int FatBackend::readdir(const std::wstring &path, std::vector<DirEntry> *out) {
    return image_->readdir(path, out);
}

int FatBackend::mkdir(const std::wstring &path) {
    return image_->mkdir(path);
}

int FatBackend::unlink(const std::wstring &path) {
    return image_->unlink(path);
}

int FatBackend::rmdir(const std::wstring &path) {
    return image_->rmdir(path);
}

int FatBackend::rename(const std::wstring &from, const std::wstring &to) {
    return image_->rename(from, to);
}

bool FatBackend::is_readonly() const {
    return image_->is_readonly();
}

std::wstring FatBackend::base_path() const {
    return image_->image_path();
}

int FatBackend::create_sparse(const std::wstring &, uint64_t, uint32_t, FileHandle *) {
    return ENOTSUP;
}

int FatBackend::query_block(const std::wstring &, uint64_t, bool *) {
    return ENOTSUP;
}

int FatBackend::mark_block(const std::wstring &, uint64_t) {
    return ENOTSUP;
}

int FatBackend::snapshot(const std::wstring &, const std::wstring &) {
    return ENOTSUP;
}

int FatBackend::rollback(const std::wstring &, const std::wstring &) {
    return ENOTSUP;
}
