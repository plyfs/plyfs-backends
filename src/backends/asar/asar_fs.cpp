#include "asar_fs.h"

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <string_view>
#include <variant>

namespace asar_backend {
namespace {

constexpr uint32_t kMaxHeaderJsonBytes = 64u * 1024u * 1024u;
constexpr int kMaxJsonDepth = 128;
constexpr size_t kMaxAsarNodes = 250000u;

uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

struct PickleHeader {
    uint32_t header_pickle_size = 0;
    uint32_t header_payload_size = 0;
    uint32_t header_string_size = 0;
    uint64_t base_data_offset = 0;
};

bool parse_pickle_header(unionfs_backends::BlockImagePort &port, PickleHeader *out) noexcept {
    const uint64_t file_size = port.size();
    if (file_size < 16u)
        return false;
    uint8_t hdr[16] = {};
    if (!port.pread(hdr, sizeof(hdr), 0))
        return false;

    const uint32_t p0 = rd32(hdr + 0);
    const uint32_t hp_size = rd32(hdr + 4);
    const uint32_t payload_size = rd32(hdr + 8);
    const uint32_t str_size = rd32(hdr + 12);

    if (p0 != 4u)
        return false;
    if (hp_size < 8u)
        return false;
    if (payload_size < 4u || payload_size > hp_size - 4u)
        return false;
    if (str_size == 0u || str_size > payload_size - 4u || str_size > kMaxHeaderJsonBytes)
        return false;

    const uint64_t base_off = 8ULL + static_cast<uint64_t>(hp_size);
    const uint64_t json_end = 16ULL + static_cast<uint64_t>(str_size);
    if (base_off > file_size || json_end > file_size || json_end > base_off)
        return false;

    if (out) {
        out->header_pickle_size = hp_size;
        out->header_payload_size = payload_size;
        out->header_string_size = str_size;
        out->base_data_offset = base_off;
    }
    return true;
}

// 轻量纯 MIT 递归下降 JSON 解析器
struct JsonValue;
using JsonObject = std::map<std::string, JsonValue, std::less<>>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, int64_t, uint64_t, double, std::string, JsonObject, JsonArray> data;

    bool is_object() const noexcept { return std::holds_alternative<JsonObject>(data); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }

    const JsonObject *as_object() const noexcept { return std::get_if<JsonObject>(&data); }
    const std::string *as_string() const noexcept { return std::get_if<std::string>(&data); }
    bool as_bool(bool def = false) const noexcept {
        if (const auto *b = std::get_if<bool>(&data))
            return *b;
        return def;
    }

    bool as_u64(uint64_t *out) const noexcept {
        if (const auto *u = std::get_if<uint64_t>(&data)) {
            *out = *u;
            return true;
        }
        if (const auto *i = std::get_if<int64_t>(&data)) {
            if (*i < 0)
                return false;
            *out = static_cast<uint64_t>(*i);
            return true;
        }
        if (const auto *s = std::get_if<std::string>(&data)) {
            if (s->empty())
                return false;
            uint64_t val = 0;
            for (unsigned char ch : *s) {
                if (ch < '0' || ch > '9')
                    return false;
                const uint64_t digit = ch - '0';
                if (val > ((std::numeric_limits<uint64_t>::max)() - digit) / 10ULL)
                    return false;
                val = val * 10ULL + digit;
            }
            *out = val;
            return true;
        }
        return false;
    }
};

void append_utf8(uint32_t cp, std::string *out) {
    if (cp <= 0x7Fu) {
        out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class JsonParser {
public:
    explicit JsonParser(std::string_view src) : src_(src) {}

    bool parse_root(JsonValue *out) {
        skip_ws();
        if (!parse_value(out, 0))
            return false;
        skip_ws();
        return pos_ == src_.size();
    }

private:
    void skip_ws() noexcept {
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                ++pos_;
            else
                break;
        }
    }

    bool parse_hex4(uint32_t *out) noexcept {
        if (pos_ + 4u > src_.size())
            return false;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = src_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9')
                val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                val |= static_cast<uint32_t>(c - 'A' + 10);
            else
                return false;
        }
        *out = val;
        return true;
    }

    bool parse_string(std::string *out) {
        if (pos_ >= src_.size() || src_[pos_] != '"')
            return false;
        ++pos_;
        out->clear();
        while (pos_ < src_.size()) {
            const char c = src_[pos_++];
            if (c == '"')
                return true;
            if (static_cast<unsigned char>(c) < 0x20u)
                return false;
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= src_.size())
                return false;
            const char esc = src_[pos_++];
            switch (esc) {
            case '"': out->push_back('"'); break;
            case '\\': out->push_back('\\'); break;
            case '/': out->push_back('/'); break;
            case 'b': out->push_back('\b'); break;
            case 'f': out->push_back('\f'); break;
            case 'n': out->push_back('\n'); break;
            case 'r': out->push_back('\r'); break;
            case 't': out->push_back('\t'); break;
            case 'u': {
                uint32_t u1 = 0;
                if (!parse_hex4(&u1))
                    return false;
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    if (pos_ + 2u <= src_.size() && src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                        pos_ += 2;
                        uint32_t u2 = 0;
                        if (!parse_hex4(&u2) || u2 < 0xDC00u || u2 > 0xDFFFu)
                            return false;
                        const uint32_t cp =
                            0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                        append_utf8(cp, out);
                    } else {
                        return false;
                    }
                } else {
                    append_utf8(u1, out);
                }
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    bool parse_number(JsonValue *out) {
        const size_t start = pos_;
        bool is_neg = false;
        bool is_float = false;
        if (pos_ < src_.size() && src_[pos_] == '-') {
            is_neg = true;
            ++pos_;
        }
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
            return false;
        if (src_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
                ++pos_;
        }
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
                return false;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
                ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-'))
                ++pos_;
            if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_])))
                return false;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_])))
                ++pos_;
        }

        const std::string token(src_.substr(start, pos_ - start));
        if (is_float) {
            char *endp = nullptr;
            const double dv = std::strtod(token.c_str(), &endp);
            if (!endp || *endp != '\0')
                return false;
            out->data = dv;
            return true;
        }
        if (!is_neg) {
            uint64_t val = 0;
            for (char ch : token) {
                const uint64_t d = static_cast<uint64_t>(ch - '0');
                if (val > ((std::numeric_limits<uint64_t>::max)() - d) / 10ULL)
                    return false;
                val = val * 10ULL + d;
            }
            out->data = val;
            return true;
        }
        char *endp = nullptr;
        const long long iv = std::strtoll(token.c_str(), &endp, 10);
        if (!endp || *endp != '\0')
            return false;
        out->data = static_cast<int64_t>(iv);
        return true;
    }

    bool parse_value(JsonValue *out, int depth) {
        if (depth > kMaxJsonDepth)
            return false;
        skip_ws();
        if (pos_ >= src_.size())
            return false;
        const char c = src_[pos_];
        if (c == '{') {
            ++pos_;
            JsonObject obj;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                out->data = std::move(obj);
                return true;
            }
            for (;;) {
                skip_ws();
                std::string key;
                if (!parse_string(&key))
                    return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':')
                    return false;
                ++pos_;
                JsonValue val;
                if (!parse_value(&val, depth + 1))
                    return false;
                obj.insert_or_assign(std::move(key), std::move(val));
                skip_ws();
                if (pos_ >= src_.size())
                    return false;
                if (src_[pos_] == '}') {
                    ++pos_;
                    out->data = std::move(obj);
                    return true;
                }
                if (src_[pos_] != ',')
                    return false;
                ++pos_;
            }
        }
        if (c == '[') {
            ++pos_;
            JsonArray arr;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                out->data = std::move(arr);
                return true;
            }
            for (;;) {
                JsonValue elem;
                if (!parse_value(&elem, depth + 1))
                    return false;
                arr.push_back(std::move(elem));
                skip_ws();
                if (pos_ >= src_.size())
                    return false;
                if (src_[pos_] == ']') {
                    ++pos_;
                    out->data = std::move(arr);
                    return true;
                }
                if (src_[pos_] != ',')
                    return false;
                ++pos_;
            }
        }
        if (c == '"') {
            std::string s;
            if (!parse_string(&s))
                return false;
            out->data = std::move(s);
            return true;
        }
        if (src_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out->data = true;
            return true;
        }
        if (src_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out->data = false;
            return true;
        }
        if (src_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out->data = nullptr;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c)))
            return parse_number(out);
        return false;
    }

    std::string_view src_;
    size_t pos_ = 0;
};

bool valid_entry_name(const std::string &name) noexcept {
    if (name.empty() || name == "." || name == "..")
        return false;
    for (char ch : name) {
        if (ch == '/' || ch == '\\' || ch == '\0')
            return false;
    }
    return true;
}

#ifdef _WIN32
std::wstring utf8_to_wide(const std::string &s) {
    if (s.empty())
        return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      s.data(), static_cast<int>(s.size()),
                                      nullptr, 0);
    if (n <= 0)
        return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                        s.data(), static_cast<int>(s.size()),
                        out.data(), n);
    return out;
}
#endif

bool build_tree_recursive(const JsonObject &files_obj,
                          size_t dir_idx,
                          const std::string &dir_rel_utf8,
                          uint64_t base_data_offset,
                          uint64_t image_size,
                          std::vector<AsarNode> *nodes,
                          int depth) {
    if (depth > kMaxJsonDepth)
        return false;

    for (const auto &[name, val] : files_obj) {
        if (nodes->size() >= kMaxAsarNodes)
            return false;
        if (!valid_entry_name(name))
            return false;
        const JsonObject *entry = val.as_object();
        if (!entry)
            return false;

        const std::string rel = dir_rel_utf8.empty() ? name : (dir_rel_utf8 + "/" + name);
        AsarNode node{};
        node.ino = nodes->size() + 1u;
        node.rel_path_utf8 = rel;

        const auto files_it = entry->find("files");
        const auto link_it = entry->find("link");
        if (files_it != entry->end()) {
            const JsonObject *sub_files = files_it->second.as_object();
            if (!sub_files)
                return false;
            node.is_dir = true;
            node.mode = 0040555u;
            const size_t child_idx = nodes->size();
            nodes->push_back(std::move(node));
            (*nodes)[dir_idx].children.emplace(name, child_idx);
            if (!build_tree_recursive(*sub_files, child_idx, rel,
                                      base_data_offset, image_size, nodes, depth + 1))
                return false;
        } else if (link_it != entry->end()) {
            const std::string *target = link_it->second.as_string();
            if (!target || target->empty())
                return false;
            node.is_symlink = true;
            node.mode = 0120777u;
            node.symlink_target = *target;
            const size_t child_idx = nodes->size();
            nodes->push_back(std::move(node));
            (*nodes)[dir_idx].children.emplace(name, child_idx);
        } else {
            uint64_t file_size = 0;
            const auto size_it = entry->find("size");
            if (size_it == entry->end() || !size_it->second.as_u64(&file_size))
                return false;

            bool unpacked = false;
            if (const auto unp_it = entry->find("unpacked"); unp_it != entry->end()) {
                if (!unp_it->second.is_bool())
                    return false;
                unpacked = unp_it->second.as_bool();
            }

            bool executable = false;
            if (const auto exec_it = entry->find("executable"); exec_it != entry->end()) {
                if (!exec_it->second.is_bool())
                    return false;
                executable = exec_it->second.as_bool();
            }

            uint64_t rel_offset = 0;
            if (!unpacked) {
                const auto off_it = entry->find("offset");
                if (off_it != entry->end()) {
                    if (!off_it->second.as_u64(&rel_offset))
                        return false;
                } else if (file_size != 0) {
                    return false;
                }

                if (base_data_offset > image_size ||
                    rel_offset > image_size - base_data_offset ||
                    file_size > image_size - base_data_offset - rel_offset) {
                    return false;
                }
            }

            node.size = file_size;
            node.offset = rel_offset;
            node.is_unpacked = unpacked;
            node.mode = executable ? 0100555u : 0100444u;
            const size_t child_idx = nodes->size();
            nodes->push_back(std::move(node));
            (*nodes)[dir_idx].children.emplace(name, child_idx);
        }
    }
    return true;
}

} // namespace

AsarFs::AsarFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (!port_ || !port_->is_open())
        return;
    if (auto *fport = dynamic_cast<unionfs_backends::FileBlockImagePort *>(port_.get())) {
        root_utf8_ = fport->utf8_path();
#ifdef _WIN32
        archive_wpath_ = utf8_to_wide(root_utf8_);
        if (!archive_wpath_.empty())
            unpacked_root_w_ = archive_wpath_ + L".unpacked";

        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (!archive_wpath_.empty() &&
            GetFileAttributesExW(archive_wpath_.c_str(), GetFileExInfoStandard, &fad)) {
            ULARGE_INTEGER ui{};
            ui.LowPart = fad.ftLastWriteTime.dwLowDateTime;
            ui.HighPart = fad.ftLastWriteTime.dwHighDateTime;
            if (ui.QuadPart >= 116444736000000000ULL)
                mtime_ns_ = static_cast<int64_t>((ui.QuadPart - 116444736000000000ULL) * 100ULL);
        }
#else
        if (!root_utf8_.empty()) {
            unpacked_root_utf8_ = root_utf8_ + ".unpacked";
            struct stat st{};
            if (::stat(root_utf8_.c_str(), &st) == 0) {
                mtime_ns_ = static_cast<int64_t>(st.st_mtime) * 1000000000LL;
            }
        }
#endif
    }
    if (load_archive())
        loaded_ = true;
}

AsarFs::~AsarFs() = default;

bool AsarFs::probe_port(unionfs_backends::BlockImagePort &port) {
    PickleHeader hdr{};
    if (!parse_pickle_header(port, &hdr))
        return false;
    const size_t preview_len = static_cast<size_t>(std::min<uint32_t>(hdr.header_string_size, 256u));
    std::string preview(preview_len, '\0');
    if (!port.pread(preview.data(), preview.size(), 16ULL))
        return false;
    size_t i = 0;
    while (i < preview.size() &&
           (preview[i] == ' ' || preview[i] == '\t' || preview[i] == '\r' || preview[i] == '\n')) {
        ++i;
    }
    if (i >= preview.size() || preview[i] != '{')
        return false;
    return preview.find("\"files\"") != std::string::npos;
}

bool AsarFs::load_archive() {
    PickleHeader hdr{};
    if (!parse_pickle_header(*port_, &hdr))
        return false;
    base_data_offset_ = hdr.base_data_offset;

    std::string json_text(hdr.header_string_size, '\0');
    if (!port_->pread(json_text.data(), json_text.size(), 16ULL))
        return false;

    JsonValue root_val;
    JsonParser parser(json_text);
    if (!parser.parse_root(&root_val))
        return false;
    const JsonObject *root_obj = root_val.as_object();
    if (!root_obj)
        return false;
    const auto files_it = root_obj->find("files");
    if (files_it == root_obj->end())
        return false;
    const JsonObject *files_obj = files_it->second.as_object();
    if (!files_obj)
        return false;

    nodes_.clear();
    AsarNode root_node{};
    root_node.ino = 1u;
    root_node.is_dir = true;
    root_node.mode = 0040555u;
    nodes_.push_back(std::move(root_node));

    if (!build_tree_recursive(*files_obj, 0, {}, base_data_offset_, port_->size(), &nodes_, 0)) {
        nodes_.clear();
        return false;
    }
    return true;
}

bool AsarFs::split_path(const char *path, std::vector<std::string> *parts) const {
    parts->clear();
    if (!path)
        return true;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty()) {
                if (cur == "." || cur == "..")
                    return false;
                parts->push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty()) {
        if (cur == "." || cur == "..")
            return false;
        parts->push_back(std::move(cur));
    }
    return true;
}

int AsarFs::resolve_node(const char *path, size_t *idx_out) const {
    std::vector<std::string> parts;
    if (!split_path(path, &parts))
        return EINVAL;
    size_t cur = 0;
    for (const auto &seg : parts) {
        if (cur >= nodes_.size() || !nodes_[cur].is_dir)
            return ENOTDIR;
        const auto it = nodes_[cur].children.find(seg);
        if (it == nodes_[cur].children.end())
            return ENOENT;
        cur = it->second;
    }
    if (idx_out)
        *idx_out = cur;
    return 0;
}

#ifdef _WIN32
int AsarFs::open_unpacked_file(const AsarNode &node, HANDLE *out_handle, uint64_t *out_size) const {
    if (unpacked_root_w_.empty())
        return ENOENT;
    std::wstring rel_w = utf8_to_wide(node.rel_path_utf8);
    if (rel_w.empty())
        return EINVAL;
    for (wchar_t &ch : rel_w) {
        if (ch == L'/')
            ch = L'\\';
    }
    const std::wstring target = unpacked_root_w_ + L"\\" + rel_w;
    HANDLE h = CreateFileW(target.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        return (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) ? EACCES : ENOENT;
    }
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0) {
        CloseHandle(h);
        return EIO;
    }
    *out_handle = h;
    *out_size = static_cast<uint64_t>(fsz.QuadPart);
    return 0;
}
#else
int AsarFs::open_unpacked_file(const AsarNode &node, int *out_fd, uint64_t *out_size) const {
    if (unpacked_root_utf8_.empty() || node.rel_path_utf8.empty())
        return ENOENT;
    std::string rel = node.rel_path_utf8;
    for (char &c : rel) {
        if (c == '\\') c = '/';
    }
    const std::string target = unpacked_root_utf8_ + "/" + rel;
    const int fd = ::open(target.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return (errno == EACCES || errno == EPERM) ? EACCES : ENOENT;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return EIO;
    }
    *out_fd = fd;
    *out_size = static_cast<uint64_t>(st.st_size);
    return 0;
}
#endif

int AsarFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const AsarNode &n = nodes_[idx];
    if (out) {
        *out = {};
        out->is_dir = n.is_dir;
        out->is_symlink = n.is_symlink;
        out->size = n.is_dir ? 0 : n.size;
        out->blocks = (out->size / 512ULL) + ((out->size % 512ULL) != 0 ? 1ULL : 0ULL);
        out->mode = n.mode;
        out->nlink = 1;
        out->ino = n.ino;
        out->atime_ns = mtime_ns_;
        out->mtime_ns = mtime_ns_;
        out->ctime_ns = mtime_ns_;
    }
    return 0;
}

int AsarFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable)
        return EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const AsarNode &n = nodes_[idx];
    if (n.is_dir)
        return EISDIR;

    auto *h = new AsarOpenHandle();
    if (n.is_unpacked) {
        uint64_t actual_sz = n.size;
#ifdef _WIN32
        const int urc = open_unpacked_file(n, &h->unpacked_handle, &actual_sz);
#else
        const int urc = open_unpacked_file(n, &h->unpacked_fd, &actual_sz);
#endif
        if (urc != 0) {
            delete h;
            return urc;
        }
        h->is_unpacked = true;
        h->file_size = actual_sz;
    } else {
        h->file_size = n.size;
        h->abs_offset = base_data_offset_ + n.offset;
    }
    *fh_out = h;
    return 0;
}

int AsarFs::create(const char *, uint32_t, void **) { return EROFS; }

int AsarFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read)
        *bytes_read = 0;
    if (!fh)
        return EBADF;
    auto *h = static_cast<AsarOpenHandle *>(fh);
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    if (offset >= h->file_size || size == 0)
        return 0;
    const size_t avail = static_cast<size_t>(
        std::min<uint64_t>(size, h->file_size - offset));

    if (h->is_unpacked) {
#ifdef _WIN32
        if (h->unpacked_handle == INVALID_HANDLE_VALUE)
            return EBADF;
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
        DWORD got = 0;
        if (!ReadFile(h->unpacked_handle, buf, static_cast<DWORD>(avail), &got, &ov))
            return EIO;
        if (bytes_read)
            *bytes_read = got;
        return 0;
#else
        if (h->unpacked_fd < 0)
            return EBADF;
        auto *dst = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < avail) {
            const ssize_t n = ::pread(h->unpacked_fd, dst + done, avail - done,
                                      static_cast<off_t>(offset + done));
            if (n < 0) return EIO;
            if (n == 0) break;
            done += static_cast<size_t>(n);
        }
        if (bytes_read)
            *bytes_read = done;
        return 0;
#endif
    }

    if (!port_->pread(buf, avail, h->abs_offset + offset))
        return EIO;
    if (bytes_read)
        *bytes_read = avail;
    return 0;
}

int AsarFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int AsarFs::close(void *fh) {
    auto *h = static_cast<AsarOpenHandle *>(fh);
    if (h) {
#ifdef _WIN32
        if (h->unpacked_handle != INVALID_HANDLE_VALUE)
            CloseHandle(h->unpacked_handle);
#else
        if (h->unpacked_fd >= 0)
            ::close(h->unpacked_fd);
#endif
        delete h;
    }
    return 0;
}

int AsarFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const AsarNode &dir = nodes_[idx];
    if (!dir.is_dir)
        return ENOTDIR;
    out->clear();
    out->reserve(dir.children.size());
    for (const auto &[name, child_idx] : dir.children) {
        const AsarNode &child = nodes_[child_idx];
        plyfs::PosixDirEntry de;
        de.name = name;
        de.ino = child.ino;
        de.mode = child.mode;
        de.is_dir = child.is_dir;
        de.size = child.is_dir ? 0 : child.size;
        de.atime_ns = mtime_ns_;
        de.mtime_ns = mtime_ns_;
        de.ctime_ns = mtime_ns_;
        out->push_back(std::move(de));
    }
    return 0;
}

int AsarFs::mkdir(const char *, uint32_t) { return EROFS; }
int AsarFs::unlink(const char *) { return EROFS; }
int AsarFs::rmdir(const char *) { return EROFS; }
int AsarFs::rename(const char *, const char *) { return EROFS; }

int AsarFs::readlink(const char *path, std::string *target_out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_)
        return EIO;
    size_t idx = 0;
    const int rc = resolve_node(path, &idx);
    if (rc != 0)
        return rc;
    const AsarNode &n = nodes_[idx];
    if (!n.is_symlink)
        return EINVAL;
    *target_out = n.symlink_target;
    return 0;
}

} // namespace asar_backend
