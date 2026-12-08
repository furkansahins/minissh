#include "minissh/common/byte_reader.hpp"
#include "minissh/common/errors.hpp"

namespace minissh {

void ByteReader::ensure_available(std::size_t n) const {
    if (n > remaining()) {
        throw ParseError("ByteReader: unexpected end of buffer");
    }
}

std::uint8_t ByteReader::peek_u8() const {
    ensure_available(1);
    return data_[offset_];
}

std::uint8_t ByteReader::read_byte() {
    ensure_available(1);
    return data_[offset_++];
}

bool ByteReader::read_bool() {
    // RFC 4251 Section 5: All non-zero values MUST be interpreted as TRUE.
    return read_byte() != 0;
}

std::uint32_t ByteReader::read_u32() {
    ensure_available(4);
    const std::uint32_t v =
        (static_cast<std::uint32_t>(data_[offset_]) << 24) |
        (static_cast<std::uint32_t>(data_[offset_ + 1]) << 16) |
        (static_cast<std::uint32_t>(data_[offset_ + 2]) << 8) |
        static_cast<std::uint32_t>(data_[offset_ + 3]);
    offset_ += 4;
    return v;
}

std::uint64_t ByteReader::read_u64() {
    ensure_available(8);
    const std::uint64_t hi = read_u32();
    const std::uint64_t lo = read_u32();
    return (hi << 32) | lo;
}

std::string_view ByteReader::read_bytes_view(std::size_t n) {
    ensure_available(n);
    std::string_view view(
        reinterpret_cast<const char*>(data_ + offset_), n);
    offset_ += n;
    return view;
}

std::vector<std::uint8_t> ByteReader::read_bytes(std::size_t n) {
    ensure_available(n);
    std::vector<std::uint8_t> out(data_ + offset_, data_ + offset_ + n);
    offset_ += n;
    return out;
}

std::string_view ByteReader::read_string() {
    const std::uint32_t len = read_u32();
    return read_bytes_view(static_cast<std::size_t>(len));
}

std::vector<std::uint8_t> ByteReader::read_string_bytes() {
    const std::uint32_t len = read_u32();
    return read_bytes(static_cast<std::size_t>(len));
}

std::vector<std::uint8_t> ByteReader::read_mpint() {
    std::vector<std::uint8_t> bytes = read_string_bytes();
    if (bytes.empty()) {
        return bytes;
    }

    // RFC 4251 Section 5:
    // - Zero must be stored with 0 bytes (not a single 0x00 byte).
    // - Unnecessary leading 0x00 or 0xFF bytes MUST NOT be included.
    if (bytes.size() == 1 && bytes[0] == 0x00) {
        throw ParseError("ByteReader: non-canonical mpint (zero with 1 byte)");
    }
    if (bytes.size() > 1) {
        if (bytes[0] == 0x00 && (bytes[1] & 0x80) == 0) {
            throw ParseError("ByteReader: non-canonical mpint (redundant 0x00)");
        }
        if (bytes[0] == 0xFF && (bytes[1] & 0x80) != 0) {
            throw ParseError("ByteReader: non-canonical mpint (redundant 0xFF)");
        }
    }
    return bytes;
}

std::vector<std::string> ByteReader::read_name_list() {
    const std::string_view raw = read_string();
    std::vector<std::string> names;
    if (raw.empty()) {
        return names;
    }

    std::size_t start = 0;
    for (std::size_t i = 0; i <= raw.size(); ++i) {
        if (i == raw.size() || raw[i] == ',') {
            if (i == start) {
                throw ParseError("ByteReader: empty name in name-list");
            }
            names.emplace_back(raw.substr(start, i - start));
            start = i + 1;
        } else {
            const auto ch = static_cast<unsigned char>(raw[i]);
            // RFC 4251 Section 5: US-ASCII printable characters, no control chars.
            if (ch < 0x20 || ch > 0x7E) {
                throw ParseError("ByteReader: invalid character in name-list");
            }
        }
    }
    return names;
}

} // namespace minissh
