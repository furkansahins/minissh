#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <limits>

namespace minissh {

ByteWriter::ByteWriter(ByteWriter&& other) noexcept
    : buf_(std::move(other.buf_)), wipe_on_destroy_(other.wipe_on_destroy_) {
    other.buf_.clear();
}

ByteWriter& ByteWriter::operator=(ByteWriter&& other) noexcept {
    if (this != &other) {
        if (wipe_on_destroy_) {
            secure_wipe(buf_);
        }
        buf_ = std::move(other.buf_);
        wipe_on_destroy_ = other.wipe_on_destroy_;
        other.buf_.clear();
    }
    return *this;
}

ByteWriter::~ByteWriter() {
    if (wipe_on_destroy_) {
        secure_wipe(buf_);
    }
}

void ByteWriter::write_byte(std::uint8_t v) {
    buf_.push_back(v);
}

void ByteWriter::write_bool(bool v) {
    // RFC 4251 Section 5: applications MUST NOT store values other than 0 and 1.
    buf_.push_back(v ? 1 : 0);
}

void ByteWriter::write_u32(std::uint32_t v) {
    buf_.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFF));
    buf_.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFF));
    buf_.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFF));
    buf_.push_back(static_cast<std::uint8_t>(v & 0xFF));
}

void ByteWriter::write_u64(std::uint64_t v) {
    write_u32(static_cast<std::uint32_t>((v >> 32) & 0xFFFFFFFFULL));
    write_u32(static_cast<std::uint32_t>(v & 0xFFFFFFFFULL));
}

void ByteWriter::write_raw(const std::uint8_t* data, std::size_t len) {
    if (len == 0) {
        return;
    }
    if (data == nullptr) {
        throw ParseError("ByteWriter: null pointer with non-zero length");
    }
    buf_.insert(buf_.end(), data, data + len);
}

void ByteWriter::write_raw(std::string_view sv) {
    write_raw(reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size());
}

void ByteWriter::write_string(std::string_view sv) {
    if (sv.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw ParseError("ByteWriter: string exceeds uint32 max length");
    }
    write_u32(static_cast<std::uint32_t>(sv.size()));
    write_raw(sv);
}

void ByteWriter::write_string(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw ParseError("ByteWriter: byte string exceeds uint32 max length");
    }
    write_u32(static_cast<std::uint32_t>(bytes.size()));
    write_raw(bytes.data(), bytes.size());
}

void ByteWriter::write_mpint_unsigned(const std::uint8_t* data, std::size_t len) {
    std::size_t first_nz = 0;
    while (first_nz < len && data[first_nz] == 0x00) {
        ++first_nz;
    }

    if (first_nz == len) {
        // Value is zero: encoded as 0-length string.
        write_u32(0);
        return;
    }

    const std::size_t sig_len = len - first_nz;
    const bool need_pad = (data[first_nz] & 0x80) != 0;
    const std::size_t total_len = sig_len + (need_pad ? 1 : 0);

    if (total_len > std::numeric_limits<std::uint32_t>::max()) {
        throw ParseError("ByteWriter: mpint exceeds uint32 max length");
    }

    write_u32(static_cast<std::uint32_t>(total_len));
    if (need_pad) {
        write_byte(0x00);
    }
    write_raw(data + first_nz, sig_len);
}

void ByteWriter::write_mpint_unsigned(const std::vector<std::uint8_t>& bytes) {
    write_mpint_unsigned(bytes.data(), bytes.size());
}

void ByteWriter::write_mpint_twos_complement(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty()) {
        write_u32(0);
        return;
    }

    std::size_t start = 0;
    const bool is_neg = (bytes[0] & 0x80) != 0;

    if (!is_neg) {
        while (start < bytes.size() && bytes[start] == 0x00) {
            ++start;
        }
        if (start == bytes.size()) {
            write_u32(0);
            return;
        }
        if ((bytes[start] & 0x80) != 0) {
            // Keep one leading 0x00 so sign bit remains 0.
            --start;
        }
    } else {
        while (start + 1 < bytes.size() && bytes[start] == 0xFF &&
               (bytes[start + 1] & 0x80) != 0) {
            ++start;
        }
    }

    const std::size_t out_len = bytes.size() - start;
    if (out_len > std::numeric_limits<std::uint32_t>::max()) {
        throw ParseError("ByteWriter: mpint exceeds uint32 max length");
    }
    write_u32(static_cast<std::uint32_t>(out_len));
    write_raw(bytes.data() + start, out_len);
}

void ByteWriter::write_name_list(const std::vector<std::string>& names) {
    std::string joined;
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto& name = names[i];
        if (name.empty()) {
            throw ParseError("ByteWriter: empty name in name-list");
        }
        for (char c : name) {
            const auto ch = static_cast<unsigned char>(c);
            if (ch == ',' || ch < 0x20 || ch > 0x7E) {
                throw ParseError("ByteWriter: invalid character in name-list");
            }
        }
        if (i > 0) {
            joined.push_back(',');
        }
        joined.append(name);
    }
    write_string(joined);
}

std::vector<std::uint8_t> ByteWriter::take() noexcept {
    std::vector<std::uint8_t> out = std::move(buf_);
    buf_.clear();
    return out;
}

void ByteWriter::clear() noexcept {
    if (wipe_on_destroy_) {
        secure_wipe(buf_);
    } else {
        buf_.clear();
    }
}

} // namespace minissh
