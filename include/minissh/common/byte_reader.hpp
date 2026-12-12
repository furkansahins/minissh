#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace minissh {

class ByteReader {
public:
    ByteReader(const std::uint8_t* data, std::size_t size) noexcept
        : data_(data), size_(size), offset_(0) {}

    explicit ByteReader(std::string_view sv) noexcept
        : data_(reinterpret_cast<const std::uint8_t*>(sv.data())),
          size_(sv.size()),
          offset_(0) {}

    explicit ByteReader(const std::vector<std::uint8_t>& vec) noexcept
        : data_(vec.data()), size_(vec.size()), offset_(0) {}

    ByteReader(const std::vector<std::uint8_t>&&) = delete;

    [[nodiscard]] std::size_t remaining() const noexcept {
        return size_ - offset_;
    }

    [[nodiscard]] std::size_t offset() const noexcept { return offset_; }

    [[nodiscard]] bool empty() const noexcept { return offset_ == size_; }

    [[nodiscard]] std::uint8_t peek_u8() const;

    std::uint8_t read_byte();
    bool read_bool();
    std::uint32_t read_u32();
    std::uint64_t read_u64();

    std::string_view read_bytes_view(std::size_t n);
    std::vector<std::uint8_t> read_bytes(std::size_t n);

    std::string_view read_string();
    std::vector<std::uint8_t> read_string_bytes();

    // RFC 4251 Section 5: two's-complement big-endian mpint (canonical form).
    std::vector<std::uint8_t> read_mpint();

    // RFC 4251 Section 5: comma-separated US-ASCII name-list.
    std::vector<std::string> read_name_list();

private:
    void ensure_available(std::size_t n) const;

    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t offset_;
};

} // namespace minissh
