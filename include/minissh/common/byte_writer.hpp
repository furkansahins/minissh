#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace minissh {

class ByteWriter {
public:
    explicit ByteWriter(bool wipe_on_destroy = false) noexcept
        : wipe_on_destroy_(wipe_on_destroy) {}

    ByteWriter(const ByteWriter&) = delete;
    ByteWriter& operator=(const ByteWriter&) = delete;

    ByteWriter(ByteWriter&& other) noexcept;
    ByteWriter& operator=(ByteWriter&& other) noexcept;

    ~ByteWriter();

    void write_byte(std::uint8_t v);
    void write_bool(bool v);
    void write_u32(std::uint32_t v);
    void write_u64(std::uint64_t v);

    void write_raw(const std::uint8_t* data, std::size_t len);
    void write_raw(std::string_view sv);

    void write_string(std::string_view sv);
    void write_string(const std::vector<std::uint8_t>& bytes);

    // Encodes an unsigned big-endian integer as RFC 4251 mpint
    // (strips leading zeros, prepends 0x00 if MSB is set, 0 -> empty).
    void write_mpint_unsigned(const std::uint8_t* data, std::size_t len);
    void write_mpint_unsigned(const std::vector<std::uint8_t>& bytes);

    // Encodes an already-signed two's-complement big-endian integer as canonical mpint.
    void write_mpint_twos_complement(const std::vector<std::uint8_t>& bytes);

    void write_name_list(const std::vector<std::string>& names);

    [[nodiscard]] const std::uint8_t* data() const noexcept { return buf_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
    [[nodiscard]] bool empty() const noexcept { return buf_.empty(); }
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept {
        return buf_;
    }

    std::vector<std::uint8_t> take() noexcept;
    void clear() noexcept;

private:
    std::vector<std::uint8_t> buf_;
    bool wipe_on_destroy_;
};

} // namespace minissh
