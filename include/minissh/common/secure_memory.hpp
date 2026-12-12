#pragma once

#include <cstddef>
#include <cstdint>
#include <sodium.h>
#include <stdexcept>
#include <vector>

namespace minissh {

inline void init_crypto() {
    if (sodium_init() < 0) {
        throw std::runtime_error("libsodium initialization failed");
    }
}

inline void secure_wipe(void* ptr, std::size_t len) noexcept {
    if (ptr != nullptr && len > 0) {
        sodium_memzero(ptr, len);
    }
}

inline void secure_wipe(std::vector<std::uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        sodium_memzero(buf.data(), buf.size());
        buf.clear();
    }
}

inline bool constant_time_equal(const std::uint8_t* a,
                                const std::uint8_t* b,
                                std::size_t len) noexcept {
    if (len == 0) {
        return true;
    }
    if (a == nullptr || b == nullptr) {
        return false;
    }
    return sodium_memcmp(a, b, len) == 0;
}

class SecretBytes {
public:
    SecretBytes() = default;
    explicit SecretBytes(std::size_t size) : data_(size, 0) {}
    explicit SecretBytes(std::vector<std::uint8_t>&& data) noexcept
        : data_(std::move(data)) {}

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept : data_(std::move(other.data_)) {
        other.data_.clear();
    }

    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this != &other) {
            secure_wipe(data_);
            data_ = std::move(other.data_);
            other.data_.clear();
        }
        return *this;
    }

    ~SecretBytes() { secure_wipe(data_); }

    std::uint8_t* data() noexcept { return data_.data(); }
    const std::uint8_t* data() const noexcept { return data_.data(); }
    std::size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }

    const std::vector<std::uint8_t>& vec() const noexcept { return data_; }

private:
    std::vector<std::uint8_t> data_;
};

} // namespace minissh
