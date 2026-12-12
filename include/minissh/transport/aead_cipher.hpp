#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace minissh {

// OpenSSH chacha20-poly1305@openssh.com (PROTOCOL Section 1.5)
class AeadCipher {
public:
    static constexpr std::size_t kKeyBytes = 64;     // K_2 (32B) || K_1 (32B)
    static constexpr std::size_t kSubKeyBytes = 32;
    static constexpr std::size_t kTagBytes = 16;
    static constexpr std::size_t kNonceBytes = 8;

    AeadCipher() noexcept = default;
    AeadCipher(const AeadCipher&) = delete;
    AeadCipher& operator=(const AeadCipher&) = delete;
    AeadCipher(AeadCipher&&) noexcept = default;
    AeadCipher& operator=(AeadCipher&&) noexcept = default;
    ~AeadCipher();

    void set_key(const std::vector<std::uint8_t>& key64);
    [[nodiscard]] bool is_active() const noexcept { return active_; }

    // Encrypts packet_length (4B BE) + body (padding_len || payload || padding)
    // and appends 16-byte Poly1305 tag.
    std::vector<std::uint8_t> encrypt_packet(
        std::uint32_t seq,
        std::uint32_t packet_length,
        const std::uint8_t* body,
        std::size_t body_len) const;

    // Decrypts the 4-byte encrypted packet_length using K_1.
    std::uint32_t decrypt_length(std::uint32_t seq, const std::uint8_t enc_len[4]) const;

    // Verifies Poly1305 tag in constant time BEFORE decrypting body with K_2 (ic=1).
    std::vector<std::uint8_t> decrypt_and_verify(
        std::uint32_t seq,
        const std::uint8_t enc_len[4],
        const std::uint8_t* enc_body,
        std::size_t enc_body_len,
        const std::uint8_t tag[kTagBytes]) const;

    void reset() noexcept;

private:
    static std::array<std::uint8_t, kNonceBytes> make_nonce(std::uint32_t seq) noexcept;

    std::array<std::uint8_t, kSubKeyBytes> k2_{}; // main payload + poly1305 key
    std::array<std::uint8_t, kSubKeyBytes> k1_{}; // packet_length key
    bool active_ = false;
};

} // namespace minissh
