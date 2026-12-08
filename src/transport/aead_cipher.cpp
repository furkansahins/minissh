#include "minissh/transport/aead_cipher.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <algorithm>
#include <sodium.h>

namespace minissh {

AeadCipher::~AeadCipher() {
    reset();
}

void AeadCipher::reset() noexcept {
    secure_wipe(k2_.data(), k2_.size());
    secure_wipe(k1_.data(), k1_.size());
    active_ = false;
}

void AeadCipher::set_key(const std::vector<std::uint8_t>& key64) {
    if (key64.size() != kKeyBytes) {
        throw ProtocolError("AeadCipher: expected 64-byte key");
    }
    // OpenSSH PROTOCOL 1.5: first 32 bytes = K_2 (payload), next 32 bytes = K_1 (length)
    std::copy_n(key64.data(), kSubKeyBytes, k2_.data());
    std::copy_n(key64.data() + kSubKeyBytes, kSubKeyBytes, k1_.data());
    active_ = true;
}

std::array<std::uint8_t, AeadCipher::kNonceBytes> AeadCipher::make_nonce(
    std::uint32_t seq) noexcept {
    // 64-bit big-endian sequence number (upper 32 bits are 0).
    std::array<std::uint8_t, kNonceBytes> nonce{};
    nonce[4] = static_cast<std::uint8_t>((seq >> 24) & 0xFF);
    nonce[5] = static_cast<std::uint8_t>((seq >> 16) & 0xFF);
    nonce[6] = static_cast<std::uint8_t>((seq >> 8) & 0xFF);
    nonce[7] = static_cast<std::uint8_t>(seq & 0xFF);
    return nonce;
}

std::vector<std::uint8_t> AeadCipher::encrypt_packet(
    std::uint32_t seq,
    std::uint32_t packet_length,
    const std::uint8_t* body,
    std::size_t body_len) const {
    if (!active_) {
        throw ProtocolError("AeadCipher: cipher not initialized");
    }
    if (body_len != packet_length) {
        throw ProtocolError("AeadCipher: body_len mismatch");
    }

    const auto nonce = make_nonce(seq);
    std::vector<std::uint8_t> out(4 + body_len + kTagBytes);

    const std::uint8_t plain_len[4] = {
        static_cast<std::uint8_t>((packet_length >> 24) & 0xFF),
        static_cast<std::uint8_t>((packet_length >> 16) & 0xFF),
        static_cast<std::uint8_t>((packet_length >> 8) & 0xFF),
        static_cast<std::uint8_t>(packet_length & 0xFF),
    };

    // Encrypt length with K_1 at block counter 0 (original DJB ChaCha20, 64-bit nonce).
    crypto_stream_chacha20_xor_ic(out.data(), plain_len, 4, nonce.data(), 0, k1_.data());

    // Derive Poly1305 one-time key from block 0 of K_2.
    std::array<std::uint8_t, 32> poly_key{};
    crypto_stream_chacha20(poly_key.data(), poly_key.size(), nonce.data(), k2_.data());

    // Encrypt body with K_2 starting at block counter 1.
    crypto_stream_chacha20_xor_ic(
        out.data() + 4, body, body_len, nonce.data(), 1, k2_.data());

    // Compute Poly1305 MAC over enc_len || enc_body.
    crypto_onetimeauth_poly1305_state st;
    crypto_onetimeauth_poly1305_init(&st, poly_key.data());
    crypto_onetimeauth_poly1305_update(&st, out.data(), 4 + body_len);
    crypto_onetimeauth_poly1305_final(&st, out.data() + 4 + body_len);

    secure_wipe(poly_key.data(), poly_key.size());
    secure_wipe(&st, sizeof(st));
    return out;
}

std::uint32_t AeadCipher::decrypt_length(
    std::uint32_t seq, const std::uint8_t enc_len[4]) const {
    if (!active_) {
        throw ProtocolError("AeadCipher: cipher not initialized");
    }
    const auto nonce = make_nonce(seq);
    std::uint8_t plain_len[4]{};
    crypto_stream_chacha20_xor_ic(plain_len, enc_len, 4, nonce.data(), 0, k1_.data());

    return (static_cast<std::uint32_t>(plain_len[0]) << 24) |
           (static_cast<std::uint32_t>(plain_len[1]) << 16) |
           (static_cast<std::uint32_t>(plain_len[2]) << 8) |
           static_cast<std::uint32_t>(plain_len[3]);
}

std::vector<std::uint8_t> AeadCipher::decrypt_and_verify(
    std::uint32_t seq,
    const std::uint8_t enc_len[4],
    const std::uint8_t* enc_body,
    std::size_t enc_body_len,
    const std::uint8_t tag[kTagBytes]) const {
    if (!active_) {
        throw ProtocolError("AeadCipher: cipher not initialized");
    }
    const auto nonce = make_nonce(seq);

    std::array<std::uint8_t, 32> poly_key{};
    crypto_stream_chacha20(poly_key.data(), poly_key.size(), nonce.data(), k2_.data());

    std::array<std::uint8_t, kTagBytes> expected_tag{};
    crypto_onetimeauth_poly1305_state st;
    crypto_onetimeauth_poly1305_init(&st, poly_key.data());
    crypto_onetimeauth_poly1305_update(&st, enc_len, 4);
    crypto_onetimeauth_poly1305_update(&st, enc_body, enc_body_len);
    crypto_onetimeauth_poly1305_final(&st, expected_tag.data());

    const bool tag_ok = constant_time_equal(expected_tag.data(), tag, kTagBytes);
    secure_wipe(poly_key.data(), poly_key.size());
    secure_wipe(&st, sizeof(st));
    secure_wipe(expected_tag.data(), expected_tag.size());

    if (!tag_ok) {
        throw ProtocolError("AeadCipher: Poly1305 MAC verification failed");
    }

    std::vector<std::uint8_t> plain_body(enc_body_len);
    crypto_stream_chacha20_xor_ic(
        plain_body.data(), enc_body, enc_body_len, nonce.data(), 1, k2_.data());
    return plain_body;
}

} // namespace minissh
