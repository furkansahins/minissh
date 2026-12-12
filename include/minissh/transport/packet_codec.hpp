#pragma once

#include "minissh/transport/aead_cipher.hpp"
#include "minissh/transport/tcp_socket.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace minissh {

class PacketCodec {
public:
    static constexpr std::uint32_t kMaxPacketSize = 35000;
    static constexpr std::size_t kMinPadding = 4;
    static constexpr std::size_t kBlockSize = 8;

    void send_packet(ByteStream& stream, const std::vector<std::uint8_t>& payload);
    std::vector<std::uint8_t> recv_packet(ByteStream& stream);

    void enable_send_cipher(const std::vector<std::uint8_t>& key64);
    void enable_recv_cipher(const std::vector<std::uint8_t>& key64);

    void reset_send_seq() noexcept { send_seq_ = 0; }
    void reset_recv_seq() noexcept { recv_seq_ = 0; }

    [[nodiscard]] std::uint32_t send_seq() const noexcept { return send_seq_; }
    [[nodiscard]] std::uint32_t recv_seq() const noexcept { return recv_seq_; }

    [[nodiscard]] bool is_send_encrypted() const noexcept {
        return send_cipher_.is_active();
    }
    [[nodiscard]] bool is_recv_encrypted() const noexcept {
        return recv_cipher_.is_active();
    }

private:
    AeadCipher send_cipher_;
    AeadCipher recv_cipher_;
    std::uint32_t send_seq_ = 0;
    std::uint32_t recv_seq_ = 0;
};

} // namespace minissh
