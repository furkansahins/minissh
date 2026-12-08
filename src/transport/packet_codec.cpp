#include "minissh/transport/packet_codec.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <algorithm>
#include <limits>
#include <sodium.h>

namespace minissh {

void PacketCodec::enable_send_cipher(const std::vector<std::uint8_t>& key64) {
    send_cipher_.set_key(key64);
}

void PacketCodec::enable_recv_cipher(const std::vector<std::uint8_t>& key64) {
    recv_cipher_.set_key(key64);
}

void PacketCodec::send_packet(ByteStream& stream,
                              const std::vector<std::uint8_t>& payload) {
    if (send_cipher_.is_active() &&
        send_seq_ == std::numeric_limits<std::uint32_t>::max()) {
        throw ProtocolError("PacketCodec: send sequence number wraparound");
    }

    const bool encrypted = send_cipher_.is_active();
    // In plaintext mode, 4-byte packet_length is part of the 8-byte alignment.
    // In chacha20-poly1305@openssh.com, packet_length is encrypted separately.
    const std::size_t unpadded = (encrypted ? 0 : 4) + 1 + payload.size();
    std::size_t pad_len = kBlockSize - (unpadded % kBlockSize);
    if (pad_len < kMinPadding) {
        pad_len += kBlockSize;
    }

    const std::size_t packet_length = 1 + payload.size() + pad_len;
    if (packet_length > kMaxPacketSize) {
        throw ProtocolError("PacketCodec: outgoing packet exceeds max size");
    }

    std::vector<std::uint8_t> body(packet_length);
    body[0] = static_cast<std::uint8_t>(pad_len);
    if (!payload.empty()) {
        std::copy(payload.begin(), payload.end(), body.begin() + 1);
    }
    randombytes_buf(body.data() + 1 + payload.size(), pad_len);

    if (encrypted) {
        std::vector<std::uint8_t> wire = send_cipher_.encrypt_packet(
            send_seq_, static_cast<std::uint32_t>(packet_length),
            body.data(), body.size());
        secure_wipe(body);
        stream.write_all(wire.data(), wire.size());
        secure_wipe(wire);
    } else {
        std::vector<std::uint8_t> wire(4 + body.size());
        const auto plen = static_cast<std::uint32_t>(packet_length);
        wire[0] = static_cast<std::uint8_t>((plen >> 24) & 0xFF);
        wire[1] = static_cast<std::uint8_t>((plen >> 16) & 0xFF);
        wire[2] = static_cast<std::uint8_t>((plen >> 8) & 0xFF);
        wire[3] = static_cast<std::uint8_t>(plen & 0xFF);
        std::copy(body.begin(), body.end(), wire.begin() + 4);
        stream.write_all(wire.data(), wire.size());
    }

    ++send_seq_;
}

std::vector<std::uint8_t> PacketCodec::recv_packet(ByteStream& stream) {
    if (recv_cipher_.is_active() &&
        recv_seq_ == std::numeric_limits<std::uint32_t>::max()) {
        throw ProtocolError("PacketCodec: recv sequence number wraparound");
    }

    std::uint8_t len_buf[4]{};
    stream.read_exact(len_buf, 4);

    const bool encrypted = recv_cipher_.is_active();
    const std::uint32_t packet_length = encrypted
        ? recv_cipher_.decrypt_length(recv_seq_, len_buf)
        : ((static_cast<std::uint32_t>(len_buf[0]) << 24) |
           (static_cast<std::uint32_t>(len_buf[1]) << 16) |
           (static_cast<std::uint32_t>(len_buf[2]) << 8) |
           static_cast<std::uint32_t>(len_buf[3]));

    if (packet_length < 1 + kMinPadding || packet_length > kMaxPacketSize) {
        throw ProtocolError("PacketCodec: invalid packet_length");
    }

    const std::size_t aligned_len = encrypted ? packet_length : (4 + packet_length);
    if ((aligned_len % kBlockSize) != 0) {
        throw ProtocolError("PacketCodec: packet_length not aligned to block size");
    }

    std::vector<std::uint8_t> body(packet_length);
    stream.read_exact(body.data(), body.size());

    if (encrypted) {
        std::uint8_t tag[AeadCipher::kTagBytes]{};
        stream.read_exact(tag, AeadCipher::kTagBytes);
        body = recv_cipher_.decrypt_and_verify(
            recv_seq_, len_buf, body.data(), body.size(), tag);
    }

    const std::uint8_t pad_len = body[0];
    if (pad_len < kMinPadding ||
        static_cast<std::size_t>(pad_len) >= body.size()) {
        secure_wipe(body);
        throw ProtocolError("PacketCodec: invalid padding_length");
    }

    const std::size_t payload_len = body.size() - 1 - pad_len;
    std::vector<std::uint8_t> payload(
        body.begin() + 1,
        body.begin() + 1 + static_cast<std::ptrdiff_t>(payload_len));
    secure_wipe(body);

    ++recv_seq_;
    return payload;
}

} // namespace minissh
