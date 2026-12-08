#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/packet_codec.hpp"
#include "minissh/transport/tcp_socket.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

class FuzzedStream final : public minissh::ByteStream {
public:
    FuzzedStream(const std::uint8_t* data, std::size_t size)
        : data_(data), size_(size) {}

    void read_exact(std::uint8_t* dst, std::size_t len) override {
        if (len > size_ - offset_) {
            throw minissh::ProtocolError("fuzz EOF");
        }
        std::copy_n(data_ + offset_, len, dst);
        offset_ += len;
    }

    void write_all(const std::uint8_t*, std::size_t) override {}

private:
    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t offset_ = 0;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const bool inited = [] {
        minissh::init_crypto();
        return true;
    }();
    (void)inited;

    if (size < 1) {
        return 0;
    }

    minissh::PacketCodec codec;
    if ((data[0] & 1U) != 0) {
        codec.enable_recv_cipher(std::vector<std::uint8_t>(64, 0x42));
    }

    FuzzedStream stream(data + 1, size - 1);
    try {
        (void)codec.recv_packet(stream);
    } catch (const minissh::ProtocolError&) {
    } catch (const minissh::ParseError&) {
    }

    return 0;
}
