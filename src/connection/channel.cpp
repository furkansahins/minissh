#include "minissh/connection/channel.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/connection/connection_messages.hpp"
#include "minissh/transport/transport.hpp"

#include <algorithm>
#include <limits>

namespace minissh {

void Channel::add_remote_window(std::uint32_t bytes) {
    if (bytes > std::numeric_limits<std::uint32_t>::max() - remote_window_) {
        throw ProtocolError("Channel: remote window arithmetic overflow");
    }
    remote_window_ += bytes;
}

std::uint32_t Channel::consume_local_window(std::uint32_t bytes) {
    if (bytes > local_window_) {
        throw ProtocolError("Channel: peer exceeded local window");
    }
    local_window_ -= bytes;
    local_consumed_ += bytes;

    if (local_consumed_ >= kInitialWindow / 2) {
        const std::uint32_t adjust = local_consumed_;
        local_window_ += adjust;
        local_consumed_ = 0;
        return adjust;
    }
    return 0;
}

void Channel::queue_data(const std::uint8_t* data, std::size_t len, bool is_stderr) {
    if (len == 0) {
        return;
    }
    out_queue_.push_back(
        OutChunk{is_stderr, std::vector<std::uint8_t>(data, data + len), 0});
}

void Channel::flush_outgoing(Transport& transport) {
    const std::uint32_t max_pkt =
        std::min<std::uint32_t>(remote_max_packet_ > 0 ? remote_max_packet_ : kMaxPacket, 30000U);

    while (!out_queue_.empty() && remote_window_ > 0) {
        auto& front = out_queue_.front();
        const std::size_t avail = front.data.size() - front.offset;
        const std::size_t to_send = std::min<std::size_t>(
            avail, std::min<std::size_t>(remote_window_, max_pkt));

        ByteWriter w;
        if (front.is_stderr) {
            w.write_byte(msg::CHANNEL_EXTENDED_DATA);
            w.write_u32(remote_id_);
            w.write_u32(msg::EXTENDED_DATA_STDERR);
        } else {
            w.write_byte(msg::CHANNEL_DATA);
            w.write_u32(remote_id_);
        }
        w.write_u32(static_cast<std::uint32_t>(to_send));
        w.write_raw(front.data.data() + front.offset, to_send);
        transport.send_packet(w.take());

        remote_window_ -= static_cast<std::uint32_t>(to_send);
        front.offset += to_send;
        if (front.offset == front.data.size()) {
            out_queue_.pop_front();
        }
    }
}

} // namespace minissh
