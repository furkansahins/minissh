#include "minissh/connection/channel_manager.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/connection/connection_messages.hpp"
#include "minissh/transport/transport.hpp"

namespace minissh {

void ChannelManager::send_channel_reply(Transport& transport,
                                          std::uint32_t remote_id,
                                          bool ok) {
    ByteWriter w;
    w.write_byte(ok ? msg::CHANNEL_SUCCESS : msg::CHANNEL_FAILURE);
    w.write_u32(remote_id);
    transport.send_packet(w.take());
}

void ChannelManager::handle_packet(Transport& transport,
                                   const std::vector<std::uint8_t>& pkt) {
    if (pkt.empty()) {
        throw ProtocolError("ChannelManager: empty packet");
    }
    switch (pkt[0]) {
    case msg::GLOBAL_REQUEST:
        handle_global_request(transport, pkt);
        break;
    case msg::CHANNEL_OPEN:
        handle_channel_open(transport, pkt);
        break;
    case msg::CHANNEL_REQUEST:
        handle_channel_request(transport, pkt);
        break;
    case msg::CHANNEL_DATA:
        handle_channel_data(transport, pkt);
        break;
    case msg::CHANNEL_WINDOW_ADJUST:
        handle_window_adjust(transport, pkt);
        break;
    case msg::CHANNEL_EOF:
        handle_channel_eof(pkt);
        break;
    case msg::CHANNEL_CLOSE:
        handle_channel_close(transport, pkt);
        break;
    default:
        break;
    }
}

void ChannelManager::handle_global_request(Transport& transport,
                                           const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    (void)r.read_string();
    const bool want_reply = r.read_bool();
    if (want_reply) {
        transport.send_packet({msg::REQUEST_FAILURE});
    }
}

void ChannelManager::handle_channel_open(Transport& transport,
                                         const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::string chan_type(r.read_string());
    const std::uint32_t sender_channel = r.read_u32();
    const std::uint32_t initial_window = r.read_u32();
    const std::uint32_t max_packet = r.read_u32();

    if (chan_type != "session") {
        ByteWriter fail;
        fail.write_byte(msg::CHANNEL_OPEN_FAILURE);
        fail.write_u32(sender_channel);
        fail.write_u32(msg::OPEN_UNKNOWN_CHANNEL_TYPE);
        fail.write_string("Only session channels are supported");
        fail.write_string("");
        transport.send_packet(fail.take());
        return;
    }

    if (channel_ != nullptr) {
        ByteWriter fail;
        fail.write_byte(msg::CHANNEL_OPEN_FAILURE);
        fail.write_u32(sender_channel);
        fail.write_u32(msg::OPEN_RESOURCE_SHORTAGE);
        fail.write_string("Single session channel limit reached");
        fail.write_string("");
        transport.send_packet(fail.take());
        return;
    }

    channel_ = std::make_unique<Channel>(0, sender_channel, initial_window, max_packet);

    ByteWriter ok;
    ok.write_byte(msg::CHANNEL_OPEN_CONFIRMATION);
    ok.write_u32(sender_channel);
    ok.write_u32(channel_->local_id());
    ok.write_u32(Channel::kInitialWindow);
    ok.write_u32(Channel::kMaxPacket);
    transport.send_packet(ok.take());
}

void ChannelManager::handle_channel_request(Transport& transport,
                                            const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::uint32_t recipient = r.read_u32();
    const std::string req_type(r.read_string());
    const bool want_reply = r.read_bool();

    if (channel_ == nullptr || recipient != channel_->local_id()) {
        throw ProtocolError("ChannelManager: invalid recipient channel");
    }

    if (req_type == "pty-req") {
        pty_cfg_.term = std::string(r.read_string());
        pty_cfg_.cols = r.read_u32();
        pty_cfg_.rows = r.read_u32();
        (void)r.read_u32(); // px width
        (void)r.read_u32(); // px height
        (void)r.read_string(); // encoded terminal modes
        pty_cfg_.requested = true;
        if (want_reply) {
            send_channel_reply(transport, channel_->remote_id(), true);
        }
        return;
    }

    if (req_type == "window-change") {
        const std::uint32_t cols = r.read_u32();
        const std::uint32_t rows = r.read_u32();
        (void)r.read_u32();
        (void)r.read_u32();
        pty_cfg_.cols = cols;
        pty_cfg_.rows = rows;
        if (pty_ != nullptr) {
            pty_->resize(cols, rows);
        }
        if (want_reply) {
            send_channel_reply(transport, channel_->remote_id(), true);
        }
        return;
    }

    if (req_type == "env") {
        (void)r.read_string();
        (void)r.read_string();
        if (want_reply) {
            send_channel_reply(transport, channel_->remote_id(), true);
        }
        return;
    }

    if (req_type == "shell") {
        if (pty_ != nullptr) {
            if (want_reply) {
                send_channel_reply(transport, channel_->remote_id(), false);
            }
            return;
        }
        pty_ = std::make_unique<PtySession>();
        pty_->spawn_shell(pty_cfg_.term, pty_cfg_.cols, pty_cfg_.rows);
        if (want_reply) {
            send_channel_reply(transport, channel_->remote_id(), true);
        }
        return;
    }

    if (req_type == "exec") {
        const std::string command(r.read_string());
        if (pty_ != nullptr) {
            if (want_reply) {
                send_channel_reply(transport, channel_->remote_id(), false);
            }
            return;
        }
        pty_ = std::make_unique<PtySession>();
        pty_->spawn_exec(command, pty_cfg_.requested, pty_cfg_.term, pty_cfg_.cols, pty_cfg_.rows);
        if (want_reply) {
            send_channel_reply(transport, channel_->remote_id(), true);
        }
        return;
    }

    if (want_reply) {
        send_channel_reply(transport, channel_->remote_id(), false);
    }
}

void ChannelManager::handle_channel_data(Transport& transport,
                                         const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::uint32_t recipient = r.read_u32();
    const std::string_view data = r.read_string();
    if (!r.empty() || channel_ == nullptr || recipient != channel_->local_id()) {
        throw ProtocolError("ChannelManager: invalid CHANNEL_DATA");
    }

    const std::uint32_t adjust =
        channel_->consume_local_window(static_cast<std::uint32_t>(data.size()));
    if (adjust > 0) {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_WINDOW_ADJUST);
        w.write_u32(channel_->remote_id());
        w.write_u32(adjust);
        transport.send_packet(w.take());
    }

    if (pty_ != nullptr && !channel_->remote_eof) {
        pty_->write_stdin(
            reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }
}

void ChannelManager::handle_window_adjust(Transport& transport,
                                          const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::uint32_t recipient = r.read_u32();
    const std::uint32_t bytes_to_add = r.read_u32();
    if (!r.empty() || channel_ == nullptr || recipient != channel_->local_id()) {
        throw ProtocolError("ChannelManager: invalid CHANNEL_WINDOW_ADJUST");
    }

    channel_->add_remote_window(bytes_to_add);
    channel_->flush_outgoing(transport);
}

void ChannelManager::handle_channel_eof(const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::uint32_t recipient = r.read_u32();
    if (!r.empty() || channel_ == nullptr || recipient != channel_->local_id()) {
        throw ProtocolError("ChannelManager: invalid CHANNEL_EOF");
    }
    channel_->remote_eof = true;
    if (pty_ != nullptr) {
        pty_->close_stdin();
    }
}

void ChannelManager::handle_channel_close(Transport& transport,
                                          const std::vector<std::uint8_t>& pkt) {
    ByteReader r(pkt);
    (void)r.read_byte();
    const std::uint32_t recipient = r.read_u32();
    if (!r.empty() || channel_ == nullptr || recipient != channel_->local_id()) {
        throw ProtocolError("ChannelManager: invalid CHANNEL_CLOSE");
    }
    channel_->remote_closed = true;
    if (!channel_->local_closed) {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_CLOSE);
        w.write_u32(channel_->remote_id());
        transport.send_packet(w.take());
        channel_->local_closed = true;
    }
}

void ChannelManager::on_stdout_data(Transport& transport,
                                    const std::uint8_t* data,
                                    std::size_t len) {
    if (channel_ == nullptr || channel_->local_closed) {
        return;
    }
    channel_->queue_data(data, len, false);
    channel_->flush_outgoing(transport);
}

void ChannelManager::on_stderr_data(Transport& transport,
                                    const std::uint8_t* data,
                                    std::size_t len) {
    if (channel_ == nullptr || channel_->local_closed) {
        return;
    }
    channel_->queue_data(data, len, true);
    channel_->flush_outgoing(transport);
}

void ChannelManager::on_stdout_eof(Transport& transport) {
    if (pty_ != nullptr) {
        pty_->close_stdout();
    }
    maybe_finish_channel(transport);
}

void ChannelManager::on_stderr_eof(Transport& transport) {
    if (pty_ != nullptr) {
        pty_->close_stderr();
    }
    maybe_finish_channel(transport);
}

void ChannelManager::check_child_exit(Transport& transport) {
    if (pty_ == nullptr || pending_exit_code_.has_value()) {
        return;
    }
    const auto code = pty_->poll_exit();
    if (code.has_value()) {
        pending_exit_code_ = code;
        maybe_finish_channel(transport);
    }
}

void ChannelManager::maybe_finish_channel(Transport& transport) {
    if (channel_ == nullptr || pty_ == nullptr) {
        return;
    }
    if (!pending_exit_code_.has_value()) {
        return;
    }
    if (pty_->stdout_fd() >= 0 || pty_->stderr_fd() >= 0) {
        return;
    }

    if (!channel_->local_eof) {
        ByteWriter exit_req;
        exit_req.write_byte(msg::CHANNEL_REQUEST);
        exit_req.write_u32(channel_->remote_id());
        exit_req.write_string("exit-status");
        exit_req.write_bool(false);
        exit_req.write_u32(static_cast<std::uint32_t>(*pending_exit_code_));
        transport.send_packet(exit_req.take());

        ByteWriter eof_msg;
        eof_msg.write_byte(msg::CHANNEL_EOF);
        eof_msg.write_u32(channel_->remote_id());
        transport.send_packet(eof_msg.take());
        channel_->local_eof = true;
    }

    if (!channel_->local_closed) {
        ByteWriter close_msg;
        close_msg.write_byte(msg::CHANNEL_CLOSE);
        close_msg.write_u32(channel_->remote_id());
        transport.send_packet(close_msg.take());
        channel_->local_closed = true;
    }
}

} // namespace minissh
