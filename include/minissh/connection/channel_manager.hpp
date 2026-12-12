#pragma once

#include "minissh/connection/channel.hpp"
#include "minissh/connection/pty_session.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace minissh {

class Transport;

struct PtyConfig {
    bool requested = false;
    std::string term = "xterm-256color";
    std::uint32_t cols = 80;
    std::uint32_t rows = 24;
};

class ChannelManager {
public:
    void handle_packet(Transport& transport, const std::vector<std::uint8_t>& pkt);

    void on_stdout_data(Transport& transport, const std::uint8_t* data, std::size_t len);
    void on_stderr_data(Transport& transport, const std::uint8_t* data, std::size_t len);
    void on_stdout_eof(Transport& transport);
    void on_stderr_eof(Transport& transport);
    void check_child_exit(Transport& transport);

    [[nodiscard]] int stdout_fd() const noexcept {
        return pty_ ? pty_->stdout_fd() : -1;
    }
    [[nodiscard]] int stderr_fd() const noexcept {
        return pty_ ? pty_->stderr_fd() : -1;
    }
    [[nodiscard]] bool is_session_finished() const noexcept {
        return channel_ != nullptr && channel_->local_closed && channel_->remote_closed;
    }
    [[nodiscard]] bool has_channel() const noexcept { return channel_ != nullptr; }
    [[nodiscard]] const Channel* channel() const noexcept { return channel_.get(); }

private:
    void handle_global_request(Transport& transport, const std::vector<std::uint8_t>& pkt);
    void handle_channel_open(Transport& transport, const std::vector<std::uint8_t>& pkt);
    void handle_channel_request(Transport& transport, const std::vector<std::uint8_t>& pkt);
    void handle_channel_data(Transport& transport, const std::vector<std::uint8_t>& pkt);
    void handle_window_adjust(Transport& transport, const std::vector<std::uint8_t>& pkt);
    void handle_channel_eof(const std::vector<std::uint8_t>& pkt);
    void handle_channel_close(Transport& transport, const std::vector<std::uint8_t>& pkt);

    void maybe_finish_channel(Transport& transport);
    void send_channel_reply(Transport& transport, std::uint32_t remote_id, bool ok);

    std::unique_ptr<Channel> channel_;
    std::unique_ptr<PtySession> pty_;
    PtyConfig pty_cfg_;
    std::optional<int> pending_exit_code_;
};

} // namespace minissh
