#pragma once

#include <cstdint>
#include <deque>
#include <vector>

namespace minissh {

class Transport;

class Channel {
public:
    static constexpr std::uint32_t kInitialWindow = 2 * 1024 * 1024;
    static constexpr std::uint32_t kMaxPacket = 32768;

    Channel(std::uint32_t local_id,
            std::uint32_t remote_id,
            std::uint32_t remote_window,
            std::uint32_t remote_max_packet) noexcept
        : local_id_(local_id),
          remote_id_(remote_id),
          local_window_(kInitialWindow),
          remote_window_(remote_window),
          remote_max_packet_(remote_max_packet) {}

    void add_remote_window(std::uint32_t bytes);
    std::uint32_t consume_local_window(std::uint32_t bytes);

    void queue_data(const std::uint8_t* data, std::size_t len, bool is_stderr = false);
    void flush_outgoing(Transport& transport);

    [[nodiscard]] std::uint32_t local_id() const noexcept { return local_id_; }
    [[nodiscard]] std::uint32_t remote_id() const noexcept { return remote_id_; }
    [[nodiscard]] std::uint32_t local_window() const noexcept { return local_window_; }
    [[nodiscard]] std::uint32_t remote_window() const noexcept { return remote_window_; }
    [[nodiscard]] std::uint32_t remote_max_packet() const noexcept {
        return remote_max_packet_;
    }

    bool local_eof = false;
    bool remote_eof = false;
    bool local_closed = false;
    bool remote_closed = false;

private:
    struct OutChunk {
        bool is_stderr = false;
        std::vector<std::uint8_t> data;
        std::size_t offset = 0;
    };

    std::uint32_t local_id_;
    std::uint32_t remote_id_;
    std::uint32_t local_window_;
    std::uint32_t local_consumed_ = 0;
    std::uint32_t remote_window_;
    std::uint32_t remote_max_packet_;
    std::deque<OutChunk> out_queue_;
};

} // namespace minissh
