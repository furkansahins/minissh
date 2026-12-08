#include <catch2/catch_test_macros.hpp>

#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/connection/channel.hpp"
#include "minissh/connection/channel_manager.hpp"
#include "minissh/connection/connection_messages.hpp"
#include "minissh/connection/pty_session.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace minissh;

namespace {

class SharedQueue {
public:
    void push(const std::uint8_t* data, std::size_t len) {
        std::lock_guard<std::mutex> lk(mu_);
        buf_.insert(buf_.end(), data, data + len);
        cv_.notify_all();
    }

    void pop_exact(std::uint8_t* dst, std::size_t len) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [&] { return buf_.size() >= len || closed_; });
        if (buf_.size() < len) {
            throw ProtocolError("MemoryStream closed");
        }
        for (std::size_t i = 0; i < len; ++i) {
            dst[i] = buf_.front();
            buf_.pop_front();
        }
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::uint8_t> buf_;
    bool closed_ = false;
};

class MemoryStream final : public ByteStream {
public:
    MemoryStream(std::shared_ptr<SharedQueue> rx, std::shared_ptr<SharedQueue> tx)
        : rx_(std::move(rx)), tx_(std::move(tx)) {}

    void read_exact(std::uint8_t* dst, std::size_t len) override {
        rx_->pop_exact(dst, len);
    }

    void write_all(const std::uint8_t* src, std::size_t len) override {
        tx_->push(src, len);
    }

private:
    std::shared_ptr<SharedQueue> rx_;
    std::shared_ptr<SharedQueue> tx_;
};

std::pair<MemoryStream, MemoryStream> make_memory_pipe() {
    auto c2s = std::make_shared<SharedQueue>();
    auto s2c = std::make_shared<SharedQueue>();
    return {MemoryStream(s2c, c2s), MemoryStream(c2s, s2c)};
}

} // namespace

TEST_CASE("Channel window arithmetic and overflow protection", "[connection][channel]") {
    Channel ch(0, 42, 100, 32768);
    REQUIRE(ch.remote_window() == 100);
    ch.add_remote_window(50);
    REQUIRE(ch.remote_window() == 150);

    REQUIRE_THROWS_AS(
        ch.add_remote_window(std::numeric_limits<std::uint32_t>::max()),
        ProtocolError);

    REQUIRE(ch.consume_local_window(1024) == 0);
    REQUIRE_THROWS_AS(
        ch.consume_local_window(Channel::kInitialWindow + 1),
        ProtocolError);

    // Consuming >= half the window triggers a WINDOW_ADJUST return value.
    const std::uint32_t adj = ch.consume_local_window(Channel::kInitialWindow / 2);
    REQUIRE(adj > 0);
    REQUIRE(ch.local_window() == Channel::kInitialWindow);
}

TEST_CASE("ChannelManager rejects non-session channel and handles session lifecycle", "[connection][mgr]") {
    init_crypto();
    HostKeyStore server_keys;
    server_keys.generate_ephemeral();

    auto [c_stream, s_stream] = make_memory_pipe();

    std::thread srv([&] {
        Transport t(s_stream);
        t.run_server_handshake(server_keys);
        ChannelManager mgr;

        // 1. Unknown channel type
        mgr.handle_packet(t, t.recv_packet());
        // 2. Valid session open
        mgr.handle_packet(t, t.recv_packet());
        REQUIRE(mgr.has_channel());
        // 3. pty-req
        mgr.handle_packet(t, t.recv_packet());
        // 4. window-change
        mgr.handle_packet(t, t.recv_packet());
        // 5. CHANNEL_CLOSE
        mgr.handle_packet(t, t.recv_packet());
        REQUIRE(mgr.is_session_finished());
    });

    Transport cli(c_stream);
    cli.run_client_handshake();

    // 1. Try forwarded-tcpip -> expect CHANNEL_OPEN_FAILURE
    {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_OPEN);
        w.write_string("forwarded-tcpip");
        w.write_u32(7);
        w.write_u32(65536);
        w.write_u32(32768);
        cli.send_packet(w.take());

        const auto rep = cli.recv_packet();
        ByteReader r(rep);
        REQUIRE(r.read_byte() == msg::CHANNEL_OPEN_FAILURE);
        REQUIRE(r.read_u32() == 7);
        REQUIRE(r.read_u32() == msg::OPEN_UNKNOWN_CHANNEL_TYPE);
    }

    // 2. Open "session"
    std::uint32_t srv_chan = 0;
    {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_OPEN);
        w.write_string("session");
        w.write_u32(1);
        w.write_u32(65536);
        w.write_u32(32768);
        cli.send_packet(w.take());

        const auto rep = cli.recv_packet();
        ByteReader r(rep);
        REQUIRE(r.read_byte() == msg::CHANNEL_OPEN_CONFIRMATION);
        REQUIRE(r.read_u32() == 1);
        srv_chan = r.read_u32();
    }

    // 3. pty-req
    {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_REQUEST);
        w.write_u32(srv_chan);
        w.write_string("pty-req");
        w.write_bool(true);
        w.write_string("xterm-256color");
        w.write_u32(80);
        w.write_u32(24);
        w.write_u32(0);
        w.write_u32(0);
        w.write_string("");
        cli.send_packet(w.take());

        const auto rep = cli.recv_packet();
        REQUIRE(rep[0] == msg::CHANNEL_SUCCESS);
    }

    // 4. window-change
    {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_REQUEST);
        w.write_u32(srv_chan);
        w.write_string("window-change");
        w.write_bool(false);
        w.write_u32(120);
        w.write_u32(40);
        w.write_u32(0);
        w.write_u32(0);
        cli.send_packet(w.take());
    }

    // 5. CHANNEL_CLOSE
    {
        ByteWriter w;
        w.write_byte(msg::CHANNEL_CLOSE);
        w.write_u32(srv_chan);
        cli.send_packet(w.take());

        const auto rep = cli.recv_packet();
        REQUIRE(rep[0] == msg::CHANNEL_CLOSE);
    }

    srv.join();
}

TEST_CASE("PtySession executes command and returns exit status", "[connection][pty]") {
    PtySession pty;
    pty.spawn_exec("echo minissh_ok && exit 42", false, "", 80, 24);
    REQUIRE(pty.stdout_fd() >= 0);

    std::string output;
    char buf[128];
    for (int i = 0; i < 50; ++i) {
        const ssize_t n = ::read(pty.stdout_fd(), buf, sizeof(buf));
        if (n > 0) {
            output.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    REQUIRE(output.find("minissh_ok") != std::string::npos);

    std::optional<int> code;
    for (int i = 0; i < 50 && !code.has_value(); ++i) {
        code = pty.poll_exit();
        if (!code.has_value()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    REQUIRE(code.has_value());
    REQUIRE(*code == 42);
}
