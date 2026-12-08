#include "minissh/connection/event_loop.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/connection/channel_manager.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <array>
#include <cerrno>
#include <poll.h>
#include <unistd.h>
#include <vector>

namespace minissh {

namespace {

void drain_fd(int fd,
              Transport& transport,
              ChannelManager& manager,
              bool is_stderr) {
    std::array<std::uint8_t, 16384> buf{};
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n > 0) {
            if (is_stderr) {
                manager.on_stderr_data(transport, buf.data(), static_cast<std::size_t>(n));
            } else {
                manager.on_stdout_data(transport, buf.data(), static_cast<std::size_t>(n));
            }
            continue;
        }
        if (n == 0) {
            if (is_stderr) {
                manager.on_stderr_eof(transport);
            } else {
                manager.on_stdout_eof(transport);
            }
            return;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        // On Linux, PTY master read returns EIO when the slave closes.
        if (is_stderr) {
            manager.on_stderr_eof(transport);
        } else {
            manager.on_stdout_eof(transport);
        }
        return;
    }
}

} // namespace

void EventLoop::run(TcpSocket& sock, Transport& transport, ChannelManager& manager) {
    while (!manager.is_session_finished()) {
        std::vector<struct pollfd> fds;
        fds.push_back(pollfd{sock.fd(), POLLIN, 0});

        const int out_fd = manager.stdout_fd();
        const int err_fd = manager.stderr_fd();
        std::size_t out_idx = static_cast<std::size_t>(-1);
        std::size_t err_idx = static_cast<std::size_t>(-1);

        if (out_fd >= 0) {
            out_idx = fds.size();
            fds.push_back(pollfd{out_fd, POLLIN, 0});
        }
        if (err_fd >= 0) {
            err_idx = fds.size();
            fds.push_back(pollfd{err_fd, POLLIN, 0});
        }

        const int rc = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), 100);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw ProtocolError("EventLoop: poll failed");
        }

        if (out_idx != static_cast<std::size_t>(-1) &&
            (fds[out_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            drain_fd(out_fd, transport, manager, false);
        }

        if (err_idx != static_cast<std::size_t>(-1) &&
            (fds[err_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            drain_fd(err_fd, transport, manager, true);
        }

        manager.check_child_exit(transport);

        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            const auto pkt = transport.recv_packet();
            manager.handle_packet(transport, pkt);
        }
    }
}

} // namespace minissh
