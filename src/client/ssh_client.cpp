#include "minissh/client/ssh_client.hpp"
#include "minissh/auth/auth_service.hpp"
#include "minissh/client/known_hosts.hpp"
#include "minissh/client/terminal_raw.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/connection/channel.hpp"
#include "minissh/connection/connection_messages.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <memory>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <poll.h>
#include <unistd.h>
#include <vector>

namespace minissh {

namespace {

void write_all_fd(int fd, const std::uint8_t* data, std::size_t len) {
    std::size_t total = 0;
    while (total < len) {
        const ssize_t n = ::write(fd, data + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        total += static_cast<std::size_t>(n);
    }
}

std::vector<std::uint8_t> recv_skipping_global_requests(Transport& transport,
                                                       Channel* channel = nullptr) {
    for (;;) {
        auto pkt = transport.recv_packet();
        if (!pkt.empty() && pkt[0] == msg::GLOBAL_REQUEST) {
            ByteReader r(pkt);
            (void)r.read_byte();
            (void)r.read_string();
            const bool want_reply = r.read_bool();
            if (want_reply) {
                transport.send_packet({msg::REQUEST_FAILURE});
            }
            continue;
        }
        if (channel != nullptr && !pkt.empty() && pkt[0] == msg::CHANNEL_WINDOW_ADJUST) {
            ByteReader r(pkt);
            (void)r.read_byte();
            (void)r.read_u32();
            channel->add_remote_window(r.read_u32());
            continue;
        }
        return pkt;
    }
}

std::string default_known_hosts_path() {
    const char* home = ::getenv("HOME");
    return std::string(home ? home : ".") + "/.minissh_known_hosts";
}

} // namespace

int SshClient::run(const ClientOptions& opts) {
    const std::string kh_path =
        opts.known_hosts_file.empty() ? default_known_hosts_path() : opts.known_hosts_file;
    KnownHosts known_hosts(kh_path);

    TcpSocket sock = TcpSocket::connect_tcp(opts.host, opts.port);
    Transport transport(sock);

    transport.run_client_handshake([&](const std::vector<std::uint8_t>& host_blob) {
        if (opts.accept_new_host) {
            return known_hosts.verify_or_tofu(
                opts.host, opts.port, host_blob,
                [](const std::string&, const std::string&) { return true; });
        }
        return known_hosts.verify_or_tofu(opts.host, opts.port, host_blob);
    });

    transport.request_service("ssh-userauth");

    bool authed = false;
    if (!opts.identity_file.empty()) {
        HostKeyStore id_key;
        id_key.load_openssh_private_key(opts.identity_file);
        authed = AuthService::authenticate_client_pubkey(
            transport,
            opts.username,
            id_key.public_key_blob(),
            [&](const std::vector<std::uint8_t>& d) { return id_key.sign(d); });
    }

    for (int attempt = 0; !authed && attempt < 3; ++attempt) {
        std::string pw = RawTerminal::read_password_no_echo(
            opts.username + "@" + opts.host + "'s password: ");
        authed = AuthService::authenticate_client_password(
            transport, opts.username, pw);
        if (!pw.empty()) {
            secure_wipe(pw.data(), pw.size());
            pw.clear();
        }
        if (!authed) {
            std::cerr << "Permission denied, please try again.\n";
        }
    }

    if (!authed) {
        std::cerr << "Authentication failed.\n";
        return 255;
    }

    // Open "session" channel
    {
        ByteWriter open_msg;
        open_msg.write_byte(msg::CHANNEL_OPEN);
        open_msg.write_string("session");
        open_msg.write_u32(0);
        open_msg.write_u32(Channel::kInitialWindow);
        open_msg.write_u32(Channel::kMaxPacket);
        transport.send_packet(open_msg.take());
    }

    const auto open_rep = recv_skipping_global_requests(transport);
    ByteReader r_open(open_rep);
    const std::uint8_t open_type = r_open.read_byte();
    if (open_type != msg::CHANNEL_OPEN_CONFIRMATION) {
        throw ProtocolError("SshClient: server rejected CHANNEL_OPEN");
    }
    (void)r_open.read_u32(); // recipient
    const std::uint32_t remote_id = r_open.read_u32();
    const std::uint32_t remote_win = r_open.read_u32();
    const std::uint32_t remote_max = r_open.read_u32();

    Channel channel(0, remote_id, remote_win, remote_max);

    const bool interactive = opts.command.empty() || opts.force_pty;
    if (interactive) {
        std::uint32_t cols = 80;
        std::uint32_t rows = 24;
        RawTerminal::get_size(cols, rows);
        const char* term_env = ::getenv("TERM");
        const std::string term = (term_env && *term_env) ? term_env : "xterm-256color";

        ByteWriter pty_req;
        pty_req.write_byte(msg::CHANNEL_REQUEST);
        pty_req.write_u32(remote_id);
        pty_req.write_string("pty-req");
        pty_req.write_bool(true);
        pty_req.write_string(term);
        pty_req.write_u32(cols);
        pty_req.write_u32(rows);
        pty_req.write_u32(0);
        pty_req.write_u32(0);
        pty_req.write_string("");
        transport.send_packet(pty_req.take());

        const auto pty_rep = recv_skipping_global_requests(transport, &channel);
        if (pty_rep.empty() || pty_rep[0] != msg::CHANNEL_SUCCESS) {
            throw ProtocolError("SshClient: pty-req failed");
        }
    }

    {
        ByteWriter req;
        req.write_byte(msg::CHANNEL_REQUEST);
        req.write_u32(remote_id);
        if (opts.command.empty()) {
            req.write_string("shell");
            req.write_bool(true);
        } else {
            req.write_string("exec");
            req.write_bool(true);
            req.write_string(opts.command);
        }
        transport.send_packet(req.take());

        const auto req_rep = recv_skipping_global_requests(transport, &channel);
        if (req_rep.empty() || req_rep[0] != msg::CHANNEL_SUCCESS) {
            throw ProtocolError("SshClient: shell/exec request failed (got msg type=" + (req_rep.empty() ? std::string("empty") : std::to_string(req_rep[0])) + ")");
        }
    }

    RawTerminal raw_term;
    std::unique_ptr<SigwinchWatcher> winch;
    if (interactive && ::isatty(STDIN_FILENO) != 0) {
        raw_term.enter_raw();
        winch = std::make_unique<SigwinchWatcher>();
    }

    int exit_status = 0;
    while (!channel.remote_closed) {
        std::vector<struct pollfd> fds;
        fds.push_back(pollfd{sock.fd(), POLLIN, 0});

        std::size_t stdin_idx = static_cast<std::size_t>(-1);
        std::size_t winch_idx = static_cast<std::size_t>(-1);

        if (!channel.local_eof) {
            stdin_idx = fds.size();
            fds.push_back(pollfd{STDIN_FILENO, POLLIN, 0});
        }
        if (winch != nullptr) {
            winch_idx = fds.size();
            fds.push_back(pollfd{winch->fd(), POLLIN, 0});
        }

        const int rc = ::poll(fds.data(), static_cast<nfds_t>(fds.size()), 100);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (winch_idx != static_cast<std::size_t>(-1) &&
            (fds[winch_idx].revents & POLLIN) != 0) {
            winch->drain();
            std::uint32_t cols = 80;
            std::uint32_t rows = 24;
            RawTerminal::get_size(cols, rows);
            ByteWriter wc;
            wc.write_byte(msg::CHANNEL_REQUEST);
            wc.write_u32(remote_id);
            wc.write_string("window-change");
            wc.write_bool(false);
            wc.write_u32(cols);
            wc.write_u32(rows);
            wc.write_u32(0);
            wc.write_u32(0);
            transport.send_packet(wc.take());
        }

        if (stdin_idx != static_cast<std::size_t>(-1) &&
            (fds[stdin_idx].revents & (POLLIN | POLLHUP)) != 0) {
            std::array<std::uint8_t, 8192> buf{};
            const ssize_t n = ::read(STDIN_FILENO, buf.data(), buf.size());
            if (n > 0) {
                channel.queue_data(buf.data(), static_cast<std::size_t>(n), false);
                channel.flush_outgoing(transport);
            } else if (n == 0) {
                ByteWriter eof;
                eof.write_byte(msg::CHANNEL_EOF);
                eof.write_u32(remote_id);
                transport.send_packet(eof.take());
                channel.local_eof = true;
            }
        }

        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            std::vector<std::uint8_t> pkt;
            try {
                pkt = transport.recv_packet();
            } catch (const ProtocolError&) {
                break;
            }
            if (pkt.empty()) {
                continue;
            }
            switch (pkt[0]) {
            case msg::GLOBAL_REQUEST: {
                ByteReader r(pkt);
                (void)r.read_byte();
                (void)r.read_string();
                if (r.read_bool()) {
                    transport.send_packet({msg::REQUEST_FAILURE});
                }
                break;
            }
            case msg::CHANNEL_DATA: {
                ByteReader r(pkt);
                (void)r.read_byte();
                (void)r.read_u32();
                const std::string_view data = r.read_string();
                write_all_fd(
                    STDOUT_FILENO,
                    reinterpret_cast<const std::uint8_t*>(data.data()),
                    data.size());
                const std::uint32_t adj =
                    channel.consume_local_window(static_cast<std::uint32_t>(data.size()));
                if (adj > 0) {
                    ByteWriter w;
                    w.write_byte(msg::CHANNEL_WINDOW_ADJUST);
                    w.write_u32(remote_id);
                    w.write_u32(adj);
                    transport.send_packet(w.take());
                }
                break;
            }
            case msg::CHANNEL_EXTENDED_DATA: {
                ByteReader r(pkt);
                (void)r.read_byte();
                (void)r.read_u32();
                (void)r.read_u32(); // data_type
                const std::string_view data = r.read_string();
                write_all_fd(
                    STDERR_FILENO,
                    reinterpret_cast<const std::uint8_t*>(data.data()),
                    data.size());
                const std::uint32_t adj =
                    channel.consume_local_window(static_cast<std::uint32_t>(data.size()));
                if (adj > 0) {
                    ByteWriter w;
                    w.write_byte(msg::CHANNEL_WINDOW_ADJUST);
                    w.write_u32(remote_id);
                    w.write_u32(adj);
                    transport.send_packet(w.take());
                }
                break;
            }
            case msg::CHANNEL_WINDOW_ADJUST: {
                ByteReader r(pkt);
                (void)r.read_byte();
                (void)r.read_u32();
                channel.add_remote_window(r.read_u32());
                channel.flush_outgoing(transport);
                break;
            }
            case msg::CHANNEL_REQUEST: {
                ByteReader r(pkt);
                (void)r.read_byte();
                (void)r.read_u32();
                const std::string_view req = r.read_string();
                const bool want_reply = r.read_bool();
                if (req == "exit-status") {
                    exit_status = static_cast<int>(r.read_u32());
                }
                if (want_reply) {
                    ByteWriter w;
                    w.write_byte(req == "exit-status" ? msg::CHANNEL_SUCCESS : msg::CHANNEL_FAILURE);
                    w.write_u32(remote_id);
                    transport.send_packet(w.take());
                }
                break;
            }
            case msg::CHANNEL_EOF:
                channel.remote_eof = true;
                break;
            case msg::CHANNEL_CLOSE:
                channel.remote_closed = true;
                if (!channel.local_closed) {
                    ByteWriter w;
                    w.write_byte(msg::CHANNEL_CLOSE);
                    w.write_u32(remote_id);
                    transport.send_packet(w.take());
                    channel.local_closed = true;
                }
                break;
            default:
                break;
            }
        }
    }

    raw_term.restore();
    return exit_status;
}

} // namespace minissh
