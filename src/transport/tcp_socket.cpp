#include "minissh/transport/tcp_socket.hpp"
#include "minissh/common/errors.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

namespace minissh {

TcpSocket::TcpSocket(TcpSocket&& other) noexcept : fd_(other.fd_) {
    other.fd_ = -1;
}

TcpSocket& TcpSocket::operator=(TcpSocket&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        other.fd_ = -1;
    }
    return *this;
}

TcpSocket::~TcpSocket() {
    close();
}

void TcpSocket::close() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

TcpSocket TcpSocket::connect_tcp(const std::string& host, std::uint16_t port) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    const std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    const int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0) {
        throw ProtocolError(std::string("getaddrinfo failed: ") + ::gai_strerror(rc));
    }

    int sock = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) {
            continue;
        }
        if (::connect(sock, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        ::close(sock);
        sock = -1;
    }
    ::freeaddrinfo(res);

    if (sock < 0) {
        throw ProtocolError("connect_tcp failed: " + std::string(std::strerror(errno)));
    }
    return TcpSocket(sock);
}

void TcpSocket::read_exact(std::uint8_t* dst, std::size_t len) {
    std::size_t total = 0;
    while (total < len) {
        const ssize_t n = ::recv(fd_, dst + total, len - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw ProtocolError("recv failed: " + std::string(std::strerror(errno)));
        }
        if (n == 0) {
            throw ProtocolError("connection closed by peer");
        }
        total += static_cast<std::size_t>(n);
    }
}

void TcpSocket::write_all(const std::uint8_t* src, std::size_t len) {
    std::size_t total = 0;
    while (total < len) {
        const ssize_t n = ::send(fd_, src + total, len - total, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw ProtocolError("send failed: " + std::string(std::strerror(errno)));
        }
        total += static_cast<std::size_t>(n);
    }
}

std::string TcpSocket::read_line(std::size_t max_len) {
    std::string line;
    line.reserve(64);
    while (line.size() < max_len) {
        std::uint8_t ch = 0;
        read_exact(&ch, 1);
        line.push_back(static_cast<char>(ch));
        if (ch == '\n') {
            return line;
        }
    }
    throw ProtocolError("line exceeded max length");
}

TcpListener::TcpListener(TcpListener&& other) noexcept : fd_(other.fd_) {
    other.fd_ = -1;
}

TcpListener& TcpListener::operator=(TcpListener&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        other.fd_ = -1;
    }
    return *this;
}

TcpListener::~TcpListener() {
    close();
}

void TcpListener::close() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

TcpListener TcpListener::listen_tcp(const std::string& bind_addr, std::uint16_t port) {
    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    const std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    const char* node = bind_addr.empty() ? nullptr : bind_addr.c_str();
    const int rc = ::getaddrinfo(node, port_str.c_str(), &hints, &res);
    if (rc != 0) {
        throw ProtocolError(std::string("getaddrinfo failed: ") + ::gai_strerror(rc));
    }

    int sock = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) {
            continue;
        }
        int opt = 1;
        ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        if (::bind(sock, p->ai_addr, p->ai_addrlen) == 0 && ::listen(sock, 16) == 0) {
            break;
        }
        ::close(sock);
        sock = -1;
    }
    ::freeaddrinfo(res);

    if (sock < 0) {
        throw ProtocolError("listen_tcp failed: " + std::string(std::strerror(errno)));
    }
    return TcpListener(sock);
}

TcpSocket TcpListener::accept_connection() {
    for (;;) {
        const int client_fd = ::accept(fd_, nullptr, nullptr);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw ProtocolError("accept failed: " + std::string(std::strerror(errno)));
        }
        return TcpSocket(client_fd);
    }
}

} // namespace minissh
