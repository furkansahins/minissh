#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace minissh {

class ByteStream {
public:
    virtual ~ByteStream() = default;
    virtual void read_exact(std::uint8_t* dst, std::size_t len) = 0;
    virtual void write_all(const std::uint8_t* src, std::size_t len) = 0;
};

class TcpSocket final : public ByteStream {
public:
    TcpSocket() noexcept = default;
    explicit TcpSocket(int fd) noexcept : fd_(fd) {}

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;

    TcpSocket(TcpSocket&& other) noexcept;
    TcpSocket& operator=(TcpSocket&& other) noexcept;

    ~TcpSocket() override;

    static TcpSocket connect_tcp(const std::string& host, std::uint16_t port);

    void read_exact(std::uint8_t* dst, std::size_t len) override;
    void write_all(const std::uint8_t* src, std::size_t len) override;

    std::string read_line(std::size_t max_len);
    void close() noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] bool is_open() const noexcept { return fd_ >= 0; }

private:
    int fd_ = -1;
};

class TcpListener {
public:
    TcpListener() noexcept = default;
    TcpListener(const TcpListener&) = delete;
    TcpListener& operator=(const TcpListener&) = delete;

    TcpListener(TcpListener&& other) noexcept;
    TcpListener& operator=(TcpListener&& other) noexcept;

    ~TcpListener();

    static TcpListener listen_tcp(const std::string& bind_addr, std::uint16_t port);

    TcpSocket accept_connection();
    void close() noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_; }

private:
    explicit TcpListener(int fd) noexcept : fd_(fd) {}
    int fd_ = -1;
};

} // namespace minissh
