#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <sys/types.h>

namespace minissh {

class PtySession {
public:
    PtySession() noexcept = default;
    PtySession(const PtySession&) = delete;
    PtySession& operator=(const PtySession&) = delete;
    PtySession(PtySession&& other) noexcept;
    PtySession& operator=(PtySession&& other) noexcept;
    ~PtySession();

    void spawn_shell(const std::string& term,
                     std::uint32_t cols,
                     std::uint32_t rows);

    void spawn_exec(const std::string& command,
                    bool use_pty,
                    const std::string& term,
                    std::uint32_t cols,
                    std::uint32_t rows);

    void resize(std::uint32_t cols, std::uint32_t rows);
    void write_stdin(const std::uint8_t* data, std::size_t len);
    void close_stdin() noexcept;

    void close_stdout() noexcept;
    void close_stderr() noexcept;

    std::optional<int> poll_exit();

    [[nodiscard]] int stdout_fd() const noexcept { return stdout_fd_; }
    [[nodiscard]] int stderr_fd() const noexcept { return stderr_fd_; }
    [[nodiscard]] bool is_running() const noexcept { return pid_ > 0; }
    [[nodiscard]] bool is_pty() const noexcept { return is_pty_; }

private:
    void spawn_impl(const std::string& command,
                    bool use_pty,
                    const std::string& term,
                    std::uint32_t cols,
                    std::uint32_t rows);
    void cleanup() noexcept;

    pid_t pid_ = -1;
    int stdin_fd_ = -1;
    int stdout_fd_ = -1;
    int stderr_fd_ = -1;
    bool is_pty_ = false;
};

} // namespace minissh
