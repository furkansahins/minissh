#include "minissh/connection/pty_session.hpp"
#include "minissh/common/errors.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pty.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace minissh {

namespace {

void set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void close_fd(int& fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

} // namespace

PtySession::PtySession(PtySession&& other) noexcept
    : pid_(other.pid_),
      stdin_fd_(other.stdin_fd_),
      stdout_fd_(other.stdout_fd_),
      stderr_fd_(other.stderr_fd_),
      is_pty_(other.is_pty_) {
    other.pid_ = -1;
    other.stdin_fd_ = -1;
    other.stdout_fd_ = -1;
    other.stderr_fd_ = -1;
    other.is_pty_ = false;
}

PtySession& PtySession::operator=(PtySession&& other) noexcept {
    if (this != &other) {
        cleanup();
        pid_ = other.pid_;
        stdin_fd_ = other.stdin_fd_;
        stdout_fd_ = other.stdout_fd_;
        stderr_fd_ = other.stderr_fd_;
        is_pty_ = other.is_pty_;
        other.pid_ = -1;
        other.stdin_fd_ = -1;
        other.stdout_fd_ = -1;
        other.stderr_fd_ = -1;
        other.is_pty_ = false;
    }
    return *this;
}

PtySession::~PtySession() {
    cleanup();
}

void PtySession::cleanup() noexcept {
    if (stdin_fd_ == stdout_fd_) {
        stdin_fd_ = -1;
    }
    close_fd(stdin_fd_);
    close_fd(stdout_fd_);
    close_fd(stderr_fd_);
    if (pid_ > 0) {
        ::kill(pid_, SIGHUP);
        (void)::waitpid(pid_, nullptr, 0);
        pid_ = -1;
    }
}

void PtySession::spawn_shell(const std::string& term,
                             std::uint32_t cols,
                             std::uint32_t rows) {
    spawn_impl("", true, term, cols, rows);
}

void PtySession::spawn_exec(const std::string& command,
                            bool use_pty,
                            const std::string& term,
                            std::uint32_t cols,
                            std::uint32_t rows) {
    spawn_impl(command, use_pty, term, cols, rows);
}

void PtySession::spawn_impl(const std::string& command,
                            bool use_pty,
                            const std::string& term,
                            std::uint32_t cols,
                            std::uint32_t rows) {
    if (pid_ > 0) {
        throw ProtocolError("PtySession: process already running");
    }

    is_pty_ = use_pty;
    if (use_pty) {
        struct winsize ws {};
        ws.ws_col = static_cast<unsigned short>(cols > 0 ? cols : 80);
        ws.ws_row = static_cast<unsigned short>(rows > 0 ? rows : 24);

        int master = -1;
        const pid_t child = ::forkpty(&master, nullptr, nullptr, &ws);
        if (child < 0) {
            throw ProtocolError("forkpty failed: " + std::string(std::strerror(errno)));
        }
        if (child == 0) {
            if (!term.empty()) {
                ::setenv("TERM", term.c_str(), 1);
            }
            if (command.empty()) {
                const char* sh = ::getenv("SHELL");
                if (sh == nullptr || *sh == '\0') {
                    sh = "/bin/sh";
                }
                ::execl(sh, sh, "-i", nullptr);
            } else {
                ::execl("/bin/sh", "sh", "-c", command.c_str(), nullptr);
            }
            ::_exit(127);
        }

        pid_ = child;
        stdin_fd_ = master;
        stdout_fd_ = master;
        stderr_fd_ = -1;
        set_nonblocking(stdout_fd_);
        return;
    }

    int in_pipe[2]{-1, -1};
    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
        close_fd(in_pipe[0]);
        close_fd(in_pipe[1]);
        close_fd(out_pipe[0]);
        close_fd(out_pipe[1]);
        close_fd(err_pipe[0]);
        close_fd(err_pipe[1]);
        throw ProtocolError("pipe failed: " + std::string(std::strerror(errno)));
    }

    const pid_t child = ::fork();
    if (child < 0) {
        close_fd(in_pipe[0]);
        close_fd(in_pipe[1]);
        close_fd(out_pipe[0]);
        close_fd(out_pipe[1]);
        close_fd(err_pipe[0]);
        close_fd(err_pipe[1]);
        throw ProtocolError("fork failed: " + std::string(std::strerror(errno)));
    }

    if (child == 0) {
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);

        close_fd(in_pipe[0]);
        close_fd(in_pipe[1]);
        close_fd(out_pipe[0]);
        close_fd(out_pipe[1]);
        close_fd(err_pipe[0]);
        close_fd(err_pipe[1]);

        if (!term.empty()) {
            ::setenv("TERM", term.c_str(), 1);
        }
        if (command.empty()) {
            ::execl("/bin/sh", "sh", "-i", nullptr);
        } else {
            ::execl("/bin/sh", "sh", "-c", command.c_str(), nullptr);
        }
        ::_exit(127);
    }

    close_fd(in_pipe[0]);
    close_fd(out_pipe[1]);
    close_fd(err_pipe[1]);

    pid_ = child;
    stdin_fd_ = in_pipe[1];
    stdout_fd_ = out_pipe[0];
    stderr_fd_ = err_pipe[0];
    set_nonblocking(stdout_fd_);
    set_nonblocking(stderr_fd_);
}

void PtySession::resize(std::uint32_t cols, std::uint32_t rows) {
    if (!is_pty_ || stdout_fd_ < 0) {
        return;
    }
    struct winsize ws {};
    ws.ws_col = static_cast<unsigned short>(cols);
    ws.ws_row = static_cast<unsigned short>(rows);
    (void)::ioctl(stdout_fd_, TIOCSWINSZ, &ws);
}

void PtySession::write_stdin(const std::uint8_t* data, std::size_t len) {
    if (stdin_fd_ < 0 || len == 0) {
        return;
    }
    std::size_t total = 0;
    while (total < len) {
        const ssize_t n = ::write(stdin_fd_, data + total, len - total);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            break;
        }
        total += static_cast<std::size_t>(n);
    }
}

void PtySession::close_stdin() noexcept {
    if (!is_pty_) {
        close_fd(stdin_fd_);
    }
}

void PtySession::close_stdout() noexcept {
    if (is_pty_) {
        stdin_fd_ = -1;
    }
    close_fd(stdout_fd_);
}

void PtySession::close_stderr() noexcept {
    close_fd(stderr_fd_);
}

std::optional<int> PtySession::poll_exit() {
    if (pid_ <= 0) {
        return std::nullopt;
    }
    int status = 0;
    const pid_t rc = ::waitpid(pid_, &status, WNOHANG);
    if (rc <= 0) {
        return std::nullopt;
    }
    pid_ = -1;
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

} // namespace minissh
