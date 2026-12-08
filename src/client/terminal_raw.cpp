#include "minissh/client/terminal_raw.hpp"
#include "minissh/common/errors.hpp"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <sys/ioctl.h>
#include <unistd.h>

namespace minissh {

namespace {

int g_sigwinch_write_fd = -1;

void sigwinch_handler(int) {
    if (g_sigwinch_write_fd >= 0) {
        const char byte = 1;
        const ssize_t rc = ::write(g_sigwinch_write_fd, &byte, 1);
        (void)rc;
    }
}

} // namespace

RawTerminal::~RawTerminal() {
    restore();
}

void RawTerminal::enter_raw() {
    if (active_ || ::isatty(STDIN_FILENO) == 0) {
        return;
    }
    if (::tcgetattr(STDIN_FILENO, &orig_) != 0) {
        return;
    }
    struct termios raw = orig_;
    ::cfmakeraw(&raw);
    if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) {
        active_ = true;
    }
}

void RawTerminal::restore() noexcept {
    if (active_) {
        (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig_);
        active_ = false;
    }
}

void RawTerminal::get_size(std::uint32_t& cols, std::uint32_t& rows) noexcept {
    struct winsize ws {};
    if (::ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        cols = ws.ws_col;
        rows = ws.ws_row;
    } else {
        cols = 80;
        rows = 24;
    }
}

std::string RawTerminal::read_password_no_echo(const std::string& prompt) {
    std::cerr << prompt << std::flush;

    struct termios orig {};
    bool changed = false;
    if (::isatty(STDIN_FILENO) != 0 && ::tcgetattr(STDIN_FILENO, &orig) == 0) {
        struct termios no_echo = orig;
        no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &no_echo) == 0) {
            changed = true;
        }
    }

    std::string pw;
    std::getline(std::cin, pw);

    if (changed) {
        (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig);
    }
    std::cerr << "\n";
    return pw;
}

SigwinchWatcher::SigwinchWatcher() {
    if (::pipe(pipe_fds_) != 0) {
        throw ProtocolError("SigwinchWatcher: pipe failed");
    }
    for (int i = 0; i < 2; ++i) {
        const int flags = ::fcntl(pipe_fds_[i], F_GETFL, 0);
        if (flags >= 0) {
            (void)::fcntl(pipe_fds_[i], F_SETFL, flags | O_NONBLOCK);
        }
    }
    g_sigwinch_write_fd = pipe_fds_[1];
    struct sigaction sa {};
    sa.sa_handler = sigwinch_handler;
    sa.sa_flags = SA_RESTART;
    ::sigaction(SIGWINCH, &sa, nullptr);
}

SigwinchWatcher::~SigwinchWatcher() {
    struct sigaction sa {};
    sa.sa_handler = SIG_DFL;
    ::sigaction(SIGWINCH, &sa, nullptr);
    g_sigwinch_write_fd = -1;
    if (pipe_fds_[0] >= 0) {
        ::close(pipe_fds_[0]);
    }
    if (pipe_fds_[1] >= 0) {
        ::close(pipe_fds_[1]);
    }
}

void SigwinchWatcher::drain() noexcept {
    char buf[64];
    while (::read(pipe_fds_[0], buf, sizeof(buf)) > 0) {
    }
}

} // namespace minissh
