#pragma once

#include <cstdint>
#include <string>
#include <termios.h>

namespace minissh {

class RawTerminal {
public:
    RawTerminal() noexcept = default;
    RawTerminal(const RawTerminal&) = delete;
    RawTerminal& operator=(const RawTerminal&) = delete;
    ~RawTerminal();

    void enter_raw();
    void restore() noexcept;

    static void get_size(std::uint32_t& cols, std::uint32_t& rows) noexcept;
    static std::string read_password_no_echo(const std::string& prompt);

private:
    struct termios orig_ {};
    bool active_ = false;
};

class SigwinchWatcher {
public:
    SigwinchWatcher();
    SigwinchWatcher(const SigwinchWatcher&) = delete;
    SigwinchWatcher& operator=(const SigwinchWatcher&) = delete;
    ~SigwinchWatcher();

    [[nodiscard]] int fd() const noexcept { return pipe_fds_[0]; }
    void drain() noexcept;

private:
    int pipe_fds_[2]{-1, -1};
};

} // namespace minissh
