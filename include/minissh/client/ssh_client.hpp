#pragma once

#include <cstdint>
#include <string>

namespace minissh {

struct ClientOptions {
    std::string host;
    std::uint16_t port = 22;
    std::string username;
    std::string identity_file;
    std::string known_hosts_file;
    std::string command;
    bool force_pty = false;
    bool accept_new_host = false;
};

class SshClient {
public:
    static int run(const ClientOptions& opts);
};

} // namespace minissh
