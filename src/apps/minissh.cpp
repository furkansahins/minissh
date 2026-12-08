#include "minissh/client/ssh_client.hpp"
#include "minissh/common/secure_memory.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " [-p port] [-i identity_file] [-k known_hosts] [-t] [-y] user@host [command...]\n";
}

} // namespace

int main(int argc, char* argv[]) {
    try {
        minissh::init_crypto();
        minissh::ClientOptions opts;

        int i = 1;
        while (i < argc) {
            const std::string arg = argv[i];
            if (arg == "-p" && i + 1 < argc) {
                opts.port = static_cast<std::uint16_t>(std::stoi(argv[++i]));
            } else if (arg == "-i" && i + 1 < argc) {
                opts.identity_file = argv[++i];
            } else if (arg == "-k" && i + 1 < argc) {
                opts.known_hosts_file = argv[++i];
            } else if (arg == "-t") {
                opts.force_pty = true;
            } else if (arg == "-y") {
                opts.accept_new_host = true;
            } else if (!arg.empty() && arg[0] == '-') {
                print_usage(argv[0]);
                return 1;
            } else {
                break;
            }
            ++i;
        }

        if (i >= argc) {
            print_usage(argv[0]);
            return 1;
        }

        const std::string target = argv[i++];
        const std::size_t at = target.find('@');
        if (at == std::string::npos || at == 0 || at + 1 >= target.size()) {
            print_usage(argv[0]);
            return 1;
        }
        opts.username = target.substr(0, at);
        opts.host = target.substr(at + 1);

        while (i < argc) {
            if (!opts.command.empty()) {
                opts.command.push_back(' ');
            }
            opts.command.append(argv[i++]);
        }

        return minissh::SshClient::run(opts);
    } catch (const std::exception& e) {
        std::cerr << "minissh error: " << e.what() << "\n";
        return 255;
    }
}
