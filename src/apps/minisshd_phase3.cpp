#include "minissh/auth/auth_service.hpp"
#include "minissh/auth/password_auth.hpp"
#include "minissh/auth/public_key_auth.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/ssh_messages.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    try {
        minissh::init_crypto();
        const std::uint16_t port =
            (argc > 1) ? static_cast<std::uint16_t>(std::stoi(argv[1])) : 2222;
        const std::string auth_keys_path = (argc > 2) ? argv[2] : "";

        minissh::HostKeyStore host_keys;
        host_keys.load_or_generate("minissh_host_ed25519.key");

        minissh::PasswordAuth pw_auth;
        std::ifstream users_check("users.db");
        if (users_check.good()) {
            users_check.close();
            pw_auth.load_users_file("users.db");
        } else {
            // Default demo account for Phase 3 testing
            pw_auth.add_user("test", minissh::PasswordAuth::hash_password("minissh"));
            std::cout << "[auth] Demo user 'test' with password 'minissh' enabled.\n";
        }

        minissh::PublicKeyAuth pk_auth;
        if (!auth_keys_path.empty()) {
            pk_auth.load_authorized_keys("test", auth_keys_path);
            std::cout << "[auth] Loaded authorized_keys for 'test' from "
                      << auth_keys_path << "\n";
        }

        minissh::AuthService auth_service(pw_auth, pk_auth);
        auto listener = minissh::TcpListener::listen_tcp("0.0.0.0", port);
        std::cout << "MiniSSH Phase 3 server listening on port " << port << "...\n";

        while (true) {
            auto client = listener.accept_connection();
            std::cout << "[conn] Accepted TCP connection\n";
            try {
                minissh::Transport transport(client);
                transport.run_server_handshake(host_keys);

                const auto res = auth_service.authenticate_server(transport);
                std::cout << "[auth] SUCCESS! user=" << res.username
                          << " method=" << res.method << "\n";

                transport.send_disconnect(
                    minissh::msg::DISCONNECT_BY_APPLICATION,
                    "Phase 3 authentication complete");
            } catch (const std::exception& e) {
                std::cerr << "[conn] Error: " << e.what() << "\n";
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
