#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/ssh_messages.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <cstdlib>
#include <iostream>

int main(int argc, char* argv[]) {
    try {
        minissh::init_crypto();
        const std::uint16_t port =
            (argc > 1) ? static_cast<std::uint16_t>(std::stoi(argv[1])) : 2222;

        minissh::HostKeyStore host_keys;
        host_keys.load_or_generate("minissh_host_ed25519.key");

        auto listener = minissh::TcpListener::listen_tcp("0.0.0.0", port);
        std::cout << "MiniSSH Phase 2 server listening on port " << port << "...\n";

        while (true) {
            auto client = listener.accept_connection();
            std::cout << "[conn] Accepted TCP connection\n";
            try {
                minissh::Transport transport(client);
                transport.run_server_handshake(host_keys);
                std::cout << "[kex] Handshake complete! Peer=" << transport.peer_version()
                          << " strict_kex=" << (transport.negotiated().strict_kex ? "yes" : "no")
                          << "\n";

                const std::string svc = transport.recv_service_request();
                std::cout << "[svc] Peer requested service: " << svc << "\n";
                if (svc == "ssh-userauth") {
                    transport.send_service_accept(svc);
                    std::cout << "[svc] Sent SERVICE_ACCEPT (Phase 2 goal reached!)\n";
                    // Wait to observe next packet (client's USERAUTH_REQUEST) cleanly
                    auto next_pkt = transport.recv_packet();
                    std::cout << "[auth] Received encrypted packet type="
                              << static_cast<int>(next_pkt[0])
                              << " len=" << next_pkt.size() << "\n";
                }
                transport.send_disconnect(
                    minissh::msg::DISCONNECT_BY_APPLICATION,
                    "Phase 2 transport test complete");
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
