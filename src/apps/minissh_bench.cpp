#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

using namespace minissh;

int main(int argc, char* argv[]) {
    try {
        init_crypto();
        const std::uint16_t port =
            (argc > 1) ? static_cast<std::uint16_t>(std::stoi(argv[1])) : 2299;

        HostKeyStore server_keys;
        server_keys.generate_ephemeral();

        // 1. Loopback Handshake Latency Benchmark (20 iterations)
        constexpr int kHandshakeRuns = 20;
        {
            auto listener = TcpListener::listen_tcp("127.0.0.1", port);
            std::thread srv([&] {
                for (int i = 0; i < kHandshakeRuns; ++i) {
                    auto sock = listener.accept_connection();
                    Transport t(sock);
                    t.run_server_handshake(server_keys);
                }
            });

            const auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < kHandshakeRuns; ++i) {
                auto sock = TcpSocket::connect_tcp("127.0.0.1", port);
                Transport t(sock);
                t.run_client_handshake();
            }
            const auto t1 = std::chrono::steady_clock::now();
            srv.join();

            const double total_ms =
                std::chrono::duration<double, std::milli>(t1 - t0).count();
            std::cout << "[bench] Loopback handshake avg: "
                      << (total_ms / kHandshakeRuns) << " ms ("
                      << kHandshakeRuns << " runs)\n";
        }

        // 2. 100 MB Encrypted Transfer Throughput Benchmark
        constexpr std::size_t kTotalBytes = 100ULL * 1024ULL * 1024ULL;
        constexpr std::size_t kChunkBytes = 32768;
        {
            auto listener = TcpListener::listen_tcp("127.0.0.1", static_cast<std::uint16_t>(port + 1));
            std::thread srv([&] {
                auto sock = listener.accept_connection();
                Transport t(sock);
                t.run_server_handshake(server_keys);
                std::size_t received = 0;
                while (received < kTotalBytes) {
                    auto pkt = t.recv_packet();
                    received += pkt.size();
                }
            });

            auto sock = TcpSocket::connect_tcp("127.0.0.1", static_cast<std::uint16_t>(port + 1));
            Transport t(sock);
            t.run_client_handshake();

            std::vector<std::uint8_t> chunk(kChunkBytes, 0x5A);
            const auto t0 = std::chrono::steady_clock::now();
            std::size_t sent = 0;
            while (sent < kTotalBytes) {
                t.send_packet(chunk);
                sent += chunk.size();
            }
            srv.join();
            const auto t1 = std::chrono::steady_clock::now();

            const double secs = std::chrono::duration<double>(t1 - t0).count();
            const double mb_per_s = (static_cast<double>(kTotalBytes) / (1024.0 * 1024.0)) / secs;
            std::cout << "[bench] 100 MB chacha20-poly1305@openssh.com transfer: "
                      << secs << " s (" << mb_per_s << " MB/s)\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "Benchmark error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
