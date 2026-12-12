#pragma once

#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/kex_engine.hpp"
#include "minissh/transport/packet_codec.hpp"
#include "minissh/transport/tcp_socket.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace minissh {

enum class TransportState {
    INIT,
    VERSION_EXCHANGED,
    KEX_IN_PROGRESS,
    ESTABLISHED,
    DISCONNECTED
};

class Transport {
public:
    static constexpr const char* kBannerVersion = "SSH-2.0-MiniSSH_0.1";

    using HostKeyVerifier = std::function<bool(const std::vector<std::uint8_t>& host_key_blob)>;

    explicit Transport(ByteStream& stream) noexcept : stream_(stream) {}

    void run_server_handshake(const HostKeyStore& host_keys);
    void run_client_handshake(const HostKeyVerifier& host_verifier = {});

    // RFC 4253 Section 10: Service Request / Accept (e.g. "ssh-userauth")
    std::string recv_service_request();
    void send_service_accept(const std::string& service_name);
    void request_service(const std::string& service_name);

    void send_packet(const std::vector<std::uint8_t>& payload);
    std::vector<std::uint8_t> recv_packet();

    void send_disconnect(std::uint32_t reason_code, const std::string& description);

    [[nodiscard]] TransportState state() const noexcept { return state_; }
    [[nodiscard]] const std::vector<std::uint8_t>& session_id() const noexcept {
        return session_id_;
    }
    [[nodiscard]] const NegotiatedAlgorithms& negotiated() const noexcept {
        return negotiated_;
    }
    [[nodiscard]] const std::string& peer_version() const noexcept {
        return peer_version_;
    }

private:
    static std::string read_version_line(ByteStream& stream, bool allow_pre_banner);
    std::vector<std::uint8_t> recv_kex_packet(bool strict_mode, std::uint8_t expected_msg);

    ByteStream& stream_;
    PacketCodec codec_;
    TransportState state_ = TransportState::INIT;
    std::string peer_version_;
    std::vector<std::uint8_t> session_id_;
    NegotiatedAlgorithms negotiated_;
};

} // namespace minissh
