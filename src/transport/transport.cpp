#include "minissh/transport/transport.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/ssh_messages.hpp"

namespace minissh {

std::string Transport::read_version_line(ByteStream& stream, bool allow_pre_banner) {
    constexpr std::size_t kMaxLineLen = 255;
    constexpr int kMaxPreBannerLines = 16;

    for (int attempt = 0; attempt < (allow_pre_banner ? kMaxPreBannerLines : 1); ++attempt) {
        std::string line;
        line.reserve(64);
        bool got_lf = false;
        while (line.size() < kMaxLineLen) {
            std::uint8_t ch = 0;
            stream.read_exact(&ch, 1);
            line.push_back(static_cast<char>(ch));
            if (ch == '\n') {
                got_lf = true;
                break;
            }
        }
        if (!got_lf) {
            throw ProtocolError("Version line exceeded 255 bytes");
        }

        if (!line.empty() && line.back() == '\n') {
            line.pop_back();
        }
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }

        if (line.rfind("SSH-", 0) == 0) {
            if (line.rfind("SSH-2.0-", 0) != 0) {
                throw ProtocolError("Unsupported SSH protocol version: " + line);
            }
            return line;
        }
        if (!allow_pre_banner) {
            throw ProtocolError("Expected SSH-2.0 version string");
        }
    }
    throw ProtocolError("Too many pre-banner lines before SSH version");
}

std::vector<std::uint8_t> Transport::recv_kex_packet(bool strict_mode,
                                                   std::uint8_t expected_msg) {
    for (;;) {
        auto pkt = codec_.recv_packet(stream_);
        if (pkt.empty()) {
            throw ProtocolError("Empty SSH packet");
        }
        const std::uint8_t type = pkt[0];
        if (type == msg::DISCONNECT) {
            throw ProtocolError("Peer sent SSH_MSG_DISCONNECT during KEX");
        }
        if (type == msg::IGNORE || type == msg::DEBUG || type == msg::UNIMPLEMENTED) {
            if (strict_mode) {
                // Terrapin (kex-strict) mitigation: reject extraneous transport
                // messages during initial KEX.
                throw ProtocolError("Unexpected transport message during strict KEX");
            }
            continue;
        }
        if (type != expected_msg) {
            throw ProtocolError("Unexpected SSH message type during KEX");
        }
        return pkt;
    }
}

void Transport::run_server_handshake(const HostKeyStore& host_keys) {
    // 1. Version exchange (RFC 4253 Section 4.2)
    const std::string v_s = kBannerVersion;
    const std::string banner = v_s + "\r\n";
    stream_.write_all(reinterpret_cast<const std::uint8_t*>(banner.data()), banner.size());
    peer_version_ = read_version_line(stream_, false);
    state_ = TransportState::VERSION_EXCHANGED;

    // 2. KEXINIT exchange (strict: first packet must be KEXINIT)
    state_ = TransportState::KEX_IN_PROGRESS;
    const std::vector<std::uint8_t> i_s = KexEngine::build_kexinit(true);
    codec_.send_packet(stream_, i_s);

    const std::vector<std::uint8_t> i_c = recv_kex_packet(true, msg::KEXINIT);
    const KexInitData client_kex = KexEngine::parse_kexinit(i_c);
    const KexInitData server_kex = KexEngine::parse_kexinit(i_s);
    negotiated_ = KexEngine::negotiate(client_kex, server_kex);

    if (client_kex.first_kex_packet_follows) {
        const bool guessed_kex =
            !client_kex.kex_algorithms.empty() &&
            client_kex.kex_algorithms[0] == negotiated_.kex;
        const bool guessed_hk =
            !client_kex.host_key_algorithms.empty() &&
            client_kex.host_key_algorithms[0] == negotiated_.host_key;
        if (!guessed_kex || !guessed_hk) {
            (void)codec_.recv_packet(stream_);
        }
    }

    // 3. curve25519-sha256 ECDH (RFC 8731)
    const std::vector<std::uint8_t> ecdh_init =
        recv_kex_packet(negotiated_.strict_kex, msg::KEX_ECDH_INIT);
    ByteReader r_init(ecdh_init);
    (void)r_init.read_byte();
    const std::vector<std::uint8_t> q_c = r_init.read_string_bytes();
    if (!r_init.empty() || q_c.size() != 32) {
        throw ProtocolError("Invalid SSH_MSG_KEX_ECDH_INIT");
    }

    const X25519KeyPair eph = KexEngine::generate_x25519_keypair();
    const SecretBytes shared = KexEngine::compute_shared_secret(eph.priv, q_c);
    std::vector<std::uint8_t> k_mpint = KexEngine::encode_k_mpint(shared);

    const std::vector<std::uint8_t> k_s = host_keys.public_key_blob();
    const std::vector<std::uint8_t> h = KexEngine::compute_exchange_hash(
        peer_version_, v_s, i_c, i_s, k_s, q_c, eph.pub, k_mpint);

    if (session_id_.empty()) {
        session_id_ = h;
    }

    const std::vector<std::uint8_t> sig_blob = host_keys.sign(h);

    ByteWriter reply;
    reply.write_byte(msg::KEX_ECDH_REPLY);
    reply.write_string(k_s);
    reply.write_string(eph.pub);
    reply.write_string(sig_blob);
    codec_.send_packet(stream_, reply.take());

    // 4. Key derivation (RFC 4253 Section 7.2) and NEWKEYS
    DerivedKeys keys = KexEngine::derive_session_keys(k_mpint, h, session_id_);
    secure_wipe(k_mpint);

    codec_.send_packet(stream_, {msg::NEWKEYS});
    codec_.enable_send_cipher(keys.enc_s2c);
    if (negotiated_.strict_kex) {
        codec_.reset_send_seq();
    }

    const std::vector<std::uint8_t> peer_newkeys =
        recv_kex_packet(negotiated_.strict_kex, msg::NEWKEYS);
    if (peer_newkeys.size() != 1) {
        throw ProtocolError("Invalid SSH_MSG_NEWKEYS");
    }
    codec_.enable_recv_cipher(keys.enc_c2s);
    if (negotiated_.strict_kex) {
        codec_.reset_recv_seq();
    }

    secure_wipe(keys.enc_c2s);
    secure_wipe(keys.enc_s2c);
    state_ = TransportState::ESTABLISHED;
}

void Transport::run_client_handshake(const HostKeyVerifier& host_verifier) {
    // 1. Version exchange
    const std::string v_c = kBannerVersion;
    const std::string banner = v_c + "\r\n";
    stream_.write_all(reinterpret_cast<const std::uint8_t*>(banner.data()), banner.size());
    peer_version_ = read_version_line(stream_, true);
    state_ = TransportState::VERSION_EXCHANGED;

    // 2. KEXINIT exchange
    state_ = TransportState::KEX_IN_PROGRESS;
    const std::vector<std::uint8_t> i_c = KexEngine::build_kexinit(false);
    codec_.send_packet(stream_, i_c);

    const std::vector<std::uint8_t> i_s = recv_kex_packet(true, msg::KEXINIT);
    const KexInitData client_kex = KexEngine::parse_kexinit(i_c);
    const KexInitData server_kex = KexEngine::parse_kexinit(i_s);
    negotiated_ = KexEngine::negotiate(client_kex, server_kex);

    // 3. curve25519-sha256 ECDH
    const X25519KeyPair eph = KexEngine::generate_x25519_keypair();
    ByteWriter init_msg;
    init_msg.write_byte(msg::KEX_ECDH_INIT);
    init_msg.write_string(eph.pub);
    codec_.send_packet(stream_, init_msg.take());

    const std::vector<std::uint8_t> reply =
        recv_kex_packet(negotiated_.strict_kex, msg::KEX_ECDH_REPLY);
    ByteReader r_rep(reply);
    (void)r_rep.read_byte();
    const std::vector<std::uint8_t> k_s = r_rep.read_string_bytes();
    const std::vector<std::uint8_t> q_s = r_rep.read_string_bytes();
    const std::vector<std::uint8_t> sig_blob = r_rep.read_string_bytes();
    if (!r_rep.empty() || q_s.size() != 32) {
        throw ProtocolError("Invalid SSH_MSG_KEX_ECDH_REPLY");
    }

    if (host_verifier && !host_verifier(k_s)) {
        send_disconnect(msg::DISCONNECT_HOST_NOT_ALLOWED, "Host key verification failed");
        throw ProtocolError("Host key rejected by verifier");
    }

    const SecretBytes shared = KexEngine::compute_shared_secret(eph.priv, q_s);
    std::vector<std::uint8_t> k_mpint = KexEngine::encode_k_mpint(shared);
    const std::vector<std::uint8_t> h = KexEngine::compute_exchange_hash(
        v_c, peer_version_, i_c, i_s, k_s, eph.pub, q_s, k_mpint);

    if (!HostKeyStore::verify_signature(k_s, h, sig_blob)) {
        secure_wipe(k_mpint);
        send_disconnect(msg::DISCONNECT_KEY_EXCHANGE_FAILED, "Invalid host key signature");
        throw ProtocolError("Server host key signature verification failed");
    }

    if (session_id_.empty()) {
        session_id_ = h;
    }

    // 4. Key derivation and NEWKEYS
    DerivedKeys keys = KexEngine::derive_session_keys(k_mpint, h, session_id_);
    secure_wipe(k_mpint);

    codec_.send_packet(stream_, {msg::NEWKEYS});
    codec_.enable_send_cipher(keys.enc_c2s);
    if (negotiated_.strict_kex) {
        codec_.reset_send_seq();
    }

    const std::vector<std::uint8_t> peer_newkeys =
        recv_kex_packet(negotiated_.strict_kex, msg::NEWKEYS);
    if (peer_newkeys.size() != 1) {
        throw ProtocolError("Invalid SSH_MSG_NEWKEYS");
    }
    codec_.enable_recv_cipher(keys.enc_s2c);
    if (negotiated_.strict_kex) {
        codec_.reset_recv_seq();
    }

    secure_wipe(keys.enc_c2s);
    secure_wipe(keys.enc_s2c);
    state_ = TransportState::ESTABLISHED;
}

std::string Transport::recv_service_request() {
    const auto pkt = recv_packet();
    ByteReader r(pkt);
    if (r.read_byte() != msg::SERVICE_REQUEST) {
        throw ProtocolError("Expected SSH_MSG_SERVICE_REQUEST");
    }
    std::string svc(r.read_string());
    if (!r.empty()) {
        throw ProtocolError("Trailing bytes in SSH_MSG_SERVICE_REQUEST");
    }
    return svc;
}

void Transport::send_service_accept(const std::string& service_name) {
    ByteWriter w;
    w.write_byte(msg::SERVICE_ACCEPT);
    w.write_string(service_name);
    send_packet(w.take());
}

void Transport::request_service(const std::string& service_name) {
    ByteWriter w;
    w.write_byte(msg::SERVICE_REQUEST);
    w.write_string(service_name);
    send_packet(w.take());

    const auto pkt = recv_packet();
    ByteReader r(pkt);
    if (r.read_byte() != msg::SERVICE_ACCEPT) {
        throw ProtocolError("Expected SSH_MSG_SERVICE_ACCEPT");
    }
    if (r.read_string() != service_name || !r.empty()) {
        throw ProtocolError("Unexpected service name in SSH_MSG_SERVICE_ACCEPT");
    }
}

void Transport::send_packet(const std::vector<std::uint8_t>& payload) {
    if (state_ != TransportState::ESTABLISHED) {
        throw ProtocolError("Transport: cannot send application packet before handshake");
    }
    codec_.send_packet(stream_, payload);
}

std::vector<std::uint8_t> Transport::recv_packet() {
    if (state_ != TransportState::ESTABLISHED) {
        throw ProtocolError("Transport: cannot recv application packet before handshake");
    }
    for (;;) {
        auto pkt = codec_.recv_packet(stream_);
        if (pkt.empty()) {
            throw ProtocolError("Empty SSH packet");
        }
        const std::uint8_t type = pkt[0];
        if (type == msg::IGNORE || type == msg::DEBUG) {
            continue;
        }
        if (type == msg::DISCONNECT) {
            state_ = TransportState::DISCONNECTED;
            throw ProtocolError("Peer disconnected");
        }
        return pkt;
    }
}

void Transport::send_disconnect(std::uint32_t reason_code,
                                const std::string& description) {
    ByteWriter w;
    w.write_byte(msg::DISCONNECT);
    w.write_u32(reason_code);
    w.write_string(description);
    w.write_string("");
    try {
        codec_.send_packet(stream_, w.take());
    } catch (...) {
    }
    state_ = TransportState::DISCONNECTED;
}

} // namespace minissh
