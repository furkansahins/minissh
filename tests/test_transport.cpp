#include <catch2/catch_test_macros.hpp>

#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/aead_cipher.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/kex_engine.hpp"
#include "minissh/transport/packet_codec.hpp"
#include "minissh/transport/ssh_messages.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace minissh;

namespace {

class SharedQueue {
public:
    void push(const std::uint8_t* data, std::size_t len) {
        std::lock_guard<std::mutex> lk(mu_);
        buf_.insert(buf_.end(), data, data + len);
        cv_.notify_all();
    }

    void pop_exact(std::uint8_t* dst, std::size_t len) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait(lk, [&] { return buf_.size() >= len || closed_; });
        if (buf_.size() < len) {
            throw ProtocolError("MemoryStream closed");
        }
        for (std::size_t i = 0; i < len; ++i) {
            dst[i] = buf_.front();
            buf_.pop_front();
        }
    }

    void close() {
        std::lock_guard<std::mutex> lk(mu_);
        closed_ = true;
        cv_.notify_all();
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::uint8_t> buf_;
    bool closed_ = false;
};

class MemoryStream final : public ByteStream {
public:
    MemoryStream(std::shared_ptr<SharedQueue> rx, std::shared_ptr<SharedQueue> tx)
        : rx_(std::move(rx)), tx_(std::move(tx)) {}

    void read_exact(std::uint8_t* dst, std::size_t len) override {
        rx_->pop_exact(dst, len);
    }

    void write_all(const std::uint8_t* src, std::size_t len) override {
        tx_->push(src, len);
    }

private:
    std::shared_ptr<SharedQueue> rx_;
    std::shared_ptr<SharedQueue> tx_;
};

std::pair<MemoryStream, MemoryStream> make_memory_pipe() {
    auto c2s = std::make_shared<SharedQueue>();
    auto s2c = std::make_shared<SharedQueue>();
    return {MemoryStream(s2c, c2s), MemoryStream(c2s, s2c)};
}

} // namespace

TEST_CASE("AeadCipher encrypts, decrypts, and rejects tampered packets", "[transport][aead]") {
    init_crypto();
    std::vector<std::uint8_t> key64(64);
    for (std::size_t i = 0; i < 64; ++i) {
        key64[i] = static_cast<std::uint8_t>(i + 1);
    }

    AeadCipher enc;
    AeadCipher dec;
    enc.set_key(key64);
    dec.set_key(key64);

    // 8-byte aligned body: padding_len(1) + payload(3) + padding(4) = 8
    const std::vector<std::uint8_t> body{4, 'a', 'b', 'c', 0x11, 0x22, 0x33, 0x44};
    auto wire = enc.encrypt_packet(7, 8, body.data(), body.size());
    REQUIRE(wire.size() == 4 + 8 + 16);

    const std::uint32_t dec_len = dec.decrypt_length(7, wire.data());
    REQUIRE(dec_len == 8);

    auto plain = dec.decrypt_and_verify(
        7, wire.data(), wire.data() + 4, 8, wire.data() + 4 + 8);
    REQUIRE(plain == body);

    // Tamper with ciphertext -> Poly1305 must reject
    auto tampered = wire;
    tampered[6] ^= 0x01;
    REQUIRE_THROWS_AS(
        dec.decrypt_and_verify(7, tampered.data(), tampered.data() + 4, 8, tampered.data() + 12),
        ProtocolError);

    // Wrong sequence number -> Poly1305 must reject
    REQUIRE_THROWS_AS(
        dec.decrypt_and_verify(8, wire.data(), wire.data() + 4, 8, wire.data() + 12),
        ProtocolError);
}

TEST_CASE("PacketCodec plaintext and encrypted roundtrip + max size check", "[transport][codec]") {
    init_crypto();
    auto [c_stream, s_stream] = make_memory_pipe();

    PacketCodec c_codec;
    PacketCodec s_codec;

    const std::vector<std::uint8_t> msg1{msg::SERVICE_REQUEST, 0, 0, 0, 12, 's', 's', 'h'};
    c_codec.send_packet(c_stream, msg1);
    REQUIRE(s_codec.recv_packet(s_stream) == msg1);

    std::vector<std::uint8_t> key64(64, 0x5A);
    c_codec.enable_send_cipher(key64);
    s_codec.enable_recv_cipher(key64);

    const std::vector<std::uint8_t> msg2(100, 0x42);
    c_codec.send_packet(c_stream, msg2);
    REQUIRE(s_codec.recv_packet(s_stream) == msg2);

    // Oversized outgoing packet (> 35000) must be rejected
    const std::vector<std::uint8_t> huge(35001, 0xAA);
    REQUIRE_THROWS_AS(c_codec.send_packet(c_stream, huge), ProtocolError);
}

TEST_CASE("KexEngine negotiates curve25519-sha256 with strict KEX", "[transport][kex]") {
    init_crypto();
    const auto i_c = KexEngine::build_kexinit(false);
    const auto i_s = KexEngine::build_kexinit(true);
    const auto c_parsed = KexEngine::parse_kexinit(i_c);
    const auto s_parsed = KexEngine::parse_kexinit(i_s);

    const auto neg = KexEngine::negotiate(c_parsed, s_parsed);
    REQUIRE(neg.kex == "curve25519-sha256");
    REQUIRE(neg.host_key == "ssh-ed25519");
    REQUIRE(neg.enc_c2s == "chacha20-poly1305@openssh.com");
    REQUIRE(neg.enc_s2c == "chacha20-poly1305@openssh.com");
    REQUIRE(neg.strict_kex == true);
}

TEST_CASE("KexEngine rejects all-zero X25519 shared secret", "[transport][kex][security]") {
    init_crypto();
    const auto kp = KexEngine::generate_x25519_keypair();
    const std::vector<std::uint8_t> zero_pub(32, 0x00);
    REQUIRE_THROWS_AS(KexEngine::compute_shared_secret(kp.priv, zero_pub), ProtocolError);
}

TEST_CASE("HostKeyStore signs and verifies Ed25519 blobs", "[transport][hostkey]") {
    init_crypto();
    HostKeyStore hk;
    hk.generate_ephemeral();

    const std::vector<std::uint8_t> data{1, 2, 3, 4, 5};
    const auto sig = hk.sign(data);
    REQUIRE(HostKeyStore::verify_signature(hk.public_key_blob(), data, sig));

    std::vector<std::uint8_t> bad_data{1, 2, 3, 4, 6};
    REQUIRE_FALSE(HostKeyStore::verify_signature(hk.public_key_blob(), bad_data, sig));
}

TEST_CASE("Full client-server Transport handshake over MemoryStream", "[transport][handshake]") {
    init_crypto();
    HostKeyStore server_keys;
    server_keys.generate_ephemeral();

    auto [c_stream, s_stream] = make_memory_pipe();

    std::thread server_thread([&] {
        Transport server(s_stream);
        server.run_server_handshake(server_keys);
        REQUIRE(server.state() == TransportState::ESTABLISHED);
        const std::string svc = server.recv_service_request();
        REQUIRE(svc == "ssh-userauth");
        server.send_service_accept(svc);
    });

    Transport client(c_stream);
    bool host_checked = false;
    client.run_client_handshake([&](const std::vector<std::uint8_t>& blob) {
        host_checked = true;
        return blob == server_keys.public_key_blob();
    });
    REQUIRE(host_checked);
    REQUIRE(client.state() == TransportState::ESTABLISHED);
    REQUIRE(client.negotiated().strict_kex);
    client.request_service("ssh-userauth");

    server_thread.join();
}
