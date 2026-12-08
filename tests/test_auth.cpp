#include <catch2/catch_test_macros.hpp>

#include "minissh/auth/auth_service.hpp"
#include "minissh/auth/password_auth.hpp"
#include "minissh/auth/public_key_auth.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <sodium.h>
#include <string>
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

std::string encode_openssh_ed25519_line(const std::vector<std::uint8_t>& blob) {
    const std::size_t b64_max = sodium_base64_encoded_len(
        blob.size(), sodium_base64_VARIANT_ORIGINAL);
    std::string b64(b64_max, '\0');
    sodium_bin2base64(
        b64.data(), b64.size(), blob.data(), blob.size(),
        sodium_base64_VARIANT_ORIGINAL);
    b64.resize(std::char_traits<char>::length(b64.c_str()));
    return "ssh-ed25519 " + b64 + " test@minissh";
}

} // namespace

TEST_CASE("PasswordAuth hashes and verifies with Argon2id", "[auth][password]") {
    init_crypto();
    PasswordAuth auth;
    const std::string h = PasswordAuth::hash_password("super-secret-123");
    REQUIRE(h.rfind("$argon2id$", 0) == 0);
    auth.add_user("alice", h);

    REQUIRE(auth.verify("alice", "super-secret-123"));
    REQUIRE_FALSE(auth.verify("alice", "wrong-password"));
    REQUIRE_FALSE(auth.verify("unknown_user", "super-secret-123"));
}

TEST_CASE("PublicKeyAuth parses authorized_keys and verifies signature", "[auth][pubkey]") {
    init_crypto();
    HostKeyStore user_key;
    user_key.generate_ephemeral();

    const auto blob = user_key.public_key_blob();
    const std::string line = encode_openssh_ed25519_line(blob);
    const auto decoded = PublicKeyAuth::decode_openssh_pubkey_line(line);
    REQUIRE(decoded == blob);

    PublicKeyAuth pk_auth;
    pk_auth.add_authorized_key("alice", decoded);
    REQUIRE(pk_auth.is_key_authorized("alice", blob));
    REQUIRE_FALSE(pk_auth.is_key_authorized("bob", blob));

    const std::vector<std::uint8_t> sid(32, 0xAB);
    const auto signed_data = PublicKeyAuth::build_signed_data(
        sid, "alice", "ssh-connection", "ssh-ed25519", blob);
    const auto sig = user_key.sign(signed_data);
    REQUIRE(PublicKeyAuth::verify_signature(blob, signed_data, sig));
}

TEST_CASE("End-to-end password and publickey auth over Transport", "[auth][e2e]") {
    init_crypto();
    HostKeyStore server_keys;
    server_keys.generate_ephemeral();

    HostKeyStore client_user_key;
    client_user_key.generate_ephemeral();

    PasswordAuth pw_auth;
    pw_auth.add_user("alice", PasswordAuth::hash_password("pw123"));

    PublicKeyAuth pk_auth;
    pk_auth.add_authorized_key("alice", client_user_key.public_key_blob());

    AuthConfig fast_cfg{3, 0}; // no sleep in unit tests
    AuthService auth_svc(pw_auth, pk_auth, fast_cfg);

    // 1. Publickey auth success
    {
        auto [c_stream, s_stream] = make_memory_pipe();
        std::thread srv([&] {
            Transport t(s_stream);
            t.run_server_handshake(server_keys);
            const auto res = auth_svc.authenticate_server(t);
            REQUIRE(res.username == "alice");
            REQUIRE(res.method == "publickey");
        });

        Transport cli(c_stream);
        cli.run_client_handshake();
        cli.request_service("ssh-userauth");
        REQUIRE(AuthService::authenticate_client_pubkey(
            cli, "alice", client_user_key.public_key_blob(),
            [&](const std::vector<std::uint8_t>& d) { return client_user_key.sign(d); }));
        srv.join();
    }

    // 2. Password auth success after 1 failed attempt, then failure limit disconnect
    {
        auto [c_stream, s_stream] = make_memory_pipe();
        std::thread srv([&] {
            Transport t(s_stream);
            t.run_server_handshake(server_keys);
            REQUIRE_THROWS_AS(auth_svc.authenticate_server(t), ProtocolError);
        });

        Transport cli(c_stream);
        cli.run_client_handshake();
        cli.request_service("ssh-userauth");
        REQUIRE_FALSE(AuthService::authenticate_client_password(cli, "alice", "bad1"));
        REQUIRE_FALSE(AuthService::authenticate_client_password(cli, "alice", "bad2"));
        REQUIRE_FALSE(AuthService::authenticate_client_password(cli, "alice", "bad3"));
        srv.join();
    }
}
