#include <catch2/catch_test_macros.hpp>

#include "minissh/auth/auth_messages.hpp"
#include "minissh/auth/auth_service.hpp"
#include "minissh/auth/password_auth.hpp"
#include "minissh/auth/public_key_auth.hpp"
#include "minissh/client/known_hosts.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/connection/channel.hpp"
#include "minissh/transport/aead_cipher.hpp"
#include "minissh/transport/host_key_store.hpp"
#include "minissh/transport/kex_engine.hpp"
#include "minissh/transport/packet_codec.hpp"
#include "minissh/transport/ssh_messages.hpp"
#include "minissh/transport/tcp_socket.hpp"
#include "minissh/transport/transport.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

using namespace minissh;

namespace {

class VecStream final : public ByteStream {
public:
    explicit VecStream(std::vector<std::uint8_t> data) : rx_(std::move(data)) {}

    void read_exact(std::uint8_t* dst, std::size_t len) override {
        if (len > rx_.size() - off_) {
            throw ProtocolError("VecStream EOF");
        }
        std::copy_n(rx_.data() + off_, len, dst);
        off_ += len;
    }

    void write_all(const std::uint8_t* src, std::size_t len) override {
        tx_.insert(tx_.end(), src, src + len);
    }

    const std::vector<std::uint8_t>& written() const noexcept { return tx_; }

private:
    std::vector<std::uint8_t> rx_;
    std::size_t off_ = 0;
    std::vector<std::uint8_t> tx_;
};

} // namespace

TEST_CASE("Hardening: ByteReader offset tracking and empty check", "[hardening][wire]") {
    const std::vector<std::uint8_t> buf{1, 2, 3, 4};
    ByteReader r(buf);
    REQUIRE(r.offset() == 0);
    REQUIRE(r.remaining() == 4);
    (void)r.read_u32();
    REQUIRE(r.offset() == 4);
    REQUIRE(r.remaining() == 0);
    REQUIRE(r.empty());
}

TEST_CASE("Hardening: ByteReader read_bytes overrun throws", "[hardening][wire]") {
    const std::vector<std::uint8_t> buf{1, 2};
    ByteReader r(buf);
    REQUIRE_THROWS_AS(r.read_bytes(3), ParseError);
}

TEST_CASE("Hardening: ByteReader read_u64 overrun throws", "[hardening][wire]") {
    const std::vector<std::uint8_t> buf{1, 2, 3, 4, 5, 6, 7};
    ByteReader r(buf);
    REQUIRE_THROWS_AS(r.read_u64(), ParseError);
}

TEST_CASE("Hardening: ByteReader read_string truncated payload throws", "[hardening][wire]") {
    const std::vector<std::uint8_t> buf{0x00, 0x00, 0x00, 0x05, 'a', 'b'};
    ByteReader r(buf);
    REQUIRE_THROWS_AS(r.read_string(), ParseError);
}

TEST_CASE("Hardening: ByteWriter write_mpint_unsigned strips multiple leading zeros", "[hardening][wire]") {
    ByteWriter w;
    w.write_mpint_unsigned({0x00, 0x00, 0x00, 0x7F});
    REQUIRE(w.bytes() == std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x01, 0x7F});
}

TEST_CASE("Hardening: ByteWriter write_mpint_twos_complement normalizes negative", "[hardening][wire]") {
    ByteWriter w;
    w.write_mpint_twos_complement({0xFF, 0xFF, 0x80});
    REQUIRE(w.bytes() == std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x01, 0x80});
}

TEST_CASE("Hardening: ByteWriter wipe_on_destroy clears buffer on clear()", "[hardening][security]") {
    init_crypto();
    ByteWriter w(true);
    w.write_string("secret_pw");
    REQUIRE_FALSE(w.empty());
    w.clear();
    REQUIRE(w.empty());
}

TEST_CASE("Hardening: SecretBytes move assignment wipes old data", "[hardening][security]") {
    init_crypto();
    SecretBytes a(std::vector<std::uint8_t>{1, 2, 3});
    SecretBytes b(std::vector<std::uint8_t>{4, 5});
    b = std::move(a);
    REQUIRE(b.size() == 3);
    REQUIRE(a.empty());
}

TEST_CASE("Hardening: constant_time_equal handles zero length", "[hardening][security]") {
    init_crypto();
    REQUIRE(constant_time_equal(nullptr, nullptr, 0));
    const std::uint8_t x = 1;
    REQUIRE_FALSE(constant_time_equal(&x, nullptr, 1));
}

TEST_CASE("Hardening: name-list rejects control characters 0x1F and 0x7F", "[hardening][wire]") {
    ByteWriter w1;
    w1.write_string(std::string_view("ab\x1f", 3));
    REQUIRE_THROWS_AS(ByteReader(w1.bytes()).read_name_list(), ParseError);

    ByteWriter w2;
    w2.write_string(std::string_view("ab\x7f", 3));
    REQUIRE_THROWS_AS(ByteReader(w2.bytes()).read_name_list(), ParseError);
}

TEST_CASE("Hardening: PacketCodec rejects zero packet_length", "[hardening][codec]") {
    VecStream s({0x00, 0x00, 0x00, 0x00});
    PacketCodec codec;
    REQUIRE_THROWS_AS(codec.recv_packet(s), ProtocolError);
}

TEST_CASE("Hardening: PacketCodec rejects packet_length > 35000", "[hardening][codec]") {
    VecStream s({0x00, 0x00, 0x88, 0xB9}); // 35001
    PacketCodec codec;
    REQUIRE_THROWS_AS(codec.recv_packet(s), ProtocolError);
}

TEST_CASE("Hardening: PacketCodec rejects unaligned plaintext packet", "[hardening][codec]") {
    VecStream s({0x00, 0x00, 0x00, 0x05, 0x04, 0x01, 0x02, 0x03, 0x04});
    PacketCodec codec;
    REQUIRE_THROWS_AS(codec.recv_packet(s), ProtocolError);
}

TEST_CASE("Hardening: PacketCodec rejects padding_length < 4", "[hardening][codec]") {
    std::vector<std::uint8_t> pkt{0x00, 0x00, 0x00, 0x0C, 0x03};
    pkt.resize(16, 0x00);
    VecStream s(pkt);
    PacketCodec codec;
    REQUIRE_THROWS_AS(codec.recv_packet(s), ProtocolError);
}

TEST_CASE("Hardening: PacketCodec rejects padding_length >= packet_length", "[hardening][codec]") {
    std::vector<std::uint8_t> pkt{0x00, 0x00, 0x00, 0x0C, 0x0C};
    pkt.resize(16, 0x00);
    VecStream s(pkt);
    PacketCodec codec;
    REQUIRE_THROWS_AS(codec.recv_packet(s), ProtocolError);
}

TEST_CASE("Hardening: AeadCipher rejects wrong key length", "[hardening][aead]") {
    init_crypto();
    AeadCipher c;
    REQUIRE_THROWS_AS(c.set_key(std::vector<std::uint8_t>(32, 0)), ProtocolError);
}

TEST_CASE("Hardening: AeadCipher reset clears active state", "[hardening][aead]") {
    init_crypto();
    AeadCipher c;
    c.set_key(std::vector<std::uint8_t>(64, 1));
    REQUIRE(c.is_active());
    c.reset();
    REQUIRE_FALSE(c.is_active());
    std::uint8_t enc_len[4]{};
    REQUIRE_THROWS_AS(c.decrypt_length(0, enc_len), ProtocolError);
}

TEST_CASE("Hardening: KexEngine rejects mismatched KEX algorithms", "[hardening][kex]") {
    auto c = KexEngine::parse_kexinit(KexEngine::build_kexinit(false));
    auto s = KexEngine::parse_kexinit(KexEngine::build_kexinit(true));
    s.kex_algorithms = {"diffie-hellman-group14-sha256"};
    REQUIRE_THROWS_AS(KexEngine::negotiate(c, s), ProtocolError);
}

TEST_CASE("Hardening: KexEngine rejects mismatched host key algorithms", "[hardening][kex]") {
    auto c = KexEngine::parse_kexinit(KexEngine::build_kexinit(false));
    auto s = KexEngine::parse_kexinit(KexEngine::build_kexinit(true));
    s.host_key_algorithms = {"rsa-sha2-256"};
    REQUIRE_THROWS_AS(KexEngine::negotiate(c, s), ProtocolError);
}

TEST_CASE("Hardening: KexEngine rejects trailing bytes in KEXINIT", "[hardening][kex]") {
    auto raw = KexEngine::build_kexinit(true);
    raw.push_back(0x99);
    REQUIRE_THROWS_AS(KexEngine::parse_kexinit(raw), ProtocolError);
}

TEST_CASE("Hardening: KexEngine derives distinct 64-byte keys for C and D", "[hardening][kex]") {
    init_crypto();
    const std::vector<std::uint8_t> k{0x00, 0x00, 0x00, 0x01, 0x42};
    const std::vector<std::uint8_t> h(32, 0x11);
    const std::vector<std::uint8_t> sid(32, 0x22);
    const auto keys = KexEngine::derive_session_keys(k, h, sid);
    REQUIRE(keys.enc_c2s.size() == 64);
    REQUIRE(keys.enc_s2c.size() == 64);
    REQUIRE(keys.enc_c2s != keys.enc_s2c);
}

TEST_CASE("Hardening: HostKeyStore verify_signature rejects wrong algorithm", "[hardening][hostkey]") {
    init_crypto();
    ByteWriter k;
    k.write_string("ssh-rsa");
    k.write_string(std::vector<std::uint8_t>(32, 0));
    ByteWriter s;
    s.write_string("ssh-ed25519");
    s.write_string(std::vector<std::uint8_t>(64, 0));
    REQUIRE_FALSE(HostKeyStore::verify_signature(k.bytes(), {1, 2, 3}, s.bytes()));
}

TEST_CASE("Hardening: HostKeyStore load_openssh_private_key rejects bad PEM", "[hardening][hostkey]") {
    const std::string bad_pem = "/tmp/minissh_bad_key.pem";
    {
        std::ofstream out(bad_pem);
        out << "NOT A KEY\n";
    }
    HostKeyStore ks;
    REQUIRE_THROWS_AS(ks.load_openssh_private_key(bad_pem), ParseError);
    std::remove(bad_pem.c_str());
}

TEST_CASE("Hardening: Transport rejects non-SSH-2.0 version banner", "[hardening][transport]") {
    const std::string banner = "SSH-1.5-OldClient\r\n";
    VecStream s(std::vector<std::uint8_t>(banner.begin(), banner.end()));
    HostKeyStore hk;
    hk.generate_ephemeral();
    Transport t(s);
    REQUIRE_THROWS_AS(t.run_server_handshake(hk), ProtocolError);
}

TEST_CASE("Hardening: Transport rejects version line > 255 bytes", "[hardening][transport]") {
    std::string long_line(260, 'A');
    long_line.append("\r\n");
    VecStream s(std::vector<std::uint8_t>(long_line.begin(), long_line.end()));
    HostKeyStore hk;
    hk.generate_ephemeral();
    Transport t(s);
    REQUIRE_THROWS_AS(t.run_server_handshake(hk), ProtocolError);
}

TEST_CASE("Hardening: Transport strict KEX rejects IGNORE before KEXINIT", "[hardening][transport][terrapin]") {
    const std::string banner = "SSH-2.0-OpenSSH_9.9\r\n";
    std::vector<std::uint8_t> wire(banner.begin(), banner.end());
    VecStream tmp({});
    PacketCodec codec;
    codec.send_packet(tmp, {msg::IGNORE, 0, 0, 0, 0});
    wire.insert(wire.end(), tmp.written().begin(), tmp.written().end());

    VecStream s(wire);
    HostKeyStore hk;
    hk.generate_ephemeral();
    Transport t(s);
    REQUIRE_THROWS_AS(t.run_server_handshake(hk), ProtocolError);
}

TEST_CASE("Hardening: PublicKeyAuth ignores comments and non-ed25519 keys", "[hardening][auth]") {
    init_crypto();
    REQUIRE(PublicKeyAuth::decode_openssh_pubkey_line("").empty());
    REQUIRE(PublicKeyAuth::decode_openssh_pubkey_line("# comment").empty());
    REQUIRE(PublicKeyAuth::decode_openssh_pubkey_line("ssh-rsa AAAAB3NzaC1yc2EA").empty());
    REQUIRE_THROWS_AS(
        PublicKeyAuth::decode_openssh_pubkey_line("ssh-ed25519 !!!invalid_b64!!!"),
        ParseError);
}

TEST_CASE("Hardening: PublicKeyAuth signed data binds to session_id", "[hardening][auth]") {
    init_crypto();
    HostKeyStore key;
    key.generate_ephemeral();
    const auto blob = key.public_key_blob();

    const std::vector<std::uint8_t> sid1(32, 0x01);
    const std::vector<std::uint8_t> sid2(32, 0x02);
    const auto d1 = PublicKeyAuth::build_signed_data(
        sid1, "alice", "ssh-connection", "ssh-ed25519", blob);
    const auto d2 = PublicKeyAuth::build_signed_data(
        sid2, "alice", "ssh-connection", "ssh-ed25519", blob);
    const auto sig = key.sign(d1);

    REQUIRE(PublicKeyAuth::verify_signature(blob, d1, sig));
    REQUIRE_FALSE(PublicKeyAuth::verify_signature(blob, d2, sig));
}

TEST_CASE("Hardening: PasswordAuth rejects malformed users.db line", "[hardening][auth]") {
    const std::string path = "/tmp/minissh_bad_users.db";
    {
        std::ofstream out(path);
        out << "malformed_without_colon\n";
    }
    PasswordAuth pa;
    REQUIRE_THROWS_AS(pa.load_users_file(path), ParseError);
    std::remove(path.c_str());
}

TEST_CASE("Hardening: PasswordAuth loads valid users.db with comments", "[hardening][auth]") {
    init_crypto();
    const std::string path = "/tmp/minissh_good_users.db";
    {
        std::ofstream out(path);
        out << "# header\n\nbob:" << PasswordAuth::hash_password("pw_bob") << "\n";
    }
    PasswordAuth pa;
    pa.load_users_file(path);
    REQUIRE(pa.user_count() == 1);
    REQUIRE(pa.verify("bob", "pw_bob"));
    REQUIRE_FALSE(pa.verify("bob", "wrong"));
    std::remove(path.c_str());
}

TEST_CASE("Hardening: Channel consume_local_window exact boundary", "[hardening][connection]") {
    Channel ch(0, 1, 1024, 1024);
    REQUIRE(ch.consume_local_window(Channel::kInitialWindow) == Channel::kInitialWindow);
    REQUIRE(ch.local_window() == Channel::kInitialWindow);
}

TEST_CASE("Hardening: KnownHosts formats port 22 vs custom port", "[hardening][client]") {
    REQUIRE(KnownHosts::format_host_entry("example.com", 22) == "example.com");
    REQUIRE(KnownHosts::format_host_entry("example.com", 2222) == "[example.com]:2222");
}

TEST_CASE("Hardening: KnownHosts handles comma-separated host entries", "[hardening][client]") {
    init_crypto();
    const std::string kh_path = "/tmp/minissh_multi_kh.txt";
    std::remove(kh_path.c_str());

    HostKeyStore k1;
    k1.generate_ephemeral();
    KnownHosts kh(kh_path);
    kh.add("hostA,hostB", 22, k1.public_key_blob());

    REQUIRE(kh.check("hostA", 22, k1.public_key_blob()) == HostKeyStatus::MATCH);
    REQUIRE(kh.check("hostB", 22, k1.public_key_blob()) == HostKeyStatus::MATCH);
    REQUIRE(kh.check("hostC", 22, k1.public_key_blob()) == HostKeyStatus::NOT_FOUND);
    std::remove(kh_path.c_str());
}
