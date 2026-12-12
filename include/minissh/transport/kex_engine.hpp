#pragma once

#include "minissh/common/secure_memory.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace minissh {

struct KexInitData {
    std::array<std::uint8_t, 16> cookie{};
    std::vector<std::string> kex_algorithms;
    std::vector<std::string> host_key_algorithms;
    std::vector<std::string> enc_c2s;
    std::vector<std::string> enc_s2c;
    std::vector<std::string> mac_c2s;
    std::vector<std::string> mac_s2c;
    std::vector<std::string> comp_c2s;
    std::vector<std::string> comp_s2c;
    std::vector<std::string> lang_c2s;
    std::vector<std::string> lang_s2c;
    bool first_kex_packet_follows = false;
};

struct NegotiatedAlgorithms {
    std::string kex;
    std::string host_key;
    std::string enc_c2s;
    std::string enc_s2c;
    std::string comp_c2s;
    std::string comp_s2c;
    bool strict_kex = false;
};

struct DerivedKeys {
    std::vector<std::uint8_t> enc_c2s; // 64 bytes for chacha20-poly1305@openssh.com
    std::vector<std::uint8_t> enc_s2c; // 64 bytes
};

struct X25519KeyPair {
    SecretBytes priv;
    std::vector<std::uint8_t> pub; // 32 bytes
};

class KexEngine {
public:
    static std::vector<std::uint8_t> build_kexinit(bool is_server);
    static KexInitData parse_kexinit(const std::vector<std::uint8_t>& payload);

    static NegotiatedAlgorithms negotiate(const KexInitData& client_kex,
                                          const KexInitData& server_kex);

    static X25519KeyPair generate_x25519_keypair();
    static SecretBytes compute_shared_secret(
        const SecretBytes& my_priv,
        const std::vector<std::uint8_t>& peer_pub);

    static std::vector<std::uint8_t> encode_k_mpint(const SecretBytes& shared);

    // RFC 8731 / RFC 4253: H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
    static std::vector<std::uint8_t> compute_exchange_hash(
        const std::string& v_c,
        const std::string& v_s,
        const std::vector<std::uint8_t>& i_c,
        const std::vector<std::uint8_t>& i_s,
        const std::vector<std::uint8_t>& k_s,
        const std::vector<std::uint8_t>& q_c,
        const std::vector<std::uint8_t>& q_s,
        const std::vector<std::uint8_t>& k_mpint);

    // RFC 4253 Section 7.2
    static std::vector<std::uint8_t> derive_key_material(
        const std::vector<std::uint8_t>& k_mpint,
        const std::vector<std::uint8_t>& exchange_hash,
        char letter,
        const std::vector<std::uint8_t>& session_id,
        std::size_t needed_len);

    static DerivedKeys derive_session_keys(
        const std::vector<std::uint8_t>& k_mpint,
        const std::vector<std::uint8_t>& exchange_hash,
        const std::vector<std::uint8_t>& session_id);
};

} // namespace minissh
