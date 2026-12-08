#include "minissh/transport/kex_engine.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/transport/aead_cipher.hpp"
#include "minissh/transport/ssh_messages.hpp"

#include <algorithm>
#include <sodium.h>

namespace minissh {

namespace {

bool contains_alg(const std::vector<std::string>& list, const std::string& name) {
    return std::find(list.begin(), list.end(), name) != list.end();
}

std::string pick_first_match(const std::vector<std::string>& client_list,
                             const std::vector<std::string>& server_list,
                             const char* category) {
    for (const auto& alg : client_list) {
        if (contains_alg(server_list, alg)) {
            return alg;
        }
    }
    throw ProtocolError(std::string("No matching algorithm for ") + category);
}

std::vector<std::uint8_t> sha256_hash(const std::uint8_t* data, std::size_t len) {
    std::vector<std::uint8_t> out(crypto_hash_sha256_BYTES);
    crypto_hash_sha256(out.data(), data, len);
    return out;
}

} // namespace

std::vector<std::uint8_t> KexEngine::build_kexinit(bool is_server) {
    ByteWriter w;
    w.write_byte(msg::KEXINIT);

    std::array<std::uint8_t, 16> cookie{};
    randombytes_buf(cookie.data(), cookie.size());
    w.write_raw(cookie.data(), cookie.size());

    if (is_server) {
        w.write_name_list({"curve25519-sha256", "kex-strict-s-v00@openssh.com"});
    } else {
        w.write_name_list({"curve25519-sha256", "kex-strict-c-v00@openssh.com"});
    }
    w.write_name_list({"ssh-ed25519"});
    w.write_name_list({"chacha20-poly1305@openssh.com"});
    w.write_name_list({"chacha20-poly1305@openssh.com"});
    w.write_name_list({"none"});
    w.write_name_list({"none"});
    w.write_name_list({"none"});
    w.write_name_list({"none"});
    w.write_name_list({});
    w.write_name_list({});
    w.write_bool(false);
    w.write_u32(0);
    return w.take();
}

KexInitData KexEngine::parse_kexinit(const std::vector<std::uint8_t>& payload) {
    ByteReader r(payload);
    if (r.read_byte() != msg::KEXINIT) {
        throw ProtocolError("Expected SSH_MSG_KEXINIT");
    }

    KexInitData out;
    auto cookie_bytes = r.read_bytes(16);
    std::copy_n(cookie_bytes.data(), 16, out.cookie.data());

    out.kex_algorithms = r.read_name_list();
    out.host_key_algorithms = r.read_name_list();
    out.enc_c2s = r.read_name_list();
    out.enc_s2c = r.read_name_list();
    out.mac_c2s = r.read_name_list();
    out.mac_s2c = r.read_name_list();
    out.comp_c2s = r.read_name_list();
    out.comp_s2c = r.read_name_list();
    out.lang_c2s = r.read_name_list();
    out.lang_s2c = r.read_name_list();
    out.first_kex_packet_follows = r.read_bool();
    (void)r.read_u32();

    if (!r.empty()) {
        throw ProtocolError("Trailing bytes in SSH_MSG_KEXINIT");
    }
    return out;
}

NegotiatedAlgorithms KexEngine::negotiate(const KexInitData& client_kex,
                                          const KexInitData& server_kex) {
    NegotiatedAlgorithms res;

    std::vector<std::string> client_kex_filtered;
    for (const auto& a : client_kex.kex_algorithms) {
        if (a != "kex-strict-c-v00@openssh.com" && a != "kex-strict-s-v00@openssh.com") {
            client_kex_filtered.push_back(a);
        }
    }

    res.kex = pick_first_match(client_kex_filtered, server_kex.kex_algorithms, "kex");
    res.host_key = pick_first_match(
        client_kex.host_key_algorithms, server_kex.host_key_algorithms, "host_key");
    res.enc_c2s = pick_first_match(client_kex.enc_c2s, server_kex.enc_c2s, "enc_c2s");
    res.enc_s2c = pick_first_match(client_kex.enc_s2c, server_kex.enc_s2c, "enc_s2c");
    res.comp_c2s = pick_first_match(client_kex.comp_c2s, server_kex.comp_c2s, "comp_c2s");
    res.comp_s2c = pick_first_match(client_kex.comp_s2c, server_kex.comp_s2c, "comp_s2c");

    res.strict_kex =
        contains_alg(client_kex.kex_algorithms, "kex-strict-c-v00@openssh.com") &&
        contains_alg(server_kex.kex_algorithms, "kex-strict-s-v00@openssh.com");

    return res;
}

X25519KeyPair KexEngine::generate_x25519_keypair() {
    SecretBytes priv(crypto_scalarmult_SCALARBYTES);
    randombytes_buf(priv.data(), priv.size());

    std::vector<std::uint8_t> pub(crypto_scalarmult_BYTES);
    if (crypto_scalarmult_curve25519_base(pub.data(), priv.data()) != 0) {
        throw ProtocolError("X25519 base scalar mult failed");
    }
    return X25519KeyPair{std::move(priv), std::move(pub)};
}

SecretBytes KexEngine::compute_shared_secret(
    const SecretBytes& my_priv,
    const std::vector<std::uint8_t>& peer_pub) {
    if (my_priv.size() != crypto_scalarmult_SCALARBYTES ||
        peer_pub.size() != crypto_scalarmult_BYTES) {
        throw ProtocolError("Invalid X25519 key size");
    }

    SecretBytes shared(crypto_scalarmult_BYTES);
    if (crypto_scalarmult_curve25519(shared.data(), my_priv.data(), peer_pub.data()) != 0) {
        throw ProtocolError("X25519 scalar mult failed");
    }
    if (sodium_is_zero(shared.data(), shared.size()) != 0) {
        throw ProtocolError("X25519 shared secret is all-zero");
    }
    return shared;
}

std::vector<std::uint8_t> KexEngine::encode_k_mpint(const SecretBytes& shared) {
    ByteWriter w(true);
    w.write_mpint_unsigned(shared.vec());
    return w.take();
}

std::vector<std::uint8_t> KexEngine::compute_exchange_hash(
    const std::string& v_c,
    const std::string& v_s,
    const std::vector<std::uint8_t>& i_c,
    const std::vector<std::uint8_t>& i_s,
    const std::vector<std::uint8_t>& k_s,
    const std::vector<std::uint8_t>& q_c,
    const std::vector<std::uint8_t>& q_s,
    const std::vector<std::uint8_t>& k_mpint) {
    ByteWriter w(true);
    w.write_string(v_c);
    w.write_string(v_s);
    w.write_string(i_c);
    w.write_string(i_s);
    w.write_string(k_s);
    w.write_string(q_c);
    w.write_string(q_s);
    w.write_raw(k_mpint.data(), k_mpint.size());
    return sha256_hash(w.data(), w.size());
}

std::vector<std::uint8_t> KexEngine::derive_key_material(
    const std::vector<std::uint8_t>& k_mpint,
    const std::vector<std::uint8_t>& exchange_hash,
    char letter,
    const std::vector<std::uint8_t>& session_id,
    std::size_t needed_len) {
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, k_mpint.data(), k_mpint.size());
    crypto_hash_sha256_update(&st, exchange_hash.data(), exchange_hash.size());
    const auto x_byte = static_cast<std::uint8_t>(letter);
    crypto_hash_sha256_update(&st, &x_byte, 1);
    crypto_hash_sha256_update(&st, session_id.data(), session_id.size());

    std::vector<std::uint8_t> out(crypto_hash_sha256_BYTES);
    crypto_hash_sha256_final(&st, out.data());

    while (out.size() < needed_len) {
        crypto_hash_sha256_init(&st);
        crypto_hash_sha256_update(&st, k_mpint.data(), k_mpint.size());
        crypto_hash_sha256_update(&st, exchange_hash.data(), exchange_hash.size());
        crypto_hash_sha256_update(&st, out.data(), out.size());

        std::array<std::uint8_t, crypto_hash_sha256_BYTES> next_block{};
        crypto_hash_sha256_final(&st, next_block.data());
        out.insert(out.end(), next_block.begin(), next_block.end());
        secure_wipe(next_block.data(), next_block.size());
    }

    secure_wipe(&st, sizeof(st));
    out.resize(needed_len);
    return out;
}

DerivedKeys KexEngine::derive_session_keys(
    const std::vector<std::uint8_t>& k_mpint,
    const std::vector<std::uint8_t>& exchange_hash,
    const std::vector<std::uint8_t>& session_id) {
    DerivedKeys keys;
    keys.enc_c2s = derive_key_material(
        k_mpint, exchange_hash, 'C', session_id, AeadCipher::kKeyBytes);
    keys.enc_s2c = derive_key_material(
        k_mpint, exchange_hash, 'D', session_id, AeadCipher::kKeyBytes);
    return keys;
}

} // namespace minissh
