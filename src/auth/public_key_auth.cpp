#include "minissh/auth/public_key_auth.hpp"
#include "minissh/auth/auth_messages.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"

#include <fstream>
#include <sodium.h>
#include <sstream>

namespace minissh {

std::vector<std::uint8_t> PublicKeyAuth::decode_openssh_pubkey_line(
    std::string_view line) {
    // Trim leading/trailing whitespace
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
        line.remove_prefix(1);
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n' ||
                             line.back() == ' ' || line.back() == '\t')) {
        line.remove_suffix(1);
    }
    if (line.empty() || line.front() == '#') {
        return {};
    }

    const std::size_t sp1 = line.find_first_of(" \t");
    if (sp1 == std::string_view::npos) {
        throw ParseError("PublicKeyAuth: missing base64 field");
    }
    const std::string_view key_type = line.substr(0, sp1);
    if (key_type != "ssh-ed25519") {
        // Ignore unsupported key types cleanly
        return {};
    }

    std::string_view rest = line.substr(sp1 + 1);
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
        rest.remove_prefix(1);
    }
    const std::size_t sp2 = rest.find_first_of(" \t");
    const std::string_view b64 = (sp2 == std::string_view::npos) ? rest : rest.substr(0, sp2);
    if (b64.empty()) {
        throw ParseError("PublicKeyAuth: empty base64 field");
    }

    std::vector<std::uint8_t> bin(b64.size());
    std::size_t bin_len = 0;
    if (sodium_base642bin(bin.data(),
                         bin.size(),
                         b64.data(),
                         b64.size(),
                         nullptr,
                         &bin_len,
                         nullptr,
                         sodium_base64_VARIANT_ORIGINAL) != 0) {
        throw ParseError("PublicKeyAuth: invalid base64 in authorized_keys");
    }
    bin.resize(bin_len);

    ByteReader r(bin);
    if (r.read_string() != "ssh-ed25519") {
        throw ParseError("PublicKeyAuth: key blob type mismatch");
    }
    const auto pk = r.read_string_bytes();
    if (!r.empty() || pk.size() != HostKeyStore::kPublicKeyBytes) {
        throw ParseError("PublicKeyAuth: invalid Ed25519 public key length");
    }
    return bin;
}

void PublicKeyAuth::load_authorized_keys(const std::string& username,
                                         const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw ProtocolError("PublicKeyAuth: cannot open authorized_keys: " + path);
    }

    std::string line;
    while (std::getline(in, line)) {
        auto blob = decode_openssh_pubkey_line(line);
        if (!blob.empty()) {
            keys_[username].push_back(std::move(blob));
        }
    }
}

void PublicKeyAuth::add_authorized_key(const std::string& username,
                                         const std::vector<std::uint8_t>& pubkey_blob) {
    ByteReader r(pubkey_blob);
    if (r.read_string() != "ssh-ed25519") {
        throw ParseError("PublicKeyAuth: only ssh-ed25519 keys are supported");
    }
    const auto pk = r.read_string_bytes();
    if (!r.empty() || pk.size() != HostKeyStore::kPublicKeyBytes) {
        throw ParseError("PublicKeyAuth: invalid Ed25519 blob");
    }
    keys_[username].push_back(pubkey_blob);
}

bool PublicKeyAuth::is_key_authorized(
    const std::string& username,
    const std::vector<std::uint8_t>& pubkey_blob) const {
    auto it = keys_.find(username);
    if (it == keys_.end()) {
        return false;
    }
    bool found = false;
    for (const auto& allowed : it->second) {
        if (allowed.size() == pubkey_blob.size() &&
            constant_time_equal(allowed.data(), pubkey_blob.data(), allowed.size())) {
            found = true;
        }
    }
    return found;
}

std::vector<std::uint8_t> PublicKeyAuth::build_signed_data(
    const std::vector<std::uint8_t>& session_id,
    const std::string& username,
    const std::string& service_name,
    const std::string& algorithm,
    const std::vector<std::uint8_t>& pubkey_blob) {
    ByteWriter w;
    w.write_string(session_id);
    w.write_byte(msg::USERAUTH_REQUEST);
    w.write_string(username);
    w.write_string(service_name);
    w.write_string("publickey");
    w.write_bool(true);
    w.write_string(algorithm);
    w.write_string(pubkey_blob);
    return w.take();
}

bool PublicKeyAuth::verify_signature(const std::vector<std::uint8_t>& pubkey_blob,
                                     const std::vector<std::uint8_t>& signed_data,
                                     const std::vector<std::uint8_t>& sig_blob) {
    return HostKeyStore::verify_signature(pubkey_blob, signed_data, sig_blob);
}

} // namespace minissh
