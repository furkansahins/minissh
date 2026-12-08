#include "minissh/client/known_hosts.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <array>
#include <fstream>
#include <iostream>
#include <sodium.h>
#include <sstream>

namespace minissh {

namespace {

bool host_matches_field(const std::string& hosts_field, const std::string& target) {
    std::stringstream ss(hosts_field);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (item == target) {
            return true;
        }
    }
    return false;
}

std::string to_base64(const std::vector<std::uint8_t>& bin, int variant) {
    const std::size_t max_len = sodium_base64_encoded_len(bin.size(), variant);
    std::string out(max_len, '\0');
    sodium_bin2base64(out.data(), out.size(), bin.data(), bin.size(), variant);
    out.resize(std::char_traits<char>::length(out.c_str()));
    return out;
}

} // namespace

std::string KnownHosts::format_host_entry(const std::string& host, std::uint16_t port) {
    if (port == 22) {
        return host;
    }
    return "[" + host + "]:" + std::to_string(port);
}

std::string KnownHosts::sha256_fingerprint(
    const std::vector<std::uint8_t>& host_key_blob) {
    std::array<std::uint8_t, crypto_hash_sha256_BYTES> digest{};
    crypto_hash_sha256(digest.data(), host_key_blob.data(), host_key_blob.size());
    const std::vector<std::uint8_t> vec(digest.begin(), digest.end());
    return "SHA256:" + to_base64(vec, sodium_base64_VARIANT_ORIGINAL_NO_PADDING);
}

HostKeyStatus KnownHosts::check(
    const std::string& host,
    std::uint16_t port,
    const std::vector<std::uint8_t>& host_key_blob) const {
    std::ifstream in(path_);
    if (!in) {
        return HostKeyStatus::NOT_FOUND;
    }

    const std::string target = format_host_entry(host, port);
    std::string line;
    bool saw_host_with_different_key = false;

    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') {
            continue;
        }

        std::istringstream iss(line);
        std::string hosts_field;
        std::string key_type;
        std::string b64;
        if (!(iss >> hosts_field >> key_type >> b64)) {
            continue;
        }
        if (!host_matches_field(hosts_field, target) || key_type != "ssh-ed25519") {
            continue;
        }

        std::vector<std::uint8_t> decoded(b64.size());
        std::size_t decoded_len = 0;
        if (sodium_base642bin(decoded.data(),
                             decoded.size(),
                             b64.data(),
                             b64.size(),
                             nullptr,
                             &decoded_len,
                             nullptr,
                             sodium_base64_VARIANT_ORIGINAL) != 0) {
            continue;
        }
        decoded.resize(decoded_len);

        if (decoded.size() == host_key_blob.size() &&
            constant_time_equal(decoded.data(), host_key_blob.data(), decoded.size())) {
            return HostKeyStatus::MATCH;
        }
        saw_host_with_different_key = true;
    }

    return saw_host_with_different_key ? HostKeyStatus::MISMATCH : HostKeyStatus::NOT_FOUND;
}

void KnownHosts::add(const std::string& host,
                     std::uint16_t port,
                     const std::vector<std::uint8_t>& host_key_blob) const {
    std::ofstream out(path_, std::ios::app);
    if (!out) {
        throw ProtocolError("KnownHosts: cannot write to " + path_);
    }
    const std::string entry = format_host_entry(host, port);
    const std::string b64 = to_base64(host_key_blob, sodium_base64_VARIANT_ORIGINAL);
    out << entry << " ssh-ed25519 " << b64 << "\n";
}

bool KnownHosts::verify_or_tofu(
    const std::string& host,
    std::uint16_t port,
    const std::vector<std::uint8_t>& host_key_blob,
    const TofuPromptFn& prompt) const {
    const HostKeyStatus st = check(host, port, host_key_blob);
    if (st == HostKeyStatus::MATCH) {
        return true;
    }

    const std::string entry = format_host_entry(host, port);
    const std::string fp = sha256_fingerprint(host_key_blob);

    if (st == HostKeyStatus::MISMATCH) {
        std::cerr << "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                  << "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                  << "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                  << "Host key for " << entry << " (" << fp << ") does NOT match "
                  << path_ << "!\nConnection aborted to protect against MitM.\n";
        return false;
    }

    bool accepted = false;
    if (prompt) {
        accepted = prompt(entry, fp);
    } else {
        std::cerr << "The authenticity of host '" << entry << "' can't be established.\n"
                  << "ED25519 key fingerprint is " << fp << ".\n"
                  << "Are you sure you want to continue connecting (yes/no)? ";
        std::string answer;
        if (std::getline(std::cin, answer)) {
            accepted = (answer == "yes" || answer == "y");
        }
    }

    if (accepted) {
        add(host, port, host_key_blob);
        std::cerr << "Warning: Permanently added '" << entry
                  << "' (ED25519) to known_hosts.\n";
    }
    return accepted;
}

} // namespace minissh
