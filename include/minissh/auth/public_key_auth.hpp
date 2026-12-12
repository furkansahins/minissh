#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace minissh {

class PublicKeyAuth {
public:
    static std::vector<std::uint8_t> decode_openssh_pubkey_line(std::string_view line);

    void load_authorized_keys(const std::string& username, const std::string& path);
    void add_authorized_key(const std::string& username,
                            const std::vector<std::uint8_t>& pubkey_blob);

    [[nodiscard]] bool is_key_authorized(
        const std::string& username,
        const std::vector<std::uint8_t>& pubkey_blob) const;

    // RFC 4252 Section 7: signed data for publickey userauth
    static std::vector<std::uint8_t> build_signed_data(
        const std::vector<std::uint8_t>& session_id,
        const std::string& username,
        const std::string& service_name,
        const std::string& algorithm,
        const std::vector<std::uint8_t>& pubkey_blob);

    static bool verify_signature(const std::vector<std::uint8_t>& pubkey_blob,
                                 const std::vector<std::uint8_t>& signed_data,
                                 const std::vector<std::uint8_t>& sig_blob);

private:
    std::unordered_map<std::string, std::vector<std::vector<std::uint8_t>>> keys_;
};

} // namespace minissh
