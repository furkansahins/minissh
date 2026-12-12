#pragma once

#include "minissh/auth/password_auth.hpp"
#include "minissh/auth/public_key_auth.hpp"
#include "minissh/transport/transport.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace minissh {

struct AuthConfig {
    std::uint32_t max_attempts = 6;
    std::uint32_t failure_delay_ms = 500;
};

struct AuthResult {
    std::string username;
    std::string method;
};

class AuthService {
public:
    AuthService(const PasswordAuth& password_auth,
                const PublicKeyAuth& public_key_auth,
                AuthConfig config = {}) noexcept
        : password_auth_(password_auth),
          public_key_auth_(public_key_auth),
          config_(config) {}

    AuthResult authenticate_server(
        Transport& transport,
        const std::string& expected_service = "ssh-connection") const;

    static bool authenticate_client_password(
        Transport& transport,
        const std::string& username,
        const std::string& password,
        const std::string& service_name = "ssh-connection");

    static bool authenticate_client_pubkey(
        Transport& transport,
        const std::string& username,
        const std::vector<std::uint8_t>& pubkey_blob,
        const std::function<std::vector<std::uint8_t>(const std::vector<std::uint8_t>&)>& signer,
        const std::string& service_name = "ssh-connection");

private:
    static void send_failure(Transport& transport, bool partial_success = false);
    void apply_failure_delay(std::uint32_t attempt) const;

    const PasswordAuth& password_auth_;
    const PublicKeyAuth& public_key_auth_;
    AuthConfig config_;
};

} // namespace minissh
