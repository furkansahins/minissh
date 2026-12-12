#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace minissh {

class HostKeyStore {
public:
    static constexpr std::size_t kPublicKeyBytes = 32;
    static constexpr std::size_t kSecretKeyBytes = 64;
    static constexpr std::size_t kSignatureBytes = 64;

    HostKeyStore() noexcept = default;
    HostKeyStore(const HostKeyStore&) = delete;
    HostKeyStore& operator=(const HostKeyStore&) = delete;
    HostKeyStore(HostKeyStore&&) noexcept = default;
    HostKeyStore& operator=(HostKeyStore&&) noexcept = default;
    ~HostKeyStore();

    void generate_ephemeral();
    void load_or_generate(const std::string& path);

    // Loads an unencrypted OpenSSH Ed25519 private key (openssh-key-v1 PEM).
    void load_openssh_private_key(const std::string& path);

    [[nodiscard]] std::vector<std::uint8_t> public_key_blob() const;

    [[nodiscard]] std::vector<std::uint8_t> sign(
        const std::vector<std::uint8_t>& data) const;

    static bool verify_signature(
        const std::vector<std::uint8_t>& host_key_blob,
        const std::vector<std::uint8_t>& data,
        const std::vector<std::uint8_t>& sig_blob);

private:
    std::array<std::uint8_t, kPublicKeyBytes> pk_{};
    std::array<std::uint8_t, kSecretKeyBytes> sk_{};
    bool loaded_ = false;
};

} // namespace minissh
