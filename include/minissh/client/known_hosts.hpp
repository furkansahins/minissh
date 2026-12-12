#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace minissh {

enum class HostKeyStatus {
    MATCH,
    MISMATCH,
    NOT_FOUND
};

class KnownHosts {
public:
    using TofuPromptFn =
        std::function<bool(const std::string& host_entry, const std::string& fingerprint)>;

    explicit KnownHosts(std::string path) : path_(std::move(path)) {}

    static std::string format_host_entry(const std::string& host, std::uint16_t port);
    static std::string sha256_fingerprint(const std::vector<std::uint8_t>& host_key_blob);

    [[nodiscard]] HostKeyStatus check(
        const std::string& host,
        std::uint16_t port,
        const std::vector<std::uint8_t>& host_key_blob) const;

    void add(const std::string& host,
             std::uint16_t port,
             const std::vector<std::uint8_t>& host_key_blob) const;

    bool verify_or_tofu(const std::string& host,
                        std::uint16_t port,
                        const std::vector<std::uint8_t>& host_key_blob,
                        const TofuPromptFn& prompt = {}) const;

private:
    std::string path_;
};

} // namespace minissh
