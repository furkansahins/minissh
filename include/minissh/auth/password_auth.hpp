#pragma once

#include <string>
#include <string_view>
#include <unordered_map>

namespace minissh {

class PasswordAuth {
public:
    PasswordAuth();

    static std::string hash_password(std::string_view password);

    void load_users_file(const std::string& path);
    void add_user(const std::string& username, const std::string& argon2id_hash);

    [[nodiscard]] bool verify(const std::string& username,
                              std::string_view password) const;

    [[nodiscard]] std::size_t user_count() const noexcept { return users_.size(); }

private:
    std::unordered_map<std::string, std::string> users_;
    std::string dummy_hash_;
};

} // namespace minissh
