#include "minissh/auth/password_auth.hpp"
#include "minissh/common/errors.hpp"

#include <fstream>
#include <sodium.h>

namespace minissh {

PasswordAuth::PasswordAuth() {
    dummy_hash_ = hash_password("minissh_dummy_timing_pad");
}

std::string PasswordAuth::hash_password(std::string_view password) {
    char out[crypto_pwhash_STRBYTES]{};
    if (crypto_pwhash_str(out,
                          password.data(),
                          password.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        throw ProtocolError("PasswordAuth: crypto_pwhash_str out of memory");
    }
    return std::string(out);
}

void PasswordAuth::add_user(const std::string& username,
                            const std::string& argon2id_hash) {
    if (username.empty() || argon2id_hash.empty()) {
        throw ProtocolError("PasswordAuth: empty username or hash");
    }
    users_[username] = argon2id_hash;
}

void PasswordAuth::load_users_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw ProtocolError("PasswordAuth: cannot open users file: " + path);
    }

    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') {
            continue;
        }
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= line.size()) {
            throw ParseError("PasswordAuth: malformed line in users file");
        }
        add_user(line.substr(0, colon), line.substr(colon + 1));
    }
}

bool PasswordAuth::verify(const std::string& username,
                          std::string_view password) const {
    auto it = users_.find(username);
    if (it == users_.end()) {
        if (crypto_pwhash_str_verify(
                dummy_hash_.c_str(), password.data(), password.size()) != 0) {
            return false;
        }
        return false;
    }

    return crypto_pwhash_str_verify(
               it->second.c_str(), password.data(), password.size()) == 0;
}

} // namespace minissh
