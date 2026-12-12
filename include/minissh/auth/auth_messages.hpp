#pragma once

#include <cstdint>

namespace minissh::msg {

// RFC 4252 User Authentication Protocol Messages
inline constexpr std::uint8_t USERAUTH_REQUEST = 50;
inline constexpr std::uint8_t USERAUTH_FAILURE = 51;
inline constexpr std::uint8_t USERAUTH_SUCCESS = 52;
inline constexpr std::uint8_t USERAUTH_BANNER = 53;

// RFC 4252 Section 7: Public Key Authentication Method
inline constexpr std::uint8_t USERAUTH_PK_OK = 60;

// RFC 4253 Disconnect code for auth exhaustion
inline constexpr std::uint32_t DISCONNECT_NO_MORE_AUTH_METHODS = 14;

} // namespace minissh::msg
