#pragma once

#include <cstdint>

namespace minissh::msg {

// RFC 4253 Transport Layer Generic Messages
inline constexpr std::uint8_t DISCONNECT = 1;
inline constexpr std::uint8_t IGNORE = 2;
inline constexpr std::uint8_t UNIMPLEMENTED = 3;
inline constexpr std::uint8_t DEBUG = 4;
inline constexpr std::uint8_t SERVICE_REQUEST = 5;
inline constexpr std::uint8_t SERVICE_ACCEPT = 6;
inline constexpr std::uint8_t EXT_INFO = 7;

// Algorithm Negotiation & Key Exchange
inline constexpr std::uint8_t KEXINIT = 20;
inline constexpr std::uint8_t NEWKEYS = 21;

// curve25519-sha256 (RFC 8731 / RFC 5656)
inline constexpr std::uint8_t KEX_ECDH_INIT = 30;
inline constexpr std::uint8_t KEX_ECDH_REPLY = 31;

// RFC 4253 Disconnect Reason Codes
inline constexpr std::uint32_t DISCONNECT_HOST_NOT_ALLOWED = 1;
inline constexpr std::uint32_t DISCONNECT_PROTOCOL_ERROR = 2;
inline constexpr std::uint32_t DISCONNECT_KEY_EXCHANGE_FAILED = 3;
inline constexpr std::uint32_t DISCONNECT_MAC_ERROR = 5;
inline constexpr std::uint32_t DISCONNECT_SERVICE_NOT_AVAILABLE = 7;
inline constexpr std::uint32_t DISCONNECT_BY_APPLICATION = 11;

} // namespace minissh::msg
