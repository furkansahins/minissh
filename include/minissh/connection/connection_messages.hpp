#pragma once

#include <cstdint>

namespace minissh::msg {

// RFC 4254 Connection Protocol Messages
inline constexpr std::uint8_t GLOBAL_REQUEST = 80;
inline constexpr std::uint8_t REQUEST_SUCCESS = 81;
inline constexpr std::uint8_t REQUEST_FAILURE = 82;

inline constexpr std::uint8_t CHANNEL_OPEN = 90;
inline constexpr std::uint8_t CHANNEL_OPEN_CONFIRMATION = 91;
inline constexpr std::uint8_t CHANNEL_OPEN_FAILURE = 92;
inline constexpr std::uint8_t CHANNEL_WINDOW_ADJUST = 93;
inline constexpr std::uint8_t CHANNEL_DATA = 94;
inline constexpr std::uint8_t CHANNEL_EXTENDED_DATA = 95;
inline constexpr std::uint8_t CHANNEL_EOF = 96;
inline constexpr std::uint8_t CHANNEL_CLOSE = 97;
inline constexpr std::uint8_t CHANNEL_REQUEST = 98;
inline constexpr std::uint8_t CHANNEL_SUCCESS = 99;
inline constexpr std::uint8_t CHANNEL_FAILURE = 100;

// Extended data types
inline constexpr std::uint32_t EXTENDED_DATA_STDERR = 1;

// Channel open failure reason codes
inline constexpr std::uint32_t OPEN_ADMINISTRATIVELY_PROHIBITED = 1;
inline constexpr std::uint32_t OPEN_CONNECT_FAILED = 2;
inline constexpr std::uint32_t OPEN_UNKNOWN_CHANNEL_TYPE = 3;
inline constexpr std::uint32_t OPEN_RESOURCE_SHORTAGE = 4;

} // namespace minissh::msg
