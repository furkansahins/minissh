cmake_minimum_required(VERSION 3.16)
project(minissh VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(WARNING "MiniSSH is designed for Linux only (fork, forkpty, poll, termios).")
endif()

option(MINISSH_BUILD_TESTS "Build MiniSSH unit tests" ON)
option(MINISSH_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(MINISSH_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)

find_package(Sodium REQUIRED)

function(minissh_apply_flags target_name)
    target_compile_options(${target_name}
        PRIVATE
            -Wall -Wextra -Wpedantic -Werror
    )
    if(MINISSH_ENABLE_SANITIZERS)
        target_compile_options(${target_name}
            PRIVATE
                -fsanitize=address,undefined -fno-omit-frame-pointer
        )
        target_link_options(${target_name}
            PRIVATE
                -fsanitize=address,undefined
        )
    endif()
endfunction()

add_library(minissh_common
    src/common/byte_reader.cpp
    src/common/byte_writer.cpp
)
target_include_directories(minissh_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(minissh_common PUBLIC Sodium::Sodium)
minissh_apply_flags(minissh_common)

add_library(minissh_transport
    src/transport/tcp_socket.cpp
    src/transport/aead_cipher.cpp
    src/transport/packet_codec.cpp
    src/transport/host_key_store.cpp
    src/transport/kex_engine.cpp
    src/transport/transport.cpp
)
target_link_libraries(minissh_transport PUBLIC minissh_common)
minissh_apply_flags(minissh_transport)

add_library(minissh_auth
    src/auth/password_auth.cpp
    src/auth/public_key_auth.cpp
    src/auth/auth_service.cpp
)
target_link_libraries(minissh_auth PUBLIC minissh_transport)
minissh_apply_flags(minissh_auth)

add_library(minissh_connection
    src/connection/pty_session.cpp
    src/connection/channel.cpp
    src/connection/channel_manager.cpp
    src/connection/event_loop.cpp
)
target_link_libraries(minissh_connection PUBLIC minissh_auth PRIVATE util)
minissh_apply_flags(minissh_connection)

add_library(minissh_client
    src/client/known_hosts.cpp
    src/client/terminal_raw.cpp
    src/client/ssh_client.cpp
)
target_link_libraries(minissh_client PUBLIC minissh_connection)
minissh_apply_flags(minissh_client)

add_executable(minisshd_phase2 src/apps/minisshd_phase2.cpp)
target_link_libraries(minisshd_phase2 PRIVATE minissh_transport)
minissh_apply_flags(minisshd_phase2)

add_executable(minisshd_phase3 src/apps/minisshd_phase3.cpp)
target_link_libraries(minisshd_phase3 PRIVATE minissh_auth)
minissh_apply_flags(minisshd_phase3)

add_executable(minisshd src/apps/minisshd.cpp)
target_link_libraries(minisshd PRIVATE minissh_connection)
minissh_apply_flags(minisshd)

add_executable(minissh src/apps/minissh.cpp)
target_link_libraries(minissh PRIVATE minissh_client)
minissh_apply_flags(minissh)

add_executable(minissh_bench src/apps/minissh_bench.cpp)
target_link_libraries(minissh_bench PRIVATE minissh_transport)
minissh_apply_flags(minissh_bench)

if(MINISSH_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "libFuzzer requires Clang (-DCMAKE_CXX_COMPILER=clang++).")
    endif()
    add_executable(fuzz_byte_reader fuzz/fuzz_byte_reader.cpp)
    target_link_libraries(fuzz_byte_reader PRIVATE minissh_auth)
    target_compile_options(fuzz_byte_reader PRIVATE -Wall -Wextra -Wpedantic -Werror -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(fuzz_byte_reader PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_packet_codec fuzz/fuzz_packet_codec.cpp)
    target_link_libraries(fuzz_packet_codec PRIVATE minissh_transport)
    target_compile_options(fuzz_packet_codec PRIVATE -Wall -Wextra -Wpedantic -Werror -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(fuzz_packet_codec PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

if(MINISSH_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
