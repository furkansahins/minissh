#!/usr/bin/env bash
set -euo pipefail

cmake --preset linux-asan-ubsan
cmake --build --preset linux-asan-ubsan -j
ctest --preset linux-asan-ubsan --output-on-failure

cmake -B build/linux-fuzz -DCMAKE_CXX_COMPILER=clang++ -DMINISSH_BUILD_FUZZERS=ON -DMINISSH_BUILD_TESTS=OFF
cmake --build build/linux-fuzz --target fuzz_byte_reader fuzz_packet_codec -j
./build/linux-fuzz/fuzz_byte_reader -runs=1000000
./build/linux-fuzz/fuzz_packet_codec -runs=1000000
