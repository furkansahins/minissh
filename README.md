# MiniSSH

Minimal SSH-2 server and client in C++17 using libsodium.

## Build & Test (ASan + UBSan)

    cmake --preset linux-asan-ubsan
    cmake --build --preset linux-asan-ubsan -j
    ctest --preset linux-asan-ubsan --output-on-failure

## Fuzzing

    cmake -B build/linux-fuzz -DCMAKE_CXX_COMPILER=clang++ -DMINISSH_BUILD_FUZZERS=ON -DMINISSH_BUILD_TESTS=OFF
    cmake --build build/linux-fuzz --target fuzz_byte_reader fuzz_packet_codec -j
    ./build/linux-fuzz/fuzz_byte_reader -runs=1000000
    ./build/linux-fuzz/fuzz_packet_codec -runs=1000000

## Interop & Benchmark

    cmake --preset linux-release
    cmake --build --preset linux-release -j
    ./scripts/run_interop_tests.sh build/linux-release
    ./build/linux-release/minissh_bench
