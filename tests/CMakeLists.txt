find_package(Catch2 3 QUIET)

if(NOT Catch2_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG        v3.5.4
    )
    FetchContent_MakeAvailable(Catch2)
endif()

add_executable(minissh_tests
    test_wire_types.cpp
    test_transport.cpp
    test_auth.cpp
    test_connection.cpp
    test_client.cpp
    test_hardening.cpp
)

target_link_libraries(minissh_tests
    PRIVATE
        minissh_client
        Catch2::Catch2WithMain
)

minissh_apply_flags(minissh_tests)

include(CTest)
include(Catch)
catch_discover_tests(minissh_tests)
