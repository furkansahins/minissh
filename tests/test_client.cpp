#include <catch2/catch_test_macros.hpp>

#include "minissh/client/known_hosts.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/host_key_store.hpp"

#include <cstdio>
#include <string>

using namespace minissh;

TEST_CASE("KnownHosts TOFU add, match, and mismatch rejection", "[client][known_hosts]") {
    init_crypto();
    const std::string kh_path = "/tmp/minissh_test_known_hosts.txt";
    std::remove(kh_path.c_str());

    HostKeyStore key1;
    key1.generate_ephemeral();
    HostKeyStore key2;
    key2.generate_ephemeral();

    KnownHosts kh(kh_path);
    REQUIRE(kh.check("127.0.0.1", 2222, key1.public_key_blob()) == HostKeyStatus::NOT_FOUND);

    // Reject TOFU when user answers no
    bool rejected = kh.verify_or_tofu(
        "127.0.0.1", 2222, key1.public_key_blob(),
        [](const std::string&, const std::string&) { return false; });
    REQUIRE_FALSE(rejected);
    REQUIRE(kh.check("127.0.0.1", 2222, key1.public_key_blob()) == HostKeyStatus::NOT_FOUND);

    // Accept TOFU when user answers yes
    bool accepted = kh.verify_or_tofu(
        "127.0.0.1", 2222, key1.public_key_blob(),
        [](const std::string& host, const std::string& fp) {
            REQUIRE(host == "[127.0.0.1]:2222");
            REQUIRE(fp.rfind("SHA256:", 0) == 0);
            return true;
        });
    REQUIRE(accepted);
    REQUIRE(kh.check("127.0.0.1", 2222, key1.public_key_blob()) == HostKeyStatus::MATCH);

    // Mismatching host key must be rejected WITHOUT calling prompt
    REQUIRE(kh.check("127.0.0.1", 2222, key2.public_key_blob()) == HostKeyStatus::MISMATCH);
    bool prompt_called = false;
    bool mismatch_ok = kh.verify_or_tofu(
        "127.0.0.1", 2222, key2.public_key_blob(),
        [&](const std::string&, const std::string&) {
            prompt_called = true;
            return true;
        });
    REQUIRE_FALSE(mismatch_ok);
    REQUIRE_FALSE(prompt_called);

    std::remove(kh_path.c_str());
}
