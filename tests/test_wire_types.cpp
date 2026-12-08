#include <catch2/catch_test_macros.hpp>

#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <cstdint>
#include <string>
#include <vector>

using minissh::ByteReader;
using minissh::ByteWriter;
using minissh::ParseError;

TEST_CASE("Byte and boolean wire encoding", "[wire]") {
    minissh::init_crypto();

    ByteWriter w;
    w.write_byte(0xAB);
    w.write_bool(false);
    w.write_bool(true);

    REQUIRE(w.bytes() == std::vector<std::uint8_t>{0xAB, 0x00, 0x01});

    ByteReader r(w.bytes());
    REQUIRE(r.remaining() == 3);
    REQUIRE(r.peek_u8() == 0xAB);
    REQUIRE(r.read_byte() == 0xAB);
    REQUIRE(r.read_bool() == false);
    REQUIRE(r.read_bool() == true);
    REQUIRE(r.empty());

    // RFC 4251 Section 5: any non-zero byte must be read as true.
    const std::vector<std::uint8_t> non_one_true{0x42, 0xFF};
    ByteReader r2(non_one_true);
    REQUIRE(r2.read_bool() == true);
    REQUIRE(r2.read_bool() == true);
}

TEST_CASE("uint32 and uint64 big-endian encoding", "[wire]") {
    ByteWriter w;
    w.write_u32(0x12345678U);
    w.write_u64(0x0102030405060708ULL);

    REQUIRE(w.bytes() == std::vector<std::uint8_t>{
        0x12, 0x34, 0x56, 0x78,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    });

    ByteReader r(w.bytes());
    REQUIRE(r.read_u32() == 0x12345678U);
    REQUIRE(r.read_u64() == 0x0102030405060708ULL);
    REQUIRE(r.empty());
}

TEST_CASE("string encoding and bounds checks", "[wire]") {
    ByteWriter w;
    w.write_string("");
    w.write_string(std::string_view("a\0b", 3));

    ByteReader r(w.bytes());
    REQUIRE(r.read_string().empty());
    auto sv = r.read_string();
    REQUIRE(sv.size() == 3);
    REQUIRE(sv[0] == 'a');
    REQUIRE(sv[1] == '\0');
    REQUIRE(sv[2] == 'b');
    REQUIRE(r.empty());

    // Malicious 0xFFFFFFFF length must throw without allocating 4 GB.
    const std::vector<std::uint8_t> malicious{0xFF, 0xFF, 0xFF, 0xFF, 0x01};
    ByteReader r_bad(malicious);
    REQUIRE_THROWS_AS(r_bad.read_string(), ParseError);
}

TEST_CASE("mpint RFC 4251 Section 5 vectors", "[wire][mpint]") {
    // 0 -> 00 00 00 00
    {
        ByteWriter w;
        w.write_mpint_unsigned(std::vector<std::uint8_t>{0x00, 0x00});
        REQUIRE(w.bytes() == std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x00});
        ByteReader r(w.bytes());
        REQUIRE(r.read_mpint().empty());
    }

    // 9a378f9b2e332a7 -> 00 00 00 08 09 a3 78 f9 b2 e3 32 a7
    {
        ByteWriter w;
        w.write_mpint_unsigned({0x00, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7});
        REQUIRE(w.bytes() == std::vector<std::uint8_t>{
            0x00, 0x00, 0x00, 0x08, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7
        });
        ByteReader r(w.bytes());
        REQUIRE(r.read_mpint() == std::vector<std::uint8_t>{
            0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7
        });
    }

    // 0x80 -> 00 00 00 02 00 80
    {
        ByteWriter w;
        w.write_mpint_unsigned({0x80});
        REQUIRE(w.bytes() == std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x02, 0x00, 0x80});
        ByteReader r(w.bytes());
        REQUIRE(r.read_mpint() == std::vector<std::uint8_t>{0x00, 0x80});
    }

    // -0x1234 -> 00 00 00 02 ed cc
    {
        ByteWriter w;
        w.write_mpint_twos_complement({0xFF, 0xED, 0xCC});
        REQUIRE(w.bytes() == std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x02, 0xED, 0xCC});
        ByteReader r(w.bytes());
        REQUIRE(r.read_mpint() == std::vector<std::uint8_t>{0xED, 0xCC});
    }

    // -0xdeadbeef -> 00 00 00 05 ff 21 52 41 11
    {
        ByteWriter w;
        w.write_mpint_twos_complement({0xFF, 0x21, 0x52, 0x41, 0x11});
        REQUIRE(w.bytes() == std::vector<std::uint8_t>{
            0x00, 0x00, 0x00, 0x05, 0xFF, 0x21, 0x52, 0x41, 0x11
        });
    }

    // Non-canonical mpints must be rejected
    for (const std::vector<std::uint8_t>& bad : {
             std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x01, 0x00},
             std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x02, 0x00, 0x7F},
             std::vector<std::uint8_t>{0x00, 0x00, 0x00, 0x02, 0xFF, 0x80},
         }) {
        ByteReader r(bad);
        REQUIRE_THROWS_AS(r.read_mpint(), ParseError);
    }
}

TEST_CASE("name-list encoding and validation", "[wire][namelist]") {
    ByteWriter w;
    w.write_name_list({});
    w.write_name_list({"curve25519-sha256", "kex-strict-c-v00@openssh.com"});

    ByteReader r(w.bytes());
    REQUIRE(r.read_name_list().empty());
    REQUIRE(r.read_name_list() == std::vector<std::string>{
        "curve25519-sha256", "kex-strict-c-v00@openssh.com"
    });
    REQUIRE(r.empty());

    // Invalid name-lists
    auto encode_raw = [](std::string_view s) {
        ByteWriter bw;
        bw.write_string(s);
        return bw.take();
    };

    for (const char* bad : {",a", "a,", "a,,b", "a\nb"}) {
        const auto raw = encode_raw(bad);
        ByteReader r(raw);
        REQUIRE_THROWS_AS(r.read_name_list(), ParseError);
    }
    REQUIRE_THROWS_AS(w.write_name_list({"bad,name"}), ParseError);
    REQUIRE_THROWS_AS(w.write_name_list({""}), ParseError);
}

TEST_CASE("ByteReader overrun throws ParseError", "[wire]") {
    const std::vector<std::uint8_t> buf{0x01, 0x02};
    ByteReader r(buf);
    REQUIRE_THROWS_AS(r.read_u32(), ParseError);
    REQUIRE(r.read_byte() == 0x01);
    REQUIRE(r.read_byte() == 0x02);
    REQUIRE_THROWS_AS(r.read_byte(), ParseError);
    REQUIRE_THROWS_AS(r.peek_u8(), ParseError);
}

TEST_CASE("constant_time_equal and secure_wipe", "[security]") {
    minissh::init_crypto();
    std::vector<std::uint8_t> a{0x10, 0x20, 0x30};
    std::vector<std::uint8_t> b{0x10, 0x20, 0x30};
    std::vector<std::uint8_t> c{0x10, 0x20, 0x31};

    REQUIRE(minissh::constant_time_equal(a.data(), b.data(), a.size()));
    REQUIRE_FALSE(minissh::constant_time_equal(a.data(), c.data(), a.size()));

    minissh::secure_wipe(a);
    REQUIRE(a.empty());
}
