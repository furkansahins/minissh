#include "minissh/auth/public_key_auth.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/kex_engine.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const bool inited = [] {
        minissh::init_crypto();
        return true;
    }();
    (void)inited;

    try {
        minissh::ByteReader r(data, size);
        (void)r.read_byte();
        (void)r.read_bool();
        (void)r.read_u32();
        (void)r.read_u64();
        (void)r.read_string();
        (void)r.read_mpint();
        (void)r.read_name_list();
    } catch (const minissh::ParseError&) {
    }

    try {
        std::vector<std::uint8_t> pkt(data, data + size);
        (void)minissh::KexEngine::parse_kexinit(pkt);
    } catch (const minissh::ParseError&) {
    } catch (const minissh::ProtocolError&) {
    }

    try {
        std::string_view line(reinterpret_cast<const char*>(data), size);
        (void)minissh::PublicKeyAuth::decode_openssh_pubkey_line(line);
    } catch (const minissh::ParseError&) {
    }

    return 0;
}
