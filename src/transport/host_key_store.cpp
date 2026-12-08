#include "minissh/transport/host_key_store.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"

#include <algorithm>
#include <fcntl.h>
#include <fstream>
#include <sodium.h>
#include <unistd.h>

namespace minissh {

HostKeyStore::~HostKeyStore() {
    secure_wipe(sk_.data(), sk_.size());
}

void HostKeyStore::generate_ephemeral() {
    crypto_sign_keypair(pk_.data(), sk_.data());
    loaded_ = true;
}

void HostKeyStore::load_or_generate(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd >= 0) {
        std::array<std::uint8_t, kSecretKeyBytes + kPublicKeyBytes> buf{};
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        ::close(fd);
        if (n == static_cast<ssize_t>(buf.size())) {
            std::copy_n(buf.data(), kSecretKeyBytes, sk_.data());
            std::copy_n(buf.data() + kSecretKeyBytes, kPublicKeyBytes, pk_.data());
            secure_wipe(buf.data(), buf.size());
            loaded_ = true;
            return;
        }
        secure_wipe(buf.data(), buf.size());
    }

    generate_ephemeral();

    fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        if (::write(fd, sk_.data(), sk_.size()) < 0 ||
            ::write(fd, pk_.data(), pk_.size()) < 0) {
            // Best-effort persistence
        }
        ::close(fd);
    }
}

void HostKeyStore::load_openssh_private_key(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw ProtocolError("HostKeyStore: cannot open private key: " + path);
    }

    std::string b64;
    std::string line;
    bool in_body = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line == "-----BEGIN OPENSSH PRIVATE KEY-----") {
            in_body = true;
            continue;
        }
        if (line == "-----END OPENSSH PRIVATE KEY-----") {
            break;
        }
        if (in_body) {
            b64.append(line);
        }
    }

    if (b64.empty()) {
        throw ParseError("HostKeyStore: invalid OpenSSH private key PEM");
    }

    std::vector<std::uint8_t> bin(b64.size());
    std::size_t bin_len = 0;
    if (sodium_base642bin(bin.data(),
                         bin.size(),
                         b64.data(),
                         b64.size(),
                         nullptr,
                         &bin_len,
                         nullptr,
                         sodium_base64_VARIANT_ORIGINAL) != 0) {
        secure_wipe(bin);
        throw ParseError("HostKeyStore: invalid base64 in OpenSSH private key");
    }
    bin.resize(bin_len);

    try {
        ByteReader r(bin);
        const std::string_view magic = r.read_bytes_view(15);
        if (magic != std::string_view("openssh-key-v1\0", 15)) {
            throw ParseError("HostKeyStore: unsupported key magic");
        }
        const std::string_view cipher = r.read_string();
        const std::string_view kdf = r.read_string();
        (void)r.read_string(); // kdfoptions
        if (cipher != "none" || kdf != "none") {
            throw ProtocolError("HostKeyStore: encrypted private keys are not supported");
        }
        const std::uint32_t num_keys = r.read_u32();
        if (num_keys < 1) {
            throw ParseError("HostKeyStore: no keys in OpenSSH key file");
        }
        (void)r.read_string(); // public key blob
        const std::vector<std::uint8_t> priv_section = r.read_string_bytes();

        ByteReader pr(priv_section);
        const std::uint32_t check1 = pr.read_u32();
        const std::uint32_t check2 = pr.read_u32();
        if (check1 != check2) {
            throw ParseError("HostKeyStore: private key checkint mismatch");
        }
        if (pr.read_string() != "ssh-ed25519") {
            throw ParseError("HostKeyStore: only ssh-ed25519 private keys are supported");
        }
        const auto pub = pr.read_string_bytes();
        const auto priv = pr.read_string_bytes();
        if (pub.size() != kPublicKeyBytes || priv.size() != kSecretKeyBytes) {
            throw ParseError("HostKeyStore: invalid Ed25519 key sizes");
        }
        std::copy_n(pub.data(), kPublicKeyBytes, pk_.data());
        std::copy_n(priv.data(), kSecretKeyBytes, sk_.data());
        loaded_ = true;
    } catch (...) {
        secure_wipe(bin);
        throw;
    }
    secure_wipe(bin);
}

std::vector<std::uint8_t> HostKeyStore::public_key_blob() const {
    if (!loaded_) {
        throw ProtocolError("HostKeyStore: key not loaded");
    }
    ByteWriter w;
    w.write_string("ssh-ed25519");
    w.write_raw(reinterpret_cast<const std::uint8_t*>("\x00\x00\x00\x20"), 4);
    w.write_raw(pk_.data(), pk_.size());
    return w.take();
}

std::vector<std::uint8_t> HostKeyStore::sign(
    const std::vector<std::uint8_t>& data) const {
    if (!loaded_) {
        throw ProtocolError("HostKeyStore: key not loaded");
    }
    std::array<std::uint8_t, kSignatureBytes> sig{};
    crypto_sign_detached(sig.data(), nullptr, data.data(), data.size(), sk_.data());

    ByteWriter w;
    w.write_string("ssh-ed25519");
    w.write_u32(static_cast<std::uint32_t>(sig.size()));
    w.write_raw(sig.data(), sig.size());
    return w.take();
}

bool HostKeyStore::verify_signature(
    const std::vector<std::uint8_t>& host_key_blob,
    const std::vector<std::uint8_t>& data,
    const std::vector<std::uint8_t>& sig_blob) {
    try {
        ByteReader kr(host_key_blob);
        if (kr.read_string() != "ssh-ed25519") {
            return false;
        }
        const auto pk = kr.read_string_bytes();
        if (!kr.empty() || pk.size() != kPublicKeyBytes) {
            return false;
        }

        ByteReader sr(sig_blob);
        if (sr.read_string() != "ssh-ed25519") {
            return false;
        }
        const auto sig = sr.read_string_bytes();
        if (!sr.empty() || sig.size() != kSignatureBytes) {
            return false;
        }

        return crypto_sign_verify_detached(
            sig.data(), data.data(), data.size(), pk.data()) == 0;
    } catch (const ParseError&) {
        return false;
    }
}

} // namespace minissh
