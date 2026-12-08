#include "minissh/auth/auth_service.hpp"
#include "minissh/auth/auth_messages.hpp"
#include "minissh/common/byte_reader.hpp"
#include "minissh/common/byte_writer.hpp"
#include "minissh/common/errors.hpp"
#include "minissh/common/secure_memory.hpp"
#include "minissh/transport/ssh_messages.hpp"

#include <algorithm>
#include <chrono>
#include <thread>

namespace minissh {

void AuthService::send_failure(Transport& transport, bool partial_success) {
    ByteWriter w;
    w.write_byte(msg::USERAUTH_FAILURE);
    w.write_name_list({"publickey", "password"});
    w.write_bool(partial_success);
    transport.send_packet(w.take());
}

void AuthService::apply_failure_delay(std::uint32_t attempt) const {
    if (config_.failure_delay_ms == 0) {
        return;
    }
    // Gentle linear/capped backoff to slow brute-force attempts.
    const std::uint32_t factor = std::min<std::uint32_t>(attempt, 4U);
    const auto delay = std::chrono::milliseconds(config_.failure_delay_ms * factor);
    std::this_thread::sleep_for(delay);
}

AuthResult AuthService::authenticate_server(
    Transport& transport,
    const std::string& expected_service) const {
    const std::string svc = transport.recv_service_request();
    if (svc != "ssh-userauth") {
        transport.send_disconnect(
            msg::DISCONNECT_SERVICE_NOT_AVAILABLE, "Unsupported service");
        throw ProtocolError("AuthService: expected ssh-userauth service");
    }
    transport.send_service_accept("ssh-userauth");

    std::uint32_t failures = 0;
    while (failures < config_.max_attempts) {
        std::vector<std::uint8_t> pkt = transport.recv_packet();
        ByteReader r(pkt);
        const std::uint8_t type = r.read_byte();
        if (type != msg::USERAUTH_REQUEST) {
            secure_wipe(pkt);
            throw ProtocolError("AuthService: expected SSH_MSG_USERAUTH_REQUEST");
        }

        const std::string username(r.read_string());
        const std::string service(r.read_string());
        const std::string method(r.read_string());

        if (service != expected_service) {
            secure_wipe(pkt);
            transport.send_disconnect(
                msg::DISCONNECT_SERVICE_NOT_AVAILABLE, "Invalid target service");
            throw ProtocolError("AuthService: unexpected target service");
        }

        if (method == "none") {
            if (!r.empty()) {
                secure_wipe(pkt);
                throw ProtocolError("AuthService: trailing bytes in 'none' request");
            }
            secure_wipe(pkt);
            send_failure(transport, false);
            continue;
        }

        if (method == "publickey") {
            const bool has_sig = r.read_bool();
            const std::string alg(r.read_string());
            const std::vector<std::uint8_t> pubkey_blob = r.read_string_bytes();

            if (!has_sig) {
                if (!r.empty()) {
                    secure_wipe(pkt);
                    throw ProtocolError("AuthService: trailing bytes in PK query");
                }
                secure_wipe(pkt);
                if (alg == "ssh-ed25519" &&
                    public_key_auth_.is_key_authorized(username, pubkey_blob)) {
                    ByteWriter ok;
                    ok.write_byte(msg::USERAUTH_PK_OK);
                    ok.write_string(alg);
                    ok.write_string(pubkey_blob);
                    transport.send_packet(ok.take());
                } else {
                    // Key probe rejection does not count as a brute-force failure
                    // (OpenSSH clients probe multiple local keys).
                    send_failure(transport, false);
                }
                continue;
            }

            const std::vector<std::uint8_t> sig_blob = r.read_string_bytes();
            if (!r.empty()) {
                secure_wipe(pkt);
                throw ProtocolError("AuthService: trailing bytes in PK signed request");
            }
            secure_wipe(pkt);

            if (alg == "ssh-ed25519" &&
                public_key_auth_.is_key_authorized(username, pubkey_blob)) {
                const auto signed_data = PublicKeyAuth::build_signed_data(
                    transport.session_id(), username, service, alg, pubkey_blob);
                if (PublicKeyAuth::verify_signature(pubkey_blob, signed_data, sig_blob)) {
                    transport.send_packet({msg::USERAUTH_SUCCESS});
                    return AuthResult{username, "publickey"};
                }
            }

            ++failures;
            apply_failure_delay(failures);
            send_failure(transport, false);
            continue;
        }

        if (method == "password") {
            const bool change_pw = r.read_bool();
            const std::string_view pw_view = r.read_string();
            if (!r.empty()) {
                secure_wipe(pkt);
                throw ProtocolError("AuthService: trailing bytes in password request");
            }

            bool ok = false;
            if (!change_pw) {
                ok = password_auth_.verify(username, pw_view);
            }
            // Immediately wipe packet buffer containing plaintext password.
            secure_wipe(pkt);

            if (ok) {
                transport.send_packet({msg::USERAUTH_SUCCESS});
                return AuthResult{username, "password"};
            }

            ++failures;
            apply_failure_delay(failures);
            send_failure(transport, false);
            continue;
        }

        secure_wipe(pkt);
        ++failures;
        apply_failure_delay(failures);
        send_failure(transport, false);
    }

    transport.send_disconnect(
        msg::DISCONNECT_NO_MORE_AUTH_METHODS, "Too many authentication failures");
    throw ProtocolError("AuthService: too many authentication failures");
}

bool AuthService::authenticate_client_password(
    Transport& transport,
    const std::string& username,
    const std::string& password,
    const std::string& service_name) {
    ByteWriter w(true);
    w.write_byte(msg::USERAUTH_REQUEST);
    w.write_string(username);
    w.write_string(service_name);
    w.write_string("password");
    w.write_bool(false);
    w.write_string(password);
    transport.send_packet(w.take());

    for (;;) {
        const auto pkt = transport.recv_packet();
        ByteReader r(pkt);
        const std::uint8_t type = r.read_byte();
        if (type == msg::USERAUTH_BANNER) {
            continue;
        }
        if (type == msg::USERAUTH_SUCCESS) {
            return true;
        }
        if (type == msg::USERAUTH_FAILURE) {
            return false;
        }
        throw ProtocolError("AuthService: unexpected response to password auth");
    }
}

bool AuthService::authenticate_client_pubkey(
    Transport& transport,
    const std::string& username,
    const std::vector<std::uint8_t>& pubkey_blob,
    const std::function<std::vector<std::uint8_t>(const std::vector<std::uint8_t>&)>& signer,
    const std::string& service_name) {
    // Step 1: Query whether key is acceptable
    {
        ByteWriter q;
        q.write_byte(msg::USERAUTH_REQUEST);
        q.write_string(username);
        q.write_string(service_name);
        q.write_string("publickey");
        q.write_bool(false);
        q.write_string("ssh-ed25519");
        q.write_string(pubkey_blob);
        transport.send_packet(q.take());
    }

    for (;;) {
        const auto pkt = transport.recv_packet();
        ByteReader r(pkt);
        const std::uint8_t type = r.read_byte();
        if (type == msg::USERAUTH_BANNER) {
            continue;
        }
        if (type == msg::USERAUTH_FAILURE) {
            return false;
        }
        if (type == msg::USERAUTH_PK_OK) {
            break;
        }
        throw ProtocolError("AuthService: unexpected response to PK query");
    }

    // Step 2: Send signed request over session_id + USERAUTH_REQUEST fields
    const auto signed_data = PublicKeyAuth::build_signed_data(
        transport.session_id(), username, service_name, "ssh-ed25519", pubkey_blob);
    const auto sig_blob = signer(signed_data);

    ByteWriter req;
    req.write_byte(msg::USERAUTH_REQUEST);
    req.write_string(username);
    req.write_string(service_name);
    req.write_string("publickey");
    req.write_bool(true);
    req.write_string("ssh-ed25519");
    req.write_string(pubkey_blob);
    req.write_string(sig_blob);
    transport.send_packet(req.take());

    for (;;) {
        const auto pkt = transport.recv_packet();
        ByteReader r(pkt);
        const std::uint8_t type = r.read_byte();
        if (type == msg::USERAUTH_BANNER) {
            continue;
        }
        if (type == msg::USERAUTH_SUCCESS) {
            return true;
        }
        if (type == msg::USERAUTH_FAILURE) {
            return false;
        }
        throw ProtocolError("AuthService: unexpected response to signed PK auth");
    }
}

} // namespace minissh
