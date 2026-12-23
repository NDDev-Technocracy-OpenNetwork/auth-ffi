// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "oxi_auth_verify.h"

namespace oxi::auth::verify {

enum class Status : int32_t {
    Ok = OXI_AUTH_VERIFY_STATUS_OK,
    InvalidArgument = OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT,
    InvalidHandle = OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE,
    KeysetUnavailable = OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE,
    InvalidToken = OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
    BufferTooSmall = OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL,
    Busy = OXI_AUTH_VERIFY_STATUS_BUSY,
    Internal = OXI_AUTH_VERIFY_STATUS_INTERNAL,
};

/// Why a token was not accepted.
struct Failure {
    Status status = Status::Internal;
    /// One of `OXI_AUTH_VERIFY_REASON_*` if `status` is `InvalidToken`, otherwise 0.
    int32_t reason = 0;

    /// Name of the reason, for your log. Never show it to the sender of the token.
    [[nodiscard]] std::string_view reason_name() const noexcept {
        return oxi_auth_verify_v1_reason_name(reason);
    }
};

[[nodiscard]] inline uint32_t abi_version() noexcept {
    return oxi_auth_verify_v1_abi_version();
}

/// Move-only RAII wrapper over an opaque generation-tagged `oxi_auth_verify_v1` verifier handle.
class Verifier final {
public:
    Verifier() noexcept = default;

    Verifier(const Verifier&) = delete;
    Verifier& operator=(const Verifier&) = delete;

    Verifier(Verifier&& other) noexcept
        : handle_(std::exchange(other.handle_, 0)) {}

    Verifier& operator=(Verifier&& other) noexcept {
        if (this != &other) {
            (void)close();
            handle_ = std::exchange(other.handle_, 0);
        }
        return *this;
    }

    ~Verifier() noexcept {
        (void)close();
    }

    [[nodiscard]] static std::expected<Verifier, Status> open(
        std::span<const uint8_t> policy_json) noexcept {
        if (policy_json.empty()) {
            return std::unexpected(Status::InvalidArgument);
        }
        uint64_t raw_handle = 0;
        const int32_t rc = oxi_auth_verify_v1_open(
            policy_json.data(),
            policy_json.size(),
            &raw_handle);
        if (rc != OXI_AUTH_VERIFY_STATUS_OK) {
            return std::unexpected(static_cast<Status>(rc));
        }
        return Verifier(raw_handle);
    }

    [[nodiscard]] static std::expected<Verifier, Status> open(
        std::string_view policy_json) noexcept {
        return open(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(policy_json.data()),
            policy_json.size()));
    }

    [[nodiscard]] bool is_open() const noexcept {
        return handle_ != 0;
    }

    [[nodiscard]] uint64_t raw_handle() const noexcept {
        return handle_;
    }

    /// Enqueues or coalesces an asynchronous JWKS refresh without blocking on network I/O.
    [[nodiscard]] std::expected<void, Status> refresh() const noexcept {
        const int32_t rc = oxi_auth_verify_v1_refresh(handle_);
        if (rc != OXI_AUTH_VERIFY_STATUS_OK) {
            return std::unexpected(static_cast<Status>(rc));
        }
        return {};
    }

    /// Checks a token and returns the answer as JSON, or the status and the reason.
    [[nodiscard]] std::expected<std::string, Failure> verify_with_reason(
        std::string_view jwt) const {
        std::string out(OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES, '\0');
        size_t written = 0;
        int32_t reason = 0;
        const int32_t rc = oxi_auth_verify_v1_verify_with_reason(
            handle_,
            reinterpret_cast<const uint8_t*>(jwt.data()),
            jwt.size(),
            reinterpret_cast<uint8_t*>(out.data()),
            out.size(),
            &written,
            &reason);
        if (rc != OXI_AUTH_VERIFY_STATUS_OK) {
            return std::unexpected(Failure{static_cast<Status>(rc), reason});
        }
        out.resize(written);
        return out;
    }

    /// Checks a token and returns the answer as UTF-8 JSON. An empty token is not valid.
    [[nodiscard]] std::expected<std::vector<uint8_t>, Status> verify_bytes(
        std::span<const uint8_t> jwt) const {
        std::vector<uint8_t> out(OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES);
        size_t written = 0;
        const int32_t rc = oxi_auth_verify_v1_verify(
            handle_,
            jwt.data(),
            jwt.size(),
            out.data(),
            out.size(),
            &written);
        if (rc != OXI_AUTH_VERIFY_STATUS_OK) {
            return std::unexpected(static_cast<Status>(rc));
        }
        out.resize(written);
        return out;
    }

    [[nodiscard]] std::expected<std::string, Status> verify(
        std::string_view jwt) const {
        auto res = verify_bytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(jwt.data()),
            jwt.size()));
        if (!res) {
            return std::unexpected(res.error());
        }
        return std::string(
            reinterpret_cast<const char*>(res->data()),
            res->size());
    }

    /// Explicitly closes and drains the handle. Idempotent on closed/moved-from instances.
    Status close() noexcept {
        const uint64_t h = std::exchange(handle_, 0);
        if (h == 0) {
            return Status::Ok;
        }
        return static_cast<Status>(oxi_auth_verify_v1_close(h));
    }

private:
    explicit Verifier(uint64_t handle) noexcept : handle_(handle) {}

    uint64_t handle_ = 0;
};

}  // namespace oxi::auth::verify
