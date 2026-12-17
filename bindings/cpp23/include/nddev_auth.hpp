// SPDX-License-Identifier: Apache-2.0 OR MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "nddev_auth.h"

namespace nddev::auth::v1 {

enum class Status : int32_t {
    Ok = NDDEV_AUTH_STATUS_OK,
    InvalidArgument = NDDEV_AUTH_STATUS_INVALID_ARGUMENT,
    InvalidHandle = NDDEV_AUTH_STATUS_INVALID_HANDLE,
    KeysetUnavailable = NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE,
    InvalidToken = NDDEV_AUTH_STATUS_INVALID_TOKEN,
    BufferTooSmall = NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL,
    Busy = NDDEV_AUTH_STATUS_BUSY,
    Internal = NDDEV_AUTH_STATUS_INTERNAL,
};

[[nodiscard]] inline uint32_t abi_version() noexcept {
    return nddev_auth_v1_abi_version();
}

/// Move-only RAII wrapper over an opaque generation-tagged `nddev_auth_v1` verifier handle.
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
        const int32_t rc = nddev_auth_v1_open(
            policy_json.data(),
            policy_json.size(),
            &raw_handle);
        if (rc != NDDEV_AUTH_STATUS_OK) {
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
        const int32_t rc = nddev_auth_v1_refresh(handle_);
        if (rc != NDDEV_AUTH_STATUS_OK) {
            return std::unexpected(static_cast<Status>(rc));
        }
        return {};
    }

    /// Verifies a compact `at+jwt` token locally and returns the verified UTF-8 JSON claims.
    [[nodiscard]] std::expected<std::vector<uint8_t>, Status> verify_bytes(
        std::span<const uint8_t> jwt) const {
        if (jwt.empty()) {
            return std::unexpected(Status::InvalidArgument);
        }
        std::vector<uint8_t> out(NDDEV_AUTH_V1_MAX_OUTPUT_BYTES);
        size_t written = 0;
        const int32_t rc = nddev_auth_v1_verify(
            handle_,
            jwt.data(),
            jwt.size(),
            out.data(),
            out.size(),
            &written);
        if (rc != NDDEV_AUTH_STATUS_OK) {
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
        return static_cast<Status>(nddev_auth_v1_close(h));
    }

private:
    explicit Verifier(uint64_t handle) noexcept : handle_(handle) {}

    uint64_t handle_ = 0;
};

}  // namespace nddev::auth::v1
