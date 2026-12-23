# SPDX-License-Identifier: Apache-2.0
"""
Mojo 1.3 CPU host binding for `libnddev_auth_verify` (`nddev_auth_v1_*`).

Maps the C23 ABI strictly over contiguous `UInt8` byte buffers and scalar
`UInt32`/`Int32`/`UInt64`/`c_size_t` values, with zero struct mirroring,
zero character-count length assumptions, and explicit `OwnedDLHandle` lifetime
ownership through shutdown.
"""

from std.ffi import OwnedDLHandle, c_char, c_size_t, external_call
from std.memory import Pointer

comptime NDDEV_AUTH_V1_ABI_VERSION: UInt32 = 0x0001_0002
comptime NDDEV_AUTH_V1_MAX_OUTPUT_BYTES: Int = 16384

comptime NDDEV_AUTH_STATUS_OK: Int32 = 0
comptime NDDEV_AUTH_STATUS_INVALID_ARGUMENT: Int32 = 1
comptime NDDEV_AUTH_STATUS_INVALID_HANDLE: Int32 = 2
comptime NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE: Int32 = 3
comptime NDDEV_AUTH_STATUS_INVALID_TOKEN: Int32 = 4
comptime NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL: Int32 = 5
comptime NDDEV_AUTH_STATUS_BUSY: Int32 = 6
comptime NDDEV_AUTH_STATUS_INTERNAL: Int32 = 7


# --- Direct linked `external_call` entry points (for binaries linked with -lnddev_auth_verify) ---

def abi_version_linked() -> UInt32:
    return external_call["nddev_auth_v1_abi_version", UInt32]()


def open_linked(
    policy: List[UInt8],
    mut out_handle: UInt64,
) -> Int32:
    var policy_ptr = policy.unsafe_ptr()
    var handle_ptr = Pointer(to=out_handle)
    var rc = external_call["nddev_auth_v1_open", Int32](
        policy_ptr,
        c_size_t(len(policy)),
        handle_ptr,
    )
    _ = policy
    return rc


def refresh_linked(handle: UInt64) -> Int32:
    return external_call["nddev_auth_v1_refresh", Int32](handle)


def verify_linked(
    handle: UInt64,
    jwt: List[UInt8],
    mut out_buf: List[UInt8],
    mut written: c_size_t,
) -> Int32:
    var jwt_ptr = jwt.unsafe_ptr()
    var out_ptr = out_buf.unsafe_ptr()
    var written_ptr = Pointer(to=written)
    var rc = external_call["nddev_auth_v1_verify", Int32](
        handle,
        jwt_ptr,
        c_size_t(len(jwt)),
        out_ptr,
        c_size_t(len(out_buf)),
        written_ptr,
    )
    _ = jwt
    return rc


def close_linked(handle: UInt64) -> Int32:
    return external_call["nddev_auth_v1_close", Int32](handle)


# --- Dynamic `OwnedDLHandle` wrapper (keeps library loaded until verifier closes) ---

struct VerifyResult(Movable):
    """The answer as JSON, or the reason for a refusal.

    `reason` is for your log. Never show it to the sender of the token.
    """

    var status: Int32
    var claims_utf8: String
    var reason: String

    def __init__(
        out self, status: Int32, var claims_utf8: String, var reason: String
    ):
        self.status = status
        self.claims_utf8 = claims_utf8^
        self.reason = reason^


struct AuthVerifier(Movable):
    """Owns both the `OwnedDLHandle` and opaque `uint64_t` verifier handle."""

    var _lib: OwnedDLHandle
    var _handle: UInt64

    def __init__(out self, lib_path: String, policy_json: String) raises:
        var lib = OwnedDLHandle(lib_path)
        var abi_fn = lib.get_function[UInt32]("nddev_auth_v1_abi_version")
        if abi_fn() != NDDEV_AUTH_V1_ABI_VERSION:
            raise Error("unexpected nddev_auth_v1 ABI version")

        var policy_bytes = _string_to_utf8_bytes(policy_json)
        var open_fn = lib.get_function[Int32]("nddev_auth_v1_open")
        var raw_handle: UInt64 = 0
        var rc = open_fn(
            policy_bytes.unsafe_ptr(),
            c_size_t(len(policy_bytes)),
            Pointer(to=raw_handle),
        )
        _ = policy_bytes
        if rc != NDDEV_AUTH_STATUS_OK or raw_handle == 0:
            raise Error("nddev_auth_v1_open failed with status " + String(rc))

        self._lib = lib^
        self._handle = raw_handle

    def abi_version(self) raises -> UInt32:
        var abi_fn = self._lib.get_function[UInt32]("nddev_auth_v1_abi_version")
        return abi_fn()

    def refresh(self) raises -> Int32:
        if self._handle == 0:
            return NDDEV_AUTH_STATUS_INVALID_HANDLE
        var refresh_fn = self._lib.get_function[Int32]("nddev_auth_v1_refresh")
        return refresh_fn(self._handle)

    def verify(self, jwt: String) raises -> VerifyResult:
        if self._handle == 0:
            return VerifyResult(NDDEV_AUTH_STATUS_INVALID_HANDLE, String(""), String(""))

        var jwt_bytes = _string_to_utf8_bytes(jwt)
        var out_buf = List[UInt8](length=NDDEV_AUTH_V1_MAX_OUTPUT_BYTES, fill=0)
        var written: c_size_t = 0
        var reason: Int32 = 0
        var verify_fn = self._lib.get_function[Int32](
            "nddev_auth_v1_verify_with_reason"
        )
        var rc = verify_fn(
            self._handle,
            jwt_bytes.unsafe_ptr(),
            c_size_t(len(jwt_bytes)),
            out_buf.unsafe_ptr(),
            c_size_t(len(out_buf)),
            Pointer(to=written),
            Pointer(to=reason),
        )
        _ = jwt_bytes
        if rc != NDDEV_AUTH_STATUS_OK:
            if reason == 0:
                return VerifyResult(rc, String(""), String(""))
            var name_fn = self._lib.get_function[
                Pointer[c_char, MutUntrackedOrigin]
            ]("nddev_auth_v1_reason_name")
            var name = String(unsafe_from_utf8_ptr=name_fn(reason))
            return VerifyResult(rc, String(""), name^)

        var n = Int(written)
        out_buf.resize(n, 0)
        return VerifyResult(rc, String(from_utf8=out_buf), String(""))

    def close(mut self) raises -> Int32:
        if self._handle == 0:
            return NDDEV_AUTH_STATUS_INVALID_HANDLE
        var h = self._handle
        self._handle = 0
        var close_fn = self._lib.get_function[Int32]("nddev_auth_v1_close")
        return close_fn(h)

    def __deinit__(deinit self):
        if self._handle != 0:
            try:
                var close_fn = self._lib.get_function[Int32]("nddev_auth_v1_close")
                _ = close_fn(self._handle)
            except:
                pass


def _string_to_utf8_bytes(s: String) -> List[UInt8]:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw))
    for i in range(len(raw)):
        out.append(raw[i])
    return out^
