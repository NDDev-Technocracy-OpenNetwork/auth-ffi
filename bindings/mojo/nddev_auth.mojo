# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Mojo 1.2/1.3 CPU host binding for `libnddev_auth_verify` (`nddev_auth_v1_*`).

Maps the C23 ABI strictly over contiguous `UInt8` byte buffers and scalar
`UInt32`/`Int32`/`UInt64`/`c_size_t` values, with zero struct mirroring,
zero character-count length assumptions, and explicit `OwnedDLHandle` lifetime
ownership through shutdown.
"""

from std.ffi import OwnedDLHandle, c_size_t, external_call
from std.memory import UnsafePointer

alias NDDEV_AUTH_V1_ABI_VERSION: UInt32 = 0x0001_0000
alias NDDEV_AUTH_V1_MAX_OUTPUT_BYTES: Int = 16384

alias NDDEV_AUTH_STATUS_OK: Int32 = 0
alias NDDEV_AUTH_STATUS_INVALID_ARGUMENT: Int32 = 1
alias NDDEV_AUTH_STATUS_INVALID_HANDLE: Int32 = 2
alias NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE: Int32 = 3
alias NDDEV_AUTH_STATUS_INVALID_TOKEN: Int32 = 4
alias NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL: Int32 = 5
alias NDDEV_AUTH_STATUS_BUSY: Int32 = 6
alias NDDEV_AUTH_STATUS_INTERNAL: Int32 = 7


# --- Direct linked `external_call` entry points (for binaries linked with -lnddev_auth_verify) ---

fn abi_version_linked() -> UInt32:
    return external_call["nddev_auth_v1_abi_version", UInt32]()


fn open_linked(
    policy: List[UInt8],
    mut out_handle: UInt64,
) -> Int32:
    var policy_ptr = policy.unsafe_ptr()
    var handle_ptr = UnsafePointer(to=out_handle)
    var rc = external_call["nddev_auth_v1_open", Int32](
        policy_ptr,
        c_size_t(len(policy)),
        handle_ptr,
    )
    _ = policy
    return rc


fn refresh_linked(handle: UInt64) -> Int32:
    return external_call["nddev_auth_v1_refresh", Int32](handle)


fn verify_linked(
    handle: UInt64,
    jwt: List[UInt8],
    mut out_buf: List[UInt8],
    mut written: c_size_t,
) -> Int32:
    var jwt_ptr = jwt.unsafe_ptr()
    var out_ptr = out_buf.unsafe_ptr()
    var written_ptr = UnsafePointer(to=written)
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


fn close_linked(handle: UInt64) -> Int32:
    return external_call["nddev_auth_v1_close", Int32](handle)


# --- Dynamic `OwnedDLHandle` wrapper (keeps library loaded until verifier closes) ---

alias _AbiVersionFn = fn () -> UInt32
alias _OpenFn = fn (
    UnsafePointer[UInt8, ImmutAnyOrigin],
    c_size_t,
    UnsafePointer[UInt64, MutAnyOrigin],
) -> Int32
alias _RefreshFn = fn (UInt64) -> Int32
alias _VerifyFn = fn (
    UInt64,
    UnsafePointer[UInt8, ImmutAnyOrigin],
    c_size_t,
    UnsafePointer[UInt8, MutAnyOrigin],
    c_size_t,
    UnsafePointer[c_size_t, MutAnyOrigin],
) -> Int32
alias _CloseFn = fn (UInt64) -> Int32


struct VerifyResult(Movable):
    var status: Int32
    var claims_utf8: String

    fn __init__(out self, status: Int32, var claims_utf8: String):
        self.status = status
        self.claims_utf8 = claims_utf8^


struct AuthVerifier(Movable):
    """Owns both the `OwnedDLHandle` and opaque `uint64_t` verifier handle."""

    var _lib: OwnedDLHandle
    var _handle: UInt64

    fn __init__(out self, lib_path: String, policy_json: String) raises:
        var lib = OwnedDLHandle(lib_path)
        var abi_fn = lib.get_function[_AbiVersionFn]("nddev_auth_v1_abi_version")
        if abi_fn() != NDDEV_AUTH_V1_ABI_VERSION:
            raise Error("unexpected nddev_auth_v1 ABI version")

        var policy_bytes = _string_to_utf8_bytes(policy_json)
        var open_fn = lib.get_function[_OpenFn]("nddev_auth_v1_open")
        var raw_handle: UInt64 = 0
        var rc = open_fn(
            policy_bytes.unsafe_ptr().as_immutable(),
            c_size_t(len(policy_bytes)),
            UnsafePointer(to=raw_handle),
        )
        _ = policy_bytes
        if rc != NDDEV_AUTH_STATUS_OK or raw_handle == 0:
            raise Error("nddev_auth_v1_open failed with status " + String(rc))

        self._lib = lib^
        self._handle = raw_handle

    fn abi_version(self) -> UInt32:
        var abi_fn = self._lib.get_function[_AbiVersionFn]("nddev_auth_v1_abi_version")
        return abi_fn()

    fn refresh(self) -> Int32:
        if self._handle == 0:
            return NDDEV_AUTH_STATUS_INVALID_HANDLE
        var refresh_fn = self._lib.get_function[_RefreshFn]("nddev_auth_v1_refresh")
        return refresh_fn(self._handle)

    fn verify(self, jwt: String) -> VerifyResult:
        if self._handle == 0:
            return VerifyResult(NDDEV_AUTH_STATUS_INVALID_HANDLE, String(""))

        var jwt_bytes = _string_to_utf8_bytes(jwt)
        var out_buf = List[UInt8](length=NDDEV_AUTH_V1_MAX_OUTPUT_BYTES, fill=0)
        var written: c_size_t = 0
        var verify_fn = self._lib.get_function[_VerifyFn]("nddev_auth_v1_verify")
        var rc = verify_fn(
            self._handle,
            jwt_bytes.unsafe_ptr().as_immutable(),
            c_size_t(len(jwt_bytes)),
            out_buf.unsafe_ptr(),
            c_size_t(len(out_buf)),
            UnsafePointer(to=written),
        )
        _ = jwt_bytes
        if rc != NDDEV_AUTH_STATUS_OK:
            return VerifyResult(rc, String(""))

        var n = Int(written)
        out_buf.resize(n, 0)
        return VerifyResult(rc, String(bytes=out_buf))

    fn close(mut self) -> Int32:
        if self._handle == 0:
            return NDDEV_AUTH_STATUS_INVALID_HANDLE
        var h = self._handle
        self._handle = 0
        var close_fn = self._lib.get_function[_CloseFn]("nddev_auth_v1_close")
        return close_fn(h)

    fn __del__(deinit self):
        if self._handle != 0:
            var close_fn = self._lib.get_function[_CloseFn]("nddev_auth_v1_close")
            _ = close_fn(self._handle)


fn _string_to_utf8_bytes(s: String) -> List[UInt8]:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw))
    for i in range(len(raw)):
        out.append(raw[i])
    return out^
