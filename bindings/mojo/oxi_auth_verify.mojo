# SPDX-License-Identifier: Apache-2.0
"""
Mojo 1.3 CPU host binding for `liboxi_auth_verify` (`oxi_auth_verify_v1_*`).

Maps the C23 ABI strictly over contiguous `UInt8` byte buffers and scalar
`UInt32`/`Int32`/`UInt64`/`c_size_t` values, with zero struct mirroring,
zero character-count length assumptions, and explicit `OwnedDLHandle` lifetime
ownership through shutdown.
"""

from std.ffi import OwnedDLHandle, c_char, c_size_t, external_call
from std.memory import Pointer
from std.os import getenv
from std.sys.info import CompilationTarget

comptime OXI_AUTH_VERIFY_V1_ABI_VERSION: UInt32 = 0x0001_0002
comptime OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES: Int = 16384

comptime OXI_AUTH_VERIFY_STATUS_OK: Int32 = 0
comptime OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT: Int32 = 1
comptime OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE: Int32 = 2
comptime OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE: Int32 = 3
comptime OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN: Int32 = 4
comptime OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL: Int32 = 5
comptime OXI_AUTH_VERIFY_STATUS_BUSY: Int32 = 6
comptime OXI_AUTH_VERIFY_STATUS_INTERNAL: Int32 = 7

comptime _R_OK: Int32 = 4


def _file_is_readable(path: String) -> Bool:
    var raw = path.as_bytes()
    var cpath = List[UInt8](capacity=len(raw) + 1)
    for i in range(len(raw)):
        cpath.append(raw[i])
    cpath.append(0)
    var rc = external_call["access", Int32](cpath.unsafe_ptr(), _R_OK)
    _ = cpath
    return rc == 0


def default_library_name() -> String:
    """Returns the platform shared library filename (`liboxi_auth_verify.*`)."""
    comptime if CompilationTarget.is_macos():
        return String("liboxi_auth_verify.1.dylib")
    else:
        return String("liboxi_auth_verify.so.1")


def legacy_library_name() -> String:
    """Returns the deprecated 0.3.0 fallback shared library filename."""
    comptime if CompilationTarget.is_macos():
        return String("libnddev_auth_verify.1.dylib")
    else:
        return String("libnddev_auth_verify.so.1")


def resolve_library_path(explicit: String = "") -> String:
    """Resolves the shared library path.

    Lookup order:
      1. `explicit` argument when non-empty.
      2. `OXI_AUTH_VERIFY_LIB` environment variable when non-empty.
      3. `NDDEV_AUTH_VERIFY_LIB` (or legacy `NDDEV_AUTH_LIBRARY`) fallback when non-empty.
      4. `lib/`, `dist/lib/`, `../../dist/lib/` for `liboxi_auth_verify.*` (then fallback name).
      5. Bare `liboxi_auth_verify.*` for the OS dynamic loader.
    """
    if explicit.byte_length() > 0:
        return explicit

    var from_env = getenv("OXI_AUTH_VERIFY_LIB", "")
    if from_env.byte_length() > 0:
        return from_env^

    var from_legacy = getenv("NDDEV_AUTH_VERIFY_LIB", "")
    if from_legacy.byte_length() > 0:
        return from_legacy^

    var from_old_example = getenv("NDDEV_AUTH_LIBRARY", "")
    if from_old_example.byte_length() > 0:
        return from_old_example^

    var primary = default_library_name()
    var fallback = legacy_library_name()
    var names = List[String]()
    names.append(primary)
    names.append(fallback)
    for n_idx in range(len(names)):
        var lib_name = names[n_idx]
        var candidates = List[String]()
        candidates.append("lib/" + lib_name)
        candidates.append("dist/lib/" + lib_name)
        candidates.append("../../dist/lib/" + lib_name)
        for c_idx in range(len(candidates)):
            if _file_is_readable(candidates[c_idx]):
                return candidates[c_idx]

    return primary^


# --- Direct linked `external_call` entry points (for binaries linked with -loxi_auth_verify) ---


def abi_version_linked() -> UInt32:
    return external_call["oxi_auth_verify_v1_abi_version", UInt32]()


def open_linked(
    policy: List[UInt8],
    mut out_handle: UInt64,
) -> Int32:
    var policy_ptr = policy.unsafe_ptr()
    var handle_ptr = Pointer(to=out_handle)
    var rc = external_call["oxi_auth_verify_v1_open", Int32](
        policy_ptr,
        c_size_t(len(policy)),
        handle_ptr,
    )
    _ = policy
    return rc


def refresh_linked(handle: UInt64) -> Int32:
    return external_call["oxi_auth_verify_v1_refresh", Int32](handle)


def verify_linked(
    handle: UInt64,
    jwt: List[UInt8],
    mut out_buf: List[UInt8],
    mut written: c_size_t,
) -> Int32:
    var jwt_ptr = jwt.unsafe_ptr()
    var out_ptr = out_buf.unsafe_ptr()
    var written_ptr = Pointer(to=written)
    var rc = external_call["oxi_auth_verify_v1_verify", Int32](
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
    return external_call["oxi_auth_verify_v1_close", Int32](handle)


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
        var resolved = resolve_library_path(lib_path)
        var lib = OwnedDLHandle(resolved)
        var abi_fn = lib.get_function[UInt32]("oxi_auth_verify_v1_abi_version")
        var abi_ver = abi_fn()
        var major = abi_ver >> 16
        var minor = abi_ver & 0xFFFF
        var expected_major = OXI_AUTH_VERIFY_V1_ABI_VERSION >> 16
        var expected_minor = OXI_AUTH_VERIFY_V1_ABI_VERSION & 0xFFFF
        if major != expected_major or minor < expected_minor:
            raise Error("unexpected oxi_auth_verify_v1 ABI version")

        var policy_bytes = _string_to_utf8_bytes(policy_json)
        var open_fn = lib.get_function[Int32]("oxi_auth_verify_v1_open")
        var raw_handle: UInt64 = 0
        var rc = open_fn(
            policy_bytes.unsafe_ptr(),
            c_size_t(len(policy_bytes)),
            Pointer(to=raw_handle),
        )
        _ = policy_bytes
        if rc != OXI_AUTH_VERIFY_STATUS_OK or raw_handle == 0:
            raise Error(
                "oxi_auth_verify_v1_open failed with status " + String(rc)
            )

        self._lib = lib^
        self._handle = raw_handle

    @staticmethod
    def open_https(
        issuer: String,
        audience: String,
        jwks_uri: String,
        allowed_principal_kinds: List[String],
        lib_path: String = "",
        tls_ca_pem: String = "",
        ca_cert_path: String = "",
        required_tenant_id: String = "",
        required_place_id: String = "",
        jwks_refresh_interval_secs: Int = 0,
        jwks_hard_ttl_secs: Int = 0,
        unknown_kid_refresh_cooldown_secs: Int = 0,
    ) raises -> AuthVerifier:
        """Opens a verifier configured for HTTPS TLS 1.3 JWKS discovery and key rotation.

        Pass either `tls_ca_pem` (inline PEM root certificates) or `ca_cert_path`
        (path to a PEM CA bundle file, such as `AUTH_CA_CERT`), or leave both empty
        to trust the built-in public WebPKI roots. Omit `lib_path` to resolve via
        `OXI_AUTH_VERIFY_LIB` (falling back to `NDDEV_AUTH_VERIFY_LIB`) or standard paths.
        """
        if tls_ca_pem.byte_length() > 0 and ca_cert_path.byte_length() > 0:
            raise Error("specify either tls_ca_pem or ca_cert_path, not both")
        var pem: String
        if ca_cert_path.byte_length() > 0:
            with open(ca_cert_path, "r") as f:
                pem = f.read()
        else:
            pem = tls_ca_pem
        var policy = build_https_policy(
            issuer=issuer,
            audience=audience,
            jwks_uri=jwks_uri,
            allowed_principal_kinds=allowed_principal_kinds,
            tls_ca_pem=pem,
            required_tenant_id=required_tenant_id,
            required_place_id=required_place_id,
            jwks_refresh_interval_secs=jwks_refresh_interval_secs,
            jwks_hard_ttl_secs=jwks_hard_ttl_secs,
            unknown_kid_refresh_cooldown_secs=unknown_kid_refresh_cooldown_secs,
        )
        return AuthVerifier(lib_path, policy)

    def abi_version(self) raises -> UInt32:
        var abi_fn = self._lib.get_function[UInt32](
            "oxi_auth_verify_v1_abi_version"
        )
        return abi_fn()

    def refresh(self) raises -> Int32:
        if self._handle == 0:
            return OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE
        var refresh_fn = self._lib.get_function[Int32](
            "oxi_auth_verify_v1_refresh"
        )
        return refresh_fn(self._handle)

    def verify(self, jwt: String) raises -> VerifyResult:
        if self._handle == 0:
            return VerifyResult(
                OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE, String(""), String("")
            )

        var jwt_bytes = _string_to_utf8_bytes(jwt)
        var out_buf = List[UInt8](
            length=OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES, fill=0
        )
        var written: c_size_t = 0
        var reason: Int32 = 0
        var verify_fn = self._lib.get_function[Int32](
            "oxi_auth_verify_v1_verify_with_reason"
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
        if rc != OXI_AUTH_VERIFY_STATUS_OK:
            if reason == 0:
                return VerifyResult(rc, String(""), String(""))
            var name_fn = self._lib.get_function[
                Pointer[c_char, MutUntrackedOrigin]
            ]("oxi_auth_verify_v1_reason_name")
            var name = String(unsafe_from_utf8_ptr=name_fn(reason))
            return VerifyResult(rc, String(""), name^)

        var n = Int(written)
        out_buf.resize(n, 0)
        return VerifyResult(rc, String(from_utf8=out_buf), String(""))

    def close(mut self) raises -> Int32:
        if self._handle == 0:
            return OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE
        var h = self._handle
        self._handle = 0
        var close_fn = self._lib.get_function[Int32]("oxi_auth_verify_v1_close")
        return close_fn(h)

    def __deinit__(deinit self):
        if self._handle != 0:
            try:
                var close_fn = self._lib.get_function[Int32](
                    "oxi_auth_verify_v1_close"
                )
                _ = close_fn(self._handle)
            except:
                pass


def build_https_policy(
    issuer: String,
    audience: String,
    jwks_uri: String,
    allowed_principal_kinds: List[String],
    tls_ca_pem: String = "",
    required_tenant_id: String = "",
    required_place_id: String = "",
    jwks_refresh_interval_secs: Int = 0,
    jwks_hard_ttl_secs: Int = 0,
    unknown_kid_refresh_cooldown_secs: Int = 0,
) raises -> String:
    """Builds a strict UTF-8 JSON policy for HTTPS TLS 1.3 JWKS verification."""
    var out = String('{"issuer":')
    out += _json_quote(issuer)
    out += ',"audience":'
    out += _json_quote(audience)
    out += ',"allowed_principal_kinds":['
    for i in range(len(allowed_principal_kinds)):
        if i > 0:
            out += ","
        out += _json_quote(allowed_principal_kinds[i])
    out += '],"jwks_uri":'
    out += _json_quote(jwks_uri)
    if tls_ca_pem.byte_length() > 0:
        out += ',"tls_ca_pem":'
        out += _json_quote(tls_ca_pem)
    if required_tenant_id.byte_length() > 0:
        out += ',"required_tenant_id":'
        out += _json_quote(required_tenant_id)
    if required_place_id.byte_length() > 0:
        out += ',"required_place_id":'
        out += _json_quote(required_place_id)
    if jwks_refresh_interval_secs > 0:
        out += ',"jwks_refresh_interval_secs":'
        out += String(jwks_refresh_interval_secs)
    if jwks_hard_ttl_secs > 0:
        out += ',"jwks_hard_ttl_secs":'
        out += String(jwks_hard_ttl_secs)
    if unknown_kid_refresh_cooldown_secs > 0:
        out += ',"unknown_kid_refresh_cooldown_secs":'
        out += String(unknown_kid_refresh_cooldown_secs)
    out += "}"
    return out^


def _hex_nibble(v: UInt8) -> UInt8:
    if v < 10:
        return 48 + v
    return 87 + v


def _json_quote(s: String) raises -> String:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw) + 2)
    out.append(34)  # '"'
    for i in range(len(raw)):
        var b = raw[i]
        if b == 34:  # '"'
            out.append(92)
            out.append(34)
        elif b == 92:  # '\\'
            out.append(92)
            out.append(92)
        elif b == 8:  # '\b'
            out.append(92)
            out.append(98)
        elif b == 12:  # '\f'
            out.append(92)
            out.append(102)
        elif b == 10:  # '\n'
            out.append(92)
            out.append(110)
        elif b == 13:  # '\r'
            out.append(92)
            out.append(114)
        elif b == 9:  # '\t'
            out.append(92)
            out.append(116)
        elif b < 32:
            out.append(92)  # '\\'
            out.append(117)  # 'u'
            out.append(48)  # '0'
            out.append(48)  # '0'
            out.append(_hex_nibble((b >> 4) & 0x0F))
            out.append(_hex_nibble(b & 0x0F))
        else:
            out.append(b)
    out.append(34)  # '"'
    return String(from_utf8=out)


def _string_to_utf8_bytes(s: String) -> List[UInt8]:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw))
    for i in range(len(raw)):
        out.append(raw[i])
    return out^
