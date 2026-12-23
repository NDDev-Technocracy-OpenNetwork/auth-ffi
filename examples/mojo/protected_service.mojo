# SPDX-License-Identifier: Apache-2.0
"""
Minimal protected HTTP service in pure Mojo 1.3 backed by `libnddev_auth_verify`.

Zero Python runtime dependency: uses native `OwnedDLHandle` FFI for JWT/JWKS
verification, POSIX sockets for HTTP/1.1 serving, and `curl --tlsv1.3 -K -`
over an anonymous stdin pipe for optional `AUTH_ME_URL` revocation checks.

Environment variables:
  PORT               Required. TCP port to bind on 127.0.0.1:$PORT.
  AUTH_ISSUER        Required. Expected `iss` claim.
  AUTH_AUDIENCE      Required. Expected `aud` claim.
  AUTH_JWKS_URL      Required. HTTPS TLS 1.3 JWKS URL.
  AUTH_CA_CERT       Optional. Path to a trusted root CA PEM file for HTTPS TLS 1.3.
  AUTH_ME_URL        Optional. URL for live session revocation check (`GET` with Bearer token).
  NDDEV_AUTH_LIBRARY Optional. Explicit path to `libnddev_auth_verify.so.1` / `.1.dylib`.

Endpoints:
  GET /healthz   -> 200 OK, body `ok`
  GET /protected -> verifies `Authorization: Bearer <token>` via native `nddev_auth` FFI,
                    optionally checks `AUTH_ME_URL`, and returns
                    `{"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"..."}`
                    or 401 `{"error":"..."}`.
"""

from std.ffi import c_size_t, external_call
from std.memory import Pointer
from std.os import getenv
from std.sys.info import CompilationTarget
from std.time import perf_counter_ns, sleep

from nddev_auth import (
    AuthVerifier,
    NDDEV_AUTH_STATUS_INVALID_TOKEN,
    NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE,
    NDDEV_AUTH_STATUS_OK,
)

comptime MAX_HEADER_BYTES: Int = 32768
comptime COLD_START_MAX_POLLS: Int = 120  # 120 * 25ms = 3.0s
comptime ROTATION_MAX_POLLS: Int = 60  # 60 * 25ms = 1.5s
comptime POLL_INTERVAL_SECS: Float64 = 0.025
comptime MAX_REFRESHES_PER_WINDOW: Int = 5
comptime REFRESH_WINDOW_NS: Int = 10_000_000_000
comptime SAME_KID_COOLDOWN_NS: Int = 5_000_000_000

comptime AF_INET: Int32 = 2
comptime SOCK_STREAM: Int32 = 1
comptime POLLIN: Int16 = 1
comptime SIGINT: Int32 = 2
comptime SIGPIPE: Int32 = 13
comptime SIGTERM: Int32 = 15
comptime SIG_IGN: Int = 1
comptime SIG_BLOCK: Int32 = 0
comptime SIG_UNBLOCK: Int32 = 1
comptime R_OK: Int32 = 4
comptime SFD_NONBLOCK: Int32 = 2048
comptime SFD_CLOEXEC: Int32 = 524288


def _sol_socket() -> Int32:
    comptime if CompilationTarget.is_macos():
        return 0xFFFF
    else:
        return 1


def _so_reuseaddr() -> Int32:
    comptime if CompilationTarget.is_macos():
        return 0x0004
    else:
        return 2


def _to_cstr(s: String) -> List[UInt8]:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw) + 1)
    for i in range(len(raw)):
        out.append(raw[i])
    out.append(0)
    return out^


def _write_all(fd: Int32, data: List[UInt8]) -> Bool:
    var total = len(data)
    var offset = 0
    while offset < total:
        var ptr = data.unsafe_ptr().unsafe_offset(offset)
        var n = external_call["write", Int](fd, ptr, c_size_t(total - offset))
        if n <= 0:
            return False
        offset += n
    _ = data
    return True


def _write_str(fd: Int32, s: String) -> Bool:
    var raw = s.as_bytes()
    var buf = List[UInt8](capacity=len(raw))
    for i in range(len(raw)):
        buf.append(raw[i])
    return _write_all(fd, buf)


def log_stderr(message: String):
    _ = _write_str(2, message + "\n")


def file_is_readable(path: String) -> Bool:
    var cpath = _to_cstr(path)
    var rc = external_call["access", Int32](cpath.unsafe_ptr(), R_OK)
    _ = cpath
    return rc == 0


def require_env(name: String) raises -> String:
    var val = getenv(name, "")
    if val.byte_length() == 0:
        raise Error("missing required environment variable: " + name)
    return val^


def parse_port(s: String) raises -> Int:
    var raw = s.as_bytes()
    if len(raw) == 0 or len(raw) > 5:
        raise Error("PORT must be an integer in 1..65535")
    var val = 0
    for i in range(len(raw)):
        var b = raw[i]
        if b < 48 or b > 57:
            raise Error("PORT must be an integer in 1..65535")
        val = val * 10 + Int(b - 48)
    if val < 1 or val > 65535:
        raise Error("PORT must be an integer in 1..65535")
    return val


def resolve_library_path() -> String:
    var explicit = getenv("NDDEV_AUTH_LIBRARY", "")
    if explicit.byte_length() > 0:
        return explicit^

    var lib_name: String
    comptime if CompilationTarget.is_macos():
        lib_name = String("libnddev_auth_verify.1.dylib")
    else:
        lib_name = String("libnddev_auth_verify.so.1")

    var candidates = List[String]()
    candidates.append("lib/" + lib_name)
    candidates.append("dist/lib/" + lib_name)
    candidates.append("../../dist/lib/" + lib_name)
    for i in range(len(candidates)):
        if file_is_readable(candidates[i]):
            return candidates[i]
    return lib_name^


def starts_with(s: String, prefix: String) -> Bool:
    var raw = s.as_bytes()
    var pref = prefix.as_bytes()
    if len(raw) < len(pref):
        return False
    for i in range(len(pref)):
        if raw[i] != pref[i]:
            return False
    return True


def has_forbidden_ctrl_or_quote(s: String) -> Bool:
    var raw = s.as_bytes()
    for i in range(len(raw)):
        var b = raw[i]
        if b < 32 or b == 127 or b == 34:
            return True
    return False


def send_response(
    fd: Int32, status_line: String, content_type: String, body: String
):
    var header = (
        "HTTP/1.1 "
        + status_line
        + "\r\nContent-Type: "
        + content_type
        + "\r\nContent-Length: "
        + String(body.byte_length())
        + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        + body
    )
    _ = _write_str(fd, header)


def send_json(fd: Int32, status_line: String, body_json: String):
    send_response(fd, status_line, "application/json", body_json)


def _find_crlf2(buf: List[UInt8]) -> Int:
    var n = len(buf)
    if n < 4:
        return -1
    for i in range(n - 3):
        if (
            buf[i] == 13
            and buf[i + 1] == 10
            and buf[i + 2] == 13
            and buf[i + 3] == 10
        ):
            return i
    return -1


def _poll_fd(fd: Int32, timeout_ms: Int32) -> Int32:
    # struct pollfd { int fd; short events; short revents; } (8 bytes)
    var pfd = List[UInt8](length=8, fill=0)
    var ufd = UInt32(fd)
    pfd[0] = UInt8(ufd & 0xFF)
    pfd[1] = UInt8((ufd >> 8) & 0xFF)
    pfd[2] = UInt8((ufd >> 16) & 0xFF)
    pfd[3] = UInt8((ufd >> 24) & 0xFF)
    pfd[4] = UInt8(POLLIN & 0xFF)
    pfd[5] = UInt8((POLLIN >> 8) & 0xFF)
    var rc = external_call["poll", Int32](
        pfd.unsafe_ptr(), UInt64(1), timeout_ms
    )
    _ = pfd
    return rc


def _poll_two_fds(
    fd0: Int32, fd1: Int32, timeout_ms: Int32
) -> Tuple[Int32, Int16, Int16]:
    var pfds = List[UInt8](length=16, fill=0)
    var u0 = UInt32(fd0)
    pfds[0] = UInt8(u0 & 0xFF)
    pfds[1] = UInt8((u0 >> 8) & 0xFF)
    pfds[2] = UInt8((u0 >> 16) & 0xFF)
    pfds[3] = UInt8((u0 >> 24) & 0xFF)
    pfds[4] = UInt8(POLLIN & 0xFF)
    pfds[5] = UInt8((POLLIN >> 8) & 0xFF)
    var u1 = UInt32(fd1)
    pfds[8] = UInt8(u1 & 0xFF)
    pfds[9] = UInt8((u1 >> 8) & 0xFF)
    pfds[10] = UInt8((u1 >> 16) & 0xFF)
    pfds[11] = UInt8((u1 >> 24) & 0xFF)
    pfds[12] = UInt8(POLLIN & 0xFF)
    pfds[13] = UInt8((POLLIN >> 8) & 0xFF)
    var rc = external_call["poll", Int32](
        pfds.unsafe_ptr(), UInt64(2), timeout_ms
    )
    var rev0 = Int16(Int(pfds[6]) | (Int(pfds[7]) << 8))
    var rev1 = Int16(Int(pfds[14]) | (Int(pfds[15]) << 8))
    return (rc, rev0, rev1)


def read_http_request(fd: Int32) -> String:
    var buf = List[UInt8](capacity=4096)
    var chunk = List[UInt8](length=4096, fill=0)
    while len(buf) < MAX_HEADER_BYTES:
        var ready = _poll_fd(fd, 5000)
        if ready <= 0:
            break
        var rem = MAX_HEADER_BYTES - len(buf)
        var to_read = 4096 if rem > 4096 else rem
        var n = external_call["read", Int](
            fd, chunk.unsafe_ptr(), c_size_t(to_read)
        )
        if n <= 0:
            break
        for i in range(n):
            buf.append(chunk[i])
        var end = _find_crlf2(buf)
        if end >= 0:
            buf.resize(end, 0)
            try:
                return String(from_utf8=buf)
            except:
                return String("")
    return String("")


def extract_bearer_token(auth_header: String) -> String:
    try:
        var prefix = String("Bearer ")
        var raw = auth_header.as_bytes()
        var pref = prefix.as_bytes()
        if len(raw) <= len(pref):
            return String("")
        for i in range(len(pref)):
            if raw[i] != pref[i]:
                return String("")
        var rest = List[UInt8](capacity=len(raw) - len(pref))
        for i in range(len(pref), len(raw)):
            rest.append(raw[i])
        var token = String(from_utf8=rest).strip()
        if token.byte_length() == 0:
            return String("")
        return String(token)
    except:
        return String("")


def _b64url_val(b: UInt8) -> Int:
    if b >= 65 and b <= 90:  # 'A'..'Z'
        return Int(b - 65)
    if b >= 97 and b <= 122:  # 'a'..'z'
        return Int(b - 97) + 26
    if b >= 48 and b <= 57:  # '0'..'9'
        return Int(b - 48) + 52
    if b == 45:  # '-'
        return 62
    if b == 95:  # '_'
        return 63
    return -1


def _decode_b64url(s: String) -> String:
    var raw = s.as_bytes()
    var n = len(raw)
    if n == 0 or (n % 4) == 1:
        return String("")
    var out = List[UInt8](capacity=(n * 3) // 4 + 1)
    var i = 0
    while i < n:
        var v0 = _b64url_val(raw[i])
        if v0 < 0 or i + 1 >= n:
            return String("")
        var v1 = _b64url_val(raw[i + 1])
        if v1 < 0:
            return String("")
        out.append(UInt8((v0 << 2) | (v1 >> 4)))
        if i + 2 < n:
            var v2 = _b64url_val(raw[i + 2])
            if v2 < 0:
                return String("")
            out.append(UInt8(((v1 & 0x0F) << 4) | (v2 >> 2)))
            if i + 3 < n:
                var v3 = _b64url_val(raw[i + 3])
                if v3 < 0:
                    return String("")
                out.append(UInt8(((v2 & 0x03) << 6) | v3))
        i += 4
    try:
        return String(from_utf8=out)
    except:
        return String("")


def _is_ws(b: UInt8) -> Bool:
    return b == 32 or b == 9 or b == 10 or b == 13


def _scan_json_string_end(raw: Span[Byte, _], start: Int) -> Int:
    """Given `raw[start] == '\"'`, returns index of closing `'\"'`, or -1."""
    var n = len(raw)
    var i = start + 1
    while i < n:
        var b = raw[i]
        if b == 92:  # '\\'
            i += 2
            continue
        if b == 34:  # '"'
            return i
        i += 1
    return -1


def _skip_json_value(raw: Span[Byte, _], start: Int) -> Int:
    """Returns the index right after a JSON value starting at `start`, or -1."""
    var n = len(raw)
    if start >= n:
        return -1
    var b = raw[start]
    if b == 34:  # '"'
        var end = _scan_json_string_end(raw, start)
        return end + 1 if end >= 0 else -1
    if b == 123 or b == 91:  # '{' or '['
        var depth = 0
        var i = start
        while i < n:
            var c = raw[i]
            if c == 34:
                var end = _scan_json_string_end(raw, i)
                if end < 0:
                    return -1
                i = end + 1
                continue
            if c == 123 or c == 91:
                depth += 1
            elif c == 125 or c == 93:
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return -1
    var i = start
    while i < n:
        var c = raw[i]
        if c == 44 or c == 125 or c == 93 or _is_ws(c):
            return i
        i += 1
    return i


def extract_json_string_literal(json_text: String, key: String) -> String:
    """Extracts a top-level JSON string value as a raw JSON literal (with quotes), or `\"\"`."""
    var raw = json_text.as_bytes()
    var key_bytes = key.as_bytes()
    var n = len(raw)
    var i = 0
    while i < n and _is_ws(raw[i]):
        i += 1
    if i >= n or raw[i] != 123:  # '{'
        return String('""')
    i += 1
    while i < n:
        while i < n and (_is_ws(raw[i]) or raw[i] == 44):  # ','
            i += 1
        if i >= n or raw[i] == 125:  # '}'
            break
        if raw[i] != 34:  # '"'
            break
        var key_end = _scan_json_string_end(raw, i)
        if key_end < 0:
            break
        var matched = (key_end - (i + 1)) == len(key_bytes)
        if matched:
            for k in range(len(key_bytes)):
                if raw[i + 1 + k] != key_bytes[k]:
                    matched = False
                    break
        i = key_end + 1
        while i < n and _is_ws(raw[i]):
            i += 1
        if i >= n or raw[i] != 58:  # ':'
            break
        i += 1
        while i < n and _is_ws(raw[i]):
            i += 1
        if i >= n:
            break
        if matched and raw[i] == 34:
            var val_end = _scan_json_string_end(raw, i)
            if val_end < 0:
                return String('""')
            var out = List[UInt8](capacity=(val_end - i) + 1)
            for p in range(i, val_end + 1):
                out.append(raw[p])
            try:
                return String(from_utf8=out)
            except:
                return String('""')
        var next_pos = _skip_json_value(raw, i)
        if next_pos < 0:
            break
        i = next_pos
    return String('""')


def extract_untrusted_kid(token: String) -> String:
    """Best-effort header `kid` extraction strictly for refresh throttling."""
    var parts = token.split(".")
    if len(parts) < 2 or parts[0].byte_length() == 0:
        return String("")
    var hdr = _decode_b64url(String(parts[0]))
    if hdr.byte_length() == 0:
        return String("")
    var kid_lit = extract_json_string_literal(hdr, "kid")
    if kid_lit == '""':
        return String("")
    return kid_lit^


def format_protected_body(claims_utf8: String) -> String:
    var sub_lit = extract_json_string_literal(claims_utf8, "sub")
    var tenant_lit = extract_json_string_literal(claims_utf8, "tenant_id")
    var place_lit = extract_json_string_literal(claims_utf8, "place_id")
    var kind_lit = extract_json_string_literal(claims_utf8, "principal_kind")
    return (
        '{"sub":'
        + sub_lit
        + ',"tenant_id":'
        + tenant_lit
        + ',"place_id":'
        + place_lit
        + ',"principal_kind":'
        + kind_lit
        + "}"
    )


def _curl_escape(s: String) -> String:
    var raw = s.as_bytes()
    var out = List[UInt8](capacity=len(raw) + 8)
    for i in range(len(raw)):
        var b = raw[i]
        if b == 92 or b == 34:  # '\\' or '"'
            out.append(92)
        out.append(b)
    try:
        return String(from_utf8=out)
    except:
        return String("")


def check_session_active(
    me_url: String,
    ca_cert: String,
    token: String,
    sig_mask: List[UInt8],
) -> Int:
    """Checks `GET $AUTH_ME_URL` with `Authorization: Bearer <token>` via `curl -K -`.

    Passes the URL and Authorization header strictly over an anonymous stdin pipe so
    tokens never appear in process arguments (`/proc/<pid>/cmdline`).
    Returns 200 on active session, 401 otherwise (fail-closed).
    """
    var in_pipe = List[Int32](length=2, fill=-1)
    var out_pipe = List[Int32](length=2, fill=-1)
    if external_call["pipe", Int32](in_pipe.unsafe_ptr()) != 0:
        return 401
    if external_call["pipe", Int32](out_pipe.unsafe_ptr()) != 0:
        _ = external_call["close", Int32](in_pipe[0])
        _ = external_call["close", Int32](in_pipe[1])
        return 401

    # Prepare all NUL-terminated argv strings before fork() so the child calls only
    # async-signal-safe libc functions.
    var arg_curl = _to_cstr("curl")
    var arg_silent = _to_cstr("--silent")
    var arg_max_time = _to_cstr("--max-time")
    var arg_5 = _to_cstr("5")
    var arg_conn_to = _to_cstr("--connect-timeout")
    var arg_3 = _to_cstr("3")
    var arg_max_redirs = _to_cstr("--max-redirs")
    var arg_0 = _to_cstr("0")
    var arg_output = _to_cstr("--output")
    var arg_devnull = _to_cstr("/dev/null")
    var arg_write_out = _to_cstr("--write-out")
    var arg_http_code = _to_cstr("%{http_code}")
    var arg_tlsv13 = _to_cstr("--tlsv1.3")
    var arg_cacert_flag = _to_cstr("--cacert")
    var arg_cacert_val = _to_cstr(ca_cert)
    var arg_config_flag = _to_cstr("-K")
    var arg_stdin = _to_cstr("-")

    var argv_ptrs = List[Int](capacity=20)
    argv_ptrs.append(Int(arg_curl.unsafe_ptr()))
    argv_ptrs.append(Int(arg_silent.unsafe_ptr()))
    argv_ptrs.append(Int(arg_max_time.unsafe_ptr()))
    argv_ptrs.append(Int(arg_5.unsafe_ptr()))
    argv_ptrs.append(Int(arg_conn_to.unsafe_ptr()))
    argv_ptrs.append(Int(arg_3.unsafe_ptr()))
    argv_ptrs.append(Int(arg_max_redirs.unsafe_ptr()))
    argv_ptrs.append(Int(arg_0.unsafe_ptr()))
    argv_ptrs.append(Int(arg_output.unsafe_ptr()))
    argv_ptrs.append(Int(arg_devnull.unsafe_ptr()))
    argv_ptrs.append(Int(arg_write_out.unsafe_ptr()))
    argv_ptrs.append(Int(arg_http_code.unsafe_ptr()))
    if starts_with(me_url, "https://"):
        argv_ptrs.append(Int(arg_tlsv13.unsafe_ptr()))
    if ca_cert.byte_length() > 0:
        argv_ptrs.append(Int(arg_cacert_flag.unsafe_ptr()))
        argv_ptrs.append(Int(arg_cacert_val.unsafe_ptr()))
    argv_ptrs.append(Int(arg_config_flag.unsafe_ptr()))
    argv_ptrs.append(Int(arg_stdin.unsafe_ptr()))
    argv_ptrs.append(0)

    var pid = external_call["fork", Int32]()
    if pid < 0:
        _ = external_call["close", Int32](in_pipe[0])
        _ = external_call["close", Int32](in_pipe[1])
        _ = external_call["close", Int32](out_pipe[0])
        _ = external_call["close", Int32](out_pipe[1])
        return 401

    if pid == 0:
        # Child: restore signals, wire stdin/stdout pipes, exec curl.
        comptime if not CompilationTarget.is_macos():
            _ = external_call["sigprocmask", Int32](
                SIG_UNBLOCK, sig_mask.unsafe_ptr(), Int(0)
            )
        _ = external_call["dup2", Int32](in_pipe[0], 0)
        _ = external_call["dup2", Int32](out_pipe[1], 1)
        _ = external_call["close", Int32](in_pipe[0])
        _ = external_call["close", Int32](in_pipe[1])
        _ = external_call["close", Int32](out_pipe[0])
        _ = external_call["close", Int32](out_pipe[1])
        _ = external_call["execvp", Int32](
            arg_curl.unsafe_ptr(), argv_ptrs.unsafe_ptr()
        )
        external_call["_exit", NoneType](Int32(127))

    # Keep all argv buffers alive until after fork.
    _ = arg_curl
    _ = arg_silent
    _ = arg_max_time
    _ = arg_5
    _ = arg_conn_to
    _ = arg_3
    _ = arg_max_redirs
    _ = arg_0
    _ = arg_output
    _ = arg_devnull
    _ = arg_write_out
    _ = arg_http_code
    _ = arg_tlsv13
    _ = arg_cacert_flag
    _ = arg_cacert_val
    _ = arg_config_flag
    _ = arg_stdin
    _ = argv_ptrs

    _ = external_call["close", Int32](in_pipe[0])
    _ = external_call["close", Int32](out_pipe[1])

    var cfg = (
        'url = "'
        + _curl_escape(me_url)
        + '"\nheader = "Authorization: Bearer '
        + _curl_escape(token)
        + '"\nheader = "Accept: application/json"\n'
    )
    _ = _write_str(in_pipe[1], cfg)
    _ = external_call["close", Int32](in_pipe[1])

    var resp_buf = List[UInt8](length=16, fill=0)
    var resp_len = 0
    while resp_len < 16:
        var n = external_call["read", Int](
            out_pipe[0],
            resp_buf.unsafe_ptr().unsafe_offset(resp_len),
            c_size_t(16 - resp_len),
        )
        if n <= 0:
            break
        resp_len += n
    _ = external_call["close", Int32](out_pipe[0])

    var wstatus: Int32 = 0
    _ = external_call["waitpid", Int32](pid, Pointer(to=wstatus), Int32(0))

    if wstatus != 0 or resp_len < 3:
        return 401
    if resp_buf[0] == 50 and resp_buf[1] == 48 and resp_buf[2] == 48:  # "200"
        return 200
    return 401


def bind_loopback_listener(port: Int) raises -> Int32:
    var fd = external_call["socket", Int32](AF_INET, SOCK_STREAM, Int32(0))
    if fd < 0:
        raise Error("socket() failed")
    var one: Int32 = 1
    _ = external_call["setsockopt", Int32](
        fd, _sol_socket(), _so_reuseaddr(), Pointer(to=one), UInt32(4)
    )
    var addr = List[UInt8](length=16, fill=0)
    comptime if CompilationTarget.is_macos():
        addr[0] = 16
        addr[1] = UInt8(AF_INET)
    else:
        addr[0] = UInt8(AF_INET)
        addr[1] = 0
    addr[2] = UInt8((port >> 8) & 0xFF)
    addr[3] = UInt8(port & 0xFF)
    addr[4] = 127
    addr[5] = 0
    addr[6] = 0
    addr[7] = 1
    var brc = external_call["bind", Int32](fd, addr.unsafe_ptr(), UInt32(16))
    _ = addr
    if brc != 0:
        _ = external_call["close", Int32](fd)
        raise Error("bind(127.0.0.1:" + String(port) + ") failed")
    var lrc = external_call["listen", Int32](fd, Int32(128))
    if lrc != 0:
        _ = external_call["close", Int32](fd)
        raise Error("listen() failed")
    return fd


def main() raises:
    _ = external_call["signal", Int](SIGPIPE, SIG_IGN)

    # On Linux, handle SIGINT/SIGTERM via signalfd BEFORE spawning the verifier
    # background thread so shutdown drains and closes the verifier cleanly.
    var sig_mask = List[UInt8](length=128, fill=0)
    var sig_fd: Int32 = -1
    comptime if not CompilationTarget.is_macos():
        _ = external_call["sigemptyset", Int32](sig_mask.unsafe_ptr())
        _ = external_call["sigaddset", Int32](sig_mask.unsafe_ptr(), SIGINT)
        _ = external_call["sigaddset", Int32](sig_mask.unsafe_ptr(), SIGTERM)
        if (
            external_call["sigprocmask", Int32](
                SIG_BLOCK, sig_mask.unsafe_ptr(), Int(0)
            )
            == 0
        ):
            sig_fd = external_call["signalfd", Int32](
                Int32(-1), sig_mask.unsafe_ptr(), SFD_NONBLOCK | SFD_CLOEXEC
            )

    var port = parse_port(require_env("PORT"))
    var issuer = require_env("AUTH_ISSUER")
    var audience = require_env("AUTH_AUDIENCE")
    var jwks_url = require_env("AUTH_JWKS_URL")
    var ca_cert = getenv("AUTH_CA_CERT", "")
    var me_url = getenv("AUTH_ME_URL", "")
    var lib_path = resolve_library_path()

    var me_enabled = me_url.byte_length() > 0
    if me_enabled:
        if (
            not starts_with(me_url, "https://")
            and not starts_with(me_url, "http://")
        ) or has_forbidden_ctrl_or_quote(me_url):
            raise Error("AUTH_ME_URL must be a valid https:// or http:// URL")

    var allowed_kinds = List[String]()
    allowed_kinds.append("interactive")
    allowed_kinds.append("service")
    var verifier = AuthVerifier.open_https(
        lib_path=lib_path,
        issuer=issuer,
        audience=audience,
        jwks_uri=jwks_url,
        allowed_principal_kinds=allowed_kinds,
        ca_cert_path=ca_cert,
    )

    var listen_fd = bind_loopback_listener(port)
    log_stderr(
        "[protected_service] listening on http://127.0.0.1:" + String(port)
    )

    var last_unknown_kid = String("")
    var last_refresh_ns: Int = 0
    var window_start_ns: Int = 0
    var window_refreshes: Int = 0

    var peer_addr = List[UInt8](length=16, fill=0)

    while True:
        if sig_fd >= 0:
            var polled = _poll_two_fds(listen_fd, sig_fd, 1000)
            if polled[0] <= 0:
                continue
            if (polled[2] & POLLIN) != 0:
                break
            if (polled[1] & POLLIN) == 0:
                continue

        var peer_len: UInt32 = 16
        var conn_fd = external_call["accept", Int32](
            listen_fd, peer_addr.unsafe_ptr(), Pointer(to=peer_len)
        )
        if conn_fd < 0:
            continue

        var raw_req = read_http_request(conn_fd)
        if raw_req.byte_length() == 0:
            _ = external_call["close", Int32](conn_fd)
            continue

        var lines = raw_req.split("\r\n")
        if len(lines) == 0:
            send_json(conn_fd, "400 Bad Request", '{"error":"bad_request"}')
            _ = external_call["close", Int32](conn_fd)
            continue

        var req_parts = String(lines[0]).split(" ")
        if len(req_parts) < 2:
            send_json(conn_fd, "400 Bad Request", '{"error":"bad_request"}')
            _ = external_call["close", Int32](conn_fd)
            continue

        var method = String(req_parts[0])
        var target = String(req_parts[1])
        var path = String(target.split("?")[0])

        var auth_header = String("")
        for i in range(1, len(lines)):
            var line = String(lines[i])
            var hparts = line.split(":", maxsplit=1)
            if len(hparts) != 2:
                continue
            var hname = String(hparts[0].strip()).lower()
            if hname == "authorization":
                auth_header = String(hparts[1].strip())
                break

        if path == "/healthz":
            if method != "GET":
                send_json(
                    conn_fd,
                    "405 Method Not Allowed",
                    '{"error":"method_not_allowed"}',
                )
            else:
                send_response(
                    conn_fd, "200 OK", "text/plain; charset=utf-8", "ok"
                )
        elif path == "/protected":
            if method != "GET":
                send_json(
                    conn_fd,
                    "405 Method Not Allowed",
                    '{"error":"method_not_allowed"}',
                )
            else:
                var token = extract_bearer_token(auth_header)
                if token.byte_length() == 0:
                    send_json(
                        conn_fd,
                        "401 Unauthorized",
                        '{"error":"unauthorized"}',
                    )
                else:
                    var res = verifier.verify(token)

                    # Wait briefly on cold start while the first background JWKS fetch finishes.
                    if res.status == NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE:
                        for _ in range(COLD_START_MAX_POLLS):
                            sleep(POLL_INTERVAL_SECS)
                            res = verifier.verify(token)
                            if (
                                res.status
                                != NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE
                            ):
                                break

                    # On unknown `kid`, trigger a rate-limited background JWKS refresh
                    # so key rotation takes effect without restarting the service.
                    if (
                        res.status == NDDEV_AUTH_STATUS_INVALID_TOKEN
                        and res.reason == "key_unknown"
                    ):
                        var now_ns = perf_counter_ns()
                        if (
                            window_start_ns == 0
                            or now_ns - window_start_ns >= REFRESH_WINDOW_NS
                        ):
                            window_start_ns = now_ns
                            window_refreshes = 0
                        var kid = extract_untrusted_kid(token)
                        var may_refresh = window_refreshes < MAX_REFRESHES_PER_WINDOW and (
                            (
                                kid.byte_length() > 0
                                and kid != last_unknown_kid
                            )
                            or last_refresh_ns == 0
                            or (now_ns - last_refresh_ns >= SAME_KID_COOLDOWN_NS)
                        )
                        if may_refresh:
                            last_unknown_kid = kid
                            last_refresh_ns = now_ns
                            window_refreshes += 1
                            _ = verifier.refresh()
                            for _ in range(ROTATION_MAX_POLLS):
                                sleep(POLL_INTERVAL_SECS)
                                res = verifier.verify(token)
                                if (
                                    res.status
                                    != NDDEV_AUTH_STATUS_INVALID_TOKEN
                                    or res.reason != "key_unknown"
                                ):
                                    break
                            if res.status == NDDEV_AUTH_STATUS_OK:
                                last_unknown_kid = String("")

                    if res.status == NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE:
                        send_json(
                            conn_fd,
                            "503 Service Unavailable",
                            '{"error":"keyset_unavailable"}',
                        )
                    elif res.status != NDDEV_AUTH_STATUS_OK:
                        log_stderr(
                            "[protected_service] token refused: status="
                            + String(res.status)
                            + " reason="
                            + res.reason
                        )
                        send_json(
                            conn_fd,
                            "401 Unauthorized",
                            '{"error":"invalid_token"}',
                        )
                    elif me_enabled:
                        var me_status = check_session_active(
                            me_url, ca_cert, token, sig_mask
                        )
                        if me_status != 200:
                            send_json(
                                conn_fd,
                                "401 Unauthorized",
                                '{"error":"session_revoked"}',
                            )
                        else:
                            send_json(
                                conn_fd,
                                "200 OK",
                                format_protected_body(res.claims_utf8),
                            )
                    else:
                        send_json(
                            conn_fd,
                            "200 OK",
                            format_protected_body(res.claims_utf8),
                        )
        else:
            send_json(conn_fd, "404 Not Found", '{"error":"not_found"}')

        _ = external_call["close", Int32](conn_fd)

    _ = peer_addr
    _ = external_call["close", Int32](listen_fd)
    if sig_fd >= 0:
        _ = external_call["close", Int32](sig_fd)
    _ = sig_mask
    _ = verifier.close()
