#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test for protected_service binaries (C23 and C++23):
# - Verifies zero libssl/libcrypto dynamic linkage.
# - Runs a local TLS 1.3 HTTPS server providing JWKS (with hot key rotation)
#   and /v1/auth/me (with live session revocation).
# - Checks /healthz, /protected (200 valid interactive/service, 401 missing/bad/
#   wrong-iss/wrong-aud/expired/foreign-key, 401 after revocation, 200 after
#   JWKS rotation without restarting the service), optional AUTH_ME_URL unset,
#   and clean SIGTERM shutdown.

set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <path-to-protected_service>" >&2
  exit 2
fi

SERVICE_BIN="$1"
if [ ! -x "${SERVICE_BIN}" ]; then
  echo "error: service binary is not executable: ${SERVICE_BIN}" >&2
  exit 2
fi

# 1. Verify zero OpenSSL dynamic linkage on the example binary.
case "$(uname -s)" in
  Linux*)
    if command -v readelf >/dev/null 2>&1; then
      dyn="$(readelf -d "${SERVICE_BIN}")"
      if printf '%s\n' "${dyn}" | grep -Ei 'libssl|libcrypto'; then
        echo "ERROR: OpenSSL dynamic dependency detected in ${SERVICE_BIN}!" >&2
        exit 1
      fi
      if ! printf '%s\n' "${dyn}" | grep -F 'liboxi_auth_verify.so.1' >/dev/null; then
        echo "ERROR: ${SERVICE_BIN} does not link liboxi_auth_verify.so.1!" >&2
        exit 1
      fi
    fi
    ;;
  Darwin*)
    if command -v otool >/dev/null 2>&1; then
      libs="$(otool -L "${SERVICE_BIN}")"
      if printf '%s\n' "${libs}" | grep -Ei 'libssl|libcrypto'; then
        echo "ERROR: OpenSSL dynamic dependency detected in ${SERVICE_BIN}!" >&2
        exit 1
      fi
    fi
    ;;
esac

TMPDIR_TEST="$(mktemp -d)"
cleanup() {
  rm -rf "${TMPDIR_TEST}"
}
trap cleanup EXIT

# 2. Generate ephemeral TLS 1.3 CA + leaf certificate for 127.0.0.1 and Ed25519 JWT keys.
cat > "${TMPDIR_TEST}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = oxi-auth-verify-example-test-ca

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "${TMPDIR_TEST}/leaf.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,DNS:localhost
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${TMPDIR_TEST}/ca.key" 2>/dev/null
openssl req -new -x509 -sha256 -days 2 \
  -key "${TMPDIR_TEST}/ca.key" \
  -set_serial 1 \
  -config "${TMPDIR_TEST}/ca.cnf" \
  -out "${TMPDIR_TEST}/ca.crt" 2>/dev/null

openssl ecparam -name prime256v1 -genkey -noout -out "${TMPDIR_TEST}/server.key" 2>/dev/null
openssl req -new -sha256 \
  -key "${TMPDIR_TEST}/server.key" \
  -subj "/CN=127.0.0.1" \
  -out "${TMPDIR_TEST}/server.csr" 2>/dev/null
openssl x509 -req -sha256 -days 2 \
  -in "${TMPDIR_TEST}/server.csr" \
  -CA "${TMPDIR_TEST}/ca.crt" \
  -CAkey "${TMPDIR_TEST}/ca.key" \
  -set_serial 2 \
  -extfile "${TMPDIR_TEST}/leaf.ext" \
  -out "${TMPDIR_TEST}/server.crt" 2>/dev/null

openssl genpkey -algorithm ED25519 -out "${TMPDIR_TEST}/k1.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "${TMPDIR_TEST}/k2.pem" 2>/dev/null
openssl genpkey -algorithm ED25519 -out "${TMPDIR_TEST}/k_foreign.pem" 2>/dev/null

# 3. Run local TLS 1.3 mock auth server + end-to-end assertions against SERVICE_BIN.
python3 - "${SERVICE_BIN}" "${TMPDIR_TEST}" <<'PY'
import base64
import http.client
import http.server
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

service_bin = os.path.abspath(sys.argv[1])
work_dir = sys.argv[2]

ISSUER = "https://issuer.example.test"
AUDIENCE = "https://api.example.test"
TENANT_ID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
PLACE_ID = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01"
SUB_USER_1 = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"
SUB_USER_2 = "9a4e1b20-3c5d-4e7f-8a9b-0c1d2e3f4a5b"
SUB_SERVICE = "service:worker-1"

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def ed25519_jwk(kid: str, pem_path: str) -> dict:
    der = subprocess.check_output(
        ["openssl", "pkey", "-in", pem_path, "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        raise RuntimeError(f"unexpected Ed25519 SPKI DER length={len(der)}")
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
        "key_ops": ["verify"],
        "x": b64url(der[12:]),
    }


def sign_jwt(header: dict, payload: dict, pem_path: str) -> str:
    h = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    with tempfile.NamedTemporaryFile(dir=work_dir, delete=False) as msg_f:
        msg_f.write(signing_input)
        msg_path = msg_f.name
    sig_path = msg_path + ".sig"
    try:
        subprocess.check_call(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                pem_path,
                "-rawin",
                "-in",
                msg_path,
                "-out",
                sig_path,
            ],
            stderr=subprocess.DEVNULL,
        )
        with open(sig_path, "rb") as sf:
            sig = sf.read()
        if len(sig) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length={len(sig)}")
        return f"{h}.{p}.{b64url(sig)}"
    finally:
        for pth in (msg_path, sig_path):
            if os.path.exists(pth):
                os.unlink(pth)


def make_interactive_token(
    kid: str,
    pem_path: str,
    sub: str,
    *,
    iss: str = ISSUER,
    aud: str = AUDIENCE,
    exp_offset: int = 600,
    iat_offset: int = -5,
    jti: str = "01a29c49-73a1-711e-b277-d8afbb4b2522",
) -> str:
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": kid}
    payload = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "client_id": "web",
        "jti": jti,
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": TENANT_ID,
        "place_id": PLACE_ID,
        "sid": f"session-{kid}",
        "membership_ver": 1,
        "auth_time": now - 60,
        "iat": now + iat_offset,
        "nbf": now + iat_offset,
        "exp": now + exp_offset,
        "scopes": ["profile"],
        "amr": ["pwd"],
    }
    return sign_jwt(header, payload, pem_path)


def make_service_token(kid: str, pem_path: str) -> str:
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": kid}
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": SUB_SERVICE,
        "client_id": "worker-1",
        "jti": "01a29c49-73a1-711e-b277-d8afbb4b9999",
        "token_use": "access",
        "principal_kind": "service",
        "tenant_id": TENANT_ID,
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
        "scopes": [],
    }
    return sign_jwt(header, payload, pem_path)


k1_pem = os.path.join(work_dir, "k1.pem")
k2_pem = os.path.join(work_dir, "k2.pem")
k_foreign_pem = os.path.join(work_dir, "k_foreign.pem")

jwk_k1 = ed25519_jwk("rot-k1", k1_pem)
jwk_k2 = ed25519_jwk("rot-k2", k2_pem)

state_lock = threading.Lock()
state = {
    "etag": '"gen-1"',
    "jwks": {"generation": 1, "keys": [jwk_k1]},
    "active_tokens": set(),
    "revoked_tokens": set(),
    "jwks_hits": 0,
    "me_hits": 0,
}


class MockAuthHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/v1/auth/.well-known/jwks.json":
            with state_lock:
                state["jwks_hits"] += 1
                etag = state["etag"]
                body = json.dumps(state["jwks"], separators=(",", ":")).encode("utf-8")
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "max-age=60")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "max-age=60")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/v1/auth/me":
            auth = self.headers.get("Authorization", "")
            token = ""
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
            with state_lock:
                state["me_hits"] += 1
                allowed = token in state["active_tokens"] and token not in state["revoked_tokens"]
            if allowed:
                body = b'{"active":true}'
                self.send_response(200)
            else:
                body = b'{"error":"session_revoked"}'
                self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return

        body = b'{"error":"not_found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def start_mock_tls13_server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockAuthHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(
        certfile=os.path.join(work_dir, "server.crt"),
        keyfile=os.path.join(work_dir, "server.key"),
    )
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_request(port: int, method: str, path: str, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body
    finally:
        conn.close()


def wait_for_healthz(port: int, proc: subprocess.Popen, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"service exited early ({proc.returncode}): {stderr}")
        try:
            status, _, body = http_request(port, "GET", "/healthz")
            if status == 200 and body == b"ok":
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise RuntimeError("timed out waiting for /healthz")


def stop_service(proc: subprocess.Popen):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            rc = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise RuntimeError("service did not exit cleanly on SIGTERM")
        if rc != 0:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"service exited with code {rc} on SIGTERM: {stderr}")


def assert_401(port: int, headers: dict | None, forbidden_substrings: list[str], label: str):
    status, resp_headers, body = http_request(port, "GET", "/protected", headers)
    if status != 401:
        raise AssertionError(f"{label}: expected 401, got {status} body={body!r}")
    ctype = {k.lower(): v for k, v in resp_headers.items()}.get("content-type", "")
    if "application/json" not in ctype.lower():
        raise AssertionError(f"{label}: expected JSON Content-Type, got {ctype!r}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("error"), str) or not parsed["error"]:
        raise AssertionError(f"{label}: expected {{\"error\":\"...\"}}, got {parsed!r}")
    text = body.decode("utf-8")
    for forbidden in forbidden_substrings:
        if forbidden in text:
            raise AssertionError(f"{label}: response leaked refusal reason {forbidden!r}: {text}")


def assert_200(port: int, headers: dict, expected: dict, label: str):
    status, resp_headers, body = http_request(port, "GET", "/protected", headers)
    if status != 200:
        raise AssertionError(f"{label}: expected 200, got {status} body={body!r}")
    ctype = {k.lower(): v for k, v in resp_headers.items()}.get("content-type", "")
    if "application/json" not in ctype.lower():
        raise AssertionError(f"{label}: expected JSON Content-Type, got {ctype!r}")
    parsed = json.loads(body.decode("utf-8"))
    if parsed != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {parsed!r}")


httpd, mock_port = start_mock_tls13_server()
proc = None
proc_no_me = None
try:
    tok_k1_interactive = make_interactive_token("rot-k1", k1_pem, SUB_USER_1)
    tok_k1_service = make_service_token("rot-k1", k1_pem)
    tok_wrong_iss = make_interactive_token("rot-k1", k1_pem, SUB_USER_1, iss="https://evil.example.test")
    tok_wrong_aud = make_interactive_token("rot-k1", k1_pem, SUB_USER_1, aud="https://other.example.test")
    tok_expired = make_interactive_token(
        "rot-k1", k1_pem, SUB_USER_1, iat_offset=-1200, exp_offset=-600
    )
    tok_foreign = make_interactive_token("foreign-k9", k_foreign_pem, SUB_USER_1)
    tok_k2_rotated = make_interactive_token(
        "rot-k2", k2_pem, SUB_USER_2, jti="01a29c49-73a1-711e-b277-d8afbb4b3333"
    )

    with state_lock:
        state["active_tokens"].update([tok_k1_interactive, tok_k1_service, tok_k2_rotated])

    svc_port = find_free_port()
    env = os.environ.copy()
    env.update(
        {
            "PORT": str(svc_port),
            "AUTH_ISSUER": ISSUER,
            "AUTH_AUDIENCE": AUDIENCE,
            "AUTH_JWKS_URL": f"https://127.0.0.1:{mock_port}/v1/auth/.well-known/jwks.json",
            "AUTH_CA_CERT": os.path.join(work_dir, "ca.crt"),
            "AUTH_ME_URL": f"https://127.0.0.1:{mock_port}/v1/auth/me",
        }
    )
    proc = subprocess.Popen(
        [service_bin],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_for_healthz(svc_port, proc)

    # 1. Missing / bad / invalid tokens -> 401 without leaking refusal reasons.
    assert_401(svc_port, None, ["missing_header"], "missing Authorization header")
    assert_401(svc_port, {"Authorization": "Basic dXNlcjpwYXNz"}, ["basic"], "wrong scheme")
    assert_401(svc_port, {"Authorization": "Bearer not-a-jwt"}, ["token_format"], "malformed token")
    assert_401(svc_port, {"Authorization": f"Bearer {tok_wrong_iss}"}, ["iss_mismatch"], "wrong issuer")
    assert_401(svc_port, {"Authorization": f"Bearer {tok_wrong_aud}"}, ["aud_mismatch"], "wrong audience")
    assert_401(svc_port, {"Authorization": f"Bearer {tok_expired}"}, ["expired"], "expired token")

    # 2. Valid interactive and service tokens -> 200 with exact caller JSON.
    assert_200(
        svc_port,
        {"Authorization": f"Bearer {tok_k1_interactive}"},
        {
            "sub": SUB_USER_1,
            "tenant_id": TENANT_ID,
            "place_id": PLACE_ID,
            "principal_kind": "interactive",
        },
        "valid interactive token (k1)",
    )
    assert_200(
        svc_port,
        {"Authorization": f"Bearer {tok_k1_service}"},
        {
            "sub": SUB_SERVICE,
            "tenant_id": TENANT_ID,
            "place_id": "",
            "principal_kind": "service",
        },
        "valid service token (k1)",
    )

    # 3. Foreign signing key (unknown kid) -> 401 (fires refresh before rotation test!).
    assert_401(svc_port, {"Authorization": f"Bearer {tok_foreign}"}, ["key_unknown"], "foreign signing key")

    # 4. Revocation check via AUTH_ME_URL: revoke valid k1 token -> 401.
    with state_lock:
        state["revoked_tokens"].add(tok_k1_interactive)
    assert_401(svc_port, {"Authorization": f"Bearer {tok_k1_interactive}"}, ["session_revoked"], "revoked session")

    # 5. Hot key rotation WITHOUT restarting the service: add k2 to JWKS -> 200.
    with state_lock:
        state["etag"] = '"gen-2"'
        state["jwks"] = {"generation": 2, "keys": [jwk_k1, jwk_k2]}
    assert_200(
        svc_port,
        {"Authorization": f"Bearer {tok_k2_rotated}"},
        {
            "sub": SUB_USER_2,
            "tenant_id": TENANT_ID,
            "place_id": PLACE_ID,
            "principal_kind": "interactive",
        },
        "rotated signing key (k2) without restart",
    )

    # Case-insensitive header name and auth scheme.
    assert_200(
        svc_port,
        {"authorization": f"bearer {tok_k2_rotated}"},
        {
            "sub": SUB_USER_2,
            "tenant_id": TENANT_ID,
            "place_id": PLACE_ID,
            "principal_kind": "interactive",
        },
        "lowercase authorization/bearer",
    )

    # Unknown route -> 404.
    st404, _, _ = http_request(svc_port, "GET", "/unknown")
    if st404 != 404:
        raise AssertionError(f"unknown path: expected 404, got {st404}")

    with state_lock:
        me_hits_before_second_run = state["me_hits"]
    if me_hits_before_second_run < 3:
        raise AssertionError(f"expected AUTH_ME_URL checks, got only {me_hits_before_second_run}")

    stop_service(proc)
    proc = None

    # 6. Verify optional AUTH_ME_URL unset (local-only verification mode).
    svc_port2 = find_free_port()
    env_no_me = os.environ.copy()
    env_no_me.pop("AUTH_ME_URL", None)
    env_no_me.update(
        {
            "PORT": str(svc_port2),
            "AUTH_ISSUER": ISSUER,
            "AUTH_AUDIENCE": AUDIENCE,
            "AUTH_JWKS_URL": f"https://127.0.0.1:{mock_port}/v1/auth/.well-known/jwks.json",
            "AUTH_CA_CERT": os.path.join(work_dir, "ca.crt"),
        }
    )
    proc_no_me = subprocess.Popen(
        [service_bin],
        env=env_no_me,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_for_healthz(svc_port2, proc_no_me)

    # Cryptographically valid k1 token succeeds when AUTH_ME_URL is unset, even though it was revoked in mock /me.
    assert_200(
        svc_port2,
        {"Authorization": f"Bearer {tok_k1_interactive}"},
        {
            "sub": SUB_USER_1,
            "tenant_id": TENANT_ID,
            "place_id": PLACE_ID,
            "principal_kind": "interactive",
        },
        "local-only mode without AUTH_ME_URL",
    )
    assert_401(svc_port2, {"Authorization": "Bearer bad"}, ["token_format"], "local-only bad token")
    with state_lock:
        if state["me_hits"] != me_hits_before_second_run:
            raise AssertionError("AUTH_ME_URL was unexpectedly called when unset")

    stop_service(proc_no_me)
    proc_no_me = None

    print(
        f"protected_service e2e test passed ({os.path.basename(os.path.dirname(service_bin))}): "
        f"TLS 1.3 JWKS, valid/invalid tokens, AUTH_ME_URL revocation, hot key rotation, clean shutdown"
    )
finally:
    for p in (proc, proc_no_me):
        if p is not None and p.poll() is None:
            p.kill()
            p.wait()
    httpd.shutdown()
    httpd.server_close()
PY
