"""Integration tests for ``examples/python/protected_service.py``.

Covers the 6-env contract, local TLS 1.3 JWKS loading, live revocation via ``AUTH_ME_URL``,
hot key rotation without service restart, and refusal of TLS 1.2-only JWKS servers.
"""

import base64
import http.client
import json
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, override

import pytest
from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import protected_service

ISSUER = "https://issuer.example.test"
AUDIENCE = "https://api.example.test"
TENANT_ID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
PLACE_ID = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01"
USER_SUB = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwks_document(generation: int, keys: list[tuple[str, SigningKey]]) -> bytes:
    entries = [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "key_ops": ["verify"],
            "kid": kid,
            "x": _b64url(bytes(sk.verify_key)),
        }
        for kid, sk in keys
    ]
    return json.dumps({"generation": generation, "keys": entries}).encode("utf-8")


def _sign_token(kid: str, key: SigningKey, claims: dict[str, Any]) -> str:
    header = {"alg": "EdDSA", "typ": "at+jwt", "kid": kid}
    enc_h = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    enc_p = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{enc_h}.{enc_p}"
    sig = _b64url(key.sign(signing_input.encode("ascii")).signature)
    return f"{signing_input}.{sig}"


def _person_claims(jti: str) -> dict[str, Any]:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": USER_SUB,
        "client_id": "web",
        "jti": jti,
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": TENANT_ID,
        "place_id": PLACE_ID,
        "sid": "session-1",
        "membership_ver": 3,
        "auth_time": now - 60,
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
        "scopes": ["profile"],
        "amr": ["pwd"],
    }


def _service_claims(jti: str) -> dict[str, Any]:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "service:billing",
        "client_id": "billing",
        "jti": jti,
        "token_use": "access",
        "principal_kind": "service",
        "tenant_id": TENANT_ID,
        "scopes": ["invoices:read"],
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
    }


def _make_pki(directory: Path) -> tuple[Path, Path, Path]:
    ca_key = directory / "ca.key"
    ca_pem = directory / "ca.pem"
    srv_key = directory / "server.key"
    srv_csr = directory / "server.csr"
    srv_pem = directory / "server.pem"
    ext_file = directory / "ext.cnf"
    ext_file.write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_pem),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=Protected Service Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_pem),
            "-days",
            "1",
            "-extfile",
            str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    return ca_pem, srv_pem, srv_key


class _MockAuthState:
    def __init__(self, initial_jwks: bytes) -> None:
        self.lock = threading.Lock()
        self.jwks = initial_jwks
        self.revoked_tokens: set[str] = set()
        self.me_force_error = False
        self.jwks_hits = 0
        self.me_hits = 0

    def set_jwks(self, payload: bytes) -> None:
        with self.lock:
            self.jwks = payload

    def revoke(self, token: str) -> None:
        with self.lock:
            self.revoked_tokens.add(token)


@contextmanager
def _tls_auth_server(
    srv_pem: Path,
    srv_key: Path,
    state: _MockAuthState,
    *,
    tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
) -> Generator[str]:
    class _AuthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/jwks.json":
                with state.lock:
                    state.jwks_hits += 1
                    body = state.jwks
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/v1/me":
                auth = self.headers.get("Authorization", "")
                token = auth.removeprefix("Bearer ")
                with state.lock:
                    state.me_hits += 1
                    force_err = state.me_force_error
                    revoked = token in state.revoked_tokens
                if force_err:
                    self.send_response(500)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if revoked or not auth.startswith("Bearer "):
                    body = b'{"error":"revoked"}'
                    self.send_response(401)
                else:
                    body = b'{"active":true}'
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        @override
        def log_message(self, format: str, *args: object) -> None:
            pass

    class _SilentServer(ThreadingHTTPServer):
        @override
        def handle_error(self, request: object, client_address: object) -> None:
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = tls_version
    ctx.maximum_version = tls_version
    ctx.load_cert_chain(certfile=str(srv_pem), keyfile=str(srv_key))

    with _SilentServer(("127.0.0.1", 0), _AuthHandler) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=2)


@contextmanager
def _running_service(env: dict[str, str]) -> Generator[int]:
    config = protected_service.ServiceConfig.from_env(env)
    server = protected_service.create_server(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _request(
    port: int, path: str, headers: list[tuple[str, str]] | None = None
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest("GET", path)
        for name, value in headers or []:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def test_protected_service_auth_and_revocation(tmp_path: Path) -> None:
    ca_pem, srv_pem, srv_key = _make_pki(tmp_path)
    key1 = SigningKey(bytes([0x11] * 32))
    stranger = SigningKey(bytes([0x99] * 32))
    state = _MockAuthState(_jwks_document(1, [("key-1", key1)]))

    with _tls_auth_server(srv_pem, srv_key, state) as auth_base:
        env = {
            "PORT": "0",
            "AUTH_ISSUER": ISSUER,
            "AUTH_AUDIENCE": AUDIENCE,
            "AUTH_JWKS_URL": f"{auth_base}/.well-known/jwks.json",
            "AUTH_CA_CERT": str(ca_pem),
            "AUTH_ME_URL": f"{auth_base}/v1/me",
        }
        with _running_service(env) as port:
            status, body = _request(port, "/healthz")
            assert (status, body) == (200, b"ok")

            person_k1 = _sign_token("key-1", key1, _person_claims("jti-person-1"))
            forged = _sign_token("key-1", stranger, _person_claims("jti-forged"))
            bad_headers: list[list[tuple[str, str]]] = [
                [],
                [("Authorization", f"Bearer {forged}")],
                [
                    ("Authorization", f"Bearer {person_k1}"),
                    ("Authorization", f"Bearer {person_k1}"),
                ],
            ]
            for headers in bad_headers:
                status, body = _request(port, "/protected", headers)
                assert status == 401
                assert json.loads(body) == {"error": "invalid_token"}

            status, body = _request(port, "/protected", [("Authorization", f"Bearer {person_k1}")])
            assert status == 200
            assert json.loads(body) == {
                "sub": USER_SUB,
                "tenant_id": TENANT_ID,
                "place_id": PLACE_ID,
                "principal_kind": "interactive",
            }

            service_k1 = _sign_token("key-1", key1, _service_claims("jti-svc-1"))
            status, body = _request(port, "/protected", [("Authorization", f"Bearer {service_k1}")])
            assert status == 200
            assert json.loads(body) == {
                "sub": "service:billing",
                "tenant_id": TENANT_ID,
                "place_id": None,
                "principal_kind": "service",
            }
            assert state.me_hits >= 2

            # Revocation via AUTH_ME_URL blocks an otherwise valid token immediately.
            state.revoke(person_k1)
            status, body = _request(port, "/protected", [("Authorization", f"Bearer {person_k1}")])
            assert status == 401
            assert json.loads(body) == {"error": "invalid_token"}

            # Transient AUTH_ME_URL failure fails closed with 503.
            state.me_force_error = True
            status, body = _request(port, "/protected", [("Authorization", f"Bearer {service_k1}")])
            assert status == 503
            assert json.loads(body) == {"error": "auth_unavailable"}


def test_protected_service_hot_key_rotation_without_restart(tmp_path: Path) -> None:
    ca_pem, srv_pem, srv_key = _make_pki(tmp_path)
    key1 = SigningKey(bytes([0x11] * 32))
    key2 = SigningKey(bytes([0x22] * 32))
    state = _MockAuthState(_jwks_document(1, [("key-1", key1)]))

    with _tls_auth_server(srv_pem, srv_key, state) as auth_base:
        env = {
            "PORT": "0",
            "AUTH_ISSUER": ISSUER,
            "AUTH_AUDIENCE": AUDIENCE,
            "AUTH_JWKS_URL": f"{auth_base}/.well-known/jwks.json",
            "AUTH_CA_CERT": str(ca_pem),
            "AUTH_ME_URL": f"{auth_base}/v1/me",
        }
        with _running_service(env) as port:
            token_k1 = _sign_token("key-1", key1, _service_claims("jti-rot-1"))
            status, _ = _request(port, "/protected", [("Authorization", f"Bearer {token_k1}")])
            assert status == 200

            # Rotate JWKS to key-2 without restarting protected_service.
            state.set_jwks(_jwks_document(2, [("key-2", key2)]))
            token_k2 = _sign_token("key-2", key2, _person_claims("jti-rot-2"))

            deadline = time.monotonic() + 6.0
            rotated_ok = False
            while time.monotonic() < deadline:
                status, body = _request(
                    port, "/protected", [("Authorization", f"Bearer {token_k2}")]
                )
                if status == 200:
                    assert json.loads(body) == {
                        "sub": USER_SUB,
                        "tenant_id": TENANT_ID,
                        "place_id": PLACE_ID,
                        "principal_kind": "interactive",
                    }
                    rotated_ok = True
                    break
                time.sleep(0.15)
            assert rotated_ok, "service did not pick up rotated key-2 without restart"

            # Retired key-1 token is rejected after cutover.
            status, body = _request(port, "/protected", [("Authorization", f"Bearer {token_k1}")])
            assert status == 401
            assert json.loads(body) == {"error": "invalid_token"}
            assert state.jwks_hits >= 2


def test_protected_service_refuses_tls12_only_jwks_server(tmp_path: Path) -> None:
    ca_pem, srv_pem, srv_key = _make_pki(tmp_path)
    key1 = SigningKey(bytes([0x33] * 32))
    state = _MockAuthState(_jwks_document(1, [("key-1", key1)]))

    with _tls_auth_server(
        srv_pem, srv_key, state, tls_version=ssl.TLSVersion.TLSv1_2
    ) as tls12_base:
        env = {
            "PORT": "0",
            "AUTH_ISSUER": ISSUER,
            "AUTH_AUDIENCE": AUDIENCE,
            "AUTH_JWKS_URL": f"{tls12_base}/.well-known/jwks.json",
            "AUTH_CA_CERT": str(ca_pem),
        }
        with _running_service(env) as port:
            token = _sign_token("key-1", key1, _person_claims("jti-tls12"))
            status, body = _request(port, "/protected", [("Authorization", f"Bearer {token}")])
            assert status == 503
            assert json.loads(body) == {"error": "keys_unavailable"}
            assert state.jwks_hits == 0


def test_config_requires_mandatory_env_vars() -> None:
    with pytest.raises(ValueError, match="AUTH_ISSUER"):
        protected_service.ServiceConfig.from_env(
            {
                "AUTH_AUDIENCE": AUDIENCE,
                "AUTH_JWKS_URL": "https://issuer.example.test/.well-known/jwks.json",
            }
        )
    with pytest.raises(ValueError, match="AUTH_ME_URL"):
        protected_service.ServiceConfig.from_env(
            {
                "AUTH_ISSUER": ISSUER,
                "AUTH_AUDIENCE": AUDIENCE,
                "AUTH_JWKS_URL": "https://issuer.example.test/.well-known/jwks.json",
                "AUTH_ME_URL": "file:///etc/passwd",
            }
        )
