#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Integration test for examples/r/protected_service.R.

Exercises the base-R protected service against a local TLS 1.3-only mock server
providing /v1/auth/.well-known/jwks.json (with ETag and hot key rotation) and
/v1/auth/me (with live session revocation).
"""

from __future__ import annotations

import base64
import http.client
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ISSUER = "https://issuer.example.test"
AUDIENCE = "https://api.example.test"
TENANT_ID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
PLACE_ID = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01"
USER_SUB = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def run_openssl(args: list[str], stdin: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
        )
    return proc.stdout


def generate_tls_bundle(tmpdir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    ca_key = tmpdir / "ca.key"
    ca_cert = tmpdir / "ca.pem"
    ca_ext = tmpdir / "ca.ext"
    srv_key = tmpdir / "server.key"
    srv_csr = tmpdir / "server.csr"
    srv_cert = tmpdir / "server.pem"
    srv_ext = tmpdir / "server.ext"

    ca_ext.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "[dn]\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    srv_ext.write_text(
        "[v3_req]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )

    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
    run_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_key),
            "-sha256",
            "-days",
            "2",
            "-subj",
            "/CN=oxi-auth-verify-r-example-test-ca",
            "-extensions",
            "v3_ca",
            "-config",
            str(ca_ext),
            "-out",
            str(ca_cert),
        ]
    )

    run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)])
    run_openssl(
        [
            "req",
            "-new",
            "-key",
            str(srv_key),
            "-subj",
            "/CN=127.0.0.1",
            "-out",
            str(srv_csr),
        ]
    )
    run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_cert),
            "-days",
            "2",
            "-sha256",
            "-extfile",
            str(srv_ext),
            "-extensions",
            "v3_req",
        ]
    )
    return ca_cert, srv_cert, srv_key


class Ed25519Key:
    def __init__(self, kid: str, tmpdir: pathlib.Path) -> None:
        self.kid = kid
        self.key_path = tmpdir / f"{kid}.pem"
        run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(self.key_path)])
        pub_der = run_openssl(["pkey", "-in", str(self.key_path), "-pubout", "-outform", "DER"])
        if len(pub_der) != 44:
            raise RuntimeError(f"unexpected Ed25519 SPKI DER length: {len(pub_der)}")
        self.pub_raw = pub_der[-32:]

    def jwk(self) -> dict[str, object]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": self.kid,
            "use": "sig",
            "alg": "EdDSA",
            "key_ops": ["verify"],
            "x": b64url(self.pub_raw),
        }

    def sign_jwt(self, payload: dict[str, object]) -> str:
        header = {"alg": "EdDSA", "typ": "at+jwt", "kid": self.kid}
        hdr_b64 = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        pay_b64 = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(signing_input)
            in_path = tf.name
        try:
            sig = run_openssl(["pkeyutl", "-sign", "-inkey", str(self.key_path), "-rawin", "-in", in_path])
        finally:
            os.unlink(in_path)
        if len(sig) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length: {len(sig)}")
        return f"{hdr_b64}.{pay_b64}.{b64url(sig)}"


def make_interactive_payload(
    *,
    issuer: str = ISSUER,
    audience: str = AUDIENCE,
    sub: str = USER_SUB,
    sid: str = "session-1",
    exp_offset: int = 600,
    iat_offset: int = -5,
) -> dict[str, object]:
    now = int(time.time())
    iat = now + iat_offset
    return {
        "iss": issuer,
        "aud": audience,
        "sub": sub,
        "client_id": "web",
        "jti": str(uuid.uuid4()),
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": TENANT_ID,
        "place_id": PLACE_ID,
        "sid": sid,
        "membership_ver": 7,
        "auth_time": iat - 60,
        "iat": iat,
        "nbf": iat,
        "exp": now + exp_offset,
        "scopes": ["profile"],
        "amr": ["pwd"],
    }


def make_service_payload() -> dict[str, object]:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "service:worker-1",
        "client_id": "worker-1",
        "jti": str(uuid.uuid4()),
        "token_use": "access",
        "principal_kind": "service",
        "tenant_id": TENANT_ID,
        "scopes": ["jobs:run"],
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
    }


class MockAuthState:
    def __init__(self, initial_keys: list[Ed25519Key]) -> None:
        self.lock = threading.Lock()
        self.generation = 1
        self.etag = '"v1"'
        self.keys = list(initial_keys)
        self.revoked_tokens: set[str] = set()
        self.forbidden_tokens: set[str] = set()
        self.jwks_hits = 0
        self.me_hits = 0

    def rotate(self, new_keys: list[Ed25519Key]) -> None:
        with self.lock:
            self.generation += 1
            self.etag = f'"v{self.generation}"'
            self.keys = list(new_keys)

    def revoke(self, token: str) -> None:
        with self.lock:
            self.revoked_tokens.add(token)

    def forbid(self, token: str) -> None:
        with self.lock:
            self.forbidden_tokens.add(token)

    def jwks_snapshot(self) -> tuple[str, bytes]:
        with self.lock:
            self.jwks_hits += 1
            body = json.dumps(
                {"generation": self.generation, "keys": [k.jwk() for k in self.keys]},
                separators=(",", ":"),
            ).encode("utf-8")
            return self.etag, body

    def me_status(self, token: str) -> int:
        with self.lock:
            self.me_hits += 1
            if token in self.revoked_tokens:
                return 401
            if token in self.forbidden_tokens:
                return 403
            return 200


class LocalTlsAuthServer:
    def __init__(self, srv_cert: pathlib.Path, srv_key: pathlib.Path, state: MockAuthState) -> None:
        self.state = state

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/v1/auth/.well-known/jwks.json":
                    etag, body = state.jwks_snapshot()
                    if self.headers.get("If-None-Match") == etag:
                        self.send_response(304)
                        self.send_header("ETag", etag)
                        self.send_header("Cache-Control", "max-age=60")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "max-age=60")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/v1/auth/me":
                    auth = self.headers.get("Authorization", "")
                    if not auth.startswith("Bearer ") or len(auth) <= 7:
                        payload = b'{"error":"missing_token"}'
                        self.send_response(401)
                    else:
                        token = auth[7:]
                        me_code = state.me_status(token)
                        if me_code == 401:
                            payload = b'{"error":"session_revoked"}'
                            self.send_response(401)
                        elif me_code == 403:
                            payload = b'{"error":"session_forbidden"}'
                            self.send_response(403)
                        else:
                            payload = b'{"active":true}'
                            self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                payload = b'{"error":"not_found"}'
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def jwks_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/v1/auth/.well-known/jwks.json"

    @property
    def me_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/v1/auth/me"

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def wait_for_healthz(proc: subprocess.Popen[str], port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"protected_service.R exited early ({proc.returncode})\nstdout:\n{out}\nstderr:\n{err}"
            )
        try:
            status, _, body = http_request(port, "GET", "/healthz")
            if status == 200 and body == "ok":
                return
        except OSError as exc:
            last_err = exc
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for /healthz on port {port}: {last_err}")


def start_r_service(
    script_path: pathlib.Path,
    port: int,
    jwks_url: str,
    ca_cert: pathlib.Path,
    me_url: str | None,
) -> subprocess.Popen[str]:
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["AUTH_ISSUER"] = ISSUER
    env["AUTH_AUDIENCE"] = AUDIENCE
    env["AUTH_JWKS_URL"] = jwks_url
    env["AUTH_CA_CERT"] = str(ca_cert)
    if me_url is not None:
        env["AUTH_ME_URL"] = me_url
    else:
        env.pop("AUTH_ME_URL", None)

    proc = subprocess.Popen(
        ["Rscript", str(script_path)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_healthz(proc, port)
    return proc


def stop_r_service(proc: subprocess.Popen[str]) -> tuple[str, str]:
    if proc.poll() is None:
        proc.terminate()
        try:
            return proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.communicate(timeout=5)
    return proc.communicate(timeout=2)


def assert_json_error(status: int, headers: dict[str, str], body: str, expected_status: int) -> dict[str, object]:
    assert status == expected_status, f"expected HTTP {expected_status}, got {status}: {body}"
    assert "application/json" in headers.get("content-type", ""), f"expected JSON content-type, got {headers}"
    data = json.loads(body)
    assert isinstance(data, dict) and isinstance(data.get("error"), str) and data["error"], f"bad error JSON: {body}"
    return data


def main() -> None:
    script_path = pathlib.Path(__file__).resolve().parent / "protected_service.R"
    assert script_path.is_file(), f"missing {script_path}"

    with tempfile.TemporaryDirectory(prefix="oxi-r-example-") as tmp:
        tmpdir = pathlib.Path(tmp)
        ca_cert, srv_cert, srv_key = generate_tls_bundle(tmpdir)
        k1 = Ed25519Key("k1", tmpdir)
        k2 = Ed25519Key("k2", tmpdir)
        k_foreign = Ed25519Key("foreign-1", tmpdir)

        state = MockAuthState([k1])
        auth_srv = LocalTlsAuthServer(srv_cert, srv_key, state)
        auth_srv.start()

        proc1: subprocess.Popen[str] | None = None
        proc2: subprocess.Popen[str] | None = None
        try:
            port1 = pick_free_port()
            proc1 = start_r_service(script_path, port1, auth_srv.jwks_url, ca_cert, auth_srv.me_url)

            # 1. Health check
            st, _, body = http_request(port1, "GET", "/healthz")
            assert st == 200 and body == "ok", f"/healthz failed: {st} {body!r}"

            # 2. Missing Authorization header
            st, hdrs, body = http_request(port1, "GET", "/protected")
            assert_json_error(st, hdrs, body, 401)

            # 3. Malformed Authorization headers
            for bad_hdr in ("Basic dXNlcjpwYXNz", "Bearer ", "Bearer not-a-jwt"):
                st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": bad_hdr})
                assert_json_error(st, hdrs, body, 401)

            # 4. Valid interactive token (k1)
            tok_k1 = k1.sign_jwt(make_interactive_payload(sid="session-k1"))
            me_before = state.me_hits
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_k1}"})
            assert st == 200, f"valid k1 interactive token failed: {st} {body}"
            assert "application/json" in hdrs.get("content-type", "")
            claims = json.loads(body)
            assert claims == {
                "sub": USER_SUB,
                "tenant_id": TENANT_ID,
                "place_id": PLACE_ID,
                "principal_kind": "interactive",
            }, f"unexpected claims: {claims}"
            assert state.me_hits > me_before, "expected AUTH_ME_URL to be checked"

            # 5. Valid service token (k1, without place_id)
            tok_svc = k1.sign_jwt(make_service_payload())
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_svc}"})
            assert st == 200, f"valid k1 service token failed: {st} {body}"
            svc_claims = json.loads(body)
            assert svc_claims == {
                "sub": "service:worker-1",
                "tenant_id": TENANT_ID,
                "place_id": None,
                "principal_kind": "service",
            }, f"unexpected service claims: {svc_claims}"

            # 6. Expired token (must not leak internal reason 'expired')
            tok_exp = k1.sign_jwt(make_interactive_payload(iat_offset=-600, exp_offset=-120))
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_exp}"})
            err = assert_json_error(st, hdrs, body, 401)
            assert err["error"] == "invalid_token" and "expired" not in body

            # 7. Wrong audience (must not leak 'aud_mismatch')
            tok_aud = k1.sign_jwt(make_interactive_payload(audience="https://other-api.example.test"))
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_aud}"})
            err = assert_json_error(st, hdrs, body, 401)
            assert err["error"] == "invalid_token" and "aud" not in body

            # 8. Wrong issuer
            tok_iss = k1.sign_jwt(make_interactive_payload(issuer="https://other-issuer.example.test"))
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_iss}"})
            err = assert_json_error(st, hdrs, body, 401)
            assert err["error"] == "invalid_token"

            # 9. Tampered signature
            parts = tok_k1.split(".")
            tampered_sig = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
            tok_tampered = f"{parts[0]}.{parts[1]}.{tampered_sig}"
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_tampered}"})
            err = assert_json_error(st, hdrs, body, 401)
            assert err["error"] == "invalid_token"

            # 10. Foreign unknown-kid token BEFORE key rotation (tests cooldown handling too)
            tok_foreign = k_foreign.sign_jwt(make_interactive_payload(sid="session-foreign"))
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_foreign}"})
            err = assert_json_error(st, hdrs, body, 401)
            assert err["error"] == "invalid_token"

            # 11. Hot key rotation (k1 -> k1 + k2) WITHOUT restarting the R service
            jwks_before_rotate = state.jwks_hits
            state.rotate([k1, k2])
            tok_k2 = k2.sign_jwt(make_interactive_payload(sid="session-k2"))
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_k2}"})
            assert st == 200, f"rotated k2 token failed without restart: {st} {body}"
            claims_k2 = json.loads(body)
            assert claims_k2 == {
                "sub": USER_SUB,
                "tenant_id": TENANT_ID,
                "place_id": PLACE_ID,
                "principal_kind": "interactive",
            }, f"unexpected rotated claims: {claims_k2}"
            assert state.jwks_hits > jwks_before_rotate, "expected JWKS refresh after rotation"

            # 12. Live session revocation via AUTH_ME_URL (401 and 403 -> 401)
            state.revoke(tok_k2)
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_k2}"})
            assert_json_error(st, hdrs, body, 401)

            tok_k2_forbid = k2.sign_jwt(make_interactive_payload(sid="session-k2-forbidden"))
            state.forbid(tok_k2_forbid)
            st, hdrs, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_k2_forbid}"})
            assert_json_error(st, hdrs, body, 401)

            # Still-active session on k1 remains accepted
            st, _, body = http_request(port1, "GET", "/protected", {"Authorization": f"Bearer {tok_k1}"})
            assert st == 200, f"active k1 session should still succeed: {st} {body}"

            # Empty TCP connect-and-close probe must not disrupt subsequent requests
            with socket.create_connection(("127.0.0.1", port1), timeout=5):
                pass
            st, _, body = http_request(port1, "GET", "/healthz")
            assert st == 200 and body == "ok", f"/healthz failed after empty TCP probe: {st} {body!r}"

            # 13. Routing / method errors
            st, hdrs, body = http_request(port1, "GET", "/missing")
            assert_json_error(st, hdrs, body, 404)
            st, hdrs, body = http_request(port1, "POST", "/protected")
            assert_json_error(st, hdrs, body, 405)

            # 14. Standalone mode without AUTH_ME_URL (local verification only)
            port2 = pick_free_port()
            proc2 = start_r_service(script_path, port2, auth_srv.jwks_url, ca_cert, None)
            st, _, body = http_request(port2, "GET", "/protected", {"Authorization": f"Bearer {tok_k2}"})
            assert st == 200, f"standalone local-only mode failed: {st} {body}"
            assert json.loads(body)["sub"] == USER_SUB

            print("R protected service integration test passed (TLS 1.3 JWKS, hot rotation, revocation)")
        finally:
            if proc2 is not None:
                stop_r_service(proc2)
            if proc1 is not None:
                stop_r_service(proc1)
            auth_srv.stop()


if __name__ == "__main__":
    main()
