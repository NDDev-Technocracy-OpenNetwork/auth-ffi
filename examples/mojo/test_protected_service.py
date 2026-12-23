#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
End-to-end test for `examples/mojo/protected_service.mojo`.

Uses only the Python standard library and the `openssl` CLI (no extra pip
packages required) to spin up a local HTTPS TLS 1.3-only mock auth server and
verify:
  1. Importing `oxi_auth_verify.mojo` directly from the staged `dist/mojo` layout
  2. `GET /healthz` -> 200 `ok`
  3. Valid interactive JWT -> 200 JSON (`sub`, `tenant_id`, `place_id`, `principal_kind`)
  4. Missing / malformed / expired / wrong-audience / foreign-key JWT -> 401 JSON
     without leaking internal verification reasons
  5. Hot JWKS key rotation (`k1` -> `k1` + `k2`) without restarting the Mojo service
  6. Live session revocation via `AUTH_ME_URL` (200 -> logout -> 401)
  7. Service principal token (`place_id` absent -> `""`)
  8. Local-only mode with `AUTH_ME_URL` unset
"""

from __future__ import annotations

import argparse
import base64
import http.client
import http.server
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ISSUER = "https://issuer.example.test"
AUDIENCE = "https://api.example.test"
TENANT_ID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
PLACE_ID = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01"
USER_SUB = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"
SESSION_ID = "session-mojo-e2e-1"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def run_openssl(args: list[str], cwd: Path) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed ({proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout


def generate_tls_pki(workdir: Path) -> tuple[Path, Path, Path]:
    """Generates a self-signed CA and a loopback TLS 1.3 leaf cert with IP SAN."""
    ca_key = workdir / "ca.key.pem"
    ca_cert = workdir / "ca.cert.pem"
    leaf_key = workdir / "leaf.key.pem"
    leaf_csr = workdir / "leaf.csr.pem"
    leaf_cert = workdir / "leaf.cert.pem"
    ca_ext = workdir / "ca.ext"
    leaf_ext = workdir / "leaf.ext"

    ca_ext.write_text(
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )

    run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(ca_key)], workdir)
    run_openssl(
        [
            "req",
            "-new",
            "-x509",
            "-key",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-subj",
            "/CN=oxi-auth-verify-test-ca",
            "-config",
            str(ca_ext),
            "-extensions",
            "v3_ca",
        ],
        workdir,
    )
    run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(leaf_key)], workdir)
    run_openssl(
        [
            "req",
            "-new",
            "-key",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            "/CN=127.0.0.1",
        ],
        workdir,
    )
    run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(leaf_cert),
            "-days",
            "2",
            "-extfile",
            str(leaf_ext),
        ],
        workdir,
    )
    return ca_cert, leaf_cert, leaf_key


class Ed25519Signer:
    """Ed25519 signer backed by `openssl` CLI (RFC 8032 raw signature + JWK)."""

    def __init__(self, kid: str, workdir: Path) -> None:
        self.kid = kid
        self.workdir = workdir
        self.key_path = workdir / f"ed25519-{kid}.pem"
        run_openssl(
            ["genpkey", "-algorithm", "ED25519", "-out", str(self.key_path)],
            workdir,
        )
        spki_der = run_openssl(
            ["pkey", "-in", str(self.key_path), "-pubout", "-outform", "DER"],
            workdir,
        )
        # RFC 8410 Ed25519 SubjectPublicKeyInfo is 12-byte header + 32-byte raw public key.
        if len(spki_der) != 44:
            raise RuntimeError(f"unexpected Ed25519 SPKI DER length: {len(spki_der)}")
        self.pub_raw = spki_der[-32:]

    def jwk(self) -> dict[str, Any]:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": self.kid,
            "use": "sig",
            "alg": "EdDSA",
            "key_ops": ["verify"],
            "x": b64url(self.pub_raw),
        }

    def sign_jwt(self, payload: dict[str, Any]) -> str:
        header = {"alg": "EdDSA", "typ": "at+jwt", "kid": self.kid}
        h = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h}.{p}".encode("ascii")

        msg_file = self.workdir / f"msg-{self.kid}.bin"
        sig_file = self.workdir / f"sig-{self.kid}.bin"
        msg_file.write_bytes(signing_input)
        run_openssl(
            [
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(self.key_path),
                "-in",
                str(msg_file),
                "-out",
                str(sig_file),
            ],
            self.workdir,
        )
        sig = sig_file.read_bytes()
        if len(sig) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length: {len(sig)}")
        return f"{h}.{p}.{b64url(sig)}"


class MockAuthState:
    def __init__(self, initial_signers: list[Ed25519Signer]) -> None:
        self._lock = threading.Lock()
        self.generation = 1
        self.signers = list(initial_signers)
        self.revoked_sids: set[str] = set()
        self.jwks_hits = 0
        self.me_hits = 0

    def rotate_add(self, signer: Ed25519Signer) -> None:
        with self._lock:
            self.generation += 1
            self.signers.append(signer)

    def revoke_session(self, sid: str) -> None:
        with self._lock:
            self.revoked_sids.add(sid)

    def snapshot_jwks(self) -> tuple[str, bytes]:
        with self._lock:
            self.jwks_hits += 1
            etag = f'"gen-{self.generation}"'
            body = json.dumps(
                {
                    "generation": self.generation,
                    "keys": [s.jwk() for s in self.signers],
                },
                separators=(",", ":"),
            ).encode("utf-8")
            return etag, body

    def is_token_active(self, token: str) -> bool:
        with self._lock:
            self.me_hits += 1
            parts = token.split(".")
            if len(parts) != 3:
                return False
            seg = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
            claims = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
            sid = claims.get("sid")
            if sid is not None and sid in self.revoked_sids:
                return False
            return True


def start_mock_auth_server(
    state: MockAuthState, leaf_cert: Path, leaf_key: Path
) -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/auth/.well-known/jwks.json":
                etag, body = state.snapshot_jwks()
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
                if not auth.startswith("Bearer "):
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
                else:
                    token = auth[len("Bearer ") :].strip()
                    if state.is_token_active(token):
                        body = b'{"active":true}'
                        self.send_response(200)
                    else:
                        body = b'{"error":"session_revoked"}'
                        self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_get(
    port: int, path: str, headers: dict[str, str] | None = None
) -> tuple[int, str, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        content_type = resp.getheader("Content-Type", "")
        return resp.status, content_type, body
    finally:
        conn.close()


def wait_for_healthz(
    port: int, proc: subprocess.Popen[bytes], timeout_secs: float = 30.0
) -> None:
    deadline = time.monotonic() + timeout_secs
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            raise RuntimeError(
                f"protected_service exited early with {proc.returncode}\n"
                f"stdout:\n{out.decode('utf-8', errors='replace')}\n"
                f"stderr:\n{err.decode('utf-8', errors='replace')}"
            )
        try:
            status, _, body = http_get(port, "/healthz")
            if status == 200 and body == b"ok":
                return
        except Exception as exc:
            last_err = exc
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for /healthz on port {port}: {last_err}")


def make_interactive_payload(
    *,
    issuer: str = ISSUER,
    audience: str = AUDIENCE,
    sid: str = SESSION_ID,
    exp_offset: int = 600,
    iat_offset: int = -5,
) -> dict[str, Any]:
    now = int(time.time())
    return {
        "iss": issuer,
        "aud": audience,
        "sub": USER_SUB,
        "client_id": "web",
        "jti": f"jti-{now}-{exp_offset}",
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": TENANT_ID,
        "place_id": PLACE_ID,
        "sid": sid,
        "membership_ver": 7,
        "auth_time": now - 60,
        "iat": now + iat_offset,
        "nbf": now + iat_offset,
        "exp": now + exp_offset,
        "scopes": ["profile"],
        "amr": ["pwd"],
    }


def make_service_payload() -> dict[str, Any]:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "service:worker-1",
        "client_id": "worker-1",
        "jti": f"jti-svc-{now}",
        "token_use": "access",
        "principal_kind": "service",
        "tenant_id": TENANT_ID,
        "scopes": ["jobs:run"],
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600,
    }


def assert_401_json(
    status: int,
    content_type: str,
    body: bytes,
    label: str,
    forbidden_substrings: tuple[str, ...] = (),
) -> None:
    if status != 401:
        raise AssertionError(
            f"{label}: expected HTTP 401, got {status}, body={body!r}"
        )
    if "application/json" not in content_type:
        raise AssertionError(
            f"{label}: expected application/json, got {content_type!r}"
        )
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("error"), str):
        raise AssertionError(f"{label}: expected JSON with string 'error', got {parsed!r}")
    text = body.decode("utf-8")
    for forbidden in forbidden_substrings:
        if forbidden in text:
            raise AssertionError(
                f"{label}: response leaked internal refusal reason {forbidden!r}: {text}"
            )


def stop_service(proc: subprocess.Popen[bytes], *, check_rc: bool = True) -> str:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            _, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate(timeout=5)
            if check_rc:
                raise RuntimeError("protected_service did not exit cleanly on SIGTERM")
            return err.decode("utf-8", errors="replace")
    else:
        _, err = proc.communicate(timeout=5)
    if check_rc and proc.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(
            f"protected_service exited with {proc.returncode} on SIGTERM:\n"
            f"{err.decode('utf-8', errors='replace')}"
        )
    return err.decode("utf-8", errors="replace")


def run_suite(mojo_dir: Path, lib_file: Path, service_file: Path) -> None:
    if not (mojo_dir / "oxi_auth_verify.mojo").is_file():
        raise RuntimeError(f"missing staged Mojo module at {mojo_dir / 'oxi_auth_verify.mojo'}")
    if not lib_file.is_file():
        raise RuntimeError(f"missing shared library at {lib_file}")
    if shutil.which("mojo") is None:
        raise RuntimeError("`mojo` not found on PATH")
    if shutil.which("openssl") is None:
        raise RuntimeError("`openssl` not found on PATH")

    with tempfile.TemporaryDirectory(prefix="oxi-auth-verify-mojo-e2e-") as tmp:
        workdir = Path(tmp)
        ca_cert, leaf_cert, leaf_key = generate_tls_pki(workdir)
        k1 = Ed25519Signer("k1", workdir)
        k2 = Ed25519Signer("k2", workdir)
        rogue = Ed25519Signer("rogue-1", workdir)

        state = MockAuthState([k1])
        auth_server, auth_port, _ = start_mock_auth_server(state, leaf_cert, leaf_key)
        try:
            service_port = reserve_free_port()
            env = os.environ.copy()
            env.update(
                {
                    "PORT": str(service_port),
                    "AUTH_ISSUER": ISSUER,
                    "AUTH_AUDIENCE": AUDIENCE,
                    "AUTH_JWKS_URL": f"https://127.0.0.1:{auth_port}/v1/auth/.well-known/jwks.json",
                    "AUTH_CA_CERT": str(ca_cert),
                    "AUTH_ME_URL": f"https://127.0.0.1:{auth_port}/v1/auth/me",
                    "OXI_AUTH_VERIFY_LIB": str(lib_file),
                }
            )
            proc = subprocess.Popen(
                ["mojo", "run", "-I", str(mojo_dir), str(service_file)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                wait_for_healthz(service_port, proc)

                # 1. Valid interactive token signed by k1 -> 200 OK with expected JSON claims.
                tok_k1 = k1.sign_jwt(make_interactive_payload())
                status, ct, body = http_get(
                    service_port,
                    "/protected",
                    {"Authorization": f"Bearer {tok_k1}"},
                )
                if status != 200 or "application/json" not in ct:
                    raise AssertionError(
                        f"valid k1 token: expected 200 JSON, got {status} {ct!r} {body!r}"
                    )
                claims = json.loads(body.decode("utf-8"))
                expected = {
                    "sub": USER_SUB,
                    "tenant_id": TENANT_ID,
                    "place_id": PLACE_ID,
                    "principal_kind": "interactive",
                }
                if claims != expected:
                    raise AssertionError(f"valid k1 claims mismatch: {claims!r} != {expected!r}")

                # 2. Missing / malformed Authorization header -> 401 JSON.
                assert_401_json(*http_get(service_port, "/protected"), "missing header")
                assert_401_json(
                    *http_get(service_port, "/protected", {"Authorization": "Basic dXNlcjpwYXNz"}),
                    "non-bearer header",
                )
                assert_401_json(
                    *http_get(service_port, "/protected", {"Authorization": "Bearer "}),
                    "empty bearer token",
                )

                # 3. Corrupted, expired, wrong-audience, wrong-issuer, and foreign-key tokens -> 401 JSON
                #    without leaking internal reason names to the client.
                assert_401_json(
                    *http_get(service_port, "/protected", {"Authorization": "Bearer not.a.jwt"}),
                    "corrupted jwt",
                    forbidden_substrings=("token_encoding", "header_json"),
                )
                tok_expired = k1.sign_jwt(
                    make_interactive_payload(iat_offset=-300, exp_offset=-120)
                )
                assert_401_json(
                    *http_get(
                        service_port,
                        "/protected",
                        {"Authorization": f"Bearer {tok_expired}"},
                    ),
                    "expired jwt",
                    forbidden_substrings=("expired",),
                )
                tok_wrong_aud = k1.sign_jwt(
                    make_interactive_payload(audience="https://other-api.example.test")
                )
                assert_401_json(
                    *http_get(
                        service_port,
                        "/protected",
                        {"Authorization": f"Bearer {tok_wrong_aud}"},
                    ),
                    "wrong audience jwt",
                    forbidden_substrings=("aud_mismatch",),
                )
                tok_foreign = rogue.sign_jwt(make_interactive_payload())
                assert_401_json(
                    *http_get(
                        service_port,
                        "/protected",
                        {"Authorization": f"Bearer {tok_foreign}"},
                    ),
                    "foreign key jwt",
                    forbidden_substrings=("key_unknown", "rogue-1"),
                )

                # 4. Hot key rotation (simulating SIGHUP) WITHOUT restarting the Mojo service!
                state.rotate_add(k2)
                tok_k2 = k2.sign_jwt(make_interactive_payload())
                status, ct, body = http_get(
                    service_port,
                    "/protected",
                    {"Authorization": f"Bearer {tok_k2}"},
                )
                if status != 200 or "application/json" not in ct:
                    raise AssertionError(
                        f"rotated k2 token: expected 200 JSON without restart, "
                        f"got {status} {ct!r} {body!r}"
                    )
                if json.loads(body.decode("utf-8")) != expected:
                    raise AssertionError(f"rotated k2 claims mismatch: {body!r}")

                # Old k1 token remains valid while k1 is still published in JWKS.
                status, _, _ = http_get(
                    service_port,
                    "/protected",
                    {"Authorization": f"Bearer {tok_k1}"},
                )
                if status != 200:
                    raise AssertionError(f"existing k1 token after rotation failed: {status}")

                # 5. Service token (optional place_id absent -> "").
                tok_svc = k2.sign_jwt(make_service_payload())
                status, ct, body = http_get(
                    service_port,
                    "/protected",
                    {"Authorization": f"Bearer {tok_svc}"},
                )
                if status != 200 or "application/json" not in ct:
                    raise AssertionError(f"service token failed: {status} {body!r}")
                expected_svc = {
                    "sub": "service:worker-1",
                    "tenant_id": TENANT_ID,
                    "place_id": "",
                    "principal_kind": "service",
                }
                if json.loads(body.decode("utf-8")) != expected_svc:
                    raise AssertionError(f"service token claims mismatch: {body!r}")

                # 6. Live session revocation via AUTH_ME_URL (simulating POST /v1/auth/logout).
                state.revoke_session(SESSION_ID)
                assert_401_json(
                    *http_get(
                        service_port,
                        "/protected",
                        {"Authorization": f"Bearer {tok_k2}"},
                    ),
                    "revoked session jwt",
                )
            except Exception:
                stop_service(proc, check_rc=False)
                raise
            else:
                stop_service(proc, check_rc=True)

            # 7. Verify local-only mode when AUTH_ME_URL is unset.
            local_port = reserve_free_port()
            local_env = os.environ.copy()
            local_env.pop("AUTH_ME_URL", None)
            local_env.update(
                {
                    "PORT": str(local_port),
                    "AUTH_ISSUER": ISSUER,
                    "AUTH_AUDIENCE": AUDIENCE,
                    "AUTH_JWKS_URL": f"https://127.0.0.1:{auth_port}/v1/auth/.well-known/jwks.json",
                    "AUTH_CA_CERT": str(ca_cert),
                    "OXI_AUTH_VERIFY_LIB": str(lib_file),
                }
            )
            me_hits_before = state.me_hits
            proc_local = subprocess.Popen(
                ["mojo", "run", "-I", str(mojo_dir), str(service_file)],
                env=local_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                wait_for_healthz(local_port, proc_local)
                status, _, body = http_get(
                    local_port,
                    "/protected",
                    {"Authorization": f"Bearer {tok_k2}"},
                )
                if status != 200:
                    raise AssertionError(
                        f"local-only mode without AUTH_ME_URL failed: {status} {body!r}"
                    )
                if state.me_hits != me_hits_before:
                    raise AssertionError("AUTH_ME_URL was called even though it was unset")
            except Exception:
                stop_service(proc_local, check_rc=False)
                raise
            else:
                stop_service(proc_local, check_rc=True)

            print(
                "Mojo protected_service E2E test passed: "
                f"TLS 1.3 JWKS ({state.jwks_hits} fetches), hot key rotation, "
                f"revocation ({state.me_hits} /me checks), and local-only mode."
            )
        finally:
            auth_server.shutdown()
            auth_server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="E2E test for Mojo protected_service")
    parser.add_argument("--mojo-dir", required=True, type=Path)
    parser.add_argument("--lib", required=True, type=Path)
    parser.add_argument(
        "--service",
        type=Path,
        default=Path(__file__).resolve().parent / "protected_service.mojo",
    )
    args = parser.parse_args()
    run_suite(args.mojo_dir.resolve(), args.lib.resolve(), args.service.resolve())


if __name__ == "__main__":
    main()
