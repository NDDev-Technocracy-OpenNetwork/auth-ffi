"""Minimal HTTP service protected by ``oxi-auth-verify``.

Configuration uses the 6-environment-variable contract:
- ``PORT``: TCP port to listen on (default ``8080``).
- ``AUTH_ISSUER``: expected exact token issuer (required).
- ``AUTH_AUDIENCE``: expected exact token audience (required).
- ``AUTH_JWKS_URL``: HTTPS URL of the access-token JWKS endpoint (required).
- ``AUTH_CA_CERT``: optional path to a PEM CA bundle or inline PEM certificate.
- ``AUTH_ME_URL``: optional URL queried with the Bearer token to enforce live revocation.

Routes:
- ``GET /healthz`` -> ``200`` ``ok``
- ``GET /protected`` -> ``200`` JSON ``{sub, tenant_id, place_id, principal_kind}``
  or ``401`` JSON ``{error}`` (``503`` if keys or ``AUTH_ME_URL`` are unavailable).
"""

from __future__ import annotations

import http
import http.client
import ipaddress
import json
import logging
import os
import ssl
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Self, override

from oxi_auth_verify import KeysUnavailable, Refused, Verifier, build_tls_context

_DEFAULT_PORT = 8080
_MAX_PORT = 65535
_DEFAULT_REFRESH_SECS = 2
_ME_TIMEOUT_SECS = 5.0
_BEARER_PREFIX = "Bearer "
_REVOKED_STATUSES = (http.HTTPStatus.UNAUTHORIZED, http.HTTPStatus.FORBIDDEN)
_log = logging.getLogger("protected_service")


def _is_loopback(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_allowed_me_url(url: str) -> bool:
    """Allow https URLs, and plain http only on loopback."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname
    except ValueError:
        return False
    if not host or parsed.username is not None:
        return False
    return parsed.scheme == "https" or (parsed.scheme == "http" and _is_loopback(host))


@dataclass(frozen=True, slots=True)
class ServiceConfig:
    """Validated configuration read from the 6 environment variables."""

    port: int
    issuer: str
    audience: str
    jwks_url: str
    ca_cert: str | None = None
    me_url: str | None = None
    jwks_refresh_interval_secs: int = _DEFAULT_REFRESH_SECS

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Self:
        """Build configuration from ``env`` (defaults to ``os.environ``)."""
        source = os.environ if env is None else env
        raw_port = source.get("PORT", str(_DEFAULT_PORT)).strip()
        try:
            port = int(raw_port)
        except ValueError as error:
            message = f"invalid PORT: {raw_port!r}"
            raise ValueError(message) from error
        if not 0 <= port <= _MAX_PORT:
            message = f"PORT out of range: {port}"
            raise ValueError(message)

        issuer = source.get("AUTH_ISSUER", "").strip()
        audience = source.get("AUTH_AUDIENCE", "").strip()
        jwks_url = source.get("AUTH_JWKS_URL", "").strip()
        for name, value in (
            ("AUTH_ISSUER", issuer),
            ("AUTH_AUDIENCE", audience),
            ("AUTH_JWKS_URL", jwks_url),
        ):
            if not value:
                message = f"{name} is required"
                raise ValueError(message)

        ca_cert = source.get("AUTH_CA_CERT", "").strip() or None
        me_url = source.get("AUTH_ME_URL", "").strip() or None
        if me_url is not None and not _is_allowed_me_url(me_url):
            message = "AUTH_ME_URL must be an https address (or loopback http)"
            raise ValueError(message)
        return cls(
            port=port,
            issuer=issuer,
            audience=audience,
            jwks_url=jwks_url,
            ca_cert=ca_cert,
            me_url=me_url,
        )


def _extract_bearer(headers: Message[str, str]) -> str | None:
    """Require exactly one ``Authorization: Bearer <token>`` header."""
    values = headers.get_all("Authorization")
    if not values or len(values) != 1:
        return None
    header = values[0]
    if not header.startswith(_BEARER_PREFIX):
        return None
    token = header[len(_BEARER_PREFIX) :]
    return token if token and " " not in token else None


def _check_me(
    me_url: str,
    token: str,
    tls_context: ssl.SSLContext,
) -> http.HTTPStatus:
    """Query ``AUTH_ME_URL`` over strict TLS 1.3 without following redirects."""
    parsed = urllib.parse.urlsplit(me_url)
    host = parsed.hostname
    if host is None:
        return http.HTTPStatus.SERVICE_UNAVAILABLE
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    conn: http.client.HTTPConnection = (
        http.client.HTTPSConnection(
            host, parsed.port, timeout=_ME_TIMEOUT_SECS, context=tls_context
        )
        if parsed.scheme == "https"
        else http.client.HTTPConnection(host, parsed.port, timeout=_ME_TIMEOUT_SECS)
    )
    try:
        conn.request(
            "GET",
            target,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
        )
        response = conn.getresponse()
        response.read()
        if response.status == http.HTTPStatus.OK:
            return http.HTTPStatus.OK
        if response.status in _REVOKED_STATUSES:
            return http.HTTPStatus.UNAUTHORIZED
        return http.HTTPStatus.SERVICE_UNAVAILABLE
    except (OSError, http.client.HTTPException):
        return http.HTTPStatus.SERVICE_UNAVAILABLE
    finally:
        conn.close()


class ProtectedHTTPServer(ThreadingHTTPServer):
    """HTTP server carrying the shared :class:`Verifier` and optional revocation client."""

    allow_reuse_address = True

    def __init__(self, config: ServiceConfig) -> None:
        """Construct the verifier, TLS 1.3 context, and bind the listening socket."""
        self.config = config
        self.tls_context = build_tls_context(ca_cert=config.ca_cert)
        if config.ca_cert is not None:
            self.verifier = Verifier(
                issuer=config.issuer,
                audience=config.audience,
                allowed_principal_kinds=["interactive", "service"],
                jwks_uri=config.jwks_url,
                ca_cert=config.ca_cert,
                jwks_refresh_interval_secs=config.jwks_refresh_interval_secs,
            )
        else:
            self.verifier = Verifier(
                issuer=config.issuer,
                audience=config.audience,
                allowed_principal_kinds=["interactive", "service"],
                jwks_uri=config.jwks_url,
                jwks_refresh_interval_secs=config.jwks_refresh_interval_secs,
            )
        super().__init__(("127.0.0.1", config.port), _RequestHandler)


class _RequestHandler(BaseHTTPRequestHandler):
    def _app(self) -> ProtectedHTTPServer:
        if not isinstance(self.server, ProtectedHTTPServer):
            raise TypeError("unexpected HTTP server instance")
        return self.server

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_text(http.HTTPStatus.OK, "ok")
            return
        if self.path == "/protected":
            self._handle_protected()
            return
        self._send_json(http.HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _handle_protected(self) -> None:
        token = _extract_bearer(self.headers)
        if token is None:
            self._send_json(http.HTTPStatus.UNAUTHORIZED, {"error": "invalid_token"})
            return

        app = self._app()
        try:
            claims = app.verifier.verify(token)
        except Refused as refused:
            _log.info("token refused: %s", refused.reason)
            self._send_json(http.HTTPStatus.UNAUTHORIZED, {"error": "invalid_token"})
            return
        except KeysUnavailable:
            self._send_json(http.HTTPStatus.SERVICE_UNAVAILABLE, {"error": "keys_unavailable"})
            return

        if app.config.me_url is not None:
            me_status = _check_me(app.config.me_url, token, app.tls_context)
            if me_status == http.HTTPStatus.UNAUTHORIZED:
                self._send_json(http.HTTPStatus.UNAUTHORIZED, {"error": "invalid_token"})
                return
            if me_status != http.HTTPStatus.OK:
                self._send_json(http.HTTPStatus.SERVICE_UNAVAILABLE, {"error": "auth_unavailable"})
                return

        self._send_json(
            http.HTTPStatus.OK,
            {
                "sub": claims.sub,
                "tenant_id": claims.tenant_id,
                "place_id": claims.place_id,
                "principal_kind": claims.principal_kind,
            },
        )

    def _send_text(self, status: http.HTTPStatus, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: http.HTTPStatus, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @override
    def log_message(self, format: str, *args: object) -> None:
        _log.debug(format, *args)


def create_server(config: ServiceConfig | None = None) -> ProtectedHTTPServer:
    """Create a :class:`ProtectedHTTPServer` from ``config`` or environment variables."""
    resolved = ServiceConfig.from_env() if config is None else config
    return ProtectedHTTPServer(resolved)


def main() -> None:
    """Run the protected service until interrupted."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = create_server()
    _log.info("listening on http://127.0.0.1:%d", server.server_port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
