"""Holds the current keys and loads new ones over strict TLS 1.3."""

import contextlib
import http.client
import ipaddress
import logging
import math
import os
import random
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import IO, override

from ._keys import MAX_KEY_SET_BYTES, BadKeySet, KeySet, PublicKey, parse_key_set

_FETCH_TIMEOUT_SECS = 5.0
_READ_CHUNK_BYTES = 65536
# The longest pause after failed loads, without its random part.
_MAX_PAUSE_SECS = 30
_MAX_DOUBLINGS = 5
_PEM_MARKER = "-----BEGIN "
_PREFERRED_TLS_GROUPS = "X25519MLKEM768:X25519:prime256v1:secp384r1"
_random = random.SystemRandom()
_log = logging.getLogger("oxi_auth_verify")


class KeysUnavailable(Exception):
    """There are no usable keys, so nothing is known about the token. Answer with HTTP 503."""


def pause_after(failures: int) -> float:
    """Return at least 1, 2, 4, 8, 16 and then 30 seconds.

    The random part of up to 20 percent keeps many verifiers from coming at the same moment.
    """
    pause = min(2 ** min(failures - 1, _MAX_DOUBLINGS), _MAX_PAUSE_SECS)
    return pause * _random.uniform(1, 1.2)


def build_tls_context(
    *,
    ca_cert: str | os.PathLike[str] | None = None,
    ca_pem: str | None = None,
) -> ssl.SSLContext:
    """Build a strict TLS 1.3 SSL context, optionally trusting a custom CA.

    If neither ``ca_cert`` nor ``ca_pem`` is passed, falls back to the ``AUTH_CA_CERT``
    environment variable (file path or inline PEM).
    """
    if ca_cert is not None and ca_pem is not None:
        raise ValueError("give at most one of ca_cert and tls_ca_pem")

    custom = False
    if ca_cert is None and ca_pem is None:
        env_ca = os.environ.get("AUTH_CA_CERT")
        if env_ca:
            if _PEM_MARKER in env_ca:
                ca_pem = env_ca
            else:
                ca_cert = env_ca

    if ca_cert is not None:
        ca_text = os.fspath(ca_cert)
        if _PEM_MARKER in ca_text:
            context = ssl.create_default_context(cadata=ca_text)
        else:
            context = ssl.create_default_context(cafile=ca_text)
        custom = True
    elif ca_pem is not None:
        context = ssl.create_default_context(cadata=ca_pem)
        custom = True
    else:
        context = ssl.create_default_context()

    if custom and not context.get_ca_certs():
        raise ValueError("custom CA bundle contains no certificates")

    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    set_groups = getattr(context, "set_groups", None)
    if callable(set_groups):
        with contextlib.suppress(ssl.SSLError, ValueError):
            set_groups(_PREFERRED_TLS_GROUPS)
    return context


class KeySource:
    """Loads keys in a thread, one load at a time.

    An unknown key id starts a load at most once per cooldown, and after a failed load there is a
    growing pause.
    """

    def __init__(
        self,
        fetch: Callable[[], bytes],
        *,
        refresh_interval: float,
        hard_ttl: float,
        cooldown: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``fetch`` gets the text of the key set. The other settings are in seconds."""
        self._fetch = fetch
        self._refresh_interval = refresh_interval
        self._hard_ttl = hard_ttl
        self._cooldown = cooldown
        self._clock = clock
        self._lock = threading.Lock()
        self._set: KeySet | None = None
        self._loaded_at = 0.0
        self._finished_at = -math.inf
        self._failures = 0
        self._pause = 0.0
        self._loader: threading.Thread | None = None

    def usable(self) -> dict[str, PublicKey] | None:
        """Return the keys without waiting. Old ones are loaded again in the background."""
        with self._lock:
            if self._is_older_than(self._refresh_interval):
                self._start_load(self._pause)
            return self._current()

    def wait(self) -> dict[str, PublicKey]:
        """Return the keys, or wait for one load if there are none."""
        with self._lock:
            if self._is_older_than(self._refresh_interval):
                self._start_load(self._pause)
            keys = self._current()
            loader = self._loader
        if keys is None and loader is not None:
            loader.join(_FETCH_TIMEOUT_SECS)
            with self._lock:
                keys = self._current()
        if keys is None:
            raise KeysUnavailable("access token keys are unavailable")
        return keys

    def refresh(self) -> None:
        """Load in the background: a token named a key that is not among them."""
        with self._lock:
            self._start_load(self._cooldown)

    def _current(self) -> dict[str, PublicKey] | None:
        if self._set is None or self._is_older_than(self._hard_ttl):
            return None
        return self._set.keys

    def _is_older_than(self, age: float) -> bool:
        return self._set is None or self._clock() - self._loaded_at >= age

    def _start_load(self, pause: float) -> None:
        now = self._clock()
        if now - self._finished_at < max(pause, self._pause):
            return
        # A thread does not survive a fork, and then it is not alive in the new process.
        if self._loader is not None and self._loader.is_alive():
            return
        self._loader = threading.Thread(target=self._load, args=(now,), daemon=True)
        self._loader.start()

    def _load(self, started_at: float) -> None:
        following, reason = None, "unexpected error"
        try:
            following = parse_key_set(self._fetch())
        except BadKeySet as error:
            reason = str(error)
        except (OSError, http.client.HTTPException) as error:
            reason = f"jwks_unreachable: {error}"
        finally:
            # An error that nobody expected must lead to a pause too.
            self._finish_load(following, reason, started_at)

    def _finish_load(self, following: KeySet | None, reason: str, started_at: float) -> None:
        with self._lock:
            if following and self._set and not self._set.may_be_replaced_by(following):
                following, reason = None, "jwks_generation"
            self._finished_at = self._clock()
            if following:
                self._set, self._loaded_at = following, started_at
                self._failures, self._pause = 0, 0.0
                return
            self._failures += 1
            self._pause = pause_after(self._failures)
        _log.warning("access token keys were not updated: %s", reason)


def is_allowed_address(address: str) -> bool:
    """Accept https, and plain http only on this machine."""
    try:
        parsed = urllib.parse.urlsplit(address)
        host = parsed.hostname
    except ValueError:
        return False
    if not host or parsed.username is not None:
        return False
    return parsed.scheme == "https" or (parsed.scheme == "http" and _is_this_machine(host))


def _is_this_machine(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    @override
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> None:
        """Return nothing, so the redirect becomes an error."""


def _declared_content_length(header: str | None) -> int | None:
    if header is None:
        return None
    text = header.strip()
    if not text.isascii() or not text.isdigit():
        return None
    return int(text)


def _set_socket_timeout(response: object, remaining: float) -> None:
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if isinstance(sock, socket.socket):
        sock.settimeout(remaining)


def fetch_from(
    address: str,
    timeout: float = _FETCH_TIMEOUT_SECS,
    *,
    ca_cert: str | os.PathLike[str] | None = None,
    ca_pem: str | None = None,
    tls_context: ssl.SSLContext | None = None,
) -> bytes:
    """Download the key set over strict TLS 1.3.

    The timeout also limits a server that sends one byte at a time.
    """
    context = (
        tls_context
        if tls_context is not None
        else build_tls_context(ca_cert=ca_cert, ca_pem=ca_pem)
    )
    opener = urllib.request.build_opener(
        _NoRedirects,
        urllib.request.HTTPSHandler(context=context),
    )
    deadline = time.monotonic() + timeout
    limit = MAX_KEY_SET_BYTES + 1
    data = bytearray()
    try:
        response = opener.open(address, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if response.status != http.HTTPStatus.OK:
            raise OSError(f"HTTP status {response.status}")
        declared = _declared_content_length(response.headers.get("Content-Length"))
        if declared is not None and declared > MAX_KEY_SET_BYTES:
            raise OSError("the answer is longer than a key set")
        # One byte over the limit is enough for rule S1 to refuse the set.
        while len(data) < limit:
            remaining_secs = deadline - time.monotonic()
            if remaining_secs <= 0:
                raise TimeoutError("the key set takes too long")
            _set_socket_timeout(response, remaining_secs)
            chunk = response.read1(min(_READ_CHUNK_BYTES, limit - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("the key set takes too long")
    return bytes(data)
