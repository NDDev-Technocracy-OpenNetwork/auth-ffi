"""Verifies Ed25519 and ML-DSA access tokens.

It follows the access token contract, version 3:
https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md

An accepted token says who is calling. It does not say what the caller may do or whether the
session was revoked a minute ago: ask the auth service about that.
"""

import asyncio
import ssl
import time
from collections.abc import Collection
from functools import partial
from typing import NotRequired, Required, TypedDict, Unpack

from ._fields import Refused, is_integer, is_uuid
from ._keys import BadKeySet, PublicKey, parse_key_set
from ._source import KeySource, KeysUnavailable, build_tls_context, fetch_from, is_allowed_address
from ._token import (
    PRINCIPAL_KINDS,
    Claims,
    Policy,
    is_signed_by,
    open_envelope,
    read_claims,
)

__all__ = ["Claims", "KeysUnavailable", "Refused", "Settings", "Verifier", "build_tls_context"]


class Settings(TypedDict):
    """The settings of a :class:`Verifier`. Leave out what is not needed, do not give ``None``."""

    issuer: Required[str]
    audience: Required[str]
    allowed_principal_kinds: Required[Collection[str]]
    required_tenant_id: NotRequired[str]
    required_place_id: NotRequired[str]
    clock_skew_secs: NotRequired[int]
    max_token_lifetime_secs: NotRequired[int]
    jwks: NotRequired[str]
    jwks_uri: NotRequired[str]
    ca_cert: NotRequired[str]
    tls_ca_pem: NotRequired[str]
    jwks_refresh_interval_secs: NotRequired[int]
    jwks_hard_ttl_secs: NotRequired[int]
    unknown_kid_refresh_cooldown_secs: NotRequired[int]


class Verifier:
    """Checks access tokens. One verifier serves all threads and tasks."""

    def __init__(self, **settings: Unpack[Settings]) -> None:
        """Refuse settings that are not understood. This does not use the network."""
        _check(settings)
        self._policy = Policy(
            issuer=settings["issuer"],
            audience=settings["audience"],
            allowed_principal_kinds=frozenset(settings["allowed_principal_kinds"]),
            required_tenant_id=settings.get("required_tenant_id"),
            required_place_id=settings.get("required_place_id"),
            clock_skew_secs=settings.get("clock_skew_secs", 30),
            max_token_lifetime_secs=settings.get("max_token_lifetime_secs", 3600),
        )
        hard_ttl = settings.get("jwks_hard_ttl_secs", 3600)
        self._keys: dict[str, PublicKey] = {}
        self._source: KeySource | None = None
        if "jwks" in settings:
            try:
                self._keys = parse_key_set(settings["jwks"].encode()).keys
            except BadKeySet as error:
                message = f"jwks: {error}"
                raise ValueError(message) from None
        if "jwks_uri" in settings:
            try:
                tls_context = build_tls_context(
                    ca_cert=settings.get("ca_cert"),
                    ca_pem=settings.get("tls_ca_pem"),
                )
            except (OSError, ssl.SSLError, ValueError) as error:
                message = f"tls: {error}"
                raise ValueError(message) from None
            self._source = KeySource(
                partial(fetch_from, settings["jwks_uri"], tls_context=tls_context),
                refresh_interval=settings.get("jwks_refresh_interval_secs", min(300, hard_ttl)),
                hard_ttl=hard_ttl,
                cooldown=settings.get("unknown_kid_refresh_cooldown_secs", 30),
            )

    def verify(self, token: str) -> Claims:
        """Say who is calling, or raise :class:`Refused` or :class:`KeysUnavailable`.

        It uses the keys it has and loads new ones in the background. It only waits for the
        network when there are no usable keys: on the first call, or after a long time without
        calls. It waits for one load and not longer than 5 seconds. In asynchronous code use
        :meth:`verify_async`.
        """
        keys = self._keys if self._source is None else self._source.wait()
        return self._finish(token, keys)

    async def verify_async(self, token: str) -> Claims:
        """Do the same as :meth:`verify` without ever stopping the event loop."""
        keys = self._keys
        if self._source is not None:
            keys = self._source.usable() or await asyncio.to_thread(self._source.wait)
        return self._finish(token, keys)

    def _finish(self, token: str, keys: dict[str, PublicKey]) -> Claims:
        envelope = open_envelope(token)
        key = keys.get(envelope.kid)
        if key is None:
            if self._source is not None:
                self._source.refresh()
            raise Refused("key_unknown")
        if not is_signed_by(envelope, key):
            raise Refused("signature")
        return read_claims(envelope, self._policy, int(time.time()))


def _check(settings: Settings) -> None:
    """Refuse a setting that is unknown, missing or wrong: it could switch a check off."""

    def require(condition: object, message: str) -> None:
        if not condition:
            raise ValueError(message)

    unknown = settings.keys() - Settings.__annotations__.keys()
    require(not unknown, f"unknown settings: {', '.join(sorted(unknown))}")
    for name in ("issuer", "audience", "jwks", "jwks_uri", "ca_cert", "tls_ca_pem"):
        if name in settings or name in Settings.__required_keys__:
            value = settings.get(name)
            require(isinstance(value, str) and value, f"{name} must be a string that is not empty")
    require(
        not ("ca_cert" in settings and "tls_ca_pem" in settings),
        "give at most one of ca_cert and tls_ca_pem",
    )
    kinds = settings.get("allowed_principal_kinds")
    require(kinds and not isinstance(kinds, str), "allowed_principal_kinds must be a list")
    wrong = set(kinds or ()) - set(PRINCIPAL_KINDS)
    require(not wrong, f"unknown principal kinds: {wrong}")
    for name in ("required_tenant_id", "required_place_id"):
        require(name not in settings or is_uuid(settings[name]), f"{name} must be a lowercase UUID")

    hard_ttl = settings.get("jwks_hard_ttl_secs", 3600)
    for name, lowest, highest in (
        ("clock_skew_secs", 0, 300),
        ("max_token_lifetime_secs", 1, 3600),
        ("jwks_hard_ttl_secs", 1, 86400),
        ("jwks_refresh_interval_secs", 1, hard_ttl),
        ("unknown_kid_refresh_cooldown_secs", 30, 3600),
    ):
        if name in settings:
            value = settings[name]
            fits = is_integer(value) and lowest <= value <= highest
            require(fits, f"{name} must be an integer from {lowest} to {highest}")
    require(("jwks" in settings) != ("jwks_uri" in settings), "give either jwks or jwks_uri")
    require(
        "jwks_uri" not in settings or is_allowed_address(settings["jwks_uri"]),
        "jwks_uri must be an https address",
    )
    require(
        "jwks_uri" in settings or ("ca_cert" not in settings and "tls_ca_pem" not in settings),
        "ca_cert and tls_ca_pem require jwks_uri",
    )
