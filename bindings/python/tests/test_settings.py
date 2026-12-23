"""A verifier does not start with settings it does not understand."""

from typing import Any

import pytest
from test_vectors import JWKS

from oxi_auth_verify import Verifier
from oxi_auth_verify._source import is_allowed_address

GOOD: Any = {
    "issuer": "https://issuer.example.test",
    "audience": "https://api.example.test",
    "allowed_principal_kinds": ["interactive"],
    "jwks": JWKS,
}
GOOD_URI: Any = {
    "issuer": "https://issuer.example.test",
    "audience": "https://api.example.test",
    "allowed_principal_kinds": ["interactive"],
    "jwks_uri": "https://issuer.example.test/.well-known/jwks.json",
}
TENANT = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"


def test_good_settings() -> None:
    Verifier(**GOOD)
    Verifier(**GOOD, required_tenant_id=TENANT, clock_skew_secs=0)
    Verifier(**GOOD | {"allowed_principal_kinds": ["interactive", "service"]})


@pytest.mark.parametrize(
    "changes",
    [
        {"required_tenant": TENANT},
        {"required_tenant_id": None},
        {"required_tenant_id": ""},
        {"required_tenant_id": TENANT.upper()},
        {"required_place_id": None},
        {"required_place_id": "main"},
        {"issuer": ""},
        {"issuer": None},
        {"audience": ""},
        {"allowed_principal_kinds": []},
        {"allowed_principal_kinds": None},
        {"allowed_principal_kinds": ["person"]},
        {"allowed_principal_kinds": ["guest"]},
        {"allowed_principal_kinds": ["kiosk"]},
        {"allowed_principal_kinds": "interactive"},
        {"clock_skew_secs": -1},
        {"clock_skew_secs": 301},
        {"clock_skew_secs": True},
        {"clock_skew_secs": None},
        {"max_token_lifetime_secs": 0},
        {"max_token_lifetime_secs": 3601},
        {"jwks_hard_ttl_secs": 0},
        {"jwks_refresh_interval_secs": 3601},
        {"unknown_kid_refresh_cooldown_secs": 29},
        {"jwks_uri": "https://issuer.example.test/keys"},
        {"jwks": None},
        {"jwks": "{}"},
        {"ca_cert": "/etc/ssl/certs/auth-ca.pem"},
        {"tls_ca_pem": "-----BEGIN CERTIFICATE-----\n"},
    ],
    ids=str,
)
def test_bad_settings(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Verifier(**GOOD | changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"ca_cert": None},
        {"ca_cert": ""},
        {"ca_cert": "/nonexistent/ca-bundle.pem"},
        {"tls_ca_pem": None},
        {"tls_ca_pem": ""},
        {"tls_ca_pem": "not-a-pem"},
        {"ca_cert": "/etc/ssl/certs/auth-ca.pem", "tls_ca_pem": "-----BEGIN CERTIFICATE-----\n"},
    ],
    ids=str,
)
def test_bad_tls_settings(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Verifier(**GOOD_URI | changes)


@pytest.mark.parametrize("name", GOOD)
def test_required_settings(name: str) -> None:
    with pytest.raises(ValueError):
        Verifier(**{key: value for key, value in GOOD.items() if key != name})


@pytest.mark.parametrize(
    ("address", "allowed"),
    [
        ("https://auth.example.test/keys", True),
        ("http://127.0.0.1:8080/keys", True),
        ("http://localhost/keys", True),
        ("http://[::1]:8080/keys", True),
        ("http://auth.example.test/keys", False),
        ("http://localhost.example.test/keys", False),
        ("https://user:pass@example.test/keys", False),
        ("https:///keys", False),
        ("file:///etc/keys", False),
        ("https://[", False),
        ("", False),
    ],
)
def test_key_address(address: str, *, allowed: bool) -> None:
    assert is_allowed_address(address) == allowed
