"""Every token and key set of the shared Contract v3 test vectors."""

import base64
import dataclasses
import json
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from nacl.signing import SigningKey

from oxi_auth_verify import Refused, Verifier
from oxi_auth_verify._keys import BadKeySet, parse_key_set
from oxi_auth_verify._mldsa import PARAMS, MlDsaVerifier

VECTORS = Path(__file__).parents[3] / "vectors"
JWKS = (VECTORS / "jwks.json").read_text()
TOKENS = json.loads((VECTORS / "tokens.json").read_text())
KEY_SETS = json.loads((VECTORS / "jwks-cases.json").read_text())
SETTINGS: Any = TOKENS["policies"]["default"]


@pytest.fixture(autouse=True)
def _clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("time.time", lambda: TOKENS["now"])


def test_there_are_vectors() -> None:
    assert TOKENS["contract_version"] == KEY_SETS["contract_version"] == 3
    assert len(TOKENS["tokens"]) == 382
    assert KEY_SETS["key_sets"]
    assert KEY_SETS["replacements"]


@pytest.mark.parametrize("case", TOKENS["tokens"], ids=lambda case: case["name"])
def test_token(case: Any) -> None:
    verifier = Verifier(jwks=JWKS, **TOKENS["policies"][case["policy"]])
    if not case["accept"]:
        with pytest.raises(Refused) as refused:
            verifier.verify(case["token"])
        assert refused.value.reason == case["reason"], case["why"]
        assert str(refused.value) == "invalid token"
        return
    claims = dataclasses.asdict(verifier.verify(case["token"]))
    given = {name: value for name, value in claims.items() if value is not None}
    given |= {"scopes": list(claims["scopes"]), "amr": list(claims["amr"])}
    assert given == case["claims"], case["why"]


@pytest.mark.parametrize("case", KEY_SETS["key_sets"], ids=lambda case: case["name"])
def test_key_set(case: Any) -> None:
    if case["accept"]:
        assert set(parse_key_set(case["jwks"].encode()).keys) == set(case["kids"]), case["why"]
        return
    with pytest.raises(BadKeySet) as refused:
        parse_key_set(case["jwks"].encode())
    assert str(refused.value) == case["reason"], case["why"]


@pytest.mark.parametrize("case", KEY_SETS["replacements"], ids=lambda case: case["name"])
def test_replacement(case: Any) -> None:
    current, following = (parse_key_set(case[name].encode()) for name in ("current", "next"))
    assert current.may_be_replaced_by(following) == case["accept"], case["why"]


def test_any_changed_character_spoils_a_token() -> None:
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    token = TOKENS["tokens"][0]["token"]
    verifier.verify(token)
    for i, letter in enumerate(token):
        changed = token[:i] + ("B" if letter == "A" else "A") + token[i + 1 :]
        with pytest.raises(Refused):
            verifier.verify(changed)


def test_mldsa_hint_malleability_is_rejected() -> None:
    key_set = parse_key_set(JWKS.encode())
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}
    for case_name, alg, kid in (
        ("person_mldsa44", "ML-DSA-44", "mldsa44-1"),
        ("person_mldsa65", "ML-DSA-65", "mldsa65-1"),
    ):
        token = by_name[case_name]
        header_b64, payload_b64, sig_b64 = token.split(".")
        signed = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = bytearray(base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4)))
        key = key_set.keys[kid]
        verifier = MlDsaVerifier(alg, key.raw)
        assert verifier.verify(signed, bytes(sig))

        params = PARAMS[alg]
        hint_start = len(sig) - (params.omega + params.k)
        # Non-zero trailing byte past the final hint count must be rejected.
        trailing = bytearray(sig)
        last_count = trailing[-1]
        if last_count < params.omega:
            trailing[hint_start + params.omega - 1] = 1
            assert not verifier.verify(signed, bytes(trailing))
        # Out-of-range hint count (> omega) must be rejected.
        bad_limit = bytearray(sig)
        bad_limit[-1] = params.omega + 1
        assert not verifier.verify(signed, bytes(bad_limit))
        # Decreasing hint count between polynomials must be rejected.
        decreasing = bytearray(sig)
        decreasing[-params.k] = 1
        decreasing[-params.k + 1] = 0
        assert not verifier.verify(signed, bytes(decreasing))


def test_jwks_rejects_non_finite_and_overflowing_numbers() -> None:
    base_key = (
        '{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}'
    )
    bad_literals = ("1e400", "-1e400", "Infinity", "-Infinity", "NaN", "9" * 400)
    for literal in bad_literals:
        jwks = f'{{"note":{literal},"keys":[{base_key}]}}'
        with pytest.raises(BadKeySet) as err:
            parse_key_set(jwks.encode())
        assert str(err.value) == "jwks_json", literal


def test_service_tenant_and_time_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    by_name = {case["name"]: case["token"] for case in TOKENS["tokens"]}
    service_token = by_name["service"]
    person_token = by_name["person"]

    matching = Verifier(
        jwks=JWKS,
        required_tenant_id="0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
        **SETTINGS,
    )
    assert matching.verify(service_token).principal_kind == "service"

    mismatching = Verifier(
        jwks=JWKS,
        required_tenant_id="0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b02",
        **SETTINGS,
    )
    with pytest.raises(Refused) as refused:
        mismatching.verify(service_token)
    assert refused.value.reason == "tenant_id_mismatch"

    # Freshly signed service token without tenant_id must fail with tenant_id_missing.
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    key = SigningKey(bytes([0x42] * 32))
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "svc-test-1",
        "x": b64(bytes(key.verify_key)),
    }
    local_jwks = json.dumps({"keys": [jwk]})
    header_json = json.dumps(
        {"alg": "EdDSA", "typ": "at+jwt", "kid": "svc-test-1"},
        separators=(",", ":"),
    )
    header = b64(header_json.encode())
    base_claims: dict[str, Any] = {
        "iss": "https://issuer.example.test",
        "aud": "https://api.example.test",
        "sub": "service:worker",
        "client_id": "worker",
        "jti": "01a29c49-73a1-711e-b277-d8afbb4b2522",
        "token_use": "access",
        "principal_kind": "service",
        "scopes": ["metrics:read"],
        "iat": 1799999990,
        "nbf": 1799999990,
        "exp": 1800000900,
    }

    def sign(payload: dict[str, Any]) -> str:
        encoded = b64(json.dumps(payload, separators=(",", ":")).encode())
        signing_input = f"{header}.{encoded}"
        signature = b64(key.sign(signing_input.encode("ascii")).signature)
        return f"{signing_input}.{signature}"

    local = Verifier(jwks=local_jwks, **SETTINGS)
    with_tenant = sign({**base_claims, "tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"})
    assert local.verify(with_tenant).principal_kind == "service"
    with pytest.raises(Refused) as missing:
        local.verify(sign(base_claims))
    assert missing.value.reason == "tenant_id_missing"

    # Exact exp/nbf/iat boundaries at clock_skew_secs 0 and 30, plus > 8 KiB and empty tokens.
    def clock_at(value: int) -> Callable[[], int]:
        return lambda: value

    nbf, exp = 1799999990, 1800000900
    for policy_name, at, want in (
        ("no_tolerance", nbf - 1, "iat_in_future"),
        ("no_tolerance", nbf, None),
        ("no_tolerance", exp - 1, None),
        ("no_tolerance", exp, "expired"),
        ("default", nbf - 31, "iat_in_future"),
        ("default", nbf - 30, None),
        ("default", exp + 29, None),
        ("default", exp + 30, "expired"),
    ):
        monkeypatch.setattr("time.time", clock_at(at))
        verifier = Verifier(jwks=JWKS, **TOKENS["policies"][policy_name])
        if want is None:
            assert verifier.verify(person_token).kid == "access-1"
        else:
            with pytest.raises(Refused) as err:
                verifier.verify(person_token)
            assert err.value.reason == want

    default_verifier = Verifier(jwks=JWKS, **SETTINGS)
    for bad in ("", "a" * 8193):
        with pytest.raises(Refused) as err:
            default_verifier.verify(bad)
        assert err.value.reason == "token_size"


def _local_signer() -> tuple[Verifier, Callable[[dict[str, Any], dict[str, Any]], str]]:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    key = SigningKey(bytes([0x42] * 32))
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "svc-test-1",
        "x": b64(bytes(key.verify_key)),
    }
    verifier = Verifier(jwks=json.dumps({"keys": [jwk]}), **SETTINGS)

    def sign(header: dict[str, Any], payload: dict[str, Any]) -> str:
        enc_h = b64(json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        enc_p = b64(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{enc_h}.{enc_p}"
        signature = b64(key.sign(signing_input.encode("ascii")).signature)
        return f"{signing_input}.{signature}"

    return verifier, sign


def test_oversized_tokens_are_refused_before_decode_or_allocation() -> None:
    verifier = Verifier(jwks=JWKS, **SETTINGS)
    raw_hdr = b'{"alg":"EdDSA","typ":"at+jwt","kid":"unknown-kid"}'
    unknown_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
    huge_4m = "a" * (4 * 1024 * 1024)
    cases = (
        "a" * 65_536,
        huge_4m,
        f"{unknown_hdr}.{'!' * 65_536}.sig",
        "\u00e9" * 4097,
    )
    for bad in cases:
        with pytest.raises(Refused) as err:
            verifier.verify(bad)
        assert err.value.reason == "token_size"

    # A 4 MiB token must be rejected in O(1) before UTF-8 encoding or splitting allocates a copy.
    tracemalloc.start()
    try:
        with pytest.raises(Refused) as err:
            verifier.verify(huge_4m)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert err.value.reason == "token_size"
    assert peak < 65_536


def test_rfc7515_and_rfc8725_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    verifier, sign = _local_signer()
    std_header: dict[str, Any] = {"alg": "EdDSA", "typ": "at+jwt", "kid": "svc-test-1"}
    base_claims: dict[str, Any] = {
        "iss": "https://issuer.example.test",
        "aud": "https://api.example.test",
        "sub": "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
        "client_id": "web",
        "jti": "01a29c49-73a1-711e-b277-d8afbb4b2522",
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
        "place_id": "2c4e6a80-1357-49bd-a246-8ace01234567",
        "sid": "sess-1",
        "membership_ver": 1,
        "auth_time": 1800000000,
        "iat": 1800000000,
        "nbf": 1800000060,
        "exp": 1800000900,
    }

    def clock_at(value: int) -> Callable[[], int]:
        return lambda: value

    # Independent iat / nbf / exp skew boundaries at default clock_skew_secs = 30.
    skew_token = sign(std_header, base_claims)
    for at, want in (
        (1799999969, "iat_in_future"),
        (1799999970, "nbf_in_future"),
        (1800000029, "nbf_in_future"),
        (1800000030, None),
        (1800000929, None),
        (1800000930, "expired"),
    ):
        monkeypatch.setattr("time.time", clock_at(at))
        if want is None:
            assert verifier.verify(skew_token).kid == "svc-test-1"
        else:
            with pytest.raises(Refused) as err:
                verifier.verify(skew_token)
            assert err.value.reason == want

    # Independent auth_time skew boundary (30s accepted, 31s refused).
    auth_time_claims = {**base_claims, "nbf": 1800000000, "auth_time": 1800000060}
    auth_time_token = sign(std_header, auth_time_claims)
    monkeypatch.setattr("time.time", clock_at(1800000029))
    with pytest.raises(Refused) as err:
        verifier.verify(auth_time_token)
    assert err.value.reason == "auth_time_in_future"
    monkeypatch.setattr("time.time", clock_at(1800000030))
    assert verifier.verify(auth_time_token).kid == "svc-test-1"

    # RFC 7515 crit, case-sensitive alg, malformed kid, exact iss, and strict lowercase UUIDs.
    monkeypatch.setattr("time.time", clock_at(1800000060))
    refused_cases = (
        (sign({**std_header, "crit": ["exp"]}, base_claims), "header_fields"),
        (sign({**std_header, "alg": "eddsa"}, base_claims), "header_alg"),
        (sign({**std_header, "alg": "EDDSA"}, base_claims), "header_alg"),
        (sign({**std_header, "alg": "ed25519"}, base_claims), "header_alg"),
        (sign({**std_header, "kid": ""}, base_claims), "header_kid"),
        (sign({**std_header, "kid": "a" * 65}, base_claims), "header_kid"),
        (sign({**std_header, "kid": "svc-\u00e9"}, base_claims), "header_kid"),
        (sign({**std_header, "kid": "svc-1\n"}, base_claims), "header_kid"),
        (sign({**std_header, "kid": "svc-1\u0000"}, base_claims), "header_kid"),
        (sign(std_header, {**base_claims, "iss": "https://issuer.example.test/"}), "iss_mismatch"),
        (sign(std_header, {**base_claims, "iss": "https://ISSUER.EXAMPLE.TEST"}), "iss_mismatch"),
        (
            sign(std_header, {**base_claims, "tenant_id": "0B9D6C1E-52F4-4C0A-8A57-1D3E5F7A9B01"}),
            "tenant_id_invalid",
        ),
        (
            sign(std_header, {**base_claims, "tenant_id": "0b9d6c1e52f44c0a8a571d3e5f7a9b01"}),
            "tenant_id_invalid",
        ),
        (
            sign(std_header, {**base_claims, "place_id": "2C4E6A80-1357-49BD-A246-8ACE01234567"}),
            "place_id_invalid",
        ),
        (
            sign(std_header, {**base_claims, "place_id": "2c4e6a80-1357-49bd-a246-8ace0123456z"}),
            "place_id_invalid",
        ),
    )
    for token, expected in refused_cases:
        with pytest.raises(Refused) as err:
            verifier.verify(token)
        assert err.value.reason == expected
