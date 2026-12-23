"""Checks one token, rules T1 to T3, H1 to H4, K2, C1 to C15, D1 to D6 and P1 to P3."""

import re
from dataclasses import dataclass
from typing import TypeIs

from ._fields import (
    Refused,
    is_identifier,
    is_integer,
    is_list,
    is_text,
    is_uuid,
    optional,
    require,
    required,
)
from ._json import parse_object
from ._keys import KID, PublicKey, canonical_algorithm, decode_part

PRINCIPAL_KINDS = ("interactive", "service")

_MAX_TOKEN_BYTES = 8192
_MAX_SCOPES = 64
_PARTS = 3
_JKT_CHARS = 43
_JKT_BYTES = 32
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")


@dataclass(frozen=True, slots=True, kw_only=True)
class Claims:
    """Who is calling. An optional field that the token does not have is ``None``."""

    iss: str
    aud: str
    sub: str
    client_id: str
    jti: str
    token_use: str
    principal_kind: str
    tenant_id: str
    place_id: str | None
    sid: str | None
    membership_ver: int | None
    auth_time: int | None
    iat: int
    nbf: int
    exp: int
    scopes: tuple[str, ...]
    amr: tuple[str, ...]
    cnf_jkt: str | None = None
    kid: str


@dataclass(frozen=True, slots=True, kw_only=True)
class Policy:
    """What a token has to match, already checked."""

    issuer: str
    audience: str
    allowed_principal_kinds: frozenset[str]
    required_tenant_id: str | None
    required_place_id: str | None
    clock_skew_secs: int
    max_token_lifetime_secs: int


@dataclass(frozen=True, slots=True)
class Envelope:
    """A token whose text and header are in order. Nothing in it is trusted yet."""

    alg: str
    kid: str
    signed: bytes
    signature: bytes
    payload: bytes


def open_envelope(token: str) -> Envelope:
    """Check the text and the header (rules T1-T3, H1-H4)."""
    require(1 <= len(token) <= _MAX_TOKEN_BYTES, "token_size")
    raw = token.encode("utf-8", "surrogatepass")
    require(len(raw) <= _MAX_TOKEN_BYTES, "token_size")
    parts = token.split(".")
    require(len(parts) == _PARTS and all(parts), "token_format")
    decoded = [data for data in map(decode_part, parts) if data is not None]
    require(len(decoded) == _PARTS, "token_encoding")
    header, payload, signature = decoded

    fields = parse_object(header, compact=True)
    if fields is None:
        raise Refused("header_json")
    typ, alg, kid = (fields.get(name) for name in ("typ", "alg", "kid"))
    if not (len(fields) == _PARTS and is_text(typ) and is_text(alg) and is_text(kid)):
        raise Refused("header_fields")
    require(typ == "at+jwt", "header_typ")
    canonical_alg = canonical_algorithm(alg)
    if canonical_alg is None:
        raise Refused("header_alg")
    require(KID.fullmatch(kid), "header_kid")
    return Envelope(canonical_alg, kid, raw.rpartition(b".")[0], signature, payload)


def is_signed_by(envelope: Envelope, key: PublicKey) -> bool:
    """Rule K2: match key algorithm strictly and verify raw signature."""
    if key.algorithm != envelope.alg:
        return False
    return key.verify(envelope.signed, envelope.signature)


def read_claims(envelope: Envelope, policy: Policy, now: int) -> Claims:
    """Check the payload. Call it only after the signature was checked."""
    fields = parse_object(envelope.payload, compact=True)
    if fields is None:
        raise Refused("payload_json")

    iss = required(fields, "iss", is_text)
    require(iss == policy.issuer, "iss_mismatch")
    aud = required(fields, "aud", is_text)
    require(aud == policy.audience, "aud_mismatch")
    use = required(fields, "token_use", is_text)
    require(use == "access", "token_use_mismatch")
    kind = required(fields, "principal_kind", is_text)
    require(kind in PRINCIPAL_KINDS, "principal_kind_unknown")
    # The rules that depend on the kind.
    for_person = required if kind == "interactive" else optional
    for_service = required if kind == "service" else optional

    client_id = required(fields, "client_id", is_identifier)
    jti = required(fields, "jti", is_identifier)
    sub = required(fields, "sub", is_identifier)
    require(_subject_fits(kind, sub, client_id), "sub_kind_mismatch")
    tenant_id = required(fields, "tenant_id", is_uuid)
    place_id = for_person(fields, "place_id", is_uuid)
    require(kind != "service" or "sid" not in fields, "sid_forbidden")
    sid = for_person(fields, "sid", is_identifier)
    membership_ver = for_person(fields, "membership_ver", is_integer)
    scopes = for_service(fields, "scopes", _is_scopes)
    amr = optional(fields, "amr", _is_identifiers)
    auth_time = for_person(fields, "auth_time", is_integer)
    iat = required(fields, "iat", is_integer)
    nbf = required(fields, "nbf", is_integer)
    exp = required(fields, "exp", is_integer)
    cnf_jkt = _read_cnf_jkt(fields)

    latest, earliest = now + policy.clock_skew_secs, now - policy.clock_skew_secs
    require(iat <= nbf < exp, "time_order")
    require(exp - iat <= policy.max_token_lifetime_secs, "lifetime")
    require(iat <= latest, "iat_in_future")
    require(nbf <= latest, "nbf_in_future")
    require(exp > earliest, "expired")
    require(auth_time is None or auth_time <= latest, "auth_time_in_future")

    require(kind in policy.allowed_principal_kinds, "principal_kind_not_allowed")
    require(policy.required_tenant_id in (None, tenant_id), "tenant_id_mismatch")
    require(policy.required_place_id in (None, place_id), "place_id_mismatch")
    return Claims(
        iss=iss,
        aud=aud,
        sub=sub,
        client_id=client_id,
        jti=jti,
        token_use=use,
        principal_kind=kind,
        tenant_id=tenant_id,
        place_id=place_id,
        sid=sid,
        membership_ver=membership_ver,
        auth_time=auth_time,
        iat=iat,
        nbf=nbf,
        exp=exp,
        scopes=tuple(scopes or ()),
        amr=tuple(amr or ()),
        cnf_jkt=cnf_jkt,
        kid=envelope.kid,
    )


def _subject_fits(kind: str, sub: str, client_id: str) -> bool:
    """Rule C6."""
    if kind == "service":
        return sub == f"service:{client_id}"
    return not sub.startswith("service:")


def _read_cnf_jkt(fields: dict[str, object]) -> str | None:
    """Rule C15: optional ``{"jkt": "<43-char canonical base64url>"}`` with no unknown fields."""
    if "cnf" not in fields:
        return None
    cnf = fields["cnf"]
    if not isinstance(cnf, dict) or len(cnf) != 1 or "jkt" not in cnf:
        raise Refused("cnf_invalid")
    jkt = cnf["jkt"]
    if not isinstance(jkt, str) or len(jkt) != _JKT_CHARS:
        raise Refused("cnf_invalid")
    raw = decode_part(jkt)
    if raw is None or len(raw) != _JKT_BYTES:
        raise Refused("cnf_invalid")
    return jkt


def _is_scopes(value: object) -> TypeIs[list[str]]:
    return is_list(value, _is_scope) and len(value) <= _MAX_SCOPES


def _is_scope(value: object) -> bool:
    return is_text(value) and _SCOPE.fullmatch(value) is not None


def _is_identifiers(value: object) -> TypeIs[list[str]]:
    return is_list(value, is_identifier)
