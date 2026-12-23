"""Reads a set of public keys, rules S1 to S8 of the contract."""

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Self

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ._fields import is_integer
from ._json import parse_object
from ._mldsa import PARAMS as MLDSA_PARAMS
from ._mldsa import MlDsaVerifier

MAX_KEY_SET_BYTES = 262144
MAX_KEYS = 64
ED25519_ALGORITHM = "Ed25519"
ED25519_JWS_ALGORITHMS = ("EdDSA", "Ed25519")
MLDSA_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65")
ALGORITHMS = (*ED25519_JWS_ALGORITHMS, *MLDSA_ALGORITHMS)
KID = re.compile(r"[A-Za-z0-9._-]{1,64}")

_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
_ED25519_KEY_BYTES = 32
_ED25519_SIG_BYTES = 64
_PRIVATE_PARTS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"})
# The field and the constant of Ed25519.
_P = 2**255 - 19
_D = -121665 * pow(121666, -1, _P) % _P
# The heights of the points of small order: with such a key anybody can produce a signature.
_SMALL_ORDER = frozenset(
    {
        0,
        1,
        _P - 1,
        int.from_bytes(
            bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            "little",
        ),
        int.from_bytes(
            bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
            "little",
        ),
    }
)


def canonical_algorithm(name: str) -> str | None:
    """Map a JWS/JWK ``alg`` string to its canonical algorithm name."""
    if name in ED25519_JWS_ALGORITHMS:
        return ED25519_ALGORITHM
    if name in MLDSA_ALGORITHMS:
        return name
    return None


class BadKeySet(Exception):
    """The whole set is refused. The message is the reason from the contract."""


@dataclass(frozen=True, slots=True)
class PublicKey:
    """A validated Ed25519 or ML-DSA public key."""

    algorithm: str
    raw: bytes
    _ed25519: VerifyKey | None = field(default=None, repr=False, compare=False)
    _mldsa: MlDsaVerifier | None = field(default=None, repr=False, compare=False)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify ``signature`` over ``message`` for this key's algorithm."""
        if self._ed25519 is not None:
            if len(signature) != _ED25519_SIG_BYTES:
                return False
            try:
                self._ed25519.verify(message, signature)
            except BadSignatureError:
                return False
            return True
        if self._mldsa is not None:
            return self._mldsa.verify(message, signature)
        return False


@dataclass(frozen=True, slots=True)
class KeySet:
    """Checked public keys by their id."""

    keys: dict[str, PublicKey]
    generation: int | None

    def may_be_replaced_by(self, following: Self) -> bool:
        """Rule S8: keep an older edition of the set from coming back."""
        if self.generation is None:
            return True
        if following.generation is None:
            return False
        if following.generation == self.generation:
            return following.keys == self.keys
        return following.generation > self.generation


def parse_key_set(data: bytes) -> KeySet:
    """Read a JWK Set. A broken rule refuses the whole set."""
    document = parse_object(data, compact=False) if len(data) <= MAX_KEY_SET_BYTES else None
    if document is None:
        raise BadKeySet("jwks_json")

    listed = document.get("keys")
    generation = document.get("generation")
    if not isinstance(listed, list) or not 1 <= len(listed) <= MAX_KEYS:
        raise BadKeySet("jwks_structure")
    entries: list[dict[str, object]] = [entry for entry in listed if isinstance(entry, dict)]
    if len(entries) != len(listed) or ("generation" in document and not is_integer(generation)):
        raise BadKeySet("jwks_structure")
    if any(_PRIVATE_PARTS & entry.keys() for entry in entries):
        raise BadKeySet("jwks_private_key")

    usable: list[tuple[str, PublicKey]] = []
    for entry in entries:
        algorithm = _key_algorithm(entry)
        if algorithm is not None:
            usable.append(_read_key(entry, algorithm))
    keys = dict(usable)
    if len(keys) != len(usable):
        raise BadKeySet("jwks_duplicate_kid")
    if not keys:
        raise BadKeySet("jwks_no_key")
    return KeySet(keys, generation if is_integer(generation) else None)


def _key_algorithm(entry: dict[str, object]) -> str | None:
    """Rule S4: return the canonical algorithm of a usable key, or ``None`` to skip it."""
    if entry.get("use", "sig") != "sig" or entry.get("key_ops", ["verify"]) != ["verify"]:
        return None
    kty = entry.get("kty")
    if kty == "OKP":
        if entry.get("crv") == "Ed25519" and entry.get("alg", "EdDSA") in ED25519_JWS_ALGORITHMS:
            return ED25519_ALGORITHM
        return None
    if kty == "AKP":
        alg = entry.get("alg")
        if isinstance(alg, str) and alg in MLDSA_ALGORITHMS:
            return alg
        return None
    return None


def _read_key(entry: dict[str, object], algorithm: str) -> tuple[str, PublicKey]:
    kid = entry.get("kid")
    if not (isinstance(kid, str) and KID.fullmatch(kid)):
        raise BadKeySet("jwks_invalid_key")
    if algorithm == ED25519_ALGORITHM:
        x = entry.get("x")
        if isinstance(x, str):
            raw = decode_part(x)
            if raw is not None and _is_strong_ed25519_key(raw):
                return kid, PublicKey(algorithm, raw, _ed25519=VerifyKey(raw))
        raise BadKeySet("jwks_invalid_key")
    pub = entry.get("pub")
    if isinstance(pub, str):
        raw = decode_part(pub)
        if raw is not None and len(raw) == MLDSA_PARAMS[algorithm].pk_bytes:
            return kid, PublicKey(algorithm, raw, _mldsa=MlDsaVerifier(algorithm, raw))
    raise BadKeySet("jwks_invalid_key")


def _is_strong_ed25519_key(key: bytes) -> bool:
    """Rule S5 about ``x``: the canonical encoding of a point that is not of small order."""
    if len(key) != _ED25519_KEY_BYTES:
        return False
    y = int.from_bytes(key, "little") & (2**255 - 1)
    if y >= _P or y in _SMALL_ORDER:
        return False
    # A point with this y exists if x^2 is a square (Euler's criterion).
    x_squared = (y * y - 1) * pow(_D * y * y + 1, -1, _P)
    return pow(x_squared, (_P - 1) // 2, _P) == 1


def decode_part(text: str) -> bytes | None:
    """Rule T3. The decoder ignores loose bits, so the result is encoded again and compared."""
    if _BASE64URL.fullmatch(text) is None:
        return None
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error:
        return None
    return data if base64.urlsafe_b64encode(data).rstrip(b"=") == text.encode() else None
