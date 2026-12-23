"""Reads fields in the order of the contract. The first broken rule gives the reason."""

import re
from collections.abc import Callable, Mapping
from typing import TypeIs

from ._json import MAX_INTEGER

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Refused(Exception):
    """The token is not valid. Answer with HTTP 401 and ``invalid_token``.

    ``reason`` is a name from the contract, for your log only. Do not show it to the sender.
    """

    def __init__(self, reason: str) -> None:
        """Store the contract refusal reason without exposing it in the exception message."""
        super().__init__("invalid token")
        self.reason = reason


def require(condition: object, reason: str) -> None:
    """Raise :class:`Refused` with ``reason`` if ``condition`` is false."""
    if not condition:
        raise Refused(reason)


def optional[T](
    fields: Mapping[str, object], name: str, fits: Callable[[object], TypeIs[T]]
) -> T | None:
    """Read an optional field if present, validating its type and form."""
    return required(fields, name, fits) if name in fields else None


def required[T](fields: Mapping[str, object], name: str, fits: Callable[[object], TypeIs[T]]) -> T:
    """Read a required field, raising ``<name>_missing`` or ``<name>_invalid`` on failure."""
    require(name in fields, f"{name}_missing")
    value = fields[name]
    if not fits(value):
        raise Refused(f"{name}_invalid")
    return value


def is_text(value: object) -> TypeIs[str]:
    """Return whether ``value`` is a string."""
    return isinstance(value, str)


def is_identifier(value: object) -> TypeIs[str]:
    """Return whether ``value`` is a non-empty string without control chars or outer spaces."""
    return (
        isinstance(value, str)
        and value != ""
        and value.strip(" ") == value
        and _CONTROL.search(value) is None
    )


def is_uuid(value: object) -> TypeIs[str]:
    """Return whether ``value`` is a canonical 36-character lowercase UUID."""
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def is_integer(value: object) -> TypeIs[int]:
    """Return whether ``value`` is an integer in ``0..=2^53 - 1`` (excluding ``bool``)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_INTEGER


def is_list(value: object, fits: Callable[[object], bool]) -> TypeIs[list[str]]:
    """Return whether ``value`` is a list whose items all satisfy ``fits``."""
    return isinstance(value, list) and all(fits(item) for item in value)
