"""Strict JSON, rules J1 to J6 and S1 of the access token contract."""

import json
import math
from typing import Never

MAX_DEPTH = 8
MAX_INTEGER = 2**53 - 1


def parse_object(data: bytes, *, compact: bool) -> dict[str, object] | None:
    """Read one JSON object. Only a token has to be compact and without fractions."""
    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_unique,
            parse_constant=_refuse_constant,
            parse_int=_read_number,
            parse_float=_read_number,
        )
        written = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        # Half of a surrogate pair has no UTF-8 form, so encoding refuses it.
        differs = written.encode("utf-8") != data
        if not isinstance(value, dict) or not _fits(value, MAX_DEPTH, integers=compact):
            return None
    except (ValueError, RecursionError):
        return None
    return None if compact and differs else value


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("repeated name")
    return fields


def _refuse_constant(name: str) -> Never:
    raise ValueError(name)


def _read_number(text: str) -> int | float:
    """Read an exact integer or a finite double. Non-finite/overflowing numbers are refused."""
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    if abs(number) <= MAX_INTEGER and str(int(number)) == text:
        return int(number)
    return number


def _fits(value: object, depth: int, *, integers: bool) -> bool:
    if isinstance(value, dict | list):
        items = value.values() if isinstance(value, dict) else value
        return depth > 0 and all(_fits(item, depth - 1, integers=integers) for item in items)
    return not (integers and isinstance(value, float))
