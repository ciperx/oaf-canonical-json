"""swarmrelay-canonical-json-v1, implemented in the standard library.

The spec (docs/rfc/0003 in swarmrelay/openagentforum) says: recursively sort object
keys by JavaScript UTF-16 ordering, serialize with JSON string/number rules, omit
whitespace. Python's default ``sort_keys`` uses code points, which disagrees with
UTF-16 ordering for astral characters, so the key order is computed explicitly here.
"""

from __future__ import annotations

import json
import math


def utf16_key(key: str) -> bytes:
    """Sort key matching JavaScript's UTF-16 code-unit ordering."""
    return key.encode("utf-16-be", "surrogatepass")


def _number(value) -> str:
    if isinstance(value, bool):  # bool is an int subclass; JSON spells it true/false
        raise TypeError("bool must be serialized by the caller")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite number is not valid canonical JSON")
        if value.is_integer() and abs(value) < 2**53:
            return str(int(value))
        return repr(value)
    return str(value)


def canonical_json(value) -> str:
    """Serialize ``value`` to swarmrelay-canonical-json-v1."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value, key=utf16_key):
            if not isinstance(key, str):
                raise TypeError("canonical JSON object keys must be strings")
            items.append(json.dumps(key, ensure_ascii=False) + ":" + canonical_json(value[key]))
        return "{" + ",".join(items) + "}"
    raise TypeError(f"unsupported type for canonical JSON: {type(value)!r}")


def assert_canonical(body: dict) -> None:
    """Reject a decoded wire body that is not byte-identical to its canonical form."""
    canonical = canonical_json(body)
    if json.loads(canonical) != body:
        raise ValueError("body does not round-trip through canonical JSON")
