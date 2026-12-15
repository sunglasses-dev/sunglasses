"""Tell a public key a signer can hold from one that is a point of small order.

Ed25519 has a handful of degenerate public keys. Under some builds of the
signature library one fixed signature verifies against such a key for every
message, so a file that names one of them as its key can be written, and
rewritten, with no private key at all. A real signer's key is never one of them.

`usable(raw)` is True only for a 32 byte encoding that is canonical, decodes to a
point on the curve, and whose point has an order larger than eight. Pure
integer arithmetic; no library, no file, no network.
"""
from __future__ import annotations

_P = 2 ** 255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(value: int) -> int:
    return pow(value, _P - 2, _P)


def _decode(raw: bytes):
    """(x, y) for a canonical encoding of a point on the curve, else None."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        return None
    number = int.from_bytes(raw, "little")
    sign = number >> 255
    y = number & ((1 << 255) - 1)
    if y >= _P:
        return None                              # not the one canonical spelling of this point
    y2 = y * y % _P
    x2 = (y2 - 1) * _inv(_D * y2 + 1) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None                              # no such point
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = (_P - x) % _P
    return x, y


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = _D * x1 * x2 % _P * y1 % _P * y2 % _P
    x3 = (x1 * y2 + y1 * x2) * _inv(1 + t) % _P
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - t) % _P
    return x3, y3


def has_small_order(raw: bytes) -> bool:
    """True when eight times the point is the neutral point."""
    point = _decode(raw)
    if point is None:
        return False
    for _ in range(3):
        point = _add(point, point)
    return point == (0, 1)


def usable(raw: bytes) -> bool:
    """True for a key a signer can hold: canonical, on the curve, not of small order."""
    point = _decode(raw)
    return point is not None and not has_small_order(raw)
