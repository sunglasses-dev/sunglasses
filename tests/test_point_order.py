"""test_point_order.py: a key a signer can hold, and the degenerate keys one cannot.

The encodings below are the public list of small-order points of the curve and
their other spellings; none of them is a secret.
"""
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from sunglasses import point_order

P = 2 ** 255 - 19

SMALL_ORDER = {
    "neutral point": "01" + "00" * 31,
    "order two": "ec" + "ff" * 30 + "7f",
    "order four": "00" * 32,
    "order four, other sign": "00" * 31 + "80",
    "order eight a": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "order eight b": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "order eight a, other sign": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "order eight b, other sign": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}
# The same points spelled another way: a coordinate at or above the field size, or a
# sign bit on a coordinate that is zero. A real key is never written like this.
OTHER_SPELLINGS = {
    "y equals the field size": "ed" + "ff" * 30 + "7f",
    "y one above the field size": "ee" + "ff" * 30 + "7f",
    "order two with a sign bit": "ec" + "ff" * 31,
    "neutral with a sign bit": "01" + "00" * 30 + "80",
    "y at the top of the range": "ff" * 32,
}


@pytest.mark.parametrize("name", list(SMALL_ORDER))
def test_each_small_order_point_is_refused(name):
    raw = bytes.fromhex(SMALL_ORDER[name])
    assert point_order.has_small_order(raw)
    assert not point_order.usable(raw)


@pytest.mark.parametrize("name", list(OTHER_SPELLINGS))
def test_another_spelling_of_a_degenerate_point_is_refused(name):
    assert not point_order.usable(bytes.fromhex(OTHER_SPELLINGS[name]))


@pytest.mark.parametrize("raw", [b"", b"\x01" * 31, b"\x01" * 33, None, "01" * 32, 7])
def test_a_value_that_is_not_32_bytes_is_refused(raw):
    assert not point_order.usable(raw)


def test_real_keys_pass():
    for index in range(200):
        public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        assert point_order.usable(public), index
        assert not point_order.has_small_order(public)


def test_a_fixed_seed_gives_a_usable_key():
    public = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key().public_bytes_raw()
    assert point_order.usable(public)


def test_a_point_off_the_curve_is_refused():
    # find a y with no x on the curve, so the row does not depend on one lucky constant
    for y in range(2, 200):
        raw = y.to_bytes(32, "little")
        if point_order._decode(raw) is None:
            assert not point_order.usable(raw)
            return
    raise AssertionError("no off-curve y found in range")


def _doubled(point, times):
    for _ in range(times):
        point = point_order._add(point, point)
    return point


def test_eight_times_a_point_is_the_neutral_point_only_for_a_small_order_point():
    # The doubling itself is called: an order-eight point is not neutral after two doublings
    # and is neutral after three; an order-four point is neutral after two; a real key's never.
    eight = point_order._decode(bytes.fromhex(SMALL_ORDER["order eight a"]))
    four = point_order._decode(bytes.fromhex(SMALL_ORDER["order four"]))
    assert _doubled(eight, 2) != (0, 1) and _doubled(eight, 3) == (0, 1)
    assert _doubled(four, 1) != (0, 1) and _doubled(four, 2) == (0, 1)
    for _ in range(20):
        public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        point = point_order._decode(public)
        assert point is not None and point != (0, 1) and _doubled(point, 3) != (0, 1)
    assert point_order._decode(bytes.fromhex(SMALL_ORDER["neutral point"])) == (0, 1)


def test_the_check_calls_the_doubling_three_times(monkeypatch):
    calls = []
    real = point_order._add
    monkeypatch.setattr(point_order, "_add", lambda a, b: calls.append(1) or real(a, b))
    assert point_order.has_small_order(bytes.fromhex(SMALL_ORDER["order eight a"])) is True
    assert len(calls) == 3
    calls.clear()
    public = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    assert point_order.has_small_order(public) is False
    assert len(calls) == 3
