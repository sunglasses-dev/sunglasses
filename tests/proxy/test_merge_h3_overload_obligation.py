"""A request refused for overload is not recorded as an outstanding obligation.

THE PROPERTY. `bounds.check_admission` is origin-independent -- it compares
`outstanding >= OUTSTANDING` -- so a CLIENT request arriving at the cap is
refused for overload. A refused admission sets no `_pending` entry, is not
admitted to the core, and no frame is generated for it. So it must not be
recorded as an outstanding obligation. `_unanswered` outlives retirement BY
DESIGN, so an entry made here would be discharged by nothing: the session would
owe a wire answer for a request it refused, and the teardown would report it.
"""
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from sunglasses.proxy import bounds, pump  # noqa: E402


def _admit(session, request_id):
    return session.admit_request(request_id, method="tools/call",
                                 origin=pump.ORIGIN_CLIENT)


def test_an_overload_refused_client_request_owes_nothing():
    session = pump.Session()

    for request_id in range(1, bounds.OUTSTANDING + 1):
        assert _admit(session, request_id) is True, request_id

    owed_before = set(session.unanswered_clients())
    assert len(owed_before) == bounds.OUTSTANDING

    # The one that breaches. Refused, so nothing about it is outstanding.
    assert _admit(session, "over-the-cap") is False

    owed_after = set(session.unanswered_clients())
    leaked = owed_after - owed_before
    assert not leaked, (
        f"an overload-refused client request left {len(leaked)} obligation(s) "
        f"nothing can ever discharge: {sorted(map(str, leaked))}. `_pending` was "
        f"never set for it, the core never admitted it and no frame will be "
        f"generated, but `_unanswered` outlives retirement -- so the session now "
        f"owes a wire answer for a request it refused.")
    assert owed_after == owed_before


def test_the_refusal_is_still_a_refusal():
    """Guard against fixing the leak by not refusing. The cap must still bite."""
    session = pump.Session()
    for request_id in range(1, bounds.OUTSTANDING + 1):
        assert _admit(session, request_id) is True
    assert _admit(session, "over-the-cap") is False
    assert len(set(session.unanswered_clients())) == bounds.OUTSTANDING
