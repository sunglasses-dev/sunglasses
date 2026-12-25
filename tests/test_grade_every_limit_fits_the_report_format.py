"""Each limit a report prints is short enough for the report's own format, which refuses a longer one."""
import json
from pathlib import Path

import pytest

from sunglasses import grade

DOCS = Path(__file__).resolve().parents[1] / "docs"


@pytest.mark.parametrize("name", ["report-card.schema.json", "report-card-free.schema.json"])
def test_every_limit_fits(name):
    rule = json.loads((DOCS / name).read_text())["properties"].get("known_limits")
    if rule is None:
        pytest.skip("this format prints no limits")
    assert [s[:60] for s in grade.KNOWN_LIMITS if len(s) > rule["items"]["maxLength"]] == []
    assert len(grade.KNOWN_LIMITS) <= rule["maxItems"]
