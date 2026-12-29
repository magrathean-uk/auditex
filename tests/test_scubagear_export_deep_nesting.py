"""M18-T03e: a deeply nested ScubaGear export section is not assessed in bounded memory, never an exponential blow-up.

The assessment_import fuzz target on Isambard timed out and ran out of memory on small exports whose sections nest lists
twenty and more deep. The shape gate encodes each level's child shapes as JSON text inside the parent's, so escaping
doubled the text per level: a 22-deep list took 139 MB, a 30-deep one about 35 GB. No shape the pinned pack has seen is
deeper than 8 containers, so a deeper section is unseen and withheld before it is shaped.
"""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path
from typing import Any

from auditex.scubagear_export import assess_export_in_memory

ROOT = Path(__file__).resolve().parents[1]


def _nested(value: Any, depth: int) -> Any:
    for _ in range(depth):
        value = [value]
    return value


def test_deeply_nested_section_is_withheld_in_bounded_memory() -> None:
    shallow = [{"AllowAnonymousUsersToStartMeeting": False, "Identity": "Global"}]
    export = {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "teams_successful_commands": ["Get-CsTeamsMeetingPolicy"],
        "teams_unsuccessful_commands": [],
        "meeting_policies": _nested(shallow, 22),
    }

    tracemalloc.start()
    try:
        result = assess_export_in_memory(export)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < 40_000_000
    assert result["MS.TEAMS.1.2v2"] == {"verdict": "not_assessed", "reason_code": "data_unavailable_section_empty"}
    assert json.dumps(result, allow_nan=False)
    assert assess_export_in_memory({**export, "meeting_policies": shallow}, policies=["MS.TEAMS.1.2v2"]) == {
        "MS.TEAMS.1.2v2": {"verdict": "met", "reason_code": "no_violation_found"},
    }


def test_shape_depth_limit_admits_every_shape_the_pinned_pack_has_seen() -> None:
    from auditex.scuba_projection import SHAPE_DEPTH_LIMIT

    def depth(shape: Any) -> int:
        if isinstance(shape, str):
            try:
                shape = json.loads(shape)
            except ValueError:
                return 0
        if isinstance(shape, dict) and len(shape) == 1:
            ((kind, inner),) = shape.items()
            children = inner.values() if kind == "object" else inner
            return 1 + max((depth(child) for child in children), default=0)
        return 0

    shapes = json.loads((ROOT / "tests/fixtures/scuba-projection-shapes-v7.json").read_text(encoding="utf-8"))
    deepest = max(depth(shape) for section in shapes["sections"].values() for shape in section)
    assert deepest == 8
    assert SHAPE_DEPTH_LIMIT >= deepest
