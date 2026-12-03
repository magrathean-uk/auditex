"""Baseline-only Microsoft 365 policy decisions for manual assessment."""
from typing import Any

from .record import _A, MANUAL_ASSESSMENT_REQUIRED

POLICY_ID = "MS.SECURITYSUITE.5.2v1"
KIND = "manual_only"
CELL = "manual_check"


def manual_only(policy_id: str, row: dict[str, Any]) -> dict[str, Any]:
    """Return the checked catalogue's fixed reason without reading tenant evidence."""
    return _A(policy_id, MANUAL_ASSESSMENT_REQUIRED, row["cells"][CELL]["reason_texts"][0], CELL, [])
