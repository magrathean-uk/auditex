"""``manual_only``: the 17 policies that ScubaGoggles v1.1.0 leaves to a manual check (design section 1).

ScubaGoggles reports them as "Currently not able to be tested automatically" (SG:scubagoggles/rego/Utils.rego:562).
For some of them, such as the Gemini ones, Google's Policy API returns the setting; Auditex has no rule for it.
The kind is evidence-free: it always answers not_assessed with the fixed reason, on any evidence.
"""
from __future__ import annotations

from ..record import _A

MANUAL_CHECK = "data_unavailable_manual_check"
_TEXT = ("Data unavailable: ScubaGoggles v1.1.0 marks this policy for a manual check and Auditex has no rule for it; "
         "check it by hand in the Admin console against the baseline text.")


def manual_only(policy_id: str, row: dict, sections: dict) -> dict:
    return _A(policy_id, MANUAL_CHECK, _TEXT, "manual_check", ["gws_tenant"])


KINDS = {"manual_only": manual_only}
