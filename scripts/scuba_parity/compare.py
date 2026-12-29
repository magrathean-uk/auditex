"""The CISA-versus-Auditex comparison, shared by ``scuba-parity.py`` (one run) and the sweep (millions of judgements).

Everything here is pure: verdict classes, the divergence map checks and the one classification function. The tool keeps
the file reading, the Auditex row validation and the report writing.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

MS_ID = re.compile(r"MS\.[A-Z]+\.\d+\.\d+v\d+", re.ASCII)
GWS_ID = re.compile(r"GWS\.[A-Z]+\.\d+\.\d+v\d+", re.ASCII)
REASON_CODE = re.compile(r"[a-z][a-z0-9_.]{0,63}", re.ASCII)
DIVERGENCE_ID = re.compile(r"D\d{1,4}", re.ASCII)

# The CISA "Result" literals, mapped explicitly. pass and fail are decisions; every other class is not.
# Warning is a SHOULD (or MAY) requirement not met: the same answer as Auditex not_met.
CISA_RESULTS = {
    "Pass": "pass",
    "Fail": "fail",
    "Warning": "fail",
    "N/A": "manual",                        # 3rd Party or Not-Implemented criticality: a manual check
    "No events found": "no_events",         # ScubaGoggles: no log event for the setting
    "Error": "error",                       # missing commands, failed prerequisite or malformed description
    "Error - Test results missing": "error",
    "-": "deleted",                         # ScubaGear: a deleted control
}
# Rows whose displayed Result is an operator overlay. The tool's own verdict is in the original-result field.
CISA_OVERLAYS = {"Omitted": "omitted", "Incorrect result": "annotated_incorrect"}
ORIGINAL_RESULT_FIELDS = ("OriginalResult", "OmittedEvaluationResult")
CISA_DECIDED = frozenset({"pass", "fail"})
# The CISA classes a release delta may name: the decisions, a manual check (ScubaGear N/A) and no events
# (ScubaGoggles). Error, deleted, overlay and conflicting rows are never a release delta.
RELEASE_DELTA_CISA = frozenset({"pass", "fail", "manual", "no_events"})
# A divergence entry may name those classes and, only when its kind is upstream_bug, "error": the upstream tool
# reports Error for a tenant state its rule or reader mishandles (the entry cites the file and line). Lead decision
# 30 Nov 2026; an intended or not_expressible entry never names it.
DIVERGENCE_CISA = RELEASE_DELTA_CISA | {"error"}
ERROR_KIND = "upstream_bug"

AUDITEX_VERDICTS = ("met", "not_met", "not_applicable", "not_assessed")
INVALID_ROW, INVALID_CODE = "invalid", "row_invalid"

# A divergence entry's optional ``kind`` (plan D11, D12); an entry without one is ``intended``.
DIVERGENCE_KINDS = ("intended", "upstream_bug", "not_expressible")
DEFAULT_KIND = "intended"
# An entry's optional ``condition``: the tenant state the difference comes from. The entry applies only where that state
# was checked and found (``conditions.holds``, on a generated tenant); without a check it explains nothing.
CONDITIONS = frozenset({
    "inherited_under_off_top_unit", "clocks_differ", "break_glass_accounts_configured", "null_power_bi_denial_reason",
    "tenant_id_not_canonical", "consent_settings_group_without_name", "subject_prefix_without_visible_text",
})

CATEGORIES = (
    "disagreement",                 # both decided, opposite answers, not documented: needs a look
    "auditex_row_invalid",          # the Auditex row fails the writer's own checks: unusable, never a verdict
    "auditex_not_assessed",         # CISA decided, Auditex did not: unknown is not safe, but find out why
    "auditex_decided",              # CISA could not decide, Auditex did
    "documented_divergence",        # a non-agreement that matches a documented D row
    "release_delta",                # a non-agreement matching a cited release-delta pair of the pinned release
    "cisa_only",                    # policy id only in the CISA result
    "auditex_only",                 # policy id only in the Auditex assessment
    "neither_decided",              # both sides undecided
    "agree",
)

_BASE_KEYS = {"policy_id", "id", "cite", "cisa", "auditex"}


def _strings(value: Any, allowed: Any) -> bool:
    """A non-empty list of strings, each allowed; types are checked before any set or regex use."""
    return (isinstance(value, list) and bool(value) and all(isinstance(item, str) for item in value)
            and all(allowed(item) for item in value))


def validate_divergence_entries(entries: Any, sources: dict[str, Any]) -> None:
    """Raise ValueError unless every entry is well formed: exact key set (``reason_codes``, ``kind`` and
    ``condition`` optional), a known policy id, a ``D`` id of one to four digits, a cite that names a source and ends with the id."""
    if not isinstance(entries, list):
        raise ValueError("entries")
    for entry in entries:
        ok = (isinstance(entry, dict) and _BASE_KEYS <= set(entry) <= _BASE_KEYS | {"reason_codes", "kind", "condition"}
              and isinstance(entry["policy_id"], str)
              and bool(MS_ID.fullmatch(entry["policy_id"]) or GWS_ID.fullmatch(entry["policy_id"]))
              and isinstance(entry["id"], str) and DIVERGENCE_ID.fullmatch(entry["id"]) is not None
              and isinstance(entry["cite"], str) and entry["cite"].split(" ", 1)[0] in sources
              and entry["cite"].endswith(" " + entry["id"])
              and _strings(entry["cisa"], DIVERGENCE_CISA.__contains__)
              and _strings(entry["auditex"], set(AUDITEX_VERDICTS).__contains__)
              and ("reason_codes" not in entry
                   or _strings(entry["reason_codes"], lambda code: REASON_CODE.fullmatch(code) is not None))
              and ("kind" not in entry or entry["kind"] in DIVERGENCE_KINDS)
              and ("condition" not in entry
                   or isinstance(entry["condition"], str) and entry["condition"] in CONDITIONS)
              and ("error" not in entry["cisa"] or entry.get("kind") == ERROR_KIND))
        if not ok:
            raise ValueError("entry")


def divergence_kinds(entries: list[dict[str, Any]]) -> dict[str, str]:
    """``{D id: kind}``; a D id used by several entries has one kind, the first one wins."""
    kinds: dict[str, str] = {}
    for entry in entries:
        kinds.setdefault(entry["id"], entry.get("kind", DEFAULT_KIND))
    return kinds


def divergences_by_policy(entries: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """``{policy id: its entries, in list order}``: a sweep builds it once instead of scanning the list per judgement."""
    found: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        found.setdefault(entry["policy_id"], []).append(entry)
    return found


def matching_divergences(entries: list[dict[str, Any]], policy_id: str, cisa: str, auditex: str,
                         reason_code: str, holds: Callable[[str, str], bool] | None = None) -> list[str]:
    """The D ids whose entry covers this judgement. ``holds(condition, policy_id)`` says whether a tenant state exists
    in the judged tenant; without it an entry that names a condition never matches."""
    found = {entry["id"] for entry in entries
             if entry["policy_id"] == policy_id and cisa in entry["cisa"] and auditex in entry["auditex"]
             and ("reason_codes" not in entry or reason_code in entry["reason_codes"])
             and ("condition" not in entry or holds is not None and holds(entry["condition"], policy_id))}
    return sorted(found, key=lambda did: int(did[1:]))


def categorise(cisa: str, auditex: str, divergences: list[str], release_delta: bool = False) -> str:
    if auditex == INVALID_ROW:
        return "auditex_row_invalid"
    cisa_decided, auditex_decided = cisa in CISA_DECIDED, auditex != "not_assessed"
    if (cisa == "pass" and auditex in {"met", "not_applicable"}) or (cisa == "fail" and auditex == "not_met"):
        return "agree"
    if not cisa_decided and not auditex_decided:
        return "neither_decided"
    if divergences:
        return "documented_divergence"
    if release_delta:
        return "release_delta"
    if cisa_decided and not auditex_decided:
        return "auditex_not_assessed"
    if auditex_decided and not cisa_decided:
        return "auditex_decided"
    return "disagreement"


def classify(policy_id: str, cisa: str, auditex: str, reason_code: str, entries: list[dict[str, Any]],
             deltas: tuple[dict[str, Any], ...] = (),
             holds: Callable[[str, str], bool] | None = None) -> tuple[str, list[str]]:
    """The category of one judgement and the D ids it matches (only for ``documented_divergence``)."""
    divergences = matching_divergences(entries, policy_id, cisa, auditex, reason_code, holds)
    delta = any(item["policy_id"] == policy_id and cisa in item["cisa"] and auditex in item["auditex"]
                for item in deltas)
    category = categorise(cisa, auditex, divergences, delta)
    return category, divergences if category == "documented_divergence" else []
