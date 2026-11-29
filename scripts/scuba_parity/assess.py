"""In-process assessors for the SCuBA parity sweep (plan D7): projection plus value rules, nothing else.

No bundle finalisation, SQLite, hashes, explainer or output directory. Every function returns the same shape the parity
tool reads an assessment as: ``{policy_id: {"verdict": ..., "reason_code": ...}}``.

- :func:`assess_export` is a ScubaGear export held in memory, through the engine's own parse and projection
  (``auditex.scubagear_export.assess_export_in_memory``); verdicts equal ``assess_scubagear_export``.
- :func:`assess_gws_sections` runs the Google Workspace value rules on the six rule-input sections, which is what the
  generator's tenant model holds; the projection from a raw sample reads a run bundle from disk and stays in the
  engine (:func:`gws_reference` is the on-disk path, used to prove the two agree).
- :func:`assess_projection` is the Microsoft 365 value-rule step on a projection the caller already built.

:func:`catalogue_cache` memoises the shipped precheck catalogue for the length of a sweep: the engine re-reads that
JSON file for every policy, which is about three quarters of the in-memory cost. It is a scripts-side patch of
one module attribute; nothing under ``src/`` changes.
"""
from __future__ import annotations

import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from auditex.scubagear_export import assess_export_in_memory, record_verdict  # noqa: E402
from azure_tenant_audit.value_rules import gws  # noqa: E402

Verdicts = dict[str, dict[str, str]]
EXPORT_PROVIDERS = ("m365",)
GWS_SECTIONS = ("gws_tenant", "gws_policies", "gws_setting_events", "gws_dns", "gws_admins", "gws_sso")


@contextmanager
def catalogue_cache() -> Iterator[None]:
    """Read ``configs/scuba-rule-precheck.json`` once inside the block. The cached object is shared, so rules must
    not edit it (the engine's rules only read it)."""
    from azure_tenant_audit import scuba_precheck
    original = scuba_precheck.rule_catalogue
    held = original()
    scuba_precheck.rule_catalogue = lambda: held
    try:
        yield
    finally:
        scuba_precheck.rule_catalogue = original


def assess_export(document: dict[str, Any], *, policies: list[str] | None = None) -> Verdicts:
    """Microsoft 365: a ScubaGear provider export (or result) dict to a verdict per policy."""
    return assess_export_in_memory(document, policies=policies)


def assess_projection(projection: Any, *, policies: list[str] | None = None) -> Verdicts:
    """Microsoft 365: value rules on a projection (``Projection`` with ``rule_sections``) built elsewhere."""
    from auditex.rule_assessment import _assess_policies, _selected_policies
    from azure_tenant_audit.scuba_assessment import policy_catalogue
    catalogue = policy_catalogue()
    selected = _selected_policies(catalogue, policies)
    records = _assess_policies(projection, selected, catalogue, "1970-01-01T00:00:00+00:00", baseline={})
    return {record["policy_id"]: record_verdict(record) for record in records}


def assess_gws_sections(sections: Mapping[str, Any], *, policies: list[str] | None = None) -> Verdicts:
    """Google Workspace: the value rules on the rule-input sections, as ``gws.assess`` takes them. A rule that raises
    is answered with the engine's own failure row, as the writer does."""
    out: Verdicts = {}
    for policy_id in policies if policies is not None else gws.policy_ids():
        try:
            answer = gws.assess(policy_id, dict(sections))
        except Exception:  # noqa: BLE001 - the writer answers any rule fault with the constant failure row
            answer = gws.rule_failure_gws(policy_id)
        if answer is None:
            out[policy_id] = {"verdict": "not_assessed", "reason_code": "rule_not_implemented"}
        else:
            out[policy_id] = {"verdict": answer["verdict"], "reason_code": answer["reason_code"]}
    return out


def verdicts_of_assessment(document: Mapping[str, Any]) -> Verdicts:
    """The same shape from a written ``model_assessment.json`` document (the on-disk reference to compare with)."""
    return {row["policy_id"]: record_verdict(row) for row in document["policies"]}


def gws_reference(run_dir: str | Path) -> tuple[Verdicts, dict[str, Any]]:
    """The on-disk Google path for a finished offline run: ``assess_run`` verdicts and the projected sections the
    in-process assessor is given. Used to prove :func:`assess_gws_sections` agrees with the CLI path."""
    from auditex.google_workspace.scuba_projection import project_gws_run
    from auditex.rule_assessment import assess_run
    document = assess_run(run_dir)
    return verdicts_of_assessment(document), dict(project_gws_run(run_dir))
