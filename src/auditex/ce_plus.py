"""CE+ practice run: evidence observed and proof still needed per Cyber Essentials requirement (DEC-146).

A pure function of one finished run bundle's ``baseline_alignment.frameworks.cyber_essentials`` section, its run
manifest, the shipped action catalogue (``configs/ce-plus-practice.json``) and an as-of date. It adds no verdict:
every state is re-worded from the section the value rules and the Google findings already wrote. Unknown is never
folded into observed: an unevaluated rule, an empty rule list or a malformed row reads ``evidence_unknown``.

The output carries ids, counts, catalogue text and dates only; tenant free text (the tenant label, policy or user
names, finding titles) is never copied. Rule reasons are mapped to a closed set of codes (anything else reads
``reason_unrecognised``) and ids that are not id-shaped are dropped. A requirement id the shipped catalogue lacks
(a control row or an ``uncatalogued_requirement_ids`` entry) is counted, never copied. Finding ids are the only
tenant-derived strings.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime
from functools import cache
from typing import Any

from azure_tenant_audit.baselines import (
    _DEFENDER_RULE_FIELDS,
    _DEVICE_UNKNOWN_FIELDS,
    rule_evidence_collectors,
)
from azure_tenant_audit.collection_gaps import list_truncations, section_gap_records
from azure_tenant_audit.exchange_protection import (
    SOURCE_CAS_SMTP,
    SOURCE_DKIM,
    SOURCE_DOMAINS,
    SOURCE_MALWARE,
    SOURCE_TRANSPORT,
)

SCHEMA_VERSION = "ce-plus-practice-v1"
PAYLOAD_KIND = "ce_plus_practice_run"
CATALOGUE_PATH = "configs/ce-plus-practice.json"
SCHEMA_PATH = "schemas/ce_plus_practice.schema.json"
FRAMEWORK_CATALOGUE_PATH = "configs/framework-catalog.json"

EVIDENCE_STATES = (
    "gap_observed",
    "evidence_unknown",
    "gap_accepted",
    "supporting_only",
    "evidence_observed_partial",
    "outside_tenant_evidence",
)
EVIDENCE_FLAGS = ("missing", "truncated", "stale", "conflicting")
REQUIREMENT_STATUSES = ("automated", "partial", "manual", "ce_plus_assessor_test", "provider_responsibility")
OUTSIDE_TENANT_STATUSES = frozenset({"manual", "ce_plus_assessor_test", "provider_responsibility"})
TENANT_EVIDENCE_STATUSES = frozenset({"automated", "partial"})
WITNESS_STATUS = "assessor_witness_required"

REASON_SECTION_MISSING = "cyber_essentials_section_missing"
REASON_ROW_MALFORMED = "row_missing_or_malformed"
REASON_STATE_UNREADABLE = "state_unreadable"
REASON_STATUS_UNREADABLE = "status_unreadable"
REASON_UNRECOGNISED = "reason_unrecognised"
_ROW_REASONS = frozenset({REASON_SECTION_MISSING, REASON_ROW_MALFORMED, REASON_STATE_UNREADABLE})

_RULE_STATUS_WORDS = {
    "fail": "gap_found",
    "pass": "no_gap_found",
    "not_assessed": "not_evaluated",
    "accepted_risk": "accepted_risk",
}
_CONFIDENCE_VALUES = ("full", "partial", "supporting")
_PARTIAL_NO_GAP_REASON = "partial_requirement_no_gap_found"
_SUPPORTING_REASONS = frozenset({"supporting_evidence_only", "no_mapped_rules"})
_FINDING_ID_LIMIT = 20
_ID_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
_ID_MAX_LENGTH = 128

# The rule reasons the engine writes (baselines._rule_evaluation and its input checks), kept as they are. They are
# values, never mapping keys, so they are held as one string and stay out of the redaction field-name exemption
# (``output_redaction._D5_FIELD_NAMES``): a person with one of these names is still masked wherever it is a key.
_KNOWN_RULE_REASONS = frozenset(
    """
    accepted_domain_type_not_returned admin_set_not_collected chromeosDevices_truncated
    break_glass_accounts_not_identified break_glass_accounts_unresolved
    break_glass_exclusion_unverified compliance_policies_not_collected default_malware_policy_not_identified
    defender_state_not_collected device_configurations_not_collected device_configurations_not_read_in_full
    device_posture_not_collected dkim_state_not_returned_for_domain dmarc_pct_unreadable federation_allow_list_not_read
    federation_configuration_not_collected federation_setting_not_read federation_user_policies_not_read inputs_not_available
    mailbox_smtp_auth_count_not_returned malware_filter_settings_not_returned mta_sts_policy_not_fetched
    no_assigned_update_ring no_collector_mapping no_custom_domains no_device_configurations
    no_devices_in_os_lifecycle_scope no_domain_records no_managed_devices no_users no_windows_devices
    policy_assignments_not_read_for_every_policy policy_assignments_not_read_in_full policy_plans_enabled_rule
    policy_plans_not_collected policy_plans_not_read policy_plans_rule_state_unknown policy_plans_truncated resolver_error
    ring_assignments_not_read_for_every_ring ring_settings_not_returned risk_detail_hidden
    sharepoint_settings_not_collected signal_not_collected signin_activity_unavailable site_permissions_not_read
    smtp_auth_setting_not_returned status_unreadable subject_scoped tenant_domains_unknown tls_rpt_not_collected
    transport_config_not_returned two_step_policy_scheduled two_step_policy_unknown
    update_managed_by_other_means update_management_not_collected update_ring_mode_not_returned update_ring_only_notifies users_truncated
    """.split()
)
# Engine reasons of the form ``code:detail``. Only two details are kept, and only when they hold what the engine
# writes there: a count for ``registration_report_incomplete`` and ``attack_routes_without_finding``, and the rule's own
# collectors for ``collector_not_complete``. Every other detail is dropped and the code alone is kept.
_PREFIXED_RULE_REASONS = frozenset(
    """
    admin_set_unknown attack_routes_without_finding collector_not_complete evidence_not_returned licence_data_unavailable
    registration_report_incomplete reported_by sharing_setting_not_read verdict_not_collected verdict_unknown
    """.split()
)
# Engine reasons that carry a device count (baselines._device_inputs_gap and _defender_inputs_gap): a fixed prefix
# from the engine's own field tables, ASCII digits for the count and the fixed suffix. Nothing else is kept.
_COUNTED_RULE_REASON = re.compile(
    "(?:"
    + "|".join(
        re.escape(prefix)
        for prefix in sorted({
            *(f"{field}_for_" for field in _DEVICE_UNKNOWN_FIELDS.values()),
            *(f"defender_{field}_unknown_for_" for field in _DEFENDER_RULE_FIELDS.values()),
            "os_edition_dependent_for_",
            "defender_state_unavailable_for_",
            "defender_state_out_of_date_for_",
            "platform_unknown_for_",
        })
    )
    + ")[0-9]{1,9}_devices"
)
# Exchange protection reasons for a source read that did not finish (exchange_protection._inputs_gap).
_SOURCE_RULE_REASONS = frozenset(
    f"{source}_not_read_in_full" for source in (SOURCE_MALWARE, SOURCE_TRANSPORT, SOURCE_DKIM, SOURCE_DOMAINS, SOURCE_CAS_SMTP)
)

DISCLAIMER = (
    "This practice run lists the evidence observed in one read-only audit and the proof still needed. It is not a "
    "Cyber Essentials or Cyber Essentials Plus assessment and gives no assessment result: only an authorised "
    "assessor decides the outcome. It covers one cloud tenant and no device, network or other service."
)


def load_catalogue() -> dict[str, Any]:
    """The shipped action catalogue, with the requirement titles and themes of the shipped framework catalogue."""
    from azure_tenant_audit.resources import open_text_resource

    catalogue = json.loads(open_text_resource(CATALOGUE_PATH))
    framework = json.loads(open_text_resource(FRAMEWORK_CATALOGUE_PATH))["frameworks"]["cyber_essentials"]
    controls = framework["controls"]
    catalogue["requirements"] = [
        {
            "requirement_id": note["requirement_id"],
            "title": controls[note["requirement_id"]]["title"],
            "theme": controls[note["requirement_id"]]["theme"],
            "requirement_status": controls[note["requirement_id"]]["status"],
            "evidence_limits": note["evidence_limits"],
        }
        for note in catalogue["requirement_notes"]
    ]
    return catalogue


def _schema() -> dict[str, Any]:
    from azure_tenant_audit.resources import open_text_resource

    return json.loads(open_text_resource(SCHEMA_PATH))


@cache
def field_names() -> frozenset[str]:
    """Every property name of the shipped payload schema (``SCHEMA_PATH``). The schema allows no other key, so each
    mapping key of a practice-run payload is one of these: product vocabulary, never tenant data."""
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            if isinstance(node.get("properties"), Mapping):
                names.update(node["properties"])
            for item in node.values():
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(_schema())
    return frozenset(names)


@cache
def _fixed_values() -> frozenset[str]:
    """The closed-set strings a payload carries as values: the schema's enum and const values and the shipped
    catalogue's ids (requirements, actions, assessor tests, conflicts). Reason codes are checked by
    ``_is_fixed_reason_code``."""
    values: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            values.update(item for item in node.get("enum") or [] if isinstance(item, str))
            if isinstance(node.get("const"), str):
                values.add(node["const"])
            for item in node.values():
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(_schema())
    catalogue = load_catalogue()
    values.update(row["requirement_id"] for row in catalogue["requirements"])
    for part in ("actions", "assessor_tests", "conflicts"):
        values.update(row["id"] for row in catalogue[part] if isinstance(row.get("id"), str))
    return frozenset(values)


def _is_fixed_reason_code(value: str) -> bool:
    """A reason code from the closed constant sets, with no bundle-supplied part: the engine's fixed codes, a bare
    prefixed code or one of the practice run's own codes. A code with a variable part (a counted reason such as
    ``os_lifecycle_unknown_for_<n>_devices``, ``registration_report_incomplete:<n>`` or any other ``code:detail``) is
    never one: its detail comes from the bundle and may carry a protected value."""
    return (
        value in _KNOWN_RULE_REASONS
        or value in _SOURCE_RULE_REASONS
        or value in _PREFIXED_RULE_REASONS
        or value in _ROW_REASONS
        or value in (REASON_STATUS_UNREADABLE, REASON_UNRECOGNISED)
    )


def restore_fixed_fields(original: Any, redacted: Any) -> Any:
    """``redacted`` (the shared output redaction of the practice-run payload ``original``) with the payload's own
    fixed vocabulary put back where the redaction replaced it because a directory person shares its spelling
    (``Reported By``, ``Evidence State``).

    This is the CE+ payload's exemption, and it covers only that payload's fixed field paths, walked in step with
    the redacted copy: a mapping key is restored only in a mapping of the same size at the same position (a mapping
    in another order is left as redacted) and only when the original key is a schema property name (``field_names``); a string value only when the original is a
    schema enum or const value, a shipped catalogue id or a fixed reason code (``_is_fixed_reason_code``). A value with
    a bundle-supplied part (a counted reason, ``code:detail``, a finding id) is never put back. Every other value
    stays as redacted, and the shared redaction's rules (its product field-name exemption included) are untouched,
    so a mapping key anywhere else is masked exactly as before."""
    if isinstance(original, Mapping) and isinstance(redacted, Mapping):
        if len(original) != len(redacted):
            return redacted
        names = field_names()
        restored: dict[Any, Any] = {}
        for (key, value), (new_key, new_value) in zip(original.items(), redacted.items(), strict=True):
            if key != new_key and new_key in original:
                return redacted  # not walked in step (another order): nothing is put back
            restored[key if isinstance(key, str) and key in names else new_key] = restore_fixed_fields(value, new_value)
        return restored if len(restored) == len(redacted) else redacted
    if isinstance(original, list) and isinstance(redacted, list) and len(original) == len(redacted):
        return [restore_fixed_fields(value, new_value) for value, new_value in zip(original, redacted, strict=True)]
    if isinstance(original, str) and isinstance(redacted, str) and original != redacted:
        if original in _fixed_values() or _is_fixed_reason_code(original):
            return original
    return redacted


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _id(value: Any) -> str | None:
    """An id-shaped string (ASCII letters, digits, ``.``, ``_``, ``-``), else ``None``: no free text passes."""
    text = _text(value)
    if text is None or len(text) > _ID_MAX_LENGTH or not set(text) <= _ID_CHARACTERS:
        return None
    return text


def _reason_code(rule_id: str, reason: str) -> str:
    """A rule reason as a closed-set code; never the bundle's text unless it is a code the engine writes."""
    if reason in _KNOWN_RULE_REASONS or reason in _SOURCE_RULE_REASONS or _COUNTED_RULE_REASON.fullmatch(reason):
        return reason
    code, separator, detail = reason.partition(":")
    if not separator or code not in _PREFIXED_RULE_REASONS:
        return REASON_UNRECOGNISED
    if code in {"registration_report_incomplete", "attack_routes_without_finding"} and detail.isascii() and detail.isdigit():
        return reason
    if code == "collector_not_complete" and detail and set(detail.split(",")) <= set(rule_evidence_collectors(rule_id)):
        return reason
    return code


def _platform(manifest: Mapping[str, Any]) -> str:
    value = manifest.get("platform", "m365")
    if value is None:
        return "m365"
    return value if value in ("m365", "google_workspace") else "unknown"


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _as_of_date(as_of: date | datetime | None) -> date | None:
    if isinstance(as_of, datetime):
        return as_of.astimezone(UTC).date() if as_of.tzinfo else as_of.date()
    return as_of if isinstance(as_of, date) else None


def _evidence_collected(manifest: Mapping[str, Any]) -> datetime | None:
    """The run's evidence date: ``as_of`` when recorded, else ``created_utc``; ``None`` when neither establishes it.

    A replay's folder is made when an old export is replayed, so ``created_utc`` says nothing about its evidence. Its
    ``as_of`` counts only when the operator gave it: a replay without ``--as-of`` records its own clock, which is
    never before the folder was made.
    """
    as_of, created = _parse_utc(manifest.get("as_of")), _parse_utc(manifest.get("created_utc"))
    if manifest.get("replay_source") or manifest.get("mode") == "offline":
        return as_of if as_of is not None and created is not None and as_of < created else None
    return as_of or created


def evidence_age_days(created_utc: Any, as_of: date | datetime | None) -> int | None:
    """Whole days from the run's evidence date to ``as_of``; ``None`` when either is not established."""
    created = _parse_utc(created_utc)
    day = _as_of_date(as_of)
    if created is None or day is None:
        return None
    age = (day - created.astimezone(UTC).date()).days
    return age if age >= 0 else None


def _rule_state(item: Mapping[str, Any]) -> dict[str, Any]:
    status = item.get("status")
    state = _RULE_STATUS_WORDS.get(status) if isinstance(status, str) else None
    reason = _text(item.get("reason"))
    reason = _reason_code(item["rule_id"], reason) if reason else None
    if state is None:
        state, reason = "not_evaluated", REASON_STATUS_UNREADABLE
    elif item.get("evaluated") is not True and state != "not_evaluated":
        # A verdict on a rule that was not evaluated is not evidence either way.
        state, reason = "not_evaluated", reason or REASON_STATUS_UNREADABLE
    elif state == "not_evaluated" and reason is None:
        reason = REASON_STATUS_UNREADABLE
    confidence = item.get("confidence")
    row: dict[str, Any] = {
        "rule_id": item["rule_id"],
        "state": state,
        "confidence": confidence if confidence in _CONFIDENCE_VALUES else "partial",
    }
    if state == "not_evaluated" and reason:
        row["reason"] = reason
    return row


def _read_rules(row: Mapping[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Return rule states and whether every entry is readable and consistent."""
    raw = row.get("rule_statuses")
    if not isinstance(raw, list):
        # A null or unreadable list reads as an empty one: no rule to show, so the requirement is unknown.
        return [], True
    states: dict[str, dict[str, Any]] = {}
    clean = True
    repeated = False
    for item in raw:
        if not isinstance(item, Mapping) or not _id(item.get("rule_id")):
            clean = False
            continue
        current = _rule_state(item)
        rule_id = current["rule_id"]
        previous = states.get(rule_id)
        if previous is None:
            states[rule_id] = current
            continue
        repeated = True
        if previous != current:
            clean = False
            supporting_only = previous["confidence"] == current["confidence"] == "supporting"
            states[rule_id] = {
                "rule_id": rule_id,
                "state": "not_evaluated",
                "confidence": "supporting" if supporting_only else "partial",
                "reason": REASON_STATUS_UNREADABLE,
            }
    return ([states[rule] for rule in sorted(states)] if repeated else list(states.values())), clean


def _evidence_state(
    row: Any, requirement_status: str | None, rules: list[dict[str, Any]], clean: bool
) -> tuple[str, list[str]]:
    if not isinstance(row, Mapping) or requirement_status is None:
        return "evidence_unknown", [REASON_ROW_MALFORMED]
    if row.get("reason") is not None and not isinstance(row.get("reason"), str):
        return "evidence_unknown", [REASON_ROW_MALFORMED]
    if requirement_status in OUTSIDE_TENANT_STATUSES:
        return "outside_tenant_evidence", []
    status = row.get("status")
    if status == "fail":
        return "gap_observed", []
    if status == "accepted_risk":
        return "gap_accepted", []
    if row.get("reason") in _SUPPORTING_REASONS:
        return "supporting_only", []
    deciding = [rule for rule in rules if rule["confidence"] != "supporting"]
    unevaluated = [rule for rule in deciding if rule["state"] == "not_evaluated"]
    if unevaluated or not clean:
        reasons = {rule.get("reason") or REASON_STATUS_UNREADABLE for rule in unevaluated}
        if not clean:
            reasons.add(REASON_STATUS_UNREADABLE)
        return "evidence_unknown", sorted(reasons)
    clean_result = status == "pass" or (status == "not_assessed" and row.get("reason") == _PARTIAL_NO_GAP_REASON)
    if deciding and clean_result and all(rule["state"] == "no_gap_found" for rule in deciding):
        return "evidence_observed_partial", []
    return "evidence_unknown", [REASON_STATE_UNREADABLE]


def _conflict_holds(conflict: Mapping[str, Any], states: Mapping[str, str]) -> bool:
    policy = conflict.get("policy_rule_ids") or []
    state_rules = conflict.get("state_rule_ids") or []
    return bool(policy) and all(states.get(rule) == "no_gap_found" for rule in policy) and any(
        states.get(rule) == "gap_found" for rule in state_rules
    )


def _platform_matches(platforms: Iterable[str], platform: str) -> bool:
    platforms = list(platforms)
    return "any" in platforms or (platform != "unknown" and platform in platforms)


def _truncated_collectors(manifest: Mapping[str, Any], coverage_rows: list[Any] | None) -> tuple[list[dict[str, str]], set[str]]:
    records: dict[tuple[str, str], dict[str, str]] = {}
    rows = coverage_rows or []
    for item in list_truncations(rows):
        collector, name = _id(item.get("collector")) or "", _id(item.get("list")) or ""
        records[(collector, name)] = {"collector": collector, "list": name, "reason": _id(item.get("reason")) or "truncated"}
    for item in section_gap_records(rows):
        collector, section = _id(item.get("collector")) or "", _id(item.get("section")) or ""
        records.setdefault((collector, section), {"collector": collector, "list": section, "reason": "section_gap"})
    gaps = manifest.get("coverage_gaps")
    for gap in gaps if isinstance(gaps, list) else []:
        if not isinstance(gap, Mapping):
            continue
        for key, field, default in (("truncated_lists", "list", "truncated"), ("section_gaps", "section", "section_gap")):
            entries = gap.get(key)
            for entry in entries if isinstance(entries, list) else []:
                if isinstance(entry, Mapping) and _id(entry.get("collector")) and _id(entry.get(field)):
                    reason = _id(entry.get("reason")) if key == "truncated_lists" else None
                    records.setdefault(
                        (entry["collector"], entry[field]),
                        {"collector": entry["collector"], "list": entry[field], "reason": reason or default},
                    )
    rows_out = [records[key] for key in sorted(records) if key[0] and key[1]]
    return rows_out, {row["collector"] for row in rows_out}


def _ranking_formula(catalogue: Mapping[str, Any]) -> str:
    states = ", ".join(f"{row['state']} {row['weight']}" for row in catalogue["state_weights"])
    bands = ", ".join(f"{row['id']} {row['weight']}" for row in catalogue["effort_bands"])
    return (
        "rank_score = coverage_gained * 4 // effort_weight. coverage_gained is the sum, over the requirements an "
        f"action applies to, of the state weight ({states}) plus {catalogue['conflict_weight']} where a conflict "
        f"holds. effort_weight: {bands}. Ties go to the lower effort weight, then the action id. The weights are "
        "Auditex product defaults, not scheme rules."
    )


def _same_control(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Treat JSON types as part of the evidence when comparing repeated controls."""
    try:
        return json.dumps(dict(left), sort_keys=True, allow_nan=False) == json.dumps(dict(right), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return False


def _section_rows(section: Any, known: frozenset[str]) -> tuple[dict[str, Any] | None, str | None, int]:
    """(rows by requirement id, section version, requirement ids dropped) or (None, None, 0) for a missing section.

    Only a row whose id the shipped catalogue lists is kept. Any other id, from a control row or the section's
    ``uncatalogued_requirement_ids``, is counted once per distinct string (a non-string entry once each) and never
    copied: an id-shaped label can still be tenant text."""
    if not isinstance(section, Mapping) or not isinstance(section.get("controls"), list):
        return None, None, 0
    rows: dict[str, Any] = {}
    dropped: set[Any] = set()
    for index, row in enumerate(section["controls"]):
        if not isinstance(row, Mapping):
            continue
        control_id = row.get("control_id")
        if isinstance(control_id, str) and control_id in known:
            if control_id not in rows:
                rows[control_id] = row
            elif rows[control_id] is not None and not _same_control(rows[control_id], row):
                rows[control_id] = None
        else:
            dropped.add(control_id if isinstance(control_id, str) else ("row", index))
    listed = section.get("uncatalogued_requirement_ids")
    for index, entry in enumerate(listed if isinstance(listed, list) else []):
        if not isinstance(entry, str):
            dropped.add(("entry", index))
        elif entry not in known:
            dropped.add(entry)
    return rows, _text(section.get("version")), len(dropped)


def build_practice_run(
    section: Any,
    manifest: Mapping[str, Any],
    catalogue: Mapping[str, Any],
    *,
    as_of: date | datetime | None,
    coverage_rows: list[Any] | None = None,
    collector_coverage: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """The practice-run payload (``schemas/ce_plus_practice.schema.json``)."""
    manifest = manifest if isinstance(manifest, Mapping) else {}
    platform = _platform(manifest)
    collected = _evidence_collected(manifest)
    age = evidence_age_days(collected.isoformat() if collected else None, as_of)
    stale = age is not None and age > int(catalogue["stale_after_days"])
    state_weights = {row["state"]: int(row["weight"]) for row in catalogue["state_weights"]}
    effort_weights = {row["id"]: int(row["weight"]) for row in catalogue["effort_bands"]}
    conflict_weight = int(catalogue["conflict_weight"])

    rows_by_id, section_version, dropped_ids = _section_rows(
        section, frozenset(row["requirement_id"] for row in catalogue["requirements"])
    )
    truncated_lists, truncated_collectors = _truncated_collectors(manifest, coverage_rows)
    coverage = collector_coverage or {}
    incomplete = sorted(
        name for name in map(_id, (key for key, row in coverage.items() if not (isinstance(row, Mapping) and row.get("complete") is True)))
        if name
    )
    coverage_data = "available" if coverage_rows or coverage else "unavailable"

    requirements: list[dict[str, Any]] = []
    held_conflicts: dict[str, list[dict[str, str]]] = {}
    rule_states_by_requirement: dict[str, dict[str, str]] = {}
    for spec in catalogue["requirements"]:
        requirement_id = spec["requirement_id"]
        row = rows_by_id.get(requirement_id) if rows_by_id is not None else None
        requirement_status = row.get("requirement_status") if isinstance(row, Mapping) else None
        requirement_status = requirement_status if requirement_status in REQUIREMENT_STATUSES else None
        rules, clean = _read_rules(row) if isinstance(row, Mapping) else ([], False)
        if rows_by_id is None:
            state, reasons = "evidence_unknown", [REASON_SECTION_MISSING]
        else:
            state, reasons = _evidence_state(row, requirement_status, rules, clean)
        tenant_evidence = requirement_status in TENANT_EVIDENCE_STATUSES
        deciding = [rule for rule in rules if rule["confidence"] != "supporting"] if tenant_evidence else []
        unevaluated = [rule for rule in deciding if rule["state"] == "not_evaluated"]
        flags: list[str] = []
        if unevaluated or state == "evidence_unknown":
            flags.append("missing")
        unknown_reasons = sorted({*(rule.get("reason") or REASON_STATUS_UNREADABLE for rule in unevaluated), *reasons})
        # Every mapped rule counts here, supporting ones too: a truncated list weakens whatever it feeds.
        feeding = {collector for rule in rules for collector in rule_evidence_collectors(rule["rule_id"])}
        if feeding & truncated_collectors:
            flags.append("truncated")
        if stale and (requirement_status or spec["requirement_status"]) in TENANT_EVIDENCE_STATUSES:
            flags.append("stale")
        states = {rule["rule_id"]: rule["state"] for rule in deciding}
        rule_states_by_requirement[requirement_id] = states
        conflicts = [
            {"conflict_id": conflict["id"], "note": conflict["note"]}
            for conflict in catalogue["conflicts"]
            if conflict["requirement_id"] == requirement_id
            and _platform_matches(conflict["platforms"], platform)
            and "any" not in conflict["platforms"]
            and _conflict_holds(conflict, states)
        ]
        if conflicts:
            flags.append("conflicting")
            held_conflicts[requirement_id] = conflicts
        finding_ids = row.get("finding_ids") if isinstance(row, Mapping) else None
        finding_ids = [item for item in finding_ids if isinstance(item, str) and item] if isinstance(finding_ids, list) else []
        open_count = row.get("open_finding_count") if isinstance(row, Mapping) else None
        requirements.append(
            {
                "requirement_id": requirement_id,
                "title": spec["title"],
                "theme": spec["theme"],
                "requirement_status": requirement_status or spec["requirement_status"],
                "evidence_state": state,
                "evidence_flags": flags,
                "unknown_reasons": unknown_reasons,
                "evidence_observed": {
                    "rules_mapped": len(rules),
                    "rules_evaluated": sum(1 for rule in rules if rule["state"] != "not_evaluated"),
                    "rules_with_gap": sum(1 for rule in rules if rule["state"] == "gap_found"),
                    "open_finding_count": open_count if isinstance(open_count, int) and not isinstance(open_count, bool) and open_count >= 0 else None,
                    "finding_ids": finding_ids[:_FINDING_ID_LIMIT],
                    "rule_states": rules,
                },
                "conflicts": conflicts,
                "evidence_limits": spec["evidence_limits"],
                "proof_still_needed": [],
                "assessor_test_ids": [
                    test["id"] for test in catalogue["assessor_tests"] if requirement_id in test["requirement_ids"]
                ],
            }
        )
    by_id = {row["requirement_id"]: row for row in requirements}

    def triggers(action: Mapping[str, Any], requirement: Mapping[str, Any]) -> list[str]:
        trigger = action["trigger"]
        requirement_id = requirement["requirement_id"]
        states = rule_states_by_requirement.get(requirement_id, {})
        if trigger == "rule_gap":
            return [rule for rule in action["rule_ids"] if states.get(rule) == "gap_found"]
        if trigger == "rule_not_evaluated":
            listed = action["rule_ids"] or list(states)
            hits = [rule for rule in listed if states.get(rule) == "not_evaluated"]
            if not action["rule_ids"] and requirement["evidence_state"] == "evidence_unknown":
                reasons = requirement["unknown_reasons"]
                hits += [reason for reason in reasons if reason in _ROW_REASONS]
                if not requirement["evidence_observed"]["rule_states"] and REASON_STATUS_UNREADABLE in reasons:
                    hits.append(REASON_STATUS_UNREADABLE)
            return hits
        if trigger == "conflict":
            held = {item["conflict_id"] for item in held_conflicts.get(requirement_id, [])}
            return [conflict for conflict in action["conflict_ids"] if conflict in held]
        if trigger == "requirement_state":
            return [requirement["evidence_state"]] if requirement["evidence_state"] in action["states"] else []
        if trigger == "assessor_test":
            return ["assessor_test"]
        if trigger == "stale_evidence":
            return ["stale"] if "stale" in requirement["evidence_flags"] else []
        return []

    ranked: list[dict[str, Any]] = []
    for action in catalogue["actions"]:
        if not _platform_matches(action["platforms"], platform):
            continue
        coverage_rows_out: list[dict[str, Any]] = []
        triggered: set[str] = set()
        for requirement_id in action["requirement_ids"]:
            requirement = by_id.get(requirement_id)
            if requirement is None:
                continue
            hits = triggers(action, requirement)
            if not hits:
                continue
            triggered.update(hits)
            weight = state_weights[requirement["evidence_state"]]
            if requirement_id in held_conflicts:
                weight += conflict_weight
            coverage_rows_out.append(
                {"requirement_id": requirement_id, "evidence_state": requirement["evidence_state"], "weight": weight}
            )
        if not coverage_rows_out:
            continue
        gained = sum(row["weight"] for row in coverage_rows_out)
        effort_weight = effort_weights[action["effort"]]
        ranked.append(
            {
                "action_id": action["id"],
                "title": action["title"],
                "kind": action["kind"],
                "effort": action["effort"],
                "effort_weight": effort_weight,
                "coverage": coverage_rows_out,
                "coverage_gained": gained,
                "rank_score": gained * 4 // effort_weight,
                "proof_to_gather": action["proof_to_gather"],
                "triggered_by": sorted(triggered),
            }
        )
    ranked.sort(key=lambda row: (-row["rank_score"], row["effort_weight"], row["action_id"]))
    next_actions = [{"rank": index, **row} for index, row in enumerate(ranked, start=1)]
    for action in next_actions:
        for row in action["coverage"]:
            by_id[row["requirement_id"]]["proof_still_needed"].append(action["action_id"])

    run_flags = [flag for flag in EVIDENCE_FLAGS if any(flag in row["evidence_flags"] for row in requirements)]
    version_mismatch = rows_by_id is not None and section_version != catalogue["requirements_version"]
    if version_mismatch:
        run_flags.append("requirements_version_mismatch")
    by_state = {state: sum(1 for row in requirements if row["evidence_state"] == state) for state in EVIDENCE_STATES}
    source = catalogue["source"]
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": PAYLOAD_KIND,
        "catalogue_version": catalogue["catalogue_version"],
        "requirements_version": catalogue["requirements_version"],
        "test_specification_version": catalogue["test_specification_version"],
        "disclaimer": DISCLAIMER,
        "ranking_formula": _ranking_formula(catalogue),
        "run": {
            "run_id": _text(manifest.get("run_id")),
            "platform": platform,
            "evidence_collected_utc": collected.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if collected else None,
            "as_of": _as_of_date(as_of).isoformat() if _as_of_date(as_of) else None,
            "evidence_age_days": age,
        },
        "evidence_quality": {
            "flags": run_flags,
            "coverage_data": coverage_data,
            "incomplete_collectors": incomplete,
            "truncated_lists": truncated_lists,
            "dropped_requirement_id_count": dropped_ids,
        },
        "summary": {
            "requirements_total": len(requirements),
            "by_evidence_state": by_state,
            "next_action_count": len(next_actions),
            "conflict_count": sum(len(items) for items in held_conflicts.values()),
        },
        "requirements": requirements,
        "next_actions": next_actions,
        "assessor_tests": [
            {
                "test_id": test["id"],
                "number": test["number"],
                "title": test["title"],
                "auditex_prepares": test["auditex_prepares"],
                "assessor_witnesses": test["assessor_witnesses"],
                "requirement_ids": list(test["requirement_ids"]),
                "linked_evidence": [
                    {
                        "requirement_id": requirement_id,
                        "evidence_state": by_id[requirement_id]["evidence_state"],
                        "evidence_flags": list(by_id[requirement_id]["evidence_flags"]),
                    }
                    for requirement_id in test["requirement_ids"]
                ],
                "prepare_action_ids": list(test["prepare_action_ids"]),
                "witness_status": WITNESS_STATUS,
            }
            for test in catalogue["assessor_tests"]
        ],
        "source": {
            "document_title": source["document_title"],
            "document_url": source["document_url"],
            "licence": source["licence"],
        },
    }
