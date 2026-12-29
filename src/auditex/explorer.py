"""Self-contained interactive HTML explorer for one or more finalized Auditex runs.

The page embeds each run's summary, findings, proof rows, attack paths, the
evidence records that findings, attack-path hops and detection signals point at,
detection coverage, baseline alignment, collector coverage and the run's
data-handling assertions. With two or more runs of the same tenant it also
embeds a before/after comparison (oldest against newest).

The output is one HTML file with an inline stylesheet, one inline script that a
strict Content-Security-Policy pins by SHA-256 hash, and the data as a JSON
script block. It makes no network requests, contains no ``http(s)://`` URL, and
the same input runs produce the same bytes. It contains tenant evidence, so
share it the same way as the run folder itself.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import re
from collections.abc import Collection, Iterable, Sequence
from datetime import UTC, date, datetime
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from azure_tenant_audit.baselines import (
    _licence_limited_collectors,
    _not_applicable_collectors,
    rule_evidence_collectors,
)
from azure_tenant_audit.collection_gaps import SECTION_GAP_REASON_TEXT, is_expected_skip
from azure_tenant_audit.collectors._retired_cli import RETIRED_COLLECTORS
from azure_tenant_audit.detection_coverage import describe_signal_counts
from azure_tenant_audit.evidence_gates import collectors_with_successful_reads
from azure_tenant_audit.findings import _active_coverage_gaps
from azure_tenant_audit.guarded_io import (
    UnsafeRunFileError,
    current_context,
    guarded_operation,
    read_guarded_bytes,
)
from azure_tenant_audit.private_io import write_private_text
from azure_tenant_audit.resources import resolve_resource_path
from azure_tenant_audit.waivers import accepted_risk_summary

from . import report_tokens
from .collector_scope import (
    PROBE_RESULT,
    collector_definitions,
    collector_names,
    selectable_collectors,
    selected_collectors,
)
from .run_bundle import RunBundle

FORMAT_VERSION = 2
_EVIDENCE_LIMIT = 500
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_FINDING_SEVERITIES = (*_SEVERITIES, "unknown")
# Mirrors azure_tenant_audit.findings._RISK_BAND_FLOORS so the grade scale on the
# page matches how the engine assigns grades.
_RISK_BANDS = (("clean", 0, 1), ("low", 1, 15), ("medium", 15, 40), ("high", 40, 70), ("critical", 70, 100))
_ACCEPTED_STATUSES = {"accepted_risk", "accepted", "waived"}

_AREA_LABELS = {
    "identity": "Identity",
    "application": "Applications",
    "mail_flow": "Mail flow",
    "exposure": "Sharing & exposure",
    "external_access": "External access",
    "device_management": "Devices",
    "governance": "Governance",
    "collaboration": "Collaboration",
    "service": "Service health",
    "posture": "Posture",
    "security": "Security",
}
_SURFACE_LABELS = {
    "apps": "Applications",
    "collaboration": "Collaboration",
    "data_exposure": "Sharing & exposure",
    "devices": "Devices",
    "dns": "DNS",
    "external_access": "External access",
    "governance": "Governance",
    "identity": "Identity",
    "mail": "Mail flow",
    "operations": "Operations",
    "security": "Security",
}
_FRAMEWORK_LABELS = {
    "cis_m365_v8": "CIS M365 v8",
    "cis_m365_v7": "CIS M365 v7",
    "cisa_scuba": "CISA SCuBA",
    "ms_secure_score": "Secure Score",
    "ms_zero_trust": "Zero Trust",
    "mcsb": "MCSB",
    "cyber_essentials": "Cyber Essentials",
    "nist_800_53": "NIST 800-53",
    "iso_27001": "ISO 27001",
    "mitre_attack": "MITRE ATT&CK",
    "soc2": "SOC 2",
    "nis2": "NIS2",
    "dora": "DORA",
    "google_workspace_baseline": "Google Workspace",
    "cis_m365_v3": "CIS M365 v3 (legacy)",
}
_EDGE_LABELS = {
    "owns": "owns",
    "owns_group": "owns group",
    "has_app_role": "has app role",
    "has_role": "has role",
    "guest_with_role": "has role",
    "member_of": "member of",
    "consented": "consented",
    "can_reset": "can reset",
    "no_mfa": "password only",
    "third_party": "controlled by",
    "authenticates_as": "signs in as",
    "credential": "credential for",
}
_TECHNIQUE_NAMES = {
    "T1078.004": "Valid Accounts: Cloud Accounts",
    "T1098": "Account Manipulation",
    "T1098.001": "Additional Cloud Credentials",
    "T1098.003": "Additional Cloud Roles",
    "T1199": "Trusted Relationship",
    "T1528": "Steal Application Access Token",
    "T1550.001": "Application Access Token",
    "T1552": "Unsecured Credentials",
}
_FOOTHOLD_LABELS = {
    "ordinary_user": "Ordinary user",
    "no_mfa": "User without MFA",
    "guest": "Guest",
    "third_party_app": "Third-party app",
    "multi_tenant_app": "Multi-tenant app",
    "expired_secret": "App with an expired secret",
    "long_lived_secret": "App with a long-lived secret",
}
_FOOTHOLD_PHRASES = {
    "ordinary_user": "one ordinary user’s password",
    "no_mfa": "the password of one user without MFA",
    "guest": "one partner guest account",
    "third_party_app": "control of one third-party app",
    "multi_tenant_app": "control of one multi-tenant app",
    "expired_secret": "one leaked app secret",
    "long_lived_secret": "one leaked app secret",
}
_BREAK_TEMPLATES = {
    "owns": "Remove {from_} as owner of {to}",
    "owns_group": "Remove {from_} as owner of {to}",
    "has_app_role": "Revoke {to} from {from_}",
    "consented": "Revoke the {to} consent granted to {from_}",
    "has_role": "Remove {from_} from {to}",
    "guest_with_role": "Remove the guest {from_} from {to}",
    "member_of": "Remove {from_} from group {to}",
    "no_mfa": "Require MFA for {to}",
    "authenticates_as": "Remove the client secrets and certificates of {from_}",
    "credential": "Rotate and remove the credential of {to}",
    "can_reset": "Remove the reset rights {from_} holds over {to}",
}
_DETECTION_DETAILS = {
    "ingestion_enabled": "Audit log ingestion is on",
    "ingestion_disabled": "Audit log ingestion is off",
    "audit_on_by_default": "Mailbox auditing is on by default",
    "audit_disabled": "Mailbox auditing is turned off for the organisation",
    "no_bypass_associations": "No account has an audit bypass",
    "no_enabled_alert_policies": "No alert policy is enabled",
    "no_enabled_risk_policies": "No enabled policy acts on sign-in or user risk",
    "license_required": "Needs a licence this tenant does not have",
    "risk_detection_available": "Risk detections are available",
    "defender_alerts_observed": "A Defender service raised alerts",
    "defender_service_plan_present": "A Defender service plan is licensed and the alerts API answered",
    "alerts_api_answered_no_defender_evidence": "The alerts API answered, but no Defender alert or service plan was seen, so it is not verified",
    "alerts_api_answered_licensing_not_read": "The alerts API answered, but licences were not read, so it is not verified",
    "directory_audits_readable": "Directory audit logs were readable",
    "signin_logs_readable": "Sign-in logs were readable",
    "not_collected": "the source collector did not run",
    "not_collected_arm_diagnostic_settings": "diagnostic settings live in Azure Resource Manager, which Auditex does not read",
    "empty_output": "the collector returned no usable value",
    "property_missing": "the setting was missing from the response",
    "policy_sample_truncated": "the policy sample was truncated",
    "policy_risk_levels_unreadable": "a policy's risk levels could not be read",
    "policy_plans_enabled_rule": "a Conditional Access policy plan has an enabled rule, which Auditex does not judge",
    "policy_plans_not_read": "the Conditional Access policy plans could not be read",
    "policy_plans_rule_state_unknown": "the state of a Conditional Access policy plan rule could not be read",
    "policy_plans_truncated": "the Conditional Access policy plans were not read to the last row",
}
# What the privilege graph reads: the collectors the attack-path rules need before they can pass, the app credentials and
# the registration report.
_GRAPH_COLLECTORS = tuple(
    dict.fromkeys((*rule_evidence_collectors("attack_path.privilege_escalation"), "app_credentials", "auth_methods"))
)
_EXCHANGE_COLLECTORS = {"exchange", "exchange_policy", "mailbox_forwarding"}
_LICENCE_PRODUCTS = {
    "intune": "Microsoft Intune",
    "intune_depth": "Microsoft Intune",
    "identity_governance": "Microsoft Entra ID P2",
    "identity_protection": "Microsoft Entra ID P2",
}
_MS_STATE_LABELS = {"implemented": "Completed", "partial": "Partial", "not_implemented": "To address", "no_data": "No data"}


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(read_guarded_bytes(path, field="evidence").decode("utf-8"))
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, RecursionError):
        return default


def _records(payload: Any) -> list[dict[str, Any]]:
    rows = payload.get("records") if isinstance(payload, dict) else payload
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count} {singular if count == 1 else (plural or singular + 's')}"


def _humanise(code: Any) -> str:
    text = _text(code).replace("_", " ").strip()
    return text[:1].upper() + text[1:] if text else ""


def _severity(value: Any) -> str:
    text = _text(value).lower()
    return text if text in _SEVERITIES else "info"


def _finding_severity(value: Any) -> str:
    """A finding's severity as recorded; a missing or unrecognised one is ``unknown``, never read as informational."""
    text = _text(value).lower()
    return text if text in _SEVERITIES else "unknown"


_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _moment(value: Any) -> datetime | None:
    text = _text(value).strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def _instant(value: Any) -> datetime | None:
    """The UTC instant a recorded timestamp names, or ``None`` when it is empty, unreadable or has no recorded offset."""
    moment = _moment(value)
    if moment is None or _DATE_ONLY.match(_text(value).strip()) or moment.tzinfo is None:
        return None
    return moment.astimezone(UTC)


def _collected_label(created: Any) -> str:
    """A timestamp as a UTC label. Offsets are converted; a time with no recorded offset says so instead of claiming UTC."""
    text = _text(created).strip()
    if not text:
        return "Unknown date"
    moment = _moment(text)
    if moment is None:
        return text
    if _DATE_ONLY.match(text):
        return f"{moment.day} {moment.strftime('%b %Y')}"
    if moment.tzinfo is None:
        return f"{moment.day} {moment.strftime('%b %Y, %H:%M')} (time zone not recorded)"
    moment = moment.astimezone(UTC)
    return f"{moment.day} {moment.strftime('%b %Y, %H:%M')} UTC"


def _evidence_day(manifest: dict[str, Any]) -> tuple[date | None, str]:
    """The day a run's recorded evidence is judged at, and the role of that date, or ``(None, "")`` without a basis."""
    as_of = _moment(manifest.get("as_of"))
    if as_of is not None:
        return (as_of.astimezone(UTC) if as_of.tzinfo else as_of).date(), "evidence date"
    created = _instant(manifest.get("created_utc"))
    return (created.date(), "run creation date") if created is not None else (None, "")


def _run_dates(manifest: dict[str, Any], mode: str) -> list[dict[str, Any]]:
    """Every date a run records, each named for its role. A date the run does not record reads as not recorded."""
    as_of, created = manifest.get("as_of"), manifest.get("created_utc")
    created_label = _collected_label(created) if _text(created).strip() else ""
    as_of_label = _collected_label(as_of) if _text(as_of).strip() else ""
    if mode == "live":
        collected = f"During the run, from {created_label}" if created_label else "Not recorded"
    elif mode == "offline":
        collected = "Not recorded: replayed from a saved sample"
    else:
        collected = "Not recorded"
    return [
        {"role": "evidence_as_of", "label": "Evidence as of", "value": as_of_label or "Not recorded", "recorded": bool(as_of_label)},
        {"role": "run_created", "label": "Run created", "value": created_label or "Not recorded", "recorded": bool(created_label)},
        {"role": "source_collected", "label": "Source collected", "value": collected, "recorded": mode == "live" and bool(created_label)},
        {
            "role": "evaluated",
            "label": "Evaluated as of",
            "value": as_of_label if as_of_label else "Not recorded separately",
            "recorded": bool(as_of_label),
        },
    ]


def _acceptance(row: dict[str, Any], reference: date | None, basis: str) -> dict[str, Any] | None:
    """The recorded acceptance of a finding, worded after ``accepted_risk_summary``: the decision as recorded, its owner and
    reason, its expiry, and whether that expiry had passed on the run's own date. No date, no claim that it is still current."""
    if row.get("status") != "accepted":
        return None
    waiver = row.get("waiver") if isinstance(row.get("waiver"), dict) else {}
    recorded = {"status": "accepted_risk", "waiver": waiver}
    summary = accepted_risk_summary([recorded], today=reference or date.min)["accepted_risks"][0]
    expires = summary["expires_on"]
    owner = summary["owner"] or _text(waiver.get("approved_by")) or None
    reason = summary["reason"]
    if not expires:
        state, expiry_text = "no_expiry", "no expiry recorded"
    elif reference is None:
        state, expiry_text = "undetermined", f"expiry {expires} recorded; the run records no date to judge it against"
    elif summary["expired"]:
        state, expiry_text = "expired", f"expiry {expires}, passed by the {basis} ({reference.isoformat()})"
    else:
        state, expiry_text = "not_expired", f"expiry {expires}, not passed by the {basis} ({reference.isoformat()})"
    text = "Recorded acceptance" + (f" by {owner}" if owner else "") + f"; {expiry_text}"
    text += f"; reason: {reason}." if reason else "."
    text += " This is the decision as recorded in the run; Auditex does not confirm it is still current."
    return {
        "owner": owner or "",
        "reason": reason or "",
        "expires_on": expires or "",
        "state": state,
        "basis": basis if reference is not None else "",
        "text": text,
    }


# --------------------------------------------------------------------------- evidence


def _ref_key(ref: Any) -> tuple[str, str] | None:
    if not isinstance(ref, dict):
        return None
    artifact, key = ref.get("artifact_path"), ref.get("record_key")
    if isinstance(artifact, str) and isinstance(key, str) and artifact and key:
        return artifact, key
    return None


def _evidence_records(run_dir: Path, refs: Iterable[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    # Ordered sets (dicts), so a repeated reference costs one lookup and the first-seen order stays the selection order.
    wanted: dict[str, dict[str, None]] = {}
    for artifact, key in refs:
        wanted.setdefault(artifact, {})[key] = None
    records: dict[str, dict[str, Any]] = {}
    for artifact, keys in wanted.items():
        relative = Path(artifact)
        if relative.is_absolute() or ".." in relative.parts or "\\" in artifact:
            raise UnsafeRunFileError("evidence", reason="outside")
        candidate = run_dir / relative
        if len(records) >= _EVIDENCE_LIMIT:
            # The embedding cap is reached: no more records are kept, so the file is not parsed or indexed. It is still
            # opened through the guarded reader, so an unsafe artifact is refused exactly as before.
            try:
                read_guarded_bytes(candidate, field="evidence")
            except UnsafeRunFileError:
                raise
            except OSError:
                pass
            continue
        # Only the wanted keys are indexed; a repeated key in one artifact keeps the last record, as the full index did.
        index = {row.get("key"): row for row in _records(_read_json(candidate, {})) if row.get("key") in keys}
        for key in keys:
            if key in index and len(records) < _EVIDENCE_LIMIT:
                records[f"{artifact}#{key}"] = index[key]
    return records


# --------------------------------------------------------------------------- tenant metadata


def _organization(run_dir: Path) -> dict[str, Any]:
    for candidate in (run_dir / "raw" / "identity.json", run_dir / "raw" / "sample_input.json"):
        payload = _read_json(candidate, {})
        if not isinstance(payload, dict):
            continue
        if "identity" in payload and isinstance(payload["identity"], dict):
            payload = payload["identity"]
        organization = payload.get("organization")
        if isinstance(organization, dict):
            values = organization.get("value") or organization.get("records") or []
            if isinstance(values, list):
                for row in values:
                    if isinstance(row, dict):
                        return row
    return {}


def _tenant_meta(bundle: RunBundle, manifest: dict[str, Any]) -> dict[str, Any]:
    run_dir = bundle.run_dir
    metadata = bundle.metadata()
    organization = _organization(run_dir)
    domain = ""
    for row in _records(_read_json(run_dir / "normalized" / "domain_hybrid_objects.json", {})):
        if row.get("is_default"):
            domain = _text(row.get("id"))
            break
    if not domain:
        for row in organization.get("verifiedDomains") or []:
            if isinstance(row, dict) and row.get("isDefault"):
                domain = _text(row.get("name"))
                break
    users = _read_json(run_dir / "normalized" / "users.json", None)
    return {
        "display_name": _text(organization.get("displayName")) or _text(manifest.get("tenant_name")) or "Unknown tenant",
        "tenant_id": _text(metadata.get("tenant_id")),
        "tenant_id_requested": metadata.get("tenant_id_requested"),
        "tenant_identity": metadata.get("tenant_identity"),
        "domain": domain or _text(manifest.get("tenant_domain") or manifest.get("primary_domain")),
        "users": len(_records(users)) if users is not None else None,
    }


# --------------------------------------------------------------------------- collectors


def _collector_reason(name: str, coverage: dict[str, Any], capability: dict[str, Any]) -> str:
    kind = _text(capability.get("blocker_kind"))
    missing = [str(item) for item in capability.get("missing_permissions") or [] if item]
    if kind == "license":
        product = _LICENCE_PRODUCTS.get(name)
        return f"Licence missing: {product}" if product else f"Licence missing: {_text(capability.get('blocker_reason')) or 'service not licensed'}"
    if kind == "local_tool":
        if name in _EXCHANGE_COLLECTORS:
            return "No Exchange Online session"
        if name.startswith("teams"):
            return "No Teams PowerShell session"
        return "No authorised command-line session"
    if kind == "auth_scope":
        return f"Missing permission: {', '.join(missing)}" if missing else "Missing read permission"
    if kind == "admin_role":
        return "Admin role cannot read this surface"
    if kind == "tenant_policy":
        return "Blocked by tenant policy"
    if kind == "service_absent":
        return "Service not enabled in this tenant"
    status = _text(coverage.get("coverage_status"))
    return {
        "partial_success": "Partially collected: some endpoints failed",
        "blocked_permission": "Blocked by a permission or sign-in error",
        "failed_runtime": "Collector failed at run time",
        "not_run": "Collector did not run",
        "not_applicable": "Skipped: not applicable to this tenant",
    }.get(status, "No coverage record for this collector")


def _section_gaps(manifest: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Collector -> the section reads the manifest records as skipped, refused or cut."""
    gaps: dict[str, list[dict[str, Any]]] = {}
    for gap in manifest.get("coverage_gaps") or []:
        for section in gap.get("section_gaps") or []:
            gaps.setdefault(_text(section.get("collector")), []).append(section)
    return gaps


def _section_gap_text(gap: dict[str, Any]) -> str:
    """One section a collector did not read in full. A deliberate skip keeps its reason text; a refused or cut read names
    the section, the reason and the rows read."""
    reason = _text(gap.get("reason"))
    if gap.get("status") == "skipped":
        return SECTION_GAP_REASON_TEXT.get(reason, reason)
    why = SECTION_GAP_REASON_TEXT.get(reason) or _humanise(reason).lower() or "read not completed"
    rows, total = gap.get("rows_collected"), gap.get("fanout_total")
    count = f"; {rows or 0} of {total} read" if total is not None else f"; {_plural(rows or 0, 'row')} read"
    return f"{_text(gap.get('section')) or 'section'} ({why}{count})"


def _collector_rows(
    run_dir: Path, manifest: dict[str, Any], data_handling: dict[str, Any], *, bundle: RunBundle | None = None,
) -> list[dict[str, Any]]:
    bundle = bundle if bundle is not None else RunBundle(run_dir)
    selected = collector_names(manifest.get("selected_collectors")) or collector_names(data_handling.get("collectors"))
    # One that a preflight found blocked, or that an earlier session of a resumed run read, was selected as well.
    selected = list(dict.fromkeys([*selected, *selected_collectors(bundle)]))
    definitions = collector_definitions()
    preset = _text(manifest.get("collector_preset"))
    # A run that records no selection cannot say what it left out.
    platform = _text(manifest.get("platform") or data_handling.get("platform") or "m365")
    catalogue = selectable_collectors(platform, definitions) if selected else {}
    universe = list(dict.fromkeys([*selected, *catalogue]))
    coverage = {_text(row.get("collector")): row for row in _records(_read_json(run_dir / "normalized" / "coverage_ledger.json", {}))}
    capability = {_text(row.get("collector")): row for row in _records(_read_json(run_dir / "normalized" / "capability_matrix.json", {}))}
    offline = _text(manifest.get("mode")) == "offline"
    _, readiness = bundle.live_readiness()
    untrusted_rows = readiness.get("cannot_trust") if isinstance(readiness, dict) else []
    untrusted = {_text(name) for name in untrusted_rows} if isinstance(untrusted_rows, list) else set()
    read_coverage = _read_json(run_dir / "coverage.json", [])
    successful_reads = collectors_with_successful_reads(read_coverage)
    section_gaps = _section_gaps(manifest)
    # A Microsoft 365 probe writes no ledger; its summary says of each surface whether the sample could be read.
    probed = {_text(row.get("name")): row for row in bundle.summary().get("collectors") or [] if isinstance(row, dict)}
    rows = []
    for name in universe:
        definition = definitions.get(name) if isinstance(definitions.get(name), dict) else {}
        ledger = coverage.get(name, {})
        if name not in selected:
            status, reason = "not_selected", f'Not in preset "{preset}"' if preset else "Not selected for this run"
            if definition.get("enabled") is False:
                reason += "; opt-in, off by default"
        elif manifest.get("probe_mode") and not ledger and name in probed:
            readable = probed[name].get("status") == "ok"
            status = "verified" if readable else "not_verified"
            reason = "Readable: the probe read a sample" if readable else _text(probed[name].get("message")) or "Not read in full"
        elif (not ledger.get("item_count") and section_gaps.get(name)
              and all(gap.get("status") == "skipped" for gap in section_gaps[name])):
            status = ("verified" if not offline and name in successful_reads
                      and _text(ledger.get("coverage_status")).startswith("complete") else "not_verified")
            reason = ""
            if status == "not_verified" and not _text(ledger.get("coverage_status")).startswith("complete"):
                reason = _text(ledger.get("message")) or _collector_reason(name, ledger, capability.get(name, {}))
        elif (not offline and name in untrusted and name not in successful_reads
              and _text(ledger.get("coverage_status")).startswith("complete")):
            status, reason = "not_verified", "Not live-verified"
        elif _text(ledger.get("coverage_status")).startswith("complete"):
            status, reason = "verified", "Replayed from the offline sample" if offline else "Collected"
        else:
            status, reason = "not_verified", _collector_reason(name, ledger, capability.get(name, {}))
        limitations: list[str] = []
        if name in selected:
            # Keep the collected status, while naming the sections that were skipped, refused or cut.
            limitations = [_section_gap_text(gap) for gap in section_gaps.get(name, [])]
            reason = "; ".join(dict.fromkeys(filter(None, [reason, *limitations])))
        rows.append(
            {
                "collector": name,
                "description": _text(definition.get("description")),
                "permissions": [str(item) for item in definition.get("required_permissions") or []],
                "status": status,
                "reason": reason,
                # What a verified source still did not read: a verified row keeps this limitation visible.
                "limitations": list(dict.fromkeys(filter(None, limitations))),
            }
        )
    return rows


def _nv_areas(manifest: dict[str, Any], collectors: list[dict[str, Any]]) -> list[dict[str, str]]:
    by_name = {row["collector"]: row for row in collectors}
    areas = []
    for surface in manifest.get("surface_coverage") or []:
        if not isinstance(surface, dict):
            continue
        names = [str(name) for name in surface.get("collectors") or []]
        gaps = [by_name[name] for name in names if name in by_name and by_name[name]["status"] != "verified"]
        if not gaps or len(gaps) < len(names):
            continue
        key = _text(surface.get("surface"))
        areas.append({"key": key, "label": _SURFACE_LABELS.get(key, _humanise(key)), "reason": gaps[0]["reason"]})
    return areas


# --------------------------------------------------------------------------- findings


def _proof_state(statuses: list[str]) -> str:
    """One finding's proof from the statuses of its proof rows.

    ``supported``: every row is supported. ``partial``: some rows are supported and some are not. ``unresolved``: no
    row is supported and at least one reference did not resolve. ``missing``: the finding has no proof row, or every
    row records missing evidence. An absent proof row is never read as support.
    """
    if not statuses:
        return "missing"
    supported = sum(1 for status in statuses if status == "supported")
    if supported == len(statuses):
        return "supported"
    if supported:
        return "partial"
    return "missing" if all(status == "missing_evidence" for status in statuses) else "unresolved"


def _finding_rows(findings: list[dict[str, Any]], proof_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keep = (
        "id", "rule_id", "category", "title", "collector", "affected_objects", "description", "impact",
        "remediation", "references", "framework_mappings", "evidence_refs", "waiver",
    )
    statuses: dict[str, list[str]] = {}
    for row in proof_rows:
        # A row with no recorded status is unsupported, never assumed supported.
        statuses.setdefault(_text(row.get("finding_id")), []).append(_text(row.get("proof_status")) or "unsupported")
    rows = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        row = {key: finding.get(key) for key in keep if key in finding}
        row["severity"] = _finding_severity(finding.get("severity"))
        accepted = _text(finding.get("status")).lower() in _ACCEPTED_STATUSES
        row["status"] = "accepted" if accepted else "open"
        objects = [str(item) for item in finding.get("affected_objects") or [] if item is not None]
        row["affected_objects"] = objects
        row["object"] = objects[0] if objects else ""
        category = _text(finding.get("category")) or "other"
        row["area"] = category
        row["area_label"] = _AREA_LABELS.get(category, _humanise(category))
        row["proof"] = _proof_state(statuses.get(_text(finding.get("id")), []))
        refs = [ref for ref in finding.get("evidence_refs") or [] if _ref_key(ref)]
        row["evidence_refs"] = refs
        rows.append(row)
    rows.sort(key=lambda item: (_FINDING_SEVERITIES.index(item["severity"]), item["status"] != "open", _text(item.get("title")), _text(item.get("id"))))
    for index, row in enumerate(rows, start=1):
        # ``n`` is a local reference for this page only; ``ordinal`` is its number, so a tie-break past 999 is numeric.
        row["n"] = f"F-{index:03d}"
        row["ordinal"] = index
    return rows


# --------------------------------------------------------------------------- attack paths


def _node_type(raw: str, *, guest: bool) -> str:
    if raw == "user":
        return "guest" if guest else "user"
    return raw or "principal"


def _attack_paths(paths: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rows for the Attack paths view.

    A path the graph analysis produced carries hops and is an evaluated route (``kind`` ``route``). The category fallback
    (``build_attack_paths``) carries only stages of related findings and no hops; it is an illustrative ``sequence``: it
    gets no foothold, endpoint, technique, proof or fix that the run does not record.
    """
    rows = []
    for index, path in enumerate(paths):
        if not isinstance(path, dict):
            continue
        graph_hops = [hop for hop in path.get("hops") or [] if isinstance(hop, dict)]
        if not graph_hops:
            rows.append(_attack_sequence(path, index))
            continue
        foothold = _text(path.get("foothold") or "ordinary_user")
        hops = graph_hops
        breakpoints = [item for item in path.get("breakpoints") or [] if isinstance(item, dict)]
        break_index, fix = None, ""
        for breakpoint in sorted(breakpoints, key=lambda item: _text(item.get("edge")) not in _BREAK_TEMPLATES):
            for hop_index, hop in enumerate(hops):
                if (hop.get("from"), hop.get("to"), hop.get("edge")) == (breakpoint.get("from"), breakpoint.get("to"), breakpoint.get("edge")):
                    break_index = hop_index
                    break
            if break_index is not None:
                template = _BREAK_TEMPLATES.get(_text(breakpoint.get("edge")))
                fix = template.format(from_=breakpoint.get("from"), to=breakpoint.get("to")) if template else (
                    f"Remove the “{_EDGE_LABELS.get(_text(breakpoint.get('edge')), _humanise(breakpoint.get('edge')))}” link from {breakpoint.get('from')} to {breakpoint.get('to')}"
                )
                break
        hop_rows = []
        for hop_index, hop in enumerate(hops):
            edge = _text(hop.get("edge"))
            technique = _text(hop.get("technique"))
            ref = _ref_key(hop.get("evidence_ref"))
            hop_rows.append(
                {
                    "from": _text(hop.get("from")),
                    "from_type": _node_type(_text(hop.get("from_type")), guest=hop_index == 0 and foothold == "guest"),
                    "to": _text(hop.get("to")),
                    "to_type": _node_type(_text(hop.get("to_type")), guest=False),
                    "edge": edge,
                    "rel": _EDGE_LABELS.get(edge, _humanise(edge).lower()),
                    "technique": technique,
                    "technique_name": _TECHNIQUE_NAMES.get(technique, "ATT&CK technique"),
                    "eligible": bool(hop.get("eligible")),
                    "evidence": {
                        "artifact": ref[0] if ref else "",
                        "key": ref[1] if ref else "",
                        "collector": _text((hop.get("evidence_ref") or {}).get("collector")) if ref else "",
                        "source_name": _text((hop.get("evidence_ref") or {}).get("source_name")) if ref else "",
                    },
                }
            )
        source, target = _text(path.get("source")), _text(path.get("target"))
        also = [str(item) for item in path.get("also_reachable_from") or []]
        foothold_count = path.get("foothold_count")
        if break_index is not None:
            cut = hop_rows[break_index]
            where = f"hop {break_index + 1} ({cut['from']} {cut['rel']} {cut['to']})"
            cited = f"{cut['evidence']['artifact']}#{cut['evidence']['key']}" if cut["evidence"]["key"] else ""
            fix_detail = (
                f"Cutting {where} disconnects {source or 'the foothold'} from {target or 'the tier-0 target'} in the evaluated graph."
                + (f" Evidence for that hop: {cited}." if cited else " No evidence reference is recorded for that hop.")
            )
        else:
            fix_detail = "No single break point is recorded for this route, so the run does not show that one change closes it."
        rows.append(
            {
                "id": _text(path.get("id") or path.get("finding_id") or f"path-{index + 1}"),
                "kind": "route",
                "severity": _severity(path.get("severity")),
                "summary": _text(path.get("summary")) or " → ".join(_text(item) for item in path.get("chain") or []),
                "headline": _path_headline(foothold, target, len(hop_rows)),
                "source": source,
                "target": target,
                "foothold": foothold,
                "foothold_label": _FOOTHOLD_LABELS.get(foothold, _humanise(foothold)),
                "techniques": [str(item) for item in path.get("techniques") or []],
                "hops": hop_rows,
                "stages": [],
                "break_index": break_index,
                "fix": fix,
                "fix_detail": fix_detail,
                "also": also,
                # ``also`` names only the first of the other footholds; this is how many the route has in all.
                "foothold_count": foothold_count if type(foothold_count) is int and foothold_count > len(also) else 1 + len(also),
                "finding_id": _text(path.get("finding_id")),
            }
        )
    return rows


_STAGE_LABELS = {
    "identity": "Identity",
    "app_access": "Application access",
    "mail_exfiltration": "Mail flow",
    "data_exposure": "Data exposure",
    "phishing_resilience": "Phishing resilience",
}


def _attack_sequence(path: dict[str, Any], index: int) -> dict[str, Any]:
    """An illustrative sequence of related findings: stages and their lead findings, and nothing the run did not record."""
    stages = [
        {
            "stage": _text(stage.get("stage")),
            "stage_label": _STAGE_LABELS.get(_text(stage.get("stage")), _humanise(stage.get("stage"))),
            "finding_id": _text(stage.get("finding_id")),
            "title": _text(stage.get("title")),
            "severity": _severity(stage.get("severity")),
        }
        for stage in path.get("findings") or []
        if isinstance(stage, dict)
    ]
    labels = [stage["stage_label"] for stage in stages] or [_humanise(item) for item in path.get("chain") or []]
    return {
        "id": _text(path.get("id") or path.get("finding_id") or f"path-{index + 1}"),
        "kind": "sequence",
        "severity": _severity(path.get("severity")),
        "summary": " → ".join(labels),
        "headline": f"Related findings across {_plural(len(labels), 'area')}: " + ", ".join(labels) if labels else "Related findings",
        "source": "",
        "target": "",
        "foothold": "",
        "foothold_label": "",
        "techniques": [],
        "hops": [],
        "stages": stages,
        "break_index": None,
        "fix": "",
        "fix_detail": "",
        "also": [],
        "finding_id": _text(path.get("finding_id")),
    }


def _tolerated_graph_collectors(coverage_ledger: list[dict[str, Any]]) -> set[str]:
    """Feeding collectors whose incomplete status hides nothing, read as baseline alignment reads them: identity governance
    that does not apply to the tenant, and a read that only a missing licence refused."""
    limited = _licence_limited_collectors(coverage_ledger) & {"identity", "identity_governance"}
    return limited | (_not_applicable_collectors(coverage_ledger) & {"identity_governance"})


def _route_evaluation(
    paths: list[dict[str, Any]], collectors: list[dict[str, Any]], graph: dict[str, Any], *, tolerated: Collection[str] = (),
    platform: str = "m365", probe: bool = False,
) -> dict[str, Any]:
    """Whether routes to tier-0 control were evaluated, from the collectors that feed the privilege graph.

    ``routes`` (the graph found some), ``not_evaluated`` (a feeding collector was not selected, or the graph is empty),
    ``partial`` (a feeding collector could not be verified) or ``evaluated_empty`` (the graph was built from every
    feeding collector and holds no route). A feeding collector with no row was not selected. ``reason`` names the
    collectors that are missing, beside a list of routes too: it is empty only when the evaluation is complete.
    ``advice`` is what to do about them, ``""`` when nothing helps: no Google collector feeds the graph, and a probe
    builds none.
    ``route_count`` is every route the graph found; the run lists only the highest ranked of them (``listed_count``).
    Illustrative sequences never count as routes.
    """
    by_name = {row["collector"]: row for row in collectors}
    not_selected = [name for name in _GRAPH_COLLECTORS if by_name.get(name, {"status": "not_selected"})["status"] == "not_selected"]
    not_verified = [
        by_name[name]
        for name in _GRAPH_COLLECTORS
        if name in by_name and by_name[name]["status"] == "not_verified" and name not in tolerated
    ]
    missing = []
    if not_selected:
        missing.append(f"{', '.join(not_selected)} {'was' if len(not_selected) == 1 else 'were'} not selected")
    if not_verified:
        names = ", ".join(row["collector"] for row in not_verified)
        missing.append(f"{names} could not be verified ({_text(not_verified[0]['reason']).lower()})")
    reason = f"{' and '.join(missing)}, so routes through those objects could not be evaluated." if missing else ""
    routes = [path for path in paths if path["kind"] == "route"]
    found = graph.get("routes_found")
    base = {
        "route_count": max(len(routes), found) if routes and type(found) is int else len(routes),
        "listed_count": len(routes),
        "sequence_count": sum(1 for path in paths if path["kind"] == "sequence"),
        "nodes": graph.get("node_count") or 0,
        "edges": graph.get("edge_count") or 0,
        "advice": " ".join(filter(None, (
            f"Re-run with --collectors and include {', '.join(not_selected)}." if not_selected else "",
            f"Resolve what stopped the reads of {', '.join(row['collector'] for row in not_verified)} and re-run." if not_verified else "",
        ))),
    }
    if not routes and (probe or platform != "m365"):
        why = "This run was a probe, which builds no privilege graph." if probe else "The privilege graph covers Microsoft 365 tenants only."
        return {**base, "state": "not_evaluated", "reason": why, "advice": ""}
    if routes:
        return {**base, "state": "routes", "reason": reason}
    if not graph.get("node_count"):
        return {**base, "state": "not_evaluated", "reason": reason or "The collectors that feed the privilege graph "
                "(users, app ownership, consent and role assignments) returned nothing to build it from."}
    if not_selected:
        return {**base, "state": "not_evaluated", "reason": reason}
    if not_verified:
        return {**base, "state": "partial", "reason": reason}
    return {**base, "state": "evaluated_empty", "reason": ""}


# --------------------------------------------------------------------------- detection


def _detection_detail(status: str, reason: str, record: dict[str, Any]) -> str:
    detail = _DETECTION_DETAILS.get(reason, _humanise(reason))
    if status == "unknown":
        return f"Not verified: {detail[:1].lower() + detail[1:]}" if detail else "Not verified"
    observed = record.get("observed_value")
    if reason == "bypass_associations_present":
        count = observed if isinstance(observed, int) and not isinstance(observed, bool) else None
        return f"{_plural(count, 'account')} with an audit bypass" if count else "Accounts with an audit bypass were found"
    if reason == "enabled_alert_policies" and isinstance(observed, dict):
        return f"{observed.get('enabled_count')} of {observed.get('policy_count')} alert policies enabled"
    if reason == "enabled_risk_policies" and isinstance(observed, dict):
        policies = observed.get("policies")
        names = [name for name in policies if isinstance(name, str) and name] if isinstance(policies, list) else []
        count = observed.get("policy_count")
        if type(count) is not int or count < 0:
            return "Enabled risk-based policy count not recorded" + (f". Examples: {', '.join(names)}" if names else "")
        headline = f"{_plural(count, 'risk-based policy', 'risk-based policies')} enabled"
        if not names or count == 0:
            return headline
        return headline + (". Examples: " if count > len(names) else ": ") + ", ".join(names[:count])
    return detail or ("Verified on" if status == "on" else "Verified off")


def _detection(coverage: dict[str, Any], run_dir: Path) -> dict[str, Any] | None:
    signals = [item for item in coverage.get("signals") or [] if isinstance(item, dict)]
    if not signals:
        return None
    records = {_text(row.get("key")): row for row in _records(_read_json(run_dir / "normalized" / "detection_signal_objects.json", {}))}
    rows = []
    for signal in signals:
        ref = _ref_key(signal.get("evidence_ref"))
        record = records.get(ref[1], {}) if ref else {}
        raw_status = signal.get("status")
        status = raw_status if raw_status in ("on", "off") else "unknown"
        rows.append(
            {
                "key": _text(signal.get("name")),
                "title": _text(signal.get("title") or signal.get("name")),
                "why": _text(signal.get("why_it_matters")),
                "status": status,
                "detail": _detection_detail(status, _text(signal.get("reason")), record),
                "source": _text((signal.get("evidence_ref") or {}).get("source_name")),
            }
        )
    counts = {key: sum(1 for row in rows if row["status"] == key) for key in ("on", "off", "unknown")}
    score = coverage.get("score")
    known = counts["on"] + counts["off"]
    return {
        "signals": rows,
        "counts": counts,
        "known": known,
        "score": score if isinstance(score, (int, float)) else None,
        # The score is the share enabled among the signals with evidence; the words carry that denominator wherever it shows.
        "summary": describe_signal_counts(counts["on"], counts["off"], counts["unknown"]),
        "note": describe_signal_counts(counts["on"], counts["off"], counts["unknown"]),
    }


# --------------------------------------------------------------------------- baselines


def _not_evaluated_reasons(control: dict[str, Any], *, limit: int = 3) -> str:
    """Why a control's rules were not evaluated, from the rule statuses (the reasons the report pack records)."""
    reasons = [str(item) for item in control.get("not_assessed_reasons") or []]
    if not reasons:
        reasons = sorted(
            {
                str(row.get("reason"))
                for row in control.get("rule_statuses") or []
                if isinstance(row, dict) and not row.get("evaluated") and row.get("reason")
            }
        )
    shown = reasons[:limit]
    return ", ".join(shown) + (f" and {len(reasons) - limit} more" if len(reasons) > limit else "")


def _control_note(control: dict[str, Any], status: str) -> str:
    """The sentence under a baseline control: why it has no verdict, how far a failure can be trusted, what the rules cannot see."""
    reason = _text(control.get("reason"))
    requirement_status = _text(control.get("requirement_status"))
    parts: list[str] = []
    if status == "accepted":
        parts.append("Accepted risk recorded in the run.")
        if why := _not_evaluated_reasons(control):
            parts.append(f"Not every mapped rule could be evaluated in full: {why}.")
    elif status == "not_assessed":
        if requirement_status and reason == f"requirement_status:{requirement_status}":
            parts.append(f"CE requirement status is {requirement_status.replace('_', ' ')}; Auditex reports no verdict for it.")
        elif reason == "partial_requirement_no_gap_found":
            parts.append("Mapped rules found no gap, but they cover only part of this requirement, so Auditex reports no verdict.")
        elif reason == "supporting_evidence_only":
            parts.append("The mapped rules are supporting evidence only, so Auditex reports no verdict.")
        elif reason == "no_mapped_rules":
            parts.append("No rule maps to this requirement.")
        else:
            why = _not_evaluated_reasons(control)
            parts.append(f"No mapped rule could be evaluated: {why}." if why else "No collector in this run evidences this control.")
    elif status == "fail" and _text(control.get("confidence")) == "partial":
        parts.append("The failing rules are a proxy or a subset of this requirement, so the failure is partial evidence.")
    if status == "pass" and (uncovered := [str(rule) for rule in control.get("rules_not_covered") or []]):
        parts.append(f"Not covered, because site permissions are not read: {', '.join(uncovered)}.")
    limits = _text(control.get("evidence_limits"))
    if limits:
        parts.append(limits)
    return " ".join(parts)


def _count(value: Any, fallback: int) -> int:
    """A count from the report pack: a non-negative int, otherwise ``fallback``. A tampered pack (a text or bool count)
    must still render, so its integrity banner is shown (review R098); zero keeps the old ``or`` fallback."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else fallback


def _baselines(alignment: dict[str, Any]) -> dict[str, Any] | None:
    frameworks = alignment.get("frameworks") if isinstance(alignment.get("frameworks"), dict) else {}
    cards = []
    for key, framework in frameworks.items():
        if not isinstance(framework, dict):
            continue
        controls = []
        for control in framework.get("controls") or []:
            if not isinstance(control, dict):
                continue
            raw = _text(control.get("status"))
            status = {"accepted_risk": "accepted"}.get(raw, raw if raw in {"fail", "pass", "not_assessed"} else "not_assessed")
            finding_ids = [str(item) for item in control.get("finding_ids") or []]
            controls.append(
                {
                    "id": _text(control.get("control_id")),
                    "title": _text(control.get("title")),
                    "status": status,
                    "linked": _count(control.get("open_finding_count"), len(finding_ids)) if status == "fail" else len(finding_ids),
                    "finding_ids": finding_ids,
                    "note": _control_note(control, status),
                }
            )
        counts = {status: sum(1 for row in controls if row["status"] == status) for status in ("fail", "accepted", "pass", "not_assessed")}
        cards.append(
            {
                "key": key,
                "label": _text(framework.get("title")) or _FRAMEWORK_LABELS.get(key, key),
                "short": _FRAMEWORK_LABELS.get(key, _text(framework.get("title")) or key),
                "version": _text(framework.get("version")),
                "controls": controls,
                "counts": counts,
                "total": len(controls),
                "assessed": len(controls) - counts["not_assessed"],
            }
        )
    secure = alignment.get("secure_score") if isinstance(alignment.get("secure_score"), dict) else {}
    secure_view = None
    if secure.get("available"):
        overall = secure.get("overall") or {}
        rows = []
        for control in secure.get("controls") or []:
            if not isinstance(control, dict):
                continue
            agreement = _text(control.get("agreement"))
            findings = _count(control.get("auditex_open_finding_count"), 0)
            verdict = {"agrees": "agree", "auditex_only": "disagree", "microsoft_only": "disagree"}.get(agreement, "not_assessed")
            accepted = _text(control.get("auditex_state")) == "accepted_risk"
            if accepted and agreement in {"agrees", "auditex_only"}:
                note = "Auditex found a gap here whose risk is accepted; " + (
                    "Microsoft reports a gap too." if agreement == "agrees" else "Microsoft scores this control as complete."
                )
            elif agreement == "auditex_not_assessed":
                note = "Microsoft scores this control as complete, but Auditex could not check it in this run."
            elif agreement == "auditex_only":
                note = f"Microsoft scores this control as complete, but Auditex has {_plural(findings, 'open finding')} here."
            elif agreement == "microsoft_only":
                note = "Microsoft reports a gap and Auditex has no open finding; the rule may not have been assessed in this run."
            elif agreement == "agrees":
                note = f"Both flag a gap: {_plural(findings, 'open finding')}." if findings else "Neither Microsoft nor Auditex reports a gap."
            else:
                note = "Microsoft returned no score for this control in this run."
            score, maximum = control.get("microsoft_score"), control.get("microsoft_max_score")
            numeric = isinstance(score, (int, float)) and isinstance(maximum, (int, float)) and maximum
            rows.append(
                {
                    "id": _text(control.get("control_profile_id")),
                    "title": _text(control.get("title")),
                    "score": score,
                    "max": maximum,
                    "ms_status": _MS_STATE_LABELS.get(_text(control.get("microsoft_state")), _humanise(control.get("microsoft_state"))),
                    "verdict": verdict,
                    "agreement": agreement,
                    "highlight": agreement == "auditex_only",
                    "note": note,
                    "pct": round(100 * score / maximum, 1) if numeric else 0,
                }
            )
        secure_view = {
            "pct": overall.get("percentage"),
            "cur": overall.get("current_score"),
            "max": overall.get("max_score"),
            "agree": sum(1 for row in rows if row["verdict"] == "agree"),
            "disagree": sum(1 for row in rows if row["verdict"] == "disagree"),
            "na": sum(1 for row in rows if row["verdict"] == "not_assessed"),
            "rows": rows,
        }
    if not cards and secure_view is None:
        return None
    return {
        "frameworks": cards,
        "secure": secure_view,
        "secure_missing": "" if secure_view else "Secure Score was not collected in this run, so there is nothing to reconcile.",
    }


# --------------------------------------------------------------------------- run summary copy


def _data_handling(declared: dict[str, Any], safety: dict[str, Any]) -> dict[str, Any]:
    """What the run declared about itself (``data-handling.json``) combined with the call ledger of ``api-inventory.json``
    (``safety``), as the handoff combines them: either file can only make an answer stricter. ``observed`` says whether the
    transport audit log saw the run's calls and could be read in full."""
    provider = declared.get("provider_assertions") if isinstance(declared.get("provider_assertions"), dict) else {}

    def either(*values: Any) -> bool | None:
        known = [value for value in values if isinstance(value, bool)]
        return any(known) if known else None

    content = declared.get("content_reads")
    if content is None:
        content = provider.get("body_or_file_content_reads")
    no_content = safety.get("no_content_reads")
    logged = safety.get("observation_basis") == "transport_audit_log"
    refused = safety.get("refused_calls")
    return {
        "read_only": False if safety.get("read_only") is False else declared.get("read_only"),
        "write_actions": either(declared.get("write_actions"), safety.get("write_actions")),
        "content_reads": either(content, safety.get("content_reads"), not no_content if isinstance(no_content, bool) else None),
        "scope_risk": declared.get("scope_risk"),
        "write_capable_scopes": declared.get("write_capable_scopes"),
        "provider_assertions": declared.get("provider_assertions"),
        "observed": logged and safety.get("observed_log_complete") is True,
        "log_incomplete": logged and safety.get("observed_log_complete") is False,
        "refused_calls": refused if type(refused) is int else 0,
    }


def _assertions(declared: dict[str, Any], safety: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    handling = _data_handling(declared, safety or {})
    provider = handling["provider_assertions"] if isinstance(handling["provider_assertions"], dict) else {}

    def flag(question: str, value: Any, field: str, *, logged: bool = True, note: str = "") -> dict[str, Any]:
        """One yes-or-no answer, where "yes" is the bad one. A "no" is a pass only when the audit log bears it out."""
        if value is None:
            return {"q": question, "a": "?", "status": "not_verified", "pill": "Not recorded", "src": f"{field} not recorded"}
        source = f"{field} = {'true' if value else 'false'}{note}"
        if value:
            return {"q": question, "a": "Yes", "status": "fail", "pill": "Check run", "src": source}
        if logged and handling["observed"]:
            return {"q": question, "a": "No", "status": "pass", "pill": "Observed", "src": f"{source}; the audit log records none"}
        if logged and handling["log_incomplete"]:
            return {"q": question, "a": "No", "status": "not_verified", "pill": "Audit log incomplete", "src": f"{source}; the audit log could not be read in full"}
        return {"q": question, "a": "No", "status": "not_assessed", "pill": "Declared", "src": source}

    refused = handling["refused_calls"]
    refused_note = f"; {_plural(refused, 'call')} refused before being sent" if refused else ""
    scopes = handling["write_capable_scopes"]
    scope_summary = declared.get("auth_scope_summary") if isinstance(declared.get("auth_scope_summary"), dict) else {}
    # An empty list says something about the token only when the run recorded the scopes of one.
    no_token = scope_summary.get("total") == 0 or (not scope_summary and declared.get("mode") == "offline")
    scope_row: dict[str, Any]
    if not isinstance(scopes, list) or (not scopes and no_token):
        scope_row = {"q": "Write-capable scopes held", "a": "?", "status": "not_verified", "pill": "Not recorded", "src": "no token scopes recorded for this run"}
    elif scopes:
        scope_row = {"q": "Write-capable scopes held", "a": str(len(scopes)), "status": "fail", "pill": "Held, unused", "src": "write_capable_scopes = " + ", ".join(str(item) for item in scopes)}
    else:
        scope_row = {"q": "Write-capable scopes held", "a": "None", "status": "pass", "pill": "Verified", "src": "write_capable_scopes = []"}
    return [
        flag("Wrote to the tenant", handling["write_actions"], "write_actions", note=refused_note),
        flag("Read mail bodies or file contents", handling["content_reads"], "content_reads"),
        scope_row,
        flag("Captured raw secrets", provider.get("raw_secret_capture"), "provider_assertions.raw_secret_capture", logged=False),
    ]


def _scope_line(coverage: dict[str, Any], not_selected_names: Sequence[str] = ()) -> str:
    """The actual selected and verified counts, with one denominator each."""
    text = f"{coverage['selected']} of {coverage['all']} collectors were selected and {coverage['verified']} of {coverage['selected']} selected collectors were verified."
    if coverage["not_selected"]:
        named = f" ({', '.join(not_selected_names)})" if not_selected_names else ""
        text += f" {_plural(coverage['not_selected'], 'collector')} not selected{named}."
    return text


_NO_ACTION = "Keep the quarterly re-audit."


def _route_sentence(state: str, route_count: int) -> str:
    if state == "routes":
        return f"{_plural(route_count, 'evaluated route')} to admin control {'is' if route_count == 1 else 'are'} open."
    if state == "partial":
        return "Routes to admin control were only partly evaluated."
    if state == "not_evaluated":
        return "Routes to admin control were not evaluated."
    return "No route to admin control was found in the evaluated graph."


def _graded_verdict(
    grade: str,
    counts: dict[str, int],
    findings: list[dict[str, Any]],
    paths: list[dict[str, Any]],
    detection: dict[str, Any] | None,
    nv_areas: list[dict[str, str]],
    *,
    route_state: str | None = None,
    route_count: int | None = None,
    coverage_gaps: Sequence[dict[str, Any]] = (),
) -> tuple[str, str]:
    """What the grade rests on and the next action, before the scope of the run is added (``_verdict``)."""
    total = sum(counts.values())
    routes = [path for path in paths if path.get("kind", "route") == "route"]
    state = route_state or ("routes" if routes else "evaluated_empty")
    route_total = len(routes) if route_count is None else route_count
    if coverage_gaps and counts.get(grade) == 0:
        # A surface that could not be read counts towards the grade like an open finding. No open finding has this
        # severity, so the unread evidence sets the grade.
        gaps = [gap for gap in coverage_gaps if _text(gap.get("severity")).lower() == grade] or list(coverage_gaps)
        keys = dict.fromkeys(_text(gap.get("surface")) or "unknown" for gap in gaps)
        areas = ", ".join(_SURFACE_LABELS.get(key, _humanise(key)) for key in keys)
        verdict = f"No {grade}-severity finding is open. Evidence that could not be read sets this grade: {areas}."
        if total:
            verdict += f" {_plural(total, 'other finding')} {'is' if total == 1 else 'are'} open."
        if state == "routes":
            verdict += f" {_route_sentence(state, route_total)}"
        return verdict, f"Next: resolve what stopped the reads, then re-run the audit for {areas}."
    if grade == "critical":
        critical_paths = [path for path in routes if path["severity"] == "critical"] or routes
        if critical_paths:
            phrase = _FOOTHOLD_PHRASES.get(critical_paths[0]["foothold"], "one compromised account")
            verdict = f"The evaluated graph shows that someone with {phrase} could reach full control of this tenant."
        else:
            verdict = f"{_plural(counts['critical'], 'critical issue')} {'is' if counts['critical'] == 1 else 'are'} open in this tenant."
            if any(path.get("kind") == "sequence" for path in paths):
                verdict += " The related findings are not an evaluated route to admin control."
        if any(
            row["severity"] == "critical" and row["area"] == "mail_flow" and row["status"] == "open"
            and any(word in _text(row.get("rule_id")) for word in ("forward", "redirect"))
            for row in findings
        ):
            # A rule name and a configuration finding show a setting, not that mail was sent.
            verdict += " A mail forwarding or redirect setting is open; the setting alone does not show that mail was sent outside the company."
        return verdict, f"{_plural(counts['critical'], 'critical issue')} need{'s' if counts['critical'] == 1 else ''} action this week."
    if grade == "high":
        lead = ("No critical finding is open in what was read." if not counts["critical"]
                else f"{_plural(counts['critical'], 'critical issue')} remain{'s' if counts['critical'] == 1 else ''}.")
        verdict = f"{lead} {_route_sentence(state, route_total)}"
        if nv_areas:
            verdict += " Some areas were not checked, so this grade may be optimistic."
        return verdict, f"Next: {_plural(counts['high'], 'high-severity item')}."
    if grade == "medium":
        areas: dict[str, int] = {}
        for row in findings:
            if row["status"] == "open":
                areas[row["area_label"]] = areas.get(row["area_label"], 0) + 1
        top = sorted(areas.items(), key=lambda item: (-item[1], item[0]))[0][0] if areas else "Configuration"
        verdict = f"No critical or high-severity finding is open in what was read. {top} needs the most work."
        if nv_areas:
            verdict += " Some areas were not checked, so this grade may be optimistic."
            return verdict, "Re-run with full coverage to confirm the grade."
        return verdict, f"Next: {_plural(counts['medium'], 'medium-severity item')}."
    lead = _route_sentence(state, route_total)
    verdict = lead
    if total:
        verdict += f" {_plural(total, 'minor item')} to tidy up."
    if detection is not None:
        # Detection is stated with its own denominator, never as a general capability.
        verdict += f" Detection settings: {detection['summary']}."
    return verdict, _NO_ACTION


def _verdict(
    grade: str,
    counts: dict[str, int],
    findings: list[dict[str, Any]],
    paths: list[dict[str, Any]],
    coverage: dict[str, Any],
    detection: dict[str, Any] | None,
    nv_areas: list[dict[str, str]],
    *,
    route_state: str | None = None,
    route_count: int | None = None,
    not_selected_names: Sequence[str] = (),
    coverage_gaps: Sequence[dict[str, Any]] = (),
) -> tuple[str, str]:
    """The scoped conclusion and the next action.

    ``paths`` contains evaluated routes and illustrative sequences of related findings. Only routes count towards control.
    ``route_state`` and ``route_count`` come from the evaluation of the privilege graph (``_route_evaluation``).
    ``coverage_gaps`` are the surfaces that counted towards the grade because their evidence could not be read.
    """
    verdict, action = _graded_verdict(
        grade, counts, findings, paths, detection, nv_areas,
        route_state=route_state, route_count=route_count, coverage_gaps=coverage_gaps,
    )
    if not coverage["not_selected"]:
        return verdict, action
    names = list(not_selected_names)
    if coverage["not_selected"] > 1:
        # No preset holds every collector, so the remedy names the option that can. It replaces the selection.
        added = f", {', '.join(names)} included," if 0 < len(names) <= 5 else ""
        remedy = f"Re-run with --collectors and the full list of collectors{added} before treating this as tenant-wide."
    else:
        remedy = f"Re-run with {names[0] if names else 'the unselected collector'} included before treating this as tenant-wide."
    return f"{verdict} {_scope_line(coverage, names)}", remedy if action == _NO_ACTION else f"{action} {remedy}"


def _banners(
    synthetic: bool,
    provenance: dict[str, Any],
    mode: str,
    coverage: dict[str, Any],
    preset: str,
    integrity: dict[str, Any] | None = None,
    revalidation: dict[str, Any] | None = None,
    *,
    incomplete_sections: int = 0,
    retired_unread: Sequence[str] = (),
    probe: bool = False,
) -> list[dict[str, str]]:
    """``incomplete_sections`` counts the selected collectors with a section read that was refused, cut or never made;
    ``retired_unread`` names the retired ones an older run did not read, which no count includes. A
    ``probe`` is no run that was limited or cut short, so it has one banner that says what it is."""
    banners = []
    if revalidation and revalidation.get("valid") is False:
        legacy = bool(revalidation.get("only_legacy_unresolved_refs"))
        banners.append(
            {
                "kind": "integrity",
                "title": "Legacy evidence references do not resolve" if legacy else "Bundle does not validate",
                "text": (
                    f"{revalidation.get('legacy_unresolved_ref_count')} evidence reference(s) cite records that are not in the "
                    "bundle. They were written by a version older than the contract that requires references to resolve; "
                    "this is not a sign that the bundle was edited. Findings that rest on them are not proven by this bundle."
                    if legacy
                    else f"Validating this bundle now gives {revalidation.get('error_count') or 0} error(s), whatever "
                    "validation.json recorded when the run finished. Codes: "
                    + (", ".join(revalidation.get("issue_codes") or []) or "none listed")
                    + "."
                ),
            }
        )
    if integrity and integrity.get("status") in {"mismatch", "invalid"}:
        banners.append(
            {
                "kind": "integrity",
                "title": "Bundle changed since it was finalized",
                "text": (
                    f"{integrity.get('modified_count') or 0} artifact(s) differ from the hashes recorded at finalization and "
                    f"{integrity.get('missing_count') or 0} are missing"
                    + (f"; {integrity.get('symlink_count')} symbolic link(s) sit in the run" if integrity.get("symlink_count") else "")
                    + (
                        f"; {integrity.get('unexpected_count')} unlisted file(s) sit where the product reads"
                        if integrity.get("unexpected_count")
                        else ""
                    )
                    + ". What this page shows may not be what the run produced."
                    if integrity.get("status") == "mismatch"
                    else "bundle-hashes.json cannot be read or is missing, so the artifacts behind this page cannot be checked."
                ),
            }
        )
    if synthetic:
        banners.append(
            {
                "kind": "synthetic",
                "title": "Synthetic demo data · offline replay",
                "text": "Every person, company, domain and event in this run is fictional (reserved .example domains). No live tenant was contacted.",
            }
        )
    elif mode == "offline":
        banners.append(
            {
                "kind": "synthetic",
                "title": "Offline replay",
                "text": _text(provenance.get("description")) or "This run replays a saved sample. No live tenant was contacted.",
            }
        )
    if probe:
        return [*banners, {"kind": "partial", "title": "Access check only", "text": PROBE_RESULT[0].upper() + PROBE_RESULT[1:]}]
    if coverage["not_selected"]:
        banners.append(
            {
                "kind": "partial",
                "title": f'Limited run · preset "{preset}"' if preset else "Limited run",
                "text": f"{coverage['selected']} of {coverage['all']} collectors were selected. Sections with no data say so rather than showing a pass.",
            }
        )
    if coverage["not_verified"] or incomplete_sections or retired_unread:
        text = "Areas Auditex could not check are shown as Not verified. They are never counted as passed or failed."
        sections = f"{_plural(incomplete_sections, 'collector')} did not read every section in full; the Access page names each one."
        banners.append(
            {
                "kind": "partial",
                "title": (
                    f"Partial run · {coverage['not_verified']} of {coverage['selected']} selected collectors not verified"
                    if coverage["not_verified"]
                    else f"Partial run · {incomplete_sections} of {coverage['selected']} selected collectors not read in full"
                    if incomplete_sections
                    else f"Partial run · retired collector {', '.join(retired_unread)} not verified"
                ),
                "text": " ".join(
                    part for part, present in ((text, coverage["not_verified"] or retired_unread), (sections, incomplete_sections)) if present
                ),
            }
        )
    return banners


# --------------------------------------------------------------------------- run payload


def _path_headline(foothold: str, target: str, hop_count: int) -> str:
    """Short path title; the engine's full sentence stays in the expanded body."""
    who = _FOOTHOLD_LABELS.get(foothold, _humanise(foothold) or "A foothold")
    reach = target.removeprefix("Microsoft Graph ").strip() or "tier-0 control"
    steps = f"{hop_count} step" + ("" if hop_count == 1 else "s")
    return f"{who} can reach {reach} in {steps}" if hop_count else f"{who} can reach {reach}"


@guarded_operation
def build_explorer_data(run_dir: Path | str) -> dict[str, Any]:
    """Return the explorer payload for one finalized run directory."""
    path = Path(run_dir)
    current_context().bind_run(path)
    return _build_explorer_data(RunBundle(path))


def _build_explorer_data(bundle: RunBundle) -> dict[str, Any]:
    from .run_bundle import summarize_recomputed_validation

    run_dir = bundle.run_dir
    manifest = bundle.manifest()
    pack_path, report_pack = bundle.report_pack()
    if manifest.get("report_pack_path") and pack_path and bundle.unreadable_finding_source() == pack_path.relative_to(run_dir).as_posix():
        raise ExplorerCompareError("the declared report pack is unreadable")
    report_pack = report_pack if isinstance(report_pack, dict) else {}
    data_handling = _read_json(run_dir / "data-handling.json", {})
    data_handling = data_handling if isinstance(data_handling, dict) else {}
    validation = _read_json(run_dir / "validation.json", {})
    validation = validation if isinstance(validation, dict) else {}
    # The same sources, in the same order, as the report: the pack's findings, then the legacy findings file.
    raw_findings = bundle.finding_rows()
    findings_source = bundle.finding_source_state()
    integrity = bundle.integrity()
    # Recomputed, not read back: validation.json is only what the finalizer saw.
    recomputed = bundle.recomputed_validation() if validation else {}
    revalidation = summarize_recomputed_validation(recomputed, validation) if recomputed else {}
    summary = report_pack.get("summary") if isinstance(report_pack.get("summary"), dict) else {}
    risk = summary.get("risk") if isinstance(summary.get("risk"), dict) else {}
    api_inventory = bundle.api_inventory()[1]
    safety = api_inventory.get("safety") if isinstance(api_inventory, dict) else None
    safety = safety if isinstance(safety, dict) else {}
    provenance = manifest.get("fixture_provenance") or report_pack.get("fixture_provenance") or {}
    provenance = provenance if isinstance(provenance, dict) else {}

    proof_rows = [
        {key: row.get(key) for key in ("finding_id", "proof_status", "confidence", "evidence_count", "artifacts", "blast_radius")}
        for row in bundle.proof_table_rows()
        if isinstance(row, dict)
    ]
    findings = _finding_rows(raw_findings, proof_rows)
    paths = _attack_paths([path for path in report_pack.get("attack_paths") or [] if isinstance(path, dict)])
    detection_raw = report_pack.get("detection_coverage") if isinstance(report_pack.get("detection_coverage"), dict) else {}
    detection = _detection(detection_raw, run_dir)
    baselines = _baselines(report_pack.get("baseline_alignment") if isinstance(report_pack.get("baseline_alignment"), dict) else {})
    collectors = _collector_rows(run_dir, manifest, data_handling, bundle=bundle)
    # A retired collector of an older run keeps its row; the counts are those of the collectors that can be selected.
    counted = [row for row in collectors if row["collector"] not in RETIRED_COLLECTORS]
    coverage = {
        **{status: sum(1 for row in counted if row["status"] == status) for status in ("verified", "not_verified", "not_selected")},
        "all": len(counted),
    }
    coverage["selected"] = coverage["all"] - coverage["not_selected"]
    nv_areas = _nv_areas(manifest, collectors)
    mode = _text(manifest.get("mode"))
    evidence_day, evidence_basis = _evidence_day(manifest)
    for row in findings:
        row["acceptance"] = _acceptance(row, evidence_day, evidence_basis)
    attack_graph = report_pack.get("attack_graph") if isinstance(report_pack.get("attack_graph"), dict) else {}
    coverage_ledger = _records(_read_json(run_dir / "normalized" / "coverage_ledger.json", {}))
    route_evaluation = _route_evaluation(
        paths, collectors, attack_graph, tolerated=_tolerated_graph_collectors(coverage_ledger),
        platform=_text(manifest.get("platform") or data_handling.get("platform") or "m365"), probe=bool(manifest.get("probe_mode")),
    )
    selected_names = {row["collector"] for row in collectors if row["status"] != "not_selected"}
    incomplete_sections = sum(
        1
        for name, gaps in _section_gaps(manifest).items()
        if name in selected_names and any(not is_expected_skip(gap) for gap in gaps)
    )
    refs: list[tuple[str, str]] = []
    for path in paths:
        refs.extend((hop["evidence"]["artifact"], hop["evidence"]["key"]) for hop in path["hops"] if hop["evidence"]["key"])
    for signal in detection_raw.get("signals") or []:
        ref = _ref_key(signal.get("evidence_ref")) if isinstance(signal, dict) else None
        if ref:
            refs.append(ref)
    for finding in findings:
        refs.extend(ref for ref in (_ref_key(item) for item in finding["evidence_refs"]) if ref)

    counts = {severity: sum(1 for row in findings if row["severity"] == severity) for severity in _FINDING_SEVERITIES}
    open_counts = {severity: sum(1 for row in findings if row["severity"] == severity and row["status"] == "open") for severity in _FINDING_SEVERITIES}
    raw_score = risk.get("score")
    score = raw_score if type(raw_score) in (int, float) and 0 <= raw_score <= 100 and math.isfinite(raw_score) else None
    grade = _text(risk.get("grade")) if score is not None else "unknown"
    grade = grade if grade in (*_SEVERITIES, "clean") else "unknown"
    if manifest.get("probe_mode"):
        verdict = PROBE_RESULT[0].upper() + PROBE_RESULT[1:]
        command = "auditex google run" if _text(manifest.get("platform")) == "google_workspace" else "auditex run"
        action = f"Run an audit with {command}. The collectors listed here say which surfaces the probe could read."
    elif grade == "unknown":
        verdict = "Risk is unknown because this run has no recorded risk score." if score is None else "Risk grade is unknown for this run."
        action = "Re-run the audit to assess risk before relying on this result."
    elif findings_source in {"missing", "unreadable"}:
        verdict = f"The findings of this run are {findings_source}, so no finding count is known."
        action = "Restore the findings from the original run folder, or re-run the audit, before relying on this result."
    else:
        verdict, action = _verdict(
            grade, open_counts, findings, paths, coverage, detection, nv_areas,
            route_state=route_evaluation["state"],
            route_count=route_evaluation["route_count"],
            coverage_gaps=_active_coverage_gaps(
                [gap for gap in summary.get("coverage_gaps") or [] if isinstance(gap, dict)],
                [row for row in raw_findings if isinstance(row, dict)],
            ),
            not_selected_names=[row["collector"] for row in collectors if row["status"] == "not_selected"],
        )
    platform = _text(manifest.get("platform") or data_handling.get("platform") or "m365")
    synthetic = bool(provenance.get("synthetic")) or _text(provenance.get("seed_kind")) == "demo"
    preset = _text(manifest.get("collector_preset"))
    created = manifest.get("created_utc")
    created_instant = _instant(created)
    accepted_counts = {
        severity: sum(1 for row in findings if row["severity"] == severity and row["status"] == "accepted") for severity in _FINDING_SEVERITIES
    }

    return {
        "tenant": manifest.get("tenant_name") or summary.get("tenant_name"),
        # The recorded run ID is the identity; the folder name is only where the run sits on disk and can be renamed.
        "run_id": manifest.get("run_id"),
        "run_name": run_dir.name,
        "created_utc": created,
        "created_instant": created_instant.isoformat().replace("+00:00", "Z") if created_instant else None,
        "collected_label": _collected_label(created),
        "dates": _run_dates(manifest, mode),
        "as_of": _text(manifest.get("as_of")) or None,
        "mode": mode,
        "mode_label": "Offline replay" if mode == "offline" else "Live, read-only" if mode == "live" else _humanise(mode) or "Unknown",
        "platform": platform,
        "platform_label": {"m365": "Microsoft 365", "google_workspace": "Google Workspace"}.get(platform, _humanise(platform)),
        "plane": _text(manifest.get("plane")),
        "preset": preset,
        "meta": _tenant_meta(bundle, manifest),
        "synthetic": synthetic,
        "provenance": provenance,
        "contract_valid": bool(validation.get("valid")) and recomputed.get("valid") is not False,
        # valid, invalid or unavailable: a run with no recorded validation result is unavailable, not invalid or valid.
        "contract_state": (
            "unavailable" if not isinstance(validation.get("valid"), bool)
            else "valid" if validation["valid"] and recomputed.get("valid") is not False else "invalid"
        ),
        "findings_source": findings_source,
        "integrity": {
            key: integrity.get(key)
            # No unlisted_count: the page itself is written into the run directory, and the same run must
            # give the same page every time.
            for key in ("status", "checked_count", "modified_count", "missing_count", "symlink_count", "unexpected_count")
        },
        "risk": {"score": score, "grade": grade},
        "verdict": verdict,
        "action": action,
        "summary": summary,
        "counts": counts,
        # The open distribution; accepted risks are counted apart so the two never mix in one legend.
        "open_counts": open_counts,
        "accepted_counts": accepted_counts,
        "open_count": sum(open_counts.values()),
        "accepted_count": sum(1 for row in findings if row["status"] == "accepted"),
        "findings": findings,
        "proof": proof_rows,
        "attack_paths": paths,
        "route_evaluation": route_evaluation,
        "attack_graph": {key: attack_graph.get(key) for key in ("node_count", "edge_count", "footholds", "tier0_targets", "paths_found", "routes_found", "path_count") if key in attack_graph},
        "evidence": _evidence_records(run_dir, refs),
        "detection": detection,
        "baselines": baselines,
        "data_handling": _data_handling(data_handling, safety),
        "assertions": _assertions(data_handling, safety),
        "collectors": collectors,
        "coverage": coverage,
        "nv_areas": nv_areas,
        "banners": _banners(
            synthetic, provenance, mode, coverage, preset, integrity, revalidation, incomplete_sections=incomplete_sections,
            retired_unread=[row["collector"] for row in collectors if row["collector"] in RETIRED_COLLECTORS and row["status"] == "not_verified"],
            probe=bool(manifest.get("probe_mode")),
        ),
        "public_footprint": report_pack.get("public_footprint"),
    }


# --------------------------------------------------------------------------- multiple runs


class ExplorerCompareError(ValueError):
    """Raised when runs passed to the explorer cannot be compared."""


def _identity_guard(runs: list[dict[str, Any]]) -> dict[str, Any]:
    from .compare import _tenant_gate

    gate = _tenant_gate([
        {**run.get("meta", {}), "tenant_name": run.get("tenant"), "platform": run.get("platform")}
        for run in runs
    ])
    if gate["gate"] != "same_tenant":
        raise ExplorerCompareError(
            f"refusing to compare runs from different tenants or platforms ({gate['gate']}); "
            "pass runs of one tenant, or write one explorer per tenant"
        )
    return gate


def _classify_pair(before: Path | RunBundle, after: Path | RunBundle) -> dict[str, Any] | None:
    """The comparison's own classification of the two run folders (``auditex compare``), or ``None`` when unavailable."""
    from .compare import _finding_delta_and_drift

    left = before if isinstance(before, RunBundle) else RunBundle(before)
    right = after if isinstance(after, RunBundle) else RunBundle(after)
    try:
        delta, _ = _finding_delta_and_drift({"_bundle": left}, {"_bundle": right}, include_rename_matches=True)
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return delta


def _blocked_pair(verification: dict[str, Any]) -> dict[str, Any] | None:
    """Why no finding of the pair can be called resolved: a compared run failed its bundle check."""
    sides = {"baseline": "earlier", "current": "later"}
    problems = [
        (sides[side], (verification.get(side) or {}).get("problem")) for side in sides if (verification.get(side) or {}).get("problem")
    ]
    if not problems:
        return None
    words = " and ".join(f"the {side} run ({problem})" for side, problem in problems)
    return {
        "codes": [problem for _, problem in problems],
        "text": f"{words[:1].upper() + words[1:]} failed its bundle check, so no finding is called resolved.",
    }


def _paths_note(before: dict[str, Any], after: dict[str, Any]) -> str:
    """Evaluated routes before and after, without promising that a lower count closed any route."""
    b, a = before["route_evaluation"], after["route_evaluation"]
    # A reason is recorded whenever a collector that feeds the graph is missing, also beside a list of routes.
    if any(side["state"] not in {"routes", "evaluated_empty"} or side.get("reason") for side in (b, a)):
        return "Routes to tier-0 control were not fully evaluated in both runs, so their counts are not comparable."
    if b["route_count"] == a["route_count"]:
        return "The number of evaluated routes is unchanged."
    return (
        f"The number of evaluated routes went from {b['route_count']} to {a['route_count']}. "
        "A count alone does not show which route was closed or that any was."
    )


def _compare(
    before: dict[str, Any], after: dict[str, Any], classification: dict[str, Any] | None = None, *, dated: bool | None = None,
) -> dict[str, Any]:
    """Before/after of two runs.

    ``classification`` is ``auditex compare``'s finding delta for the pair (new, newly assessed, resolved, not reassessed,
    changed, verification). Without it only the observed difference is described: a finding absent from the later run is
    not called resolved and one absent from the earlier run is not called new.
    """
    identity_context = _identity_guard([before, after])
    dates_known = all(run.get("created_instant") for run in (before, after)) if dated is None else dated
    unavailable = {side: run["findings_source"] for side, run in (("a", before), ("b", after))
                   if run.get("findings_source") in {"missing", "unreadable"}}
    verification = (classification or {}).get("verification") or {}
    blocked = _blocked_pair(verification)
    if unavailable:
        classification = None
    old = {row["id"]: row for row in before["findings"]}
    new = {row["id"]: row for row in after["findings"]}
    pairs = {key: key for key in old if key in new}
    pairs.update({previous: current for current, previous in ((classification or {}).get("rename_matches") or {}).items()
                  if previous in old and current in new})
    paired_after = set(pairs.values())
    absent_later = [row for key, row in old.items() if key not in pairs] if not unavailable else []
    absent_earlier = [row for key, row in new.items() if key not in paired_after] if not unavailable else []
    matched = [(old[previous], new[current]) for previous, current in pairs.items()] if not unavailable else []

    def brief(row: dict[str, Any], **extra: Any) -> dict[str, Any]:
        return {"id": row.get("id"), "title": row.get("title"), "object": row.get("object", ""), "severity": row["severity"], **extra}

    def lookup(rows: dict[str, dict[str, Any]], item: dict[str, Any]) -> dict[str, Any]:
        return rows.get(_text(item.get("id"))) or {"title": item.get("title"), "object": "", "severity": _severity(item.get("severity")), "id": item.get("id")}

    from .compare import reason_text

    resolved: list[dict[str, Any]] = []
    not_reassessed: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []
    newly_assessed: list[dict[str, Any]] = []
    if classification is not None:
        resolved = [brief(lookup(old, item)) for item in classification.get("resolved") or []]
        not_reassessed = [
            brief(lookup(old, item), reason=item.get("reason"), reason_text=reason_text(item.get("reason"), side="later"))
            for item in classification.get("not_reassessed") or []
        ]
        added = [brief(lookup(new, item)) for item in classification.get("new") or []]
        newly_assessed = [
            brief(lookup(new, item), reason=item.get("reason"), reason_text=reason_text(item.get("reason"), side="baseline"))
            for item in classification.get("newly_assessed") or []
        ]
    changed = [
        {
            **brief(newer),
            "severity": older["severity"],
            "to_severity": newer["severity"],
            "status": older["status"],
            "to_status": newer["status"],
        }
        for older, newer in matched
        if older["severity"] != newer["severity"]
    ]
    status_changes = [
        {**brief(newer), "status": older["status"], "to_status": newer["status"]}
        for older, newer in matched
        if older["severity"] == newer["severity"] and older["status"] != newer["status"]
    ]

    def band(items: list[dict[str, Any]], severity: str, key: str = "severity") -> int:
        return sum(1 for row in items if row[key] == severity)

    rows = []
    for severity in (() if unavailable else _FINDING_SEVERITIES):
        if severity == "unknown" and not (before["counts"].get(severity) or after["counts"].get(severity)):
            continue
        row = {
            "severity": severity,
            "before": before["counts"].get(severity, 0),
            "after": after["counts"].get(severity, 0),
            # Every finding that left the band and every one that entered it, so the row always adds up.
            "absent_later": band(absent_later, severity),
            "absent_earlier": band(absent_earlier, severity),
            "moved_out": band(changed, severity),
            "moved_in": band(changed, severity, "to_severity"),
        }
        leaving = row["absent_later"]
        entering = row["absent_earlier"]
        if classification is not None:
            row.update(
                resolved=band(resolved, severity),
                not_reassessed=band(not_reassessed, severity),
                added=band(added, severity),
                newly_assessed=band(newly_assessed, severity),
            )
            # Several legacy findings can share a single current ID. Only the matched representative can move bands.
            if other_leaving := leaving - row["resolved"] - row["not_reassessed"]:
                row["other_absent_later"] = other_leaving
            if other_entering := entering - row["added"] - row["newly_assessed"]:
                row["other_absent_earlier"] = other_entering
            leaving = row["resolved"] + row["not_reassessed"] + row.get("other_absent_later", 0)
            entering = row["added"] + row["newly_assessed"] + row.get("other_absent_earlier", 0)
        row["reconciles"] = row["before"] - leaving - row["moved_out"] + entering + row["moved_in"] == row["after"]
        rows.append(row)

    def run_ref(run: dict[str, Any], side: str, source_key: str) -> dict[str, Any]:
        check = verification.get(side) or {}
        return {
            "run_id": run.get("run_id"),
            "run_name": run["run_name"],
            "label": run["collected_label"],
            "created_instant": run.get("created_instant"),
            "as_of": run.get("as_of"),
            "grade": run["risk"]["grade"],
            "score": run["risk"]["score"],
            "findings": None if source_key in unavailable else len(run["findings"]),
            "integrity": check.get("integrity"),
            "problem": check.get("problem"),
            "verified": check.get("integrity") == "verified" and check.get("problem") is None,
        }

    def detection_of(run: dict[str, Any]) -> dict[str, Any] | None:
        return run.get("detection")

    before_detection, after_detection = detection_of(before), detection_of(after)
    return {
        "a": run_ref(before, "baseline", "a"),
        "b": run_ref(after, "current", "b"),
        "compare_context": identity_context,
        "classified": classification is not None,
        "dated": dates_known,
        "blocked": blocked,
        "findings_unavailable": unavailable,
        "rows": rows,
        "resolved": resolved,
        "not_reassessed": not_reassessed,
        "added": added,
        "newly_assessed": newly_assessed,
        "changed": changed,
        "status_changes": status_changes,
        # Without the classification only what differs is stated: these are not resolutions or regressions.
        "absent_later": [brief(row) for row in absent_later],
        "absent_earlier": [brief(row) for row in absent_earlier],
        "paths_before": before["route_evaluation"]["route_count"],
        "paths_after": after["route_evaluation"]["route_count"],
        "paths_note": _paths_note(before, after),
        "det_before": (before_detection or {}).get("score"),
        "det_after": (after_detection or {}).get("score"),
        "det_before_note": (before_detection or {}).get("summary"),
        "det_after_note": (after_detection or {}).get("summary"),
    }


@guarded_operation
def build_explorer_bundle(run_dirs: Path | str | Sequence[Path | str]) -> dict[str, Any]:
    """Return the page payload for one or more runs.

    The first run directory is the run shown on open. When every run records a creation time with an offset, runs are
    ordered oldest first by that UTC instant; otherwise they keep the order given and the comparison says it is not
    chronological. The comparison is the first run listed against the last. Runs of different tenants or platforms are
    refused, mirroring ``auditex compare``'s same-tenant gate.
    """
    dirs = [Path(run_dirs)] if isinstance(run_dirs, (str, Path)) else [Path(item) for item in run_dirs]
    if not dirs:
        raise ExplorerCompareError("at least one run directory is required")
    for path in dirs:
        current_context().bind_run(path)
    bundles = [RunBundle(path) for path in dirs]
    runs = [_build_explorer_data(bundle) for bundle in bundles]
    if len(runs) > 1:
        _identity_guard(runs)
    primary = runs[0]
    instants = [_instant(run.get("created_utc")) for run in runs]
    dated = all(instant is not None for instant in instants)
    if dated:
        order = sorted(range(len(runs)), key=lambda index: (instants[index], runs[index]["run_name"], index))
    else:
        order = list(range(len(runs)))
    ordered = [runs[index] for index in order]
    classification = _classify_pair(bundles[order[0]], bundles[order[-1]]) if len(ordered) > 1 else None
    return {
        "format": "auditex-explorer",
        "format_version": FORMAT_VERSION,
        "generator": _generator_label(),
        "risk_bands": [{"grade": grade, "from": low, "to": high} for grade, low, high in _RISK_BANDS],
        "runs": ordered,
        "default_run": ordered.index(primary),
        "compare": _compare(ordered[0], ordered[-1], classification, dated=dated) if len(ordered) > 1 else None,
    }


def _generator_label() -> str:
    from azure_tenant_audit import versioning

    return f"Auditex {versioning.package_version()}"


# --------------------------------------------------------------------------- rendering


def _asset(name: str) -> str:
    return importlib_resources.files("auditex").joinpath("explorer_assets", name).read_text(encoding="utf-8")


def _logo_data_uri() -> str:
    try:
        payload = resolve_resource_path("assets/auditex-logo-64.png").read_bytes()
    except OSError:
        return ""
    return "data:image/png;base64," + base64.b64encode(payload).decode("ascii")


def _embed_json(payload: Any) -> str:
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    # "<\/" keeps tenant strings from closing the script element; ":\/\/" keeps
    # tenant URLs out of the page text. Both are plain JSON escapes of "/".
    return text.replace("</", "<\\/").replace("://", ":\\/\\/").replace("<!--", "<\\u0021--")


def script_hash(script: str) -> str:
    """CSP source expression for an inline script body."""
    return "'sha256-" + base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii") + "'"


def render_explorer_html(data: dict[str, Any] | list[dict[str, Any]]) -> str:
    """Render a page from a bundle (``build_explorer_bundle``) or one run payload."""
    if isinstance(data, list):
        bundle = {"runs": data, "default_run": 0, "compare": _compare(data[0], data[-1]) if len(data) > 1 else None}
    elif "runs" in data:
        bundle = data
    else:
        bundle = {"runs": [data], "default_run": 0, "compare": None}
    if len(bundle["runs"]) > 1:
        _identity_guard(bundle["runs"])
    bundle = {
        "format": "auditex-explorer",
        "format_version": FORMAT_VERSION,
        "generator": _generator_label(),
        "risk_bands": [{"grade": grade, "from": low, "to": high} for grade, low, high in _RISK_BANDS],
        **bundle,
    }
    script = _asset("explorer.js")
    # The shared magra-v1 tokens first, then the explorer rules that name them; no font files.
    style = report_tokens.stylesheet() + _asset("explorer.css")
    primary = bundle["runs"][bundle.get("default_run") or 0]
    tenant = (primary.get("meta") or {}).get("display_name") or primary.get("tenant") or "run"
    csp = f"default-src 'none'; script-src {script_hash(script)}; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
    logo = _logo_data_uri()
    replacements = {
        "__CSP__": html.escape(csp, quote=True),
        "__TITLE__": html.escape(f"Auditex run explorer · {tenant}").replace("://", "&#58;//"),
        "__STYLE__": style,
        "__LOGO__": f'<img class="ax-logo" src="{logo}" alt="" width="28" height="28">' if logo else "",
        "__DATA__": _embed_json(bundle),
        "__SCRIPT__": script,
    }
    # One pass over the template: substituted text (which carries tenant data)
    # is never scanned for markers again.
    return re.sub(r"__(?:CSP|TITLE|STYLE|LOGO|DATA|SCRIPT)__", lambda match: replacements[match.group(0)], _asset("explorer.html"))


@guarded_operation
def write_explorer(run_dirs: Path | str | Sequence[Path | str], output_path: Path | str) -> Path:
    """Write the explorer for one run, or several runs of one tenant, to ``output_path``."""
    bundle = build_explorer_bundle(run_dirs)
    output = Path(output_path)
    # The page embeds the run's findings and evidence: 0600 in a 0700 directory whatever the umask.
    write_private_text(output, render_explorer_html(bundle))
    return output
