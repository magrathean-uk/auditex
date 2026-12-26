"""What an offline replay can say about a sample's collectors.

A live run records, per list, whether the read failed or the list was cut short, and a collector that
did either is ``partial``. A sample that was captured from such a run carries the same markers on its
sections (``error``, ``error_class``, ``collection_truncated``), so replaying it has to carry them to the
collector status and to coverage rows. Otherwise the replay reads every collector as complete and a rule
that depends on a blocked or cut list reads ``pass`` in a bundle that validates. A section with no marker
needs no row: a clean sample stays ``ok`` exactly as before.

A collector that is in the sample but holds nothing (an empty object, ``null``, a list) has no evidence at all, and
used to replay ``ok``: every section its live run records is written as a failed ``section_absent`` row, and a domain
posture record that carries a ``resolver_error`` as a failed ``dns_resolver_error`` row, the same rows a live run
records. The sections of a collector come from ``configs/collector-definitions.json`` (``query_plan``). A collector
that holds any key is not second-guessed section by section (minimal fixtures omit sections on purpose and the plan is
not a schema), and a collector the definitions do not know is left alone.

A replay also records what it was replayed from (``replay_source`` in ``run-manifest.json``: the sample's file
name and SHA-256), so that a report can say "replayed from <file>, no tenant contact" instead of presenting
the replay's flags as something observed on a tenant.

Nothing here reads a tenant. The helper is shared by the Microsoft 365 and Google Workspace replays.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from functools import lru_cache
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from .collection_gaps import (
    REASON_DLP_LICENCE_NOT_DETECTED,
    REASON_FANOUT_LIMIT,
    REASON_IPPS_SESSION_NOT_OPENED,
    REASON_OPERATOR_LIMIT,
    REASON_UNKNOWN,
    SECTION_GAP_REASON_TEXT,
    SECTION_SCOPED,
    TRUNCATION_ERROR_CLASS,
    section_was_cut,
)
from .collectors.cross_tenant_access import SYNC_READ
from .collectors.exchange_policy import DLP_READS, IPPS_OPERATIONS
from .conditional_access_plans import PLAN_RULES, PLANS
from .dns_lookup import (
    DNS_POSTURE_COLLECTORS,
    doh_resolver_display,
    safe_resolver_diagnostic,
    sanitise_resolver_fields,
)
from .federation_evidence import (
    FEDERATION_KEY,
    federation_coverage_row,
    sanitise_federation_section,
)
from .resources import resolve_resource_path

OFFLINE_ROW_TYPE = "offline_sample"
# Reads whose gap belongs to their own section alone, as in the live run that wrote them: the policy plans say themselves
# which answers they leave open.
_SCOPED_READS = frozenset({("cross_tenant_access", SYNC_READ), ("conditional_access", PLANS), ("conditional_access", PLAN_RULES)})
SECTION_ABSENT_ERROR_CLASS = "section_absent"
DNS_RESOLVER_ERROR_CLASS = "dns_resolver_error"
_COLLECTOR_DEFINITIONS_PATH = Path("configs/collector-definitions.json")


_DROPPED = object()


def _ai_safe_provenance(value: Any) -> Any:
    """``value`` without the keys and text the AI-safe scan rejects, at any depth: provenance is free-form sample
    metadata, copied into run-manifest.json and the report pack, which that scan checks (M18-T03c)."""
    from .contracts import ai_safe_key_is_sensitive, ai_safe_value_is_sensitive

    if isinstance(value, dict):
        kept = {key: _ai_safe_provenance(item) for key, item in value.items() if not ai_safe_key_is_sensitive(str(key))}
        return {key: item for key, item in kept.items() if item is not _DROPPED}
    if isinstance(value, list):
        return [item for item in map(_ai_safe_provenance, value) if item is not _DROPPED]
    if isinstance(value, str) and ai_safe_value_is_sensitive(value):
        return _DROPPED
    return value


def fixture_provenance_for_bundle(provenance: Any) -> Any:
    """Record only the names of the lab run and its seed manifests in offline provenance, and nothing the AI-safe scan
    rejects."""
    if isinstance(provenance, dict):
        provenance = _ai_safe_provenance(provenance)
    if not isinstance(provenance, dict) or not isinstance(provenance.get("bootstrap_seed"), dict):
        return provenance

    def with_path_name(row: dict[str, Any], field: str) -> dict[str, Any]:
        value = row.get(field)
        if isinstance(value, str):
            for path in (PureWindowsPath(value), PurePosixPath(value)):
                if path.is_absolute():
                    return {**row, field: path.name}
        return row

    seed = with_path_name(dict(provenance["bootstrap_seed"]), "run_dir")
    for stage in ("identity", "workload"):
        if isinstance(seed.get(stage), dict):
            seed[stage] = with_path_name(seed[stage], "manifest_path")
    return {**provenance, "bootstrap_seed": seed}


def merged_fixture_provenance(
    sample_fixture_provenance: dict[str, Any] | None,
    fixture_provenance_override: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """The sample's own provenance with an explicit override laid over it, as a bundle may record it."""
    merged: dict[str, Any] = {}
    if isinstance(sample_fixture_provenance, dict):
        merged.update(sample_fixture_provenance)
    if isinstance(fixture_provenance_override, dict):
        for key, value in fixture_provenance_override.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value
    return fixture_provenance_for_bundle(merged) or None


@lru_cache(maxsize=1)
def _collector_sections() -> dict[str, tuple[str, ...]]:
    """``collector -> sections its live run records``, from the shipped collector definitions."""
    try:
        payload = json.loads(resolve_resource_path(_COLLECTOR_DEFINITIONS_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    collectors = payload.get("collectors") if isinstance(payload, Mapping) else None
    if not isinstance(collectors, Mapping):
        return {}
    return {
        str(name): tuple(str(item) for item in definition.get("query_plan") or [] if str(item))
        for name, definition in collectors.items()
        if isinstance(definition, Mapping)
    }


def planned_sections(collector: str) -> tuple[str, ...]:
    """The sections a Microsoft 365 collector's live run records (empty for a collector the definitions do not know)."""
    return _collector_sections().get(collector, ())


def _google_collector_names() -> frozenset[str]:
    from .provider_registry import provider_collectors

    try:
        return frozenset(provider_collectors("google_workspace"))
    except Exception:  # noqa: BLE001 - the engine runs without the Google provider: no name is Google's then
        return frozenset()


def replayed_sample_keys(
    sample: Mapping[str, Any], metadata_keys: Collection[str], *, platform: str = "m365"
) -> list[str]:
    """The top-level sample keys a replay of ``platform`` treats as collectors, in sample order.

    A key that names no collector of that provider (nor, for Microsoft 365, a name the bundle validation accepts) is
    ignored for collection and findings: the other provider's evidence would otherwise replay as complete collectors
    that no rule reads, and a failed section under an unknown name would become a finding of a collector the contract
    does not know, so that the bundle would fail its own validation (M18-T03a). The key stays in the
    ``raw/sample_input.json`` copy, which is minimised and sanitised as before. A metadata key is never a collector.
    """
    from .contracts import known_finding_collectors

    google = _google_collector_names()
    if platform == "google_workspace":
        known: frozenset[str] | None = google
    else:
        accepted = known_finding_collectors()
        known = None if accepted is None else accepted - google
    return [
        key
        for key in sample
        if key not in metadata_keys and (known is None or (isinstance(key, str) and key in known))
    ]


def replay_refusal(sample: Mapping[str, Any], metadata_keys: Collection[str], *, platform: str = "m365") -> str | None:
    """Why ``sample`` cannot be replayed for ``platform``: it holds none of its collectors. ``None`` when it can.

    A run with no collector has no gap to show, so it would end as a complete audit without a finding.
    """
    if replayed_sample_keys(sample, metadata_keys, platform=platform):
        return None
    google = platform == "google_workspace"
    other, label, other_label, command = (
        ("m365", "Google Workspace", "Microsoft 365", "auditex run --offline")
        if google
        else ("google_workspace", "Microsoft 365", "Google Workspace", "auditex google run --offline")
    )
    message = f"The sample holds no {label} collector, so there is nothing to replay."
    if replayed_sample_keys(sample, metadata_keys, platform=other):
        message += f" It holds {other_label} collectors: replay it with {command}."
    return message


def replay_source(sample_path: str | Path, *, data: bytes | None = None) -> dict[str, Any]:
    """What a replay was run from: the sample's file name (never its directory) and the SHA-256 of its bytes."""
    path = Path(sample_path)
    if data is None:
        from .guarded_io import read_guarded_bytes
        try:
            data = read_guarded_bytes(path, field="sample")
        except FileNotFoundError:
            data = None
    digest: str | None = hashlib.sha256(data).hexdigest() if data is not None else None
    return {"file": path.name, "sha256": digest}


def _row_count(section: Mapping[str, Any]) -> int:
    count = section.get("item_count")
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count
    value = section.get("value")
    return len(value) if isinstance(value, list) else 0


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def absent_section_rows(collector: str, value: Any, planned: Sequence[str]) -> list[dict[str, Any]]:
    """Failed ``section_absent`` rows for a replayed collector that delivered none of its planned sections.

    ``value`` is what the sample holds under the collector's name. Any mapping with at least one key is a delivery
    (a section that is empty or failed is a section, and the older flat shape holds a collector-level ``value`` list):
    the sections it leaves out are not second-guessed, because minimal fixtures omit sections on purpose and the
    collector definitions are the plan of a live run, not a schema of what a sample may contain. Only a collector that
    holds nothing (``{}``, ``null``, a list, a string) has no evidence at all.
    """
    if not planned:
        return []
    if isinstance(value, Mapping) and value:
        return []
    return [
        {
            "collector": collector,
            "type": OFFLINE_ROW_TYPE,
            "name": str(name),
            "status": "failed",
            "item_count": 0,
            "error_class": SECTION_ABSENT_ERROR_CLASS,
            "error": f"{collector}.{name}: the offline sample carries no such section, so nothing was read.",
            "message": "Replayed from an offline sample that holds none of this collector's sections.",
        }
        for name in planned
    ]


def resolver_error_rows(collector: str, payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Failed rows for domain posture records whose DNS resolver did not answer (a live run writes the same rows)."""
    section = payload.get("domainPosture")
    records = section.get("value") if isinstance(section, Mapping) else None
    origin = doh_resolver_display(payload.get("doh_endpoint"))
    rows: list[dict[str, Any]] = []
    for record in records if isinstance(records, list) else []:
        if isinstance(record, Mapping) and record.get("resolver_error"):
            domain = str(record.get("domain") or record.get("id") or "")
            rows.append(
                {
                    "collector": collector,
                    "type": OFFLINE_ROW_TYPE,
                    "name": f"posture:{domain}" if domain else "posture",
                    "status": "failed",
                    "item_count": 1,
                    "error_class": DNS_RESOLVER_ERROR_CLASS,
                    "error": safe_resolver_diagnostic(record["resolver_error"]),
                    "message": "Replayed from an offline sample whose DNS resolver did not answer for this domain.",
                    **({"doh_endpoint": origin} if origin else {}),
                }
            )
    return rows


def replay_coverage_rows(collector: str, payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Coverage rows for the sections of one replayed collector that carry an error or a cut-list marker.

    A domain posture record with a ``resolver_error`` is a failed read too (see :func:`resolver_error_rows`).
    """
    payload = sanitise_resolver_fields(payload, dns=collector in DNS_POSTURE_COLLECTORS)
    rows: list[dict[str, Any]] = resolver_error_rows(collector, payload)
    origin = doh_resolver_display(payload.get("doh_endpoint"))
    for name, section in sorted(payload.items()):
        if collector == "domains_hybrid" and name == FEDERATION_KEY:
            rows.append(federation_coverage_row(sanitise_federation_section(section)))
            continue
        if not isinstance(section, Mapping):
            continue
        error = section.get("error")
        error_class = section.get("error_class")
        failed = bool(error or error_class)
        cut = section_was_cut(section)
        # Preserve explicit capability skips through the shared reason map. Older failed
        # rows have no skipped status and retain their original failure semantics.
        explicit_skip = (
            collector == "teams_policy" and section.get("reason") in {
                "teams_token_unavailable", "teams_powershell_not_supported",
            }
        ) or (collector == "exchange_policy" and name in IPPS_OPERATIONS and (
            section.get("reason") == REASON_IPPS_SESSION_NOT_OPENED
            or (name in DLP_READS and section.get("reason") == REASON_DLP_LICENCE_NOT_DETECTED)
        ))
        if (explicit_skip and section.get("status") == "skipped"
                and section.get("reason") in SECTION_GAP_REASON_TEXT and not cut):
            rows.append({
                "collector": collector, "type": OFFLINE_ROW_TYPE, "name": str(name),
                "status": "skipped", "item_count": 0, SECTION_SCOPED: True,
                "reason": section["reason"],
                "error_class": error_class, "error": error,
                "message": "Replayed from an offline sample that recorded this read as skipped.",
            })
            continue
        if not failed and not cut:
            continue
        sync_read = collector == "cross_tenant_access" and name == SYNC_READ
        limit = _positive_int(section.get("result_limit"))
        row: dict[str, Any] = {
            "collector": collector,
            "type": OFFLINE_ROW_TYPE,
            "name": str(name),
            "status": "failed" if failed and not sync_read else "partial",
            "item_count": _row_count(section),
            "result_limit": limit,
            "collection_truncated": bool(cut),
            "error_class": str(error_class or "unknown") if failed else TRUNCATION_ERROR_CLASS,
            "error": str(error or error_class) if failed else None,
            "message": "Replayed from an offline sample that recorded this read as failed or cut short.",
        }
        if (collector, name) in _SCOPED_READS:
            row[SECTION_SCOPED] = True
        if error_class == DNS_RESOLVER_ERROR_CLASS and origin:
            row["doh_endpoint"] = origin
        if cut:
            reason = (REASON_FANOUT_LIMIT if sync_read else
                      str(section.get("truncation_reason") or (REASON_OPERATOR_LIMIT if limit else REASON_UNKNOWN)))
            row["truncation_reason"] = reason
            if not failed:
                row["error"] = (
                    f"{name}: the offline sample records this list as cut short after {row['item_count']} rows; "
                    "the list is incomplete."
                )
        rows.append(row)
    return rows


def replay_collector_status(coverage_rows: list[dict[str, Any]]) -> str:
    """Only incomplete base reads other than explicit skips make the collector partial."""
    return "partial" if any(row.get("status") != "skipped" and not row.get(SECTION_SCOPED) for row in coverage_rows) else "ok"
