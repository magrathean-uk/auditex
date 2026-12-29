"""The API call inventory, the permission ledger and the proof table of a run, and their Markdown."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.citations import build_citation_summary, relative_source

from .report_reader import _shown_data
from .report_text import (
    _SEVERITY_RANK,
    DATA_NOT_RECORDED,
    _citation,
    _dedupe_citations,
    _dict_rows,
    _is_count,
    _mapping,
    _markdown_cell,
    _plural_word,
    _provider_label,
    _status_counts_text,
    _text,
    markdown_inline,
)
from .run_bundle import RunBundle

_TRANSPORT_BASIS = "transport_audit_log"
_DECLARED_BASIS = "coverage_ledger_only"
_REPLAY_BASIS = "offline_replay"


def _observation_basis(safety: Mapping[str, Any]) -> str:
    """``transport_audit_log`` when the safety flags were re-derived from the run's audit log, ``offline_replay``
    when the run replayed a saved sample (no tenant, so nothing was observed), else the declared basis."""
    basis = str(safety.get("observation_basis") or "")
    return basis if basis in {_TRANSPORT_BASIS, _REPLAY_BASIS} else _DECLARED_BASIS


def _replay_text(safety: Mapping[str, Any]) -> str:
    """What an offline replay says about itself: where the evidence came from and that no tenant was contacted."""
    # The sample's file name is operator input printed into Markdown (README, handoff, ledger): escaped (R064).
    source = markdown_inline(_text(safety.get("replay_source")))
    origin = f"replayed from {source}" if source else "replayed from an offline sample file"
    return f"{origin}, no tenant contact"


def _flag_text(value: Any, basis: str, safety: Mapping[str, Any] | None = None) -> str:
    """A safety flag with what it rests on, so a declaration or a replay never reads as an observed fact."""
    if basis == _TRANSPORT_BASIS:
        qualifier = "observed in the transport audit log"
    elif basis == _REPLAY_BASIS:
        qualifier = _replay_text(safety or {})
    else:
        qualifier = "declared, not observed"
    return f"{_markdown_cell(value)} ({qualifier})"


def _basis_text(basis: str, safety: Mapping[str, Any] | None = None) -> str:
    if basis == _TRANSPORT_BASIS:
        return (
            "transport_audit_log: Graph requests and tenant commands only. DNS, exposure, Power Platform and Power BI "
            "lookups are outside the ledger."
        )
    if basis == _REPLAY_BASIS:
        return (
            f"offline_replay: the evidence was {_replay_text(safety or {})}. No transport ledger observed any "
            "call, so the flags describe the replay and say nothing about how a tenant was read."
        )
    return (
        "coverage_ledger_only: the flags rest on declared collector rows and scopes. No transport ledger "
        "observed these calls."
    )


def _safety_lines(safety: Mapping[str, Any]) -> list[str]:
    basis = _observation_basis(safety)
    return [
        f"- Read-only: {_flag_text(safety.get('read_only'), basis, safety)}",
        f"- No content reads: {_flag_text(safety.get('no_content_reads'), basis, safety)}",
        f"- Observation basis: {_basis_text(basis, safety)}",
        *[f"- {notice}" for notice in safety.get("collection_notices") or []],
    ]


def _scope_risk_limitation(
    *,
    platform: str,
    scope_risk: str | None,
    write_capable_scopes: list[str],
    safety: Mapping[str, Any] | None = None,
    read_only: bool | None = None,
    no_content_reads: bool | None = None,
) -> dict[str, Any] | None:
    if not scope_risk:
        return None
    provider = _provider_label(platform)
    basis = _observation_basis(safety or {})
    if scope_risk == "write_capable_scope_present":
        subject = f"{provider} auth included write-capable scopes."
        closing = "reviewers should treat the scope set as a higher-trust limitation."
    elif scope_risk == "content_capable_scope_present":
        example = "Drive readonly" if platform == "google_workspace" else "Sites.Read.All or Group.Read.All"
        subject = f"{provider} auth included scopes that can read content (for example {example})" + (
            "." if no_content_reads is False else "; Auditex uses metadata and list endpoints only."
        )
        closing = "reviewers should confirm the scope set matches the intended audit surface."
    else:
        subject = f"{provider} read settings can require broad scopes."
        closing = "reviewers should confirm the scope set matches the intended audit surface."
    if no_content_reads is False:
        observation = (
            "The recorded safety flags show a request that reads content"
            + (" and say the run was not read-only" if read_only is False else "")
            + ", so do not rely on the statement that no content is read;"
        )
    elif read_only is False:
        observation = "The recorded safety flags say the run was not read-only, so do not rely on read-only behaviour;"
    elif basis == _REPLAY_BASIS:
        observation = (
            f"The evidence was {_replay_text(safety or {})}, so nothing was observed about calls to a tenant "
            "and the scope set describes the replayed sample;"
        )
    elif basis == _TRANSPORT_BASIS:
        observation = (
            "The transport audit log recorded no write, refused or content-reading Graph request or tenant command "
            "(DNS, exposure, Power Platform and Power BI lookups are outside it);"
        )
    else:
        observation = (
            "Whether Auditex stayed read-only was not observed for this run (only declared collector rows and "
            "scopes exist);"
        )
    limitation = {
        "surface": "scope_risk",
        "status": scope_risk,
        "message": f"{subject} {observation} {closing}",
        "observation_basis": basis,
    }
    if write_capable_scopes:
        limitation["write_capable_scopes"] = write_capable_scopes
    return limitation


def _permission_limitation(permissions_payload: Mapping[str, Any]) -> dict[str, Any] | None:
    missing_permissions = [str(item) for item in permissions_payload.get("missing_permissions") or [] if str(item)]
    if not missing_permissions:
        return None
    affected_collectors = [
        str(row.get("collector"))
        for row in _dict_rows(permissions_payload.get("collectors"))
        if row.get("collector") and [str(item) for item in row.get("missing_permissions") or [] if str(item)]
    ]
    collector_text = ", ".join(sorted(set(affected_collectors))) or "unknown collectors"
    permission_text = ", ".join(missing_permissions)
    return {
        "surface": "permissions",
        "status": "missing_permissions",
        "message": f"Missing permissions affect {collector_text}: {permission_text}.",
        "collectors": sorted(set(affected_collectors)),
        "missing_permissions": missing_permissions,
    }


def _blocked_collectors_limitation(blockers: list[dict[str, Any]]) -> dict[str, Any] | None:
    blocked_collectors = [str(row.get("collector") or row.get("id")) for row in blockers if str(row.get("collector") or row.get("id"))]
    if not blocked_collectors:
        return None
    return {
        "surface": "blocked_collectors",
        "status": "blocked",
        "message": f"Blocked collectors require reviewer attention: {', '.join(sorted(set(blocked_collectors)))}.",
        "collectors": sorted(set(blocked_collectors)),
    }


def _collector_issue_limitations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    limitations: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "")
        if not rule_id.endswith("collector_issue"):
            continue
        collector = str(finding.get("collector") or "unknown")
        finding_id = str(finding.get("id") or "")
        returned_value = finding.get("returned_value")
        message = str(finding.get("description") or "Collector evidence is incomplete for this surface.")
        limitation = {
            "surface": "collector_issue",
            "status": "evidence_incomplete",
            "collector": collector,
            "finding_id": finding_id,
            "message": message,
        }
        if isinstance(returned_value, Mapping):
            if returned_value.get("surface"):
                limitation["subsurface"] = returned_value.get("surface")
            if returned_value.get("error_class"):
                limitation["error_class"] = returned_value.get("error_class")
        limitations.append(limitation)
    return limitations


def _replay_source_file(bundle: RunBundle, inventory: Mapping[str, Any] | None = None) -> str | None:
    """The sample file name an offline run was replayed from (``""`` when the run was a replay but it is not recorded).

    ``None`` for a run that was not a replay. Taken from ``run-manifest.json`` (``replay_source``), then the
    ledger's safety block, then the audit log's ``run.started`` event, so a bundle written before the manifest
    recorded it still says what it was replayed from.
    """
    manifest = bundle.manifest()
    source = _mapping(manifest.get("replay_source"))
    if _text(manifest.get("mode")) != "offline" and not source:
        return None
    name = _text(source.get("file")) or _text(_mapping(_mapping(inventory).get("safety")).get("replay_source"))
    if not name:
        from azure_tenant_audit.api_inventory import read_audit_events

        for event in read_audit_events(bundle.path("audit-log.jsonl"), run_dir=bundle.run_dir):
            if event.get("event") == "run.started":
                name = Path(_text(_mapping(event.get("details")).get("sample"))).name
                break
    return Path(name).name if name else ""


def api_call_inventory(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    path, payload = bundle.api_inventory()
    unreadable = bundle.unreadable(path, dict)
    if unreadable:
        path = None
    inventory = _mapping(payload)
    replay_file = _replay_source_file(bundle, inventory)
    if replay_file is not None and inventory:
        # A replay has no tenant traffic: whatever basis an older bundle recorded, it never counts as observed.
        inventory = {
            **inventory,
            "safety": {**_mapping(inventory.get("safety")), "observation_basis": _REPLAY_BASIS, "replay_source": replay_file},
        }
    citations = (
        [_citation(relative_source(path, run_path), reason="API call ledger for this completed run.")]
        if path is not None
        else []
    )
    return {
        "run_dir": str(run_path),
        "api_inventory_path": str(path if path is not None else bundle.path(unreadable or "api-inventory.json")),
        "present": path is not None,
        "evidence_missing": path is None,
        **({"unreadable_artifacts": [unreadable]} if unreadable else {}),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        **inventory,
    }


def permissions_ledger(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    api = api_call_inventory(run_path)
    audit_plan_path, audit_plan_payload = bundle.audit_plan()
    unreadable_plan = bundle.unreadable(audit_plan_path, dict)
    if unreadable_plan:
        audit_plan_path = None
    unreadable = [*(api.get("unreadable_artifacts") or []), *([unreadable_plan] if unreadable_plan else [])]
    audit_plan = _mapping(audit_plan_payload)
    declared = {
        _text(row.get("collector")): row
        for row in _dict_rows(api.get("declared_collectors"))
        if _text(row.get("collector"))
    }
    gates = {
        _text(row.get("collector")): row
        for row in _dict_rows(audit_plan.get("evidence_gates"))
        if _text(row.get("collector"))
    }
    collectors = sorted(set(declared) | set(gates))
    rows: list[dict[str, Any]] = []
    required_permissions: set[str] = set()
    missing_permissions: set[str] = set()
    for collector in collectors:
        declaration = declared.get(collector, {})
        gate = gates.get(collector, {})
        required = [str(item) for item in (gate.get("required_permissions") or declaration.get("required_permissions") or []) if str(item)]
        observed = [str(item) for item in declaration.get("observed_permissions") or gate.get("observed_permissions") or [] if str(item)]
        missing = [str(item) for item in (gate.get("missing_permissions") or declaration.get("missing_permissions") or []) if str(item)]
        required_permissions.update(required)
        missing_permissions.update(missing)
        rows.append(
            {
                "collector": collector,
                "description": declaration.get("description"),
                "status": gate.get("status") or declaration.get("status"),
                "reason": gate.get("reason") or declaration.get("reason"),
                "required_permissions": required,
                "observed_permissions": observed,
                "missing_permissions": missing,
                # A required permission is only a declaration. It was checked where the run recorded what the token held,
                # named what was missing, or proved the scopes with a read.
                "permissions_checked": bool(observed or missing or declaration.get("status") == "supported_exact_scope"),
                "minimum_role_hints": [str(item) for item in declaration.get("minimum_role_hints") or [] if str(item)],
                "tool_requirements": [str(item) for item in declaration.get("tool_requirements") or [] if str(item)],
                "observed_call_count": declaration.get("observed_call_count", 0),
                "blocker_kind": gate.get("blocker_kind"),
                "blocker_reason": gate.get("blocker_reason"),
                "next_step": gate.get("next_step"),
            }
        )
    citations = _dedupe_citations(
        (
            [_citation(relative_source(Path(api["api_inventory_path"]), run_path), reason="Declared collector permissions for this run.")]
            if api.get("present")
            else []
        )
        + (
            [_citation(relative_source(audit_plan_path, run_path), reason="Evidence gate and missing-permission plan.")]
            if audit_plan_path is not None
            else []
        )
    )
    return {
        "run_dir": str(run_path),
        "platform": api.get("platform") or audit_plan.get("platform") or bundle.metadata().get("platform"),
        "api_inventory_path": api.get("api_inventory_path"),
        "audit_plan_path": str(audit_plan_path if audit_plan_path is not None else bundle.path(unreadable_plan or "audit-plan.json")),
        "evidence_missing": not api.get("present") or audit_plan_path is None,
        **({"unreadable_artifacts": unreadable} if unreadable else {}),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "counts": {
            "collectors": len(rows),
            "required_permissions": len(required_permissions),
            "missing_permissions": len(missing_permissions),
            "collectors_with_missing_permissions": sum(1 for row in rows if row["missing_permissions"]),
            "collectors_with_unchecked_permissions": sum(
                1 for row in rows if row["required_permissions"] and not row["permissions_checked"]),
        },
        "required_permissions": sorted(required_permissions),
        "missing_permissions": sorted(missing_permissions),
        "collectors": rows,
    }


def _proof_rows_by_rule(rows: list[dict[str, Any]], findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Each shipped rule's proof rows and highest severity, in rule id order, and the rows no shipped rule names.

    A row joins the finding whose id is exactly its finding id (no stripping or other normalisation, so two distinct
    ids never join). When a finding matches, the finding's rule id and severity are used and the row's saved fields
    are ignored. Rows for IDs shared by multiple findings remain unattributed. For rows whose IDs are absent from the
    finding register, the saved fields count. A rule id is listed only when it is exactly one Auditex ships, so the
    list is bounded by the catalogue and never carries text from a saved bundle; any other id is counted in
    ``proof_rows_unrecognised_rule`` and a row with no rule id in ``proof_rows_unattributed``. A severity outside
    ``_SEVERITY_RANK`` never becomes ``max_severity``: it is counted in the rule's ``unrecognised_severity_rows``
    (review of red-team round 3, F-E1; check of 7642bb55, items 3 and 5)."""
    from .rules import shipped_rule_ids

    catalogue = shipped_rule_ids()
    by_finding: dict[str, dict[str, Any] | None] = {}
    for finding in findings:
        finding_id = _text(finding.get("id"))
        if finding_id.strip():
            by_finding[finding_id] = None if finding_id in by_finding else finding
    by_rule: dict[str, dict[str, Any]] = {}
    other = {"proof_rows_unattributed": 0, "proof_rows_unrecognised_rule": 0}
    for row in rows:
        source = by_finding.get(_text(row.get("finding_id") or row.get("id")), row)
        if source is None:
            other["proof_rows_unattributed"] += 1
            continue
        rule_id = _text(source.get("rule_id"))
        if not rule_id.strip():
            other["proof_rows_unattributed"] += 1
            continue
        if rule_id not in catalogue:
            other["proof_rows_unrecognised_rule"] += 1
            continue
        severity = _text(source.get("severity")).strip().lower()
        entry = by_rule.setdefault(rule_id, {"rule_id": rule_id, "rows": 0, "max_severity": None})
        entry["rows"] += 1
        if severity not in _SEVERITY_RANK:
            entry["unrecognised_severity_rows"] = entry.get("unrecognised_severity_rows", 0) + 1
        elif entry["max_severity"] is None or _SEVERITY_RANK[severity] < _SEVERITY_RANK[entry["max_severity"]]:
            entry["max_severity"] = severity
    return [by_rule[rule_id] for rule_id in sorted(by_rule)], other


def proof_table(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    path, report_pack_payload = bundle.report_pack()
    report_pack = _mapping(report_pack_payload)
    rows = bundle.proof_table_rows()
    findings = bundle.finding_rows()
    findings_source = bundle.finding_source_state()
    by_rule, outside_catalogue = _proof_rows_by_rule(rows, findings)
    counts: dict[str, Any] = {
        "findings": len(findings),
        "proof_rows": len(rows),
        # ``proof_rows`` and the status counts are over every rule in the run; ``proof_rows_by_rule`` gives each
        # rule's own (red-team round 3, F-E1: a client read the run-wide total as one rule's row count). The
        # breakdown is its own top-level list, not part of ``counts``: the response budget pages it like any list,
        # so it can never push ``counts`` off a page.
        "proof_rows_scope": "all_rules",
        "rules_with_proof_rows": len(by_rule),
        **outside_catalogue,
    }
    # Saved status strings are counted in their own mapping of the known statuses only, so a saved value that names
    # a product counter (``rules_with_proof_rows`` and the like) can never move it (check of 7642bb55, new high).
    status_counts = {"supported": 0, "missing_evidence": 0, "unsupported": 0}
    proof_finding_ids: set[str] = set()
    unsupported_claims: list[str] = []
    for row in rows:
        status = _text(row.get("proof_status"), "unsupported") or "unsupported"
        if status in status_counts:
            status_counts[status] += 1
        finding_id = _text(row.get("finding_id") or row.get("id"))
        if finding_id.strip():
            proof_finding_ids.add(finding_id)
        if status != "supported" and finding_id:
            unsupported_claims.append(finding_id)
    counts.update(status_counts)
    if findings_source in {"empty", "recorded"}:
        counts["findings_without_proof_rows"] = sum(_text(finding.get("id")) not in proof_finding_ids for finding in findings)
    citations = (
        [_citation(relative_source(path, run_path), reason="Proof table source for finding-to-evidence mapping.")]
        if path is not None
        else []
    )
    for row in rows:
        artifact_path = _text(row.get("artifact_path")).strip()
        if not artifact_path:
            continue
        citations.append(
            _citation(
                artifact_path,
                reason="Artifact referenced by proof row.",
                record_key=_text(row.get("record_key")).strip() or None,
                json_pointer=_text(row.get("json_pointer")).strip() or None,
            )
        )
    citations = _dedupe_citations(citations)
    return {
        "run_dir": str(run_path),
        "report_pack_path": str(path) if path is not None else str(bundle.path("reports/report-pack.json")),
        "present": path is not None,
        # A pack that holds an empty register needs no proof rows: nothing is missing.
        "evidence_missing": path is None or (not rows and findings_source != "empty"),
        "findings_source": findings_source,
        "summary": bundle.report_summary(),
        "counts": counts,
        "proof_rows_by_rule": by_rule,
        "unsupported_claims": sorted(set(unsupported_claims)),
        "evidence_paths": [str(item) for item in report_pack.get("evidence_paths") or [] if str(item)],
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "proof_table": rows,
    }


def _admin_rest_summary_lines(counts: Mapping[str, Any], selected_collectors: Iterable[str]) -> list[str]:
    selected = set(selected_collectors)
    lines = []
    for label, field, collector in (
        ("Teams REST", "observed_teams_admin_rest_requests", "teams_policy"),
        ("SharePoint admin REST", "observed_sharepoint_admin_rest_requests", "sharepoint_admin"),
    ):
        count = counts.get(field) or 0
        if count or collector in selected:
            lines.append(f"- Observed {label} requests: {_markdown_cell(count)}")
    return lines


def _ledger_summary_lines(inventory: Mapping[str, Any]) -> list[str]:
    """The headline figures of the transport-observed ledger, or a plain statement that there is none."""
    ledger = _mapping(inventory.get("observed_ledger"))
    counts = _mapping(inventory.get("counts"))
    safety = _mapping(inventory.get("safety"))
    if _observation_basis(safety) == _REPLAY_BASIS:
        return [f"- Observed calls: none ({_replay_text(safety)}; there was no tenant traffic to observe)"]
    if not ledger:
        return ["- Observed calls: no transport ledger in this bundle (the call list is declared, not observed)"]
    if _observation_basis(safety) != _TRANSPORT_BASIS:
        return ["- Observed calls: none (this provider's calls are not instrumented; the call list is declared, not observed)"]
    return [
        f"- Observed Graph requests: {_markdown_cell(counts.get('observed_graph_requests'))}",
        *_admin_rest_summary_lines(counts, (row.get("collector") for row in _dict_rows(inventory.get("declared_collectors")))),
        f"- Observed commands: {_markdown_cell(counts.get('observed_commands'))}",
        f"- Observed calls outside the declared set: {_markdown_cell(counts.get('observed_outside_declared'))}",
        f"- Refused calls: {_markdown_cell(counts.get('refused_calls'))}",
    ]


def _observed_ledger_markdown(inventory: Mapping[str, Any], *, level: str = "##") -> list[str]:
    """The transport-observed ledger as Markdown: what the audit log shows was sent, not what collectors declared."""
    ledger = _mapping(inventory.get("observed_ledger"))
    safety = _mapping(inventory.get("safety"))
    lines = ["", f"{level} Observed calls (transport ledger)", ""]
    if _observation_basis(safety) == _REPLAY_BASIS:
        lines.append(
            f"No transport ledger applies: the evidence was {_replay_text(safety)}. The declared call list above is "
            "what the collectors report for the replayed sample, not a record of requests sent."
        )
        return lines
    if not ledger:
        lines.append(
            "No transport ledger in this bundle: the call list above is declared by the collectors, not observed. "
            "Do not read it as a record of what was sent."
        )
        return lines
    log = _mapping(ledger.get("log"))
    graph = _mapping(ledger.get("graph"))
    teams = _mapping(ledger.get("teams_admin_rest"))
    sharepoint = _mapping(ledger.get("sharepoint_admin_rest"))
    commands = _mapping(ledger.get("commands"))
    outside = _mapping(ledger.get("outside_declared"))
    basis = str(ledger.get("basis") or "")
    lines.append(f"- Basis: {_markdown_cell(basis)}")
    if basis != "transport_audit_log":
        lines.append(
            "- This provider's calls are not instrumented. Nothing below was observed; the declared call list is the "
            "only record, and it is declared, not observed."
        )
        return lines
    lines.extend(
        [
            f"- Audit log complete: {_markdown_cell(safety.get('observed_log_complete'))}"
            f" (readable: {_markdown_cell(log.get('readable'))}, malformed lines: {_markdown_cell(log.get('malformed_lines'))})",
            f"- Graph requests attempted: {_markdown_cell(graph.get('request_attempts'))}"
            f" (batch requests: {_markdown_cell(graph.get('batch_requests'))},"
            f" inner calls: {_markdown_cell(graph.get('batch_inner_requests'))},"
            f" unverified batches: {_markdown_cell(graph.get('unverified_batch_requests'))})",
            f"- Methods seen: {_markdown_cell(', '.join(str(item) for item in graph.get('methods_seen') or []))}",
            f"- Commands executed: {_markdown_cell(sum(int(row.get('count') or 0) for row in _dict_rows(commands.get('executed'))))}",
            "- Refused calls: "
            + _markdown_cell(sum(int(part.get('refused_count') or 0) for part in (graph, sharepoint, commands))),
            f"- Calls outside the declared set: {_markdown_cell(outside.get('count'))}",
        ]
    )
    lines.extend(["", f"{level}# Graph requests", "", "| Method | Endpoint | API version | Count | Statuses |", "| --- | --- | --- | --- | --- |"])
    graph_rows = _dict_rows(graph.get("endpoints"))
    if graph_rows:
        for row in graph_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("method")),
                        _markdown_cell(row.get("endpoint")),
                        _markdown_cell(row.get("api_version")),
                        _markdown_cell(row.get("count")),
                        _markdown_cell(_status_counts_text(row.get("statuses"))),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  |  | No Graph requests in the audit log. |  |")
    for label, section in (("Teams REST", teams), ("SharePoint admin REST", sharepoint)):
        rest_rows = _dict_rows(section.get("endpoints"))
        if not rest_rows:
            continue
        lines.extend(["", f"{level}# {label} requests", "", "| Method | Host | Path | Count | Statuses |", "| --- | --- | --- | --- | --- |"])
        for row in rest_rows:
            lines.append(
                "| " + " | ".join([
                    _markdown_cell(row.get("method")),
                    _markdown_cell(row.get("host")),
                    _markdown_cell(row.get("path")),
                    _markdown_cell(row.get("count")),
                    _markdown_cell(_status_counts_text(row.get("statuses"))),
                ]) + " |"
            )
    lines.extend(["", f"{level}# Commands", "", "| Adapter | Command | Count | Statuses | Read-only |", "| --- | --- | --- | --- | --- |"])
    command_rows = _dict_rows(commands.get("executed"))
    if command_rows:
        for row in command_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("adapter")),
                        _markdown_cell(row.get("command")),
                        _markdown_cell(row.get("count")),
                        _markdown_cell(_status_counts_text(row.get("statuses"))),
                        _markdown_cell(row.get("read_only")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  | No commands in the audit log. |  |  |  |")
    refused = [
        *({"kind": "graph", "call": f"{row.get('method')} {row.get('endpoint')}", "reason": row.get("reason")} for row in _dict_rows(graph.get("refused"))),
        *({"kind": "sharepoint_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}", "reason": row.get("reason")} for row in _dict_rows(sharepoint.get("refused"))),
        *({"kind": "command", "call": f"{row.get('adapter')} {row.get('command')}", "reason": row.get("reason")} for row in _dict_rows(commands.get("refused"))),
    ]
    outside_rows = [
        *({"kind": "graph", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("graph"))),
        *({"kind": "teams_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("teams_admin_rest"))),
        *({"kind": "sharepoint_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("sharepoint_admin_rest"))),
        *({"kind": "command", "call": f"{row.get('adapter')} {row.get('command')}"} for row in _dict_rows(outside.get("commands"))),
    ]
    if refused:
        lines.extend(["", f"{level}# Refused calls", "", "| Kind | Call | Reason |", "| --- | --- | --- |"])
        for row in refused:
            lines.append(f"| {_markdown_cell(row['kind'])} | {_markdown_cell(row['call'])} | {_markdown_cell(row['reason'])} |")
    if outside_rows:
        lines.extend(["", f"{level}# Calls outside the declared set", "", "| Kind | Call |", "| --- | --- |"])
        for row in outside_rows:
            lines.append(f"| {_markdown_cell(row['kind'])} | {_markdown_cell(row['call'])} |")
    return lines


def render_api_call_inventory_markdown(inventory: Mapping[str, Any]) -> str:
    calls = _dict_rows(inventory.get("observed_calls"))
    counts = _mapping(inventory.get("counts"))
    safety = _mapping(inventory.get("safety"))
    lines = [
        "# Auditex API Call Inventory",
        "",
        f"- Run: {_markdown_cell(inventory.get('run_dir'))}",
        f"- Platform: {_markdown_cell(inventory.get('platform'))}",
        f"- Declared calls: {_markdown_cell(counts.get('observed_calls', len(calls)))} (collector coverage rows: what the collectors report having run)",
        f"- Beta Graph calls: {_markdown_cell(counts.get('beta_calls', sum(1 for call in calls if call.get('api_version') == 'beta')))}",
        *_safety_lines(safety),
        *_ledger_summary_lines(inventory),
        "",
        "## Declared calls",
        "",
        "| Collector | Method | Endpoint | Status | Items | Data class |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if calls:
        for call in calls:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(call.get("collector")),
                        _markdown_cell(call.get("method")),
                        _markdown_cell(call.get("endpoint")),
                        _markdown_cell(call.get("status")),
                        _markdown_cell(call.get("item_count")),
                        _markdown_cell(call.get("data_class")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  | No declared calls in this bundle. |  |  |  |")
    lines.extend(_observed_ledger_markdown(inventory))
    return "\n".join(lines) + "\n"


def render_permissions_ledger_markdown(payload: Mapping[str, Any]) -> str:
    rows = _dict_rows(payload.get("collectors"))
    counts = _mapping(payload.get("counts"))
    platform = _text(payload.get("platform")).strip()
    # Missing-permission evidence exists only where a collector row recorded a requirement or an observation; with
    # none, "0 missing" would claim a check that never ran.
    recorded = bool(rows) and not payload.get("evidence_missing") and any(
        row.get("required_permissions") or row.get("observed_permissions") or row.get("missing_permissions")
        for row in rows
    )
    # With a row whose required permissions were not checked the total is a lower bound, not a result.
    needed = [row for row in rows if row.get("required_permissions") or row.get("missing_permissions")]
    unchecked = [row for row in needed if not (row.get("permissions_checked") or row.get("observed_permissions")
                                               or row.get("missing_permissions"))]
    missing_total = counts.get("missing_permissions")
    if unchecked:
        missing_total = (f"{_text(missing_total, '0')} known to be missing; not checked for {len(unchecked)} of "
                         f"{_plural_word(len(needed), 'collector')} (this is not zero missing)")
    required_total = counts.get("required_permissions")
    lines = [
        "# Auditex Permission Ledger",
        "",
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Platform: {_markdown_cell(_provider_label(platform) if platform else 'not recorded in this bundle')}",
        f"- Collectors: {_markdown_cell(counts.get('collectors', len(rows)))}",
        f"- Required permissions: {_markdown_cell(required_total if recorded else DATA_NOT_RECORDED)}",
        "- Missing permissions: "
        + (_markdown_cell(missing_total) if recorded else _markdown_cell(f"{DATA_NOT_RECORDED} (no permission evidence; this is not zero missing)")),
        "- Observed permissions are the permissions the run recorded for each collector; a blank cell means none "
        "were recorded, not that none were needed or that none were missing.",
        "",
        "| Collector | Status | Required | Observed | Missing | Calls | Next step |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    if rows:
        for row in rows:
            required = row.get("required_permissions") or []
            observed = row.get("observed_permissions") or []
            missing = row.get("missing_permissions") or []
            if missing:
                missing_text = ", ".join(str(item) for item in missing)
            elif row in unchecked:
                missing_text = "not recorded"
            else:
                missing_text = "none"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("collector")),
                        _markdown_cell(_shown_data(row.get("status"))),
                        _markdown_cell(", ".join(str(item) for item in required) or "none declared"),
                        _markdown_cell(", ".join(str(item) for item in observed) or "not recorded"),
                        _markdown_cell(missing_text),
                        _markdown_cell(_shown_data(row.get("observed_call_count"), count=True)),
                        _markdown_cell(row.get("next_step")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  |  |  | No permission rows in this bundle. |  |  |")
    return "\n".join(lines) + "\n"


def _handoff_call_lines(
    counts: Mapping[str, Any], safety: Mapping[str, Any], selected_collectors: Iterable[str] = (),
) -> list[str]:
    declared = counts.get("declared_calls", counts.get("api_calls"))
    lines = [f"- Declared calls: {_markdown_cell(declared)} (collector coverage rows, not a record of what was sent)"]
    if _observation_basis(safety) == _REPLAY_BASIS:
        lines.append(f"- Observed calls: none ({_replay_text(safety)})")
    elif _observation_basis(safety) == _TRANSPORT_BASIS and counts.get("observed_graph_requests") is not None:
        lines.extend(
            [
                f"- Observed Graph requests: {_markdown_cell(counts.get('observed_graph_requests'))}",
                *_admin_rest_summary_lines(counts, selected_collectors),
                f"- Observed commands: {_markdown_cell(counts.get('observed_commands'))}",
                f"- Observed calls outside the declared set: {_markdown_cell(counts.get('observed_outside_declared'))}",
            ]
        )
    else:
        lines.append("- Observed calls: none recorded (the declared calls are declared, not observed)")
    return lines


def _pack_evidence_note(included: Iterable[str]) -> str:
    """Why a pack reader cannot open the records that the proof rows cite, and how the auditor's copy can be checked."""
    note = ("The proof rows cite records in `normalized/` of the original run. Those files stay with the auditor who holds "
            "the run; this pack does not contain them.")
    if "bundle-hashes.json" in set(included):
        note += " Their SHA-256 values are in `source-artifacts/bundle-hashes.json`, so a copy you ask for can be checked."
    return note


def _proof_status_lines(payload: Mapping[str, Any]) -> list[str]:
    """The headline figures of a proof table, each named for what it counts.

    Findings and proof reference rows are different things: a finding has none, one or several rows, and a row can be
    unsupported while another row of the same finding resolves. Totals are run-wide (every rule); the per-rule counts
    are listed apart. A missing or unreadable findings source is stated as such and never shown as zero findings.
    """
    rows = _dict_rows(payload.get("proof_table"))
    counts = _mapping(payload.get("counts"))
    source = _text(payload.get("findings_source")).strip()
    finding_total = counts.get("findings")
    if source in {"missing", "unreadable"}:
        findings_text = f"unavailable (the findings source is {source}; this is not an empty register)"
        finding_total = None
    elif source == "empty":
        findings_text = "0 (the findings register is empty)"
    else:
        findings_text = _markdown_cell(finding_total) if _is_count(finding_total) else DATA_NOT_RECORDED
    row_total = counts.get("proof_rows", len(rows))
    supported = counts.get("supported")
    missing = counts.get("missing_evidence")
    unsupported = counts.get("unsupported")
    lines = [
        f"- Findings: {findings_text}",
        f"- Proof reference rows, all rules in this run: {_markdown_cell(row_total)} (rows are not findings; one finding can have several)",
        f"- Rows supported: {_markdown_cell(_shown_data(supported, count=True))}",
        f"- Rows with missing evidence: {_markdown_cell(_shown_data(missing, count=True))}",
        f"- Rows unsupported or unresolved: {_markdown_cell(_shown_data(unsupported, count=True))}",
    ]
    without_rows = counts.get("findings_without_proof_rows", 0 if source == "empty" else None)
    if _is_count(finding_total) and _is_count(without_rows) and without_rows <= finding_total:
        lines.append(f"- Findings with no proof row: {without_rows}")
    unsupported_claims = [str(item) for item in payload.get("unsupported_claims") or [] if str(item)]
    if unsupported_claims:
        lines.append(f"- Findings with a row that is not supported: {len(unsupported_claims)}")
    by_rule = _dict_rows(payload.get("proof_rows_by_rule"))
    if by_rule:
        lines.append(
            "- Rows per rule (that rule only): "
            + ", ".join(f"{_markdown_cell(entry.get('rule_id'))}: {_markdown_cell(entry.get('rows'))}" for entry in by_rule[:10])
            + (f" and {len(by_rule) - 10} more" if len(by_rule) > 10 else "")
        )
    return lines


def render_proof_table_markdown(payload: Mapping[str, Any], *, pack: bool = False) -> str:
    """The proof table; for a customer ``pack`` it says that the cited records are not in the pack."""
    rows = _dict_rows(payload.get("proof_table"))
    lines = [
        "# Auditex Proof Table",
        "",
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Report pack: {_markdown_cell(payload.get('report_pack_path'))}",
        *_proof_status_lines(payload),
        "",
        *([_pack_evidence_note(()), ""] if pack else []),
        "| Finding | Rule | Proof | Collector | Artifact | Record | Pointer |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    if rows:
        for row in rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("finding_id") or row.get("id")),
                        _markdown_cell(row.get("rule_id")),
                        _markdown_cell(row.get("proof_status")),
                        _markdown_cell(row.get("collector")),
                        _markdown_cell(row.get("artifact_path")),
                        _markdown_cell(row.get("record_key")),
                        _markdown_cell(row.get("json_pointer")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  | No proof rows in this bundle. |  |  |  |  |")
    return "\n".join(lines) + "\n"
