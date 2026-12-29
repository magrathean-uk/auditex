"""M365-REPLAY-DEFECTS: three Microsoft 365 defects the SCuBA parity pilot found on unusual input.

1. A list that repeats a row (``acceptedDomains`` with one ``DomainName`` twice) wrote two records with one key and the
   bundle failed ``duplicate_record_key``. Identical repeats collapse; distinct rows sharing a key are kept apart by
   their content, never by their place in the list.
2. Two findings could share one id (the Teams federation finding is named after the policy it reads), failing
   ``duplicate_finding_ids``. Finding ids are unique and do not depend on row order.
3. A malformed remote domain row raised ``ValueError`` at ``remote_domains.detail`` instead of reading not assessed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import cli
from azure_tenant_audit import findings as finding_rows
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

DOMAIN = {"DomainName": "contoso.example", "Name": "contoso.example"}
FEDERATION = {
    "AllowFederatedUsers": True,
    "AllowPublicUsers": False,
    "AllowTeamsConsumer": False,
    "AllowTeamsConsumerInbound": False,
    "AllowedDomains": {},
    "Identity": "Global",
}


def test_only_repeated_finding_ids_are_serialized(monkeypatch) -> None:
    original_dumps = json.dumps
    original_rows = [{"id": f"ordinary-{index}"} for index in range(10_000)]
    repeats = [{"id": "repeated", "value": index} for index in (2, 1)]

    def digest(row: dict[str, Any]) -> str:
        payload = original_dumps(row, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()

    bare, renamed = sorted(repeats, key=digest)
    occupied = {"id": f"repeated~{digest(renamed)[:8]}"}
    serialized = []

    def track(row, **options):
        serialized.append(row)
        return original_dumps(row, **options)

    monkeypatch.setattr(finding_rows.json, "dumps", track)
    result = finding_rows._unique_finding_ids([*original_rows, renamed, occupied, bare, renamed, {}, {}])
    assert result == [
        *original_rows, {**renamed, "id": f"repeated~{digest(renamed)[:12]}"}, occupied, bare, {},
    ]
    assert serialized == [renamed, bare, renamed, {}, {}]


def _run_offline(tmp_path: Path, sample: dict[str, Any]) -> Path:
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    assert cli.run_offline(sample_path, tmp_path, "contoso", "replay") == 0
    return tmp_path / "contoso-replay"


def _records(run_dir: Path, section: str) -> list[dict[str, Any]]:
    return json.loads((run_dir / "normalized" / f"{section}.json").read_text(encoding="utf-8"))["records"]


def _accepted(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"exchange_policy": {"acceptedDomains": {"value": rows}}}


def _teams(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {"teams_policy": {"tenantFederationConfiguration": {"value": rows}}}


def _snapshot(payloads: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="contoso", run_id="replay", collector_payloads=payloads)


# Defect 1: duplicate_record_key


def test_a_repeated_accepted_domain_row_gives_a_valid_bundle_with_one_record(tmp_path: Path) -> None:
    run_dir = _run_offline(tmp_path, _accepted([DOMAIN, dict(DOMAIN)]))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]
    rows = [row for row in _records(run_dir, "exchange_policy_objects") if row.get("source_name") == "acceptedDomains"]
    assert len(rows) == 1


def test_accepted_domain_rows_sharing_a_name_but_differing_are_kept_apart_whatever_the_order() -> None:
    first = {**DOMAIN, "DomainType": "Authoritative"}
    second = {**DOMAIN, "DomainType": "InternalRelay"}

    def keys(rows: list[dict[str, Any]]) -> dict[str, Any]:
        records = _snapshot(_accepted(rows))["exchange_policy_objects"]["records"]
        assert len({record["key"] for record in records}) == len(records) == 2
        return {record["key"]: record for record in records}

    assert keys([first, second]) == keys([second, first])


def test_a_repeat_in_another_section_also_gives_a_valid_bundle(tmp_path: Path) -> None:
    run_dir = _run_offline(tmp_path, {**_teams([FEDERATION, dict(FEDERATION)]), **_accepted([DOMAIN, dict(DOMAIN)])})
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]


# Defect 2: duplicate_finding_ids


def _finding_ids(payloads: dict[str, dict[str, Any]]) -> list[str]:
    snapshot = _snapshot(payloads)
    return [finding["id"] for finding in build_findings([], normalized_snapshot=snapshot)]


def test_a_repeated_federation_row_gives_one_finding() -> None:
    ids = _finding_ids(_teams([FEDERATION, dict(FEDERATION)]))
    assert len(ids) == len(set(ids)) == 1


def _federation_ids_by_setting(snapshot: dict[str, Any]) -> dict[bool, str]:
    findings = build_findings([], normalized_snapshot=snapshot)
    assert len(findings) == len({finding["id"] for finding in findings}) == 2
    assert all(finding["rule_id"] == "teams.external_federation_open" for finding in findings)
    by_setting = {finding["returned_value"]["allow_teams_consumer"]: finding["id"] for finding in findings}
    assert set(by_setting) == {False, True}
    return by_setting


def test_federation_rows_sharing_an_identity_but_differing_give_unique_ids_whatever_the_order() -> None:
    open_consumer = {**FEDERATION, "AllowTeamsConsumer": True}
    forward = _federation_ids_by_setting(_snapshot(_teams([FEDERATION, open_consumer])))
    backward = _federation_ids_by_setting(_snapshot(_teams([open_consumer, FEDERATION])))
    assert forward == backward


def _saved_snapshot(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A snapshot as an older run wrote it: the federation records still share one key and id."""
    snapshot = _snapshot(_teams([FEDERATION]))
    record = snapshot["teams_policy_objects"]["records"][0]
    snapshot["teams_policy_objects"]["records"] = [{**record, **row} for row in rows]
    return snapshot


def test_findings_over_colliding_saved_records_get_unique_ids_whatever_the_order() -> None:
    rows = [{"allow_teams_consumer": False}, {"allow_teams_consumer": True}]
    assert _federation_ids_by_setting(_saved_snapshot(rows)) == _federation_ids_by_setting(_saved_snapshot(rows[::-1]))


def test_findings_over_identical_saved_records_are_one_finding() -> None:
    ids = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot([{}, {}]))]
    assert len(ids) == 1


# Defect 3: ValueError at remote_domains.detail


def _remote_domain_run(root: Path, value: Any) -> Path:
    for relative, data in {
        "run-manifest.json": {
            "run_id": "t", "platform": "m365", "tenant_id": "11111111-1111-4111-8111-111111111111"},
        "raw/exchange_policy.json": {"remoteDomains": {"value": value, "status": "ok"}},
    }.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    return root


@pytest.mark.parametrize("value", [
    [],
    [None],
    ["contoso.example"],
    [{"DomainName": "contoso.example"}],
    [{"DomainName": None, "AutoForwardEnabled": "yes"}],
], ids=["empty", "null_row", "string_row", "no_flag", "bad_types"])
def test_a_malformed_remote_domain_list_reads_not_assessed_and_never_raises(tmp_path: Path, value: Any) -> None:
    from auditex.rule_assessment import assess_run

    result = assess_run(_remote_domain_run(tmp_path, value), policies=["MS.EXO.1.1v2"])
    section = result["projection"]["sections"]["remote_domains"]
    assert section["status"] == "not_collected"
    assert section["detail"]["kind"] in {"unseen_shape", "missing_field", "invalid_type"}
    precheck = result["policies"][0]["rule_precheck"]
    assert precheck["cell"] == "section_not_collected"
    assert precheck["reason_code"] == "required_evidence_section_not_collected"
    assert "remote_domains" in precheck["reason_text"]


def test_an_adapter_diagnostic_kind_outside_the_schema_is_written_as_unseen_shape(tmp_path: Path, monkeypatch) -> None:
    from auditex import scuba_adapters_exchange as exchange
    from auditex import scuba_projection as projection
    from auditex.rule_assessment import assess_run

    def odd(_bundle: Any) -> list[dict[str, Any]]:
        raise projection.Unavailable(field="$", kind="some_private_kind")

    monkeypatch.setitem(exchange.ADAPTERS, "remote_domains", odd)
    result = assess_run(_remote_domain_run(tmp_path, [{"DomainName": "a.example", "AutoForwardEnabled": True}]),
                        policies=["MS.EXO.1.1v2"])
    assert result["projection"]["sections"]["remote_domains"]["detail"] == {"field": "$", "kind": "unseen_shape"}


@pytest.mark.parametrize("value", [[], [None], "contoso.example", {"DomainName": "x"}],
                         ids=["empty", "null_row", "string", "object"])
def test_a_malformed_remote_domain_section_in_a_scubagear_export_reads_not_assessed(tmp_path: Path, value: Any) -> None:
    from auditex.rule_assessment import assess_scubagear_export

    export = {"remote_domains": value, "exo_successful_commands": [], "exo_unsuccessful_commands": []}
    source = tmp_path / "export.json"
    source.write_text(json.dumps(export), encoding="utf-8")
    result = assess_scubagear_export(source, tmp_path / "out", policies=["MS.EXO.1.1v2"])
    assert result["projection"]["sections"]["remote_domains"]["status"] == "not_collected"
    assert result["policies"][0]["rule_precheck"]["cell"] == "section_not_collected"


# Repair round (review of M365-REPLAY-DEFECTS): provider ids stay real, identical repeats change nothing, conflicts are
# explicit, mailbox merges keep distinct rows, a malformed sibling never hides a violation, and large inputs stay fast.

ADMIN_FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "sample_audit_bundle" / "admin_set_result.json"


def _admin_payloads() -> dict[str, Any]:
    payload = json.loads(ADMIN_FIXTURE.read_text(encoding="utf-8"))
    return {name: value for name, value in payload.items() if not name.startswith("_")}


def _admin_run(payloads: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    from datetime import UTC, datetime

    as_of = datetime(2026, 11, 11, tzinfo=UTC)
    snapshot = build_normalized_snapshot(
        tenant_name="contoso", run_id="replay", collector_payloads=payloads, as_of=as_of
    )
    return snapshot, build_findings([], normalized_snapshot=snapshot, now=as_of)


def _coverage(snapshot: dict[str, Any], source: str) -> dict[str, Any]:
    rows = snapshot["normalization_coverage"]["records"]
    return next(row for row in rows if row["source"] == source)


# Final round (M365-REPLAY-REPAIR2): conflicting rows of one provider id are all kept and every rule sees every row, so
# no row order or content order can hide a risk one of them shows.


@pytest.mark.parametrize("annotated", [False, True], ids=["plain", "odata_annotated_enabled_row"])
@pytest.mark.parametrize("disabled_first", [False, True], ids=["enabled_first", "disabled_first"])
def test_conflicting_rows_of_one_user_keep_the_real_id_and_the_disabled_global_admin_finding(
    disabled_first: bool, annotated: bool
) -> None:
    payloads = _admin_payloads()
    users = payloads["identity"]["users"]["value"]
    enabled = users[0]
    if annotated:
        # An annotation sorts the enabled row first by content: it must not pick a winner that hides the disabled row.
        enabled = {"@odata.type": "#microsoft.graph.user", **enabled}
    disabled = {**users[0], "accountEnabled": False, "displayName": "Fixture person renamed"}
    users[0:1] = [disabled, enabled] if disabled_first else [enabled, disabled]
    snapshot, findings = _admin_run(payloads)
    records = [record for record in snapshot["users"]["records"] if record["id"] == enabled["id"]]
    assert sorted(record["enabled"] for record in records) == [False, True]
    assert len({record["key"] for record in records}) == 2
    assert all(record["id"] == enabled["id"] for record in snapshot["users"]["records"] if record["id"].startswith(enabled["id"]))
    finding = next(f for f in findings if f["id"] == f"identity:global_admin_disabled:{enabled['id']}")
    disabled_key = next(record["key"] for record in records if record["enabled"] is False)
    cited = {ref["record_key"] for ref in finding["evidence_refs"] if ref.get("artifact_path") == "normalized/users.json"}
    assert disabled_key in cited
    coverage = _coverage(snapshot, "identity.users")
    assert coverage["complete"] is False
    assert {"code": "conflicting_rows", "field": "id", "conflicting_ids": 1, "conflicting_rows": 2} in coverage["issues"]


@pytest.mark.parametrize("second_first", [False, True], ids=["first_assignment_first", "second_assignment_first"])
def test_role_assignments_sharing_an_id_keep_every_administrator_and_their_findings(second_first: bool) -> None:
    payloads = _admin_payloads()
    assignments = payloads["identity"]["roleAssignments"]["value"]
    assignments[1]["id"] = assignments[0]["id"]
    if second_first:
        assignments[0], assignments[1] = assignments[1], assignments[0]
    for user in payloads["identity"]["users"]["value"][:2]:
        user["accountEnabled"] = False
    snapshot, findings = _admin_run(payloads)
    shared = [record for record in snapshot["role_assignments"]["records"] if record["id"] == "effadm-ra-1"]
    assert sorted(record["principal_id"] for record in shared) == ["effadm-user-01", "effadm-user-02"]
    admins = {r["principal_id"]: r for r in snapshot["effective_admin_set"]["records"] if r.get("principal_id")}
    by_key = {record["key"]: record for record in snapshot["role_assignments"]["records"]}
    for principal in ("effadm-user-01", "effadm-user-02"):
        assert admins[principal]["global_administrator"] is True
        cited = [ref["key"] for role in admins[principal]["roles"] for ref in role["records"]
                 if ref["section"] == "role_assignments"]
        assert cited and all(by_key[key]["principal_id"] == principal for key in cited)
        assert f"identity:global_admin_disabled:{principal}" in {finding["id"] for finding in findings}
    assert _coverage(snapshot, "identity.roleAssignments")["complete"] is False


@pytest.mark.parametrize("guest_first", [False, True], ids=["member_first", "guest_first"])
def test_a_conflicting_guest_row_of_an_administrator_raises_the_guest_finding(guest_first: bool) -> None:
    payloads = _admin_payloads()
    users = payloads["identity"]["users"]["value"]
    member = users[0]
    guest = {**member, "userType": "Guest", "displayName": "Fixture guest"}
    users[0:1] = [guest, member] if guest_first else [member, guest]
    snapshot, findings = _admin_run(payloads)
    admin = next(r for r in snapshot["effective_admin_set"]["records"] if r.get("principal_id") == member["id"])
    assert admin["is_guest"] is True
    assert f"identity:guest_with_privileged_role:{member['id']}" in {finding["id"] for finding in findings}


@pytest.mark.parametrize("unregistered_first", [False, True], ids=["registered_first", "unregistered_first"])
def test_a_conflicting_unregistered_row_of_a_global_admin_raises_the_mfa_finding(unregistered_first: bool) -> None:
    payloads = _admin_payloads()
    rows = payloads["auth_methods"]["userRegistrationDetails"]["value"]
    registered = rows[0]
    unregistered = {**registered, "isMfaRegistered": False}
    rows[0:1] = [unregistered, registered] if unregistered_first else [registered, unregistered]
    expected = f"identity:global_admin_mfa_not_registered:{registered['id']}"
    assert expected not in {finding["id"] for finding in _admin_run(_admin_payloads())[1]}
    _snapshot_, findings = _admin_run(payloads)
    [finding] = [finding for finding in findings if finding["id"] == expected]
    assert finding["rule_id"] == "identity.global_admin_mfa_not_registered"
    assert finding["severity"] == "critical"


def test_an_identical_repeat_of_a_user_row_changes_nothing() -> None:
    baseline_snapshot, baseline_findings = _admin_run(_admin_payloads())
    payloads = _admin_payloads()
    users = payloads["identity"]["users"]["value"]
    users.append(dict(users[0]))
    snapshot, findings = _admin_run(payloads)
    assert snapshot["users"] == baseline_snapshot["users"]
    assert _coverage(snapshot, "identity.users")["complete"] is True
    assert [finding["id"] for finding in findings] == [finding["id"] for finding in baseline_findings]


def test_role_assignments_sharing_an_id_never_make_evidence_cite_another_administrator() -> None:
    payloads = _admin_payloads()
    assignments = payloads["identity"]["roleAssignments"]["value"]
    assignments[1]["id"] = assignments[0]["id"]
    payloads["identity"]["users"]["value"][1]["accountEnabled"] = False
    snapshot, findings = _admin_run(payloads)
    by_key = {record["key"]: record for record in snapshot["role_assignments"]["records"]}
    assert len(by_key) == len(snapshot["role_assignments"]["records"])
    assert all("~" not in record["id"] for record in by_key.values())
    for admin in snapshot["effective_admin_set"]["records"]:
        for role in admin.get("roles") or []:
            for ref in role.get("records") or []:
                if ref["section"] == "role_assignments":
                    holder = role["group_id"] if role["route"] == "via_group" else admin["principal_id"]
                    assert by_key[ref["key"]]["principal_id"] == holder
    admins = {record["key"]: record for record in snapshot["effective_admin_set"]["records"]}
    for finding in findings:
        refs = finding.get("evidence_refs") or []
        cited = {ref["record_key"] for ref in refs if ref.get("artifact_path") == "normalized/role_assignments.json"}
        held = {
            ref["key"]
            for admin_ref in refs
            if admin_ref.get("artifact_path") == "normalized/effective_admin_set.json"
            for role in admins[admin_ref["record_key"]].get("roles") or []
            for ref in role.get("records") or []
        }
        assert cited <= held, finding["id"]
    assert _coverage(snapshot, "identity.roleAssignments")["complete"] is False
    summary = next(r for r in snapshot["effective_admin_set"]["records"] if r["key"].endswith(":summary"))
    assert summary["state"] == "unknown"


def test_an_identical_federation_repeat_keeps_the_finding_id_so_a_waiver_still_matches() -> None:
    from azure_tenant_audit.waivers import apply_waivers

    waiver = {"finding_id": "teams_policy:Global:external_federation_open", "owner": "demo", "reason": "approved",
              "expires_on": "2099-01-01"}
    for rows in ([FEDERATION], [FEDERATION, dict(FEDERATION)]):
        findings = apply_waivers(build_findings([], normalized_snapshot=_snapshot(_teams(rows))), [waiver])
        assert [(finding["id"], finding["status"]) for finding in findings] == [
            ("teams_policy:Global:external_federation_open", "accepted_risk")]


def test_policies_of_two_operations_sharing_an_identity_are_still_qualified_by_operation() -> None:
    payloads = {"teams_policy": {
        "tenantFederationConfiguration": {"value": [FEDERATION]},
        "messagingPolicies": {"value": [{"Identity": "Global"}]},
    }}
    records = _snapshot(payloads)["teams_policy_objects"]["records"]
    assert sorted(record["key"].split(":", 1)[1] for record in records) == [
        "messagingPolicies:Global", "tenantFederationConfiguration:Global"]


MAILBOX = {"ExternalDirectoryObjectId": "mbx-1", "DisplayName": "Shared", "PrimarySmtpAddress": "shared@contoso.example",
           "RecipientTypeDetails": "SharedMailbox"}


def _mailboxes(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return _snapshot({"exchange": payload})["mailboxes"]["records"]


def test_distinct_mailbox_rows_of_one_operation_are_kept_apart_whatever_the_order() -> None:
    other = {**MAILBOX, "RecipientTypeDetails": "UserMailbox"}
    forward = _mailboxes({"mailboxInventory": {"value": [MAILBOX, other]}})
    backward = _mailboxes({"mailboxInventory": {"value": [other, MAILBOX]}})
    assert len(forward) == 2
    assert {record["id"] for record in forward} == {"mbx-1"}
    assert len({record["key"] for record in forward}) == 2
    assert sorted(forward, key=lambda r: r["key"]) == sorted(backward, key=lambda r: r["key"])
    assert _mailboxes({"mailboxInventory": {"value": [MAILBOX, dict(MAILBOX)]}}) == _mailboxes(
        {"mailboxInventory": {"value": [MAILBOX]}})


def test_a_later_mailbox_operation_still_supersedes_an_earlier_one_whatever_the_row_order() -> None:
    other = {**MAILBOX, "RecipientTypeDetails": "UserMailbox"}
    count_row = {**MAILBOX, "DisplayName": "Shared (count)"}
    for inventory in ([MAILBOX, other], [other, MAILBOX]):
        records = _mailboxes({"mailboxInventory": {"value": inventory}, "mailboxCount": {"value": [count_row]}})
        assert [(record["source"], record["display_name"]) for record in records] == [
            ("exchange.mailboxCount", "Shared (count)")]


@pytest.mark.parametrize("malformed", [{"DomainName": "x.example"}, {"DomainName": None, "AutoForwardEnabled": "yes"}],
                         ids=["no_flag", "bad_types"])
@pytest.mark.parametrize("violation_first", [True, False], ids=["violation_first", "malformed_first"])
def test_a_malformed_sibling_row_does_not_hide_a_forwarding_violation(
    tmp_path: Path, malformed: dict[str, Any], violation_first: bool
) -> None:
    from auditex.rule_assessment import assess_run

    violation = {"DomainName": "partner.example", "AutoForwardEnabled": True}
    rows = [violation, malformed] if violation_first else [malformed, violation]
    result = assess_run(_remote_domain_run(tmp_path, rows), policies=["MS.EXO.1.1v2"])
    precheck = result["policies"][0]["rule_precheck"]
    assert precheck["cell"] == "flag_bad"
    section = result["projection"]["sections"]["remote_domains"]
    assert section["status"] == "not_collected"
    assert section["rule_view"] == "adapter"


def test_a_malformed_sibling_of_clear_rows_reads_not_assessed_with_the_gap(tmp_path: Path) -> None:
    from auditex.rule_assessment import assess_run

    rows = [{"DomainName": "partner.example", "AutoForwardEnabled": False}, {"DomainName": "x.example"}]
    result = assess_run(_remote_domain_run(tmp_path, rows), policies=["MS.EXO.1.1v2"])
    precheck = result["policies"][0]["rule_precheck"]
    assert precheck["cell"] == "flag_unusable"
    assert result["projection"]["sections"]["remote_domains"]["rule_view"] == "adapter"


def test_sixty_thousand_rows_sharing_keys_are_kept_apart_without_quadratic_scaling() -> None:
    import gc
    import time

    from azure_tenant_audit.distinct_records import distinct_record_keys
    from azure_tenant_audit.findings import _unique_finding_ids

    times = []
    collect_cycles = gc.isenabled()
    for size, expected in ((6_000, 6_000), (60_000, 60_000)):
        records = [{"key": "policy:Global", "id": "Global", "n": index} for index in range(size)]
        findings = [{"id": "teams_policy:Global:open", "n": index} for index in range(size)]
        # Measure the two algorithms without counting cyclic garbage or background
        # threads left by earlier tests in the normal suite.
        gc.disable()
        try:
            started = time.thread_time()
            kept = distinct_record_keys("teams_policy_objects", records + records[:1000])
            keys_elapsed = time.thread_time() - started
            started = time.thread_time()
            unique = _unique_finding_ids(findings + findings[:1000])
            ids_elapsed = time.thread_time() - started
        finally:
            if collect_cycles:
                gc.enable()
        assert len({record["key"] for record in kept}) == len(kept) == expected
        assert len({finding["id"] for finding in unique}) == len(unique) == expected
        times.append((keys_elapsed, ids_elapsed))
    # Ten times the input should cost far less than the 100-fold quadratic growth.
    assert times[1][0] < 35 * times[0][0], times
    assert times[1][1] < 35 * times[0][1], times


@pytest.mark.parametrize("malformed", [None, "x.example", 7, ["x.example"], {}],
                         ids=["null", "string", "number", "list", "empty_object"])
@pytest.mark.parametrize("violation_first", [True, False], ids=["violation_first", "malformed_first"])
def test_a_sibling_that_is_not_an_object_does_not_hide_a_forwarding_violation(
    tmp_path: Path, malformed: Any, violation_first: bool
) -> None:
    from auditex.rule_assessment import assess_run

    violation = {"DomainName": "partner.example", "AutoForwardEnabled": True}
    rows = [violation, malformed] if violation_first else [malformed, violation]
    result = assess_run(_remote_domain_run(tmp_path, rows), policies=["MS.EXO.1.1v2"])
    assert result["policies"][0]["rule_precheck"]["cell"] == "flag_bad"
    section = result["projection"]["sections"]["remote_domains"]
    assert section["status"] == "not_collected"
    assert section["rule_view"] == "adapter"


@pytest.mark.parametrize("malformed", [None, "x.example", 7, ["x.example"]], ids=["null", "string", "number", "list"])
def test_a_sibling_that_is_not_an_object_among_clear_rows_reads_not_assessed_with_the_gap(
    tmp_path: Path, malformed: Any
) -> None:
    from auditex.rule_assessment import assess_run

    rows = [{"DomainName": "partner.example", "AutoForwardEnabled": False}, malformed]
    result = assess_run(_remote_domain_run(tmp_path, rows), policies=["MS.EXO.1.1v2"])
    assert result["policies"][0]["rule_precheck"]["cell"] == "flag_unusable"
    assert result["projection"]["sections"]["remote_domains"]["rule_view"] == "adapter"


@pytest.mark.parametrize("global_first", [False, True], ids=["other_first", "global_first"])
def test_a_conflicting_global_administrator_role_definition_row_is_never_hidden(global_first: bool) -> None:
    payloads = _admin_payloads()
    definitions = payloads["identity"]["roleDefinitions"]["value"]
    ga = next(row for row in definitions if row["displayName"] == "Global Administrator")
    custom = {**ga, "id": "11111111-2222-4333-8444-555555555555", "displayName": "Global Administrator"}
    other = {**custom, "displayName": "Helpdesk Administrator"}
    definitions.extend([custom, other] if global_first else [other, custom])
    payloads["identity"]["roleAssignments"]["value"][0]["roleDefinitionId"] = custom["id"]
    snapshot, _findings = _admin_run(payloads)
    admin = next(r for r in snapshot["effective_admin_set"]["records"] if r.get("principal_id") == "effadm-user-01")
    assert admin["global_administrator"] is True


# M365-SUBJECT-DEDUPE: a finding is raised once per subject (the provider id), not once per conflicting row. The read
# stays partial and the evidence may cite every conflicting row, but two rows of one member are one finding.


def _ids_of(findings: list[dict[str, Any]], rule_id: str) -> list[str]:
    return sorted(finding["id"] for finding in findings if finding["rule_id"] == rule_id)


def _conflicting_pair(rows: list[dict[str, Any]], index: int, change: dict[str, Any], changed_first: bool) -> None:
    original = rows[index]
    variant = {**original, **change}
    rows[index : index + 1] = [variant, original] if changed_first else [original, variant]


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
def test_two_conflicting_unregistered_rows_of_a_privileged_member_are_one_mfa_finding(variant_first: bool) -> None:
    payloads = _admin_payloads()
    rows = payloads["auth_methods"]["userRegistrationDetails"]["value"]
    # The Exchange Administrator guest: privileged, but not a Global Administrator (those have their own rule).
    rows.append({"id": "effadm-guest-01", "userPrincipalName": "fran.partner@fabrikam.example", "isMfaRegistered": False})
    _conflicting_pair(rows, len(rows) - 1, {"isMfaCapable": False}, variant_first)
    _snapshot_, findings = _admin_run(payloads)
    rule = "identity.privileged_mfa_not_registered"
    assert _ids_of(findings, rule) == ["identity:privileged_mfa_not_registered:effadm-guest-01"]
    finding = next(f for f in findings if f["rule_id"] == rule)
    cited = {ref["record_key"] for ref in finding["evidence_refs"] if ref["artifact_path"].endswith("auth_method_registration_objects.json")}
    assert len(cited) == 2


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
def test_two_conflicting_unregistered_rows_of_a_plain_member_are_one_mfa_finding(variant_first: bool) -> None:
    payloads = _admin_payloads()
    rows = payloads["auth_methods"]["userRegistrationDetails"]["value"]
    rows.append({"id": "plain-member-1", "userPrincipalName": "pat.plain@fabrikam.example", "isMfaRegistered": False, "isAdmin": False})
    _conflicting_pair(rows, len(rows) - 1, {"isMfaCapable": False}, variant_first)
    _snapshot_, findings = _admin_run(payloads)
    assert _ids_of(findings, "identity.user_mfa_not_registered") == ["identity:user_mfa_not_registered:plain-member-1"]


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
def test_a_registered_row_beside_an_unregistered_row_of_a_member_still_raises_the_finding_once(variant_first: bool) -> None:
    payloads = _admin_payloads()
    rows = payloads["auth_methods"]["userRegistrationDetails"]["value"]
    rows.append({"id": "plain-member-1", "userPrincipalName": "pat.plain@fabrikam.example", "isMfaRegistered": False, "isAdmin": False})
    _conflicting_pair(rows, len(rows) - 1, {"isMfaRegistered": True}, variant_first)
    _snapshot_, findings = _admin_run(payloads)
    assert _ids_of(findings, "identity.user_mfa_not_registered") == ["identity:user_mfa_not_registered:plain-member-1"]


def _stale_payloads() -> dict[str, Any]:
    payloads = _admin_payloads()
    activity = payloads["identity"]["userSignInActivity"]["value"]
    for user_id in ("effadm-user-04", "plain-member-1"):
        activity.append({"id": user_id, "signInActivity": {"lastSuccessfulSignInDateTime": "2025-01-01T00:00:00Z"}})
    payloads["identity"]["users"]["value"].append({
        "id": "plain-member-1", "displayName": "Pat Plain", "userPrincipalName": "pat.plain@fabrikam.example",
        "accountEnabled": True, "userType": "Member", "createdDateTime": "2024-01-01T00:00:00Z",
    })
    return payloads


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
@pytest.mark.parametrize(
    ("user_id", "rule_id", "finding_id"),
    [
        ("effadm-guest-02", "identity.stale_guest", "identity:stale_guest:effadm-guest-02"),
        ("plain-member-1", "identity.stale_enabled_account", "identity:stale_enabled_account:plain-member-1"),
        ("effadm-user-04", "identity.privileged_stale_account", "identity:privileged_stale_account:effadm-user-04"),
    ],
)
def test_two_conflicting_stale_rows_of_one_account_are_one_finding(
    user_id: str, rule_id: str, finding_id: str, variant_first: bool
) -> None:
    clean_snapshot, clean_findings = _admin_run(_stale_payloads())
    assert _ids_of(clean_findings, rule_id) == [finding_id]
    payloads = _stale_payloads()
    users = payloads["identity"]["users"]["value"]
    index = next(i for i, user in enumerate(users) if user["id"] == user_id)
    _conflicting_pair(users, index, {"displayName": "Renamed in the replay"}, variant_first)
    snapshot, findings = _admin_run(payloads)
    assert _ids_of(findings, rule_id) == [finding_id]
    finding = next(f for f in findings if f["id"] == finding_id)
    cited = {ref["record_key"] for ref in finding["evidence_refs"] if ref["artifact_path"] == "normalized/users.json"}
    assert cited == {record["key"] for record in snapshot["users"]["records"] if record["id"] == user_id}


@pytest.mark.parametrize("annotated_first", [False, True], ids=["plain_first", "annotated_first"])
def test_user_rows_differing_only_in_an_odata_annotation_are_no_conflict(annotated_first: bool) -> None:
    baseline_snapshot, baseline_findings = _admin_run(_admin_payloads())
    payloads = _admin_payloads()
    users = payloads["identity"]["users"]["value"]
    _conflicting_pair(users, 0, {"@odata.type": "#microsoft.graph.user"}, annotated_first)
    snapshot, findings = _admin_run(payloads)
    assert snapshot["users"] == baseline_snapshot["users"]
    coverage = _coverage(snapshot, "identity.users")
    assert coverage["complete"] is True
    assert not [issue for issue in coverage["issues"] if issue["code"] == "conflicting_rows"]
    assert [finding["id"] for finding in findings] == [finding["id"] for finding in baseline_findings]


@pytest.mark.parametrize("annotated_first", [False, True], ids=["plain_first", "annotated_first"])
def test_an_annotation_does_not_hide_a_real_conflict_nor_inflate_its_count(annotated_first: bool) -> None:
    payloads = _admin_payloads()
    users = payloads["identity"]["users"]["value"]
    plain = users[0]
    annotated = {"@odata.type": "#microsoft.graph.user", **plain}
    other = {**plain, "displayName": "Someone else"}
    users[0:1] = [annotated, plain, other] if annotated_first else [other, plain, annotated]
    snapshot, _findings = _admin_run(payloads)
    assert {"code": "conflicting_rows", "field": "id", "conflicting_ids": 1, "conflicting_rows": 2} in _coverage(
        snapshot, "identity.users"
    )["issues"]


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
def test_two_conflicting_rows_of_one_application_raise_each_credential_finding_once(variant_first: bool) -> None:
    expired = {"end_date_time": "2025-01-01T00:00:00Z", "display_name": "old secret"}
    row = {"id": "app-1", "display_name": "Payroll", "app_id": "a-1", "password_credentials": [expired]}
    rows = [row]
    _conflicting_pair(rows, 0, {"display_name": "Payroll (renamed)"}, variant_first)
    snapshot, findings = _admin_run({"app_credentials": {"applicationCredentials": {"value": rows}}})
    assert _ids_of(findings, "app_credentials.secret_expired") == ["app_credentials:app-1:secret_expired"]
    finding = next(f for f in findings if f["rule_id"] == "app_credentials.secret_expired")
    keys = {record["key"] for record in snapshot["application_credential_objects"]["records"]}
    cited = {ref["record_key"] for ref in finding["evidence_refs"] if ref["artifact_path"].endswith("application_credential_objects.json")}
    assert len(keys) == 2 and cited == keys


@pytest.mark.parametrize("variant_first", [False, True], ids=["original_first", "variant_first"])
def test_two_conflicting_rows_of_a_privileged_service_principal_are_one_finding(variant_first: bool) -> None:
    payloads = _admin_payloads()
    principals = payloads["identity"]["servicePrincipals"]["value"]
    index = next(i for i, row in enumerate(principals) if row["id"] == "effadm-sp-01")
    _conflicting_pair(principals, index, {"displayName": "Renamed in the replay"}, variant_first)
    snapshot, findings = _admin_run(payloads)
    assert _ids_of(findings, "identity.service_principal_privileged_role") == [
        "identity:service_principal_privileged_role:effadm-sp-01"
    ]
    finding = next(f for f in findings if f["rule_id"] == "identity.service_principal_privileged_role")
    keys = {record["key"] for record in snapshot["service_principals"]["records"] if record["id"] == "effadm-sp-01"}
    cited = {ref["record_key"] for ref in finding["evidence_refs"] if ref["artifact_path"] == "normalized/service_principals.json"}
    assert len(keys) == 2 and cited == keys
