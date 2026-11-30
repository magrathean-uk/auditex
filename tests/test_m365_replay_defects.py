"""M365-REPLAY-DEFECTS: three Microsoft 365 defects the SCuBA parity pilot found on unusual input.

1. A list that repeats a row (``acceptedDomains`` with one ``DomainName`` twice) wrote two records with one key and the
   bundle failed ``duplicate_record_key``. Identical repeats collapse; distinct rows sharing a key are kept apart by
   their content, never by their place in the list.
2. Two findings could share one id (the Teams federation finding is named after the policy it reads), failing
   ``duplicate_finding_ids``. Finding ids are unique and do not depend on row order.
3. A malformed remote domain row raised ``ValueError`` at ``remote_domains.detail`` instead of reading not assessed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import cli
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


def test_federation_rows_sharing_an_identity_but_differing_give_unique_ids_whatever_the_order() -> None:
    open_consumer = {**FEDERATION, "AllowTeamsConsumer": True}
    forward = _finding_ids(_teams([FEDERATION, open_consumer]))
    backward = _finding_ids(_teams([open_consumer, FEDERATION]))
    assert len(forward) == len(set(forward)) == 2
    assert sorted(forward) == sorted(backward)


def _saved_snapshot(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A snapshot as an older run wrote it: the federation records still share one key and id."""
    snapshot = _snapshot(_teams([FEDERATION]))
    record = snapshot["teams_policy_objects"]["records"][0]
    snapshot["teams_policy_objects"]["records"] = [{**record, **row} for row in rows]
    return snapshot


def test_findings_over_colliding_saved_records_get_unique_ids_whatever_the_order() -> None:
    rows = [{"allow_teams_consumer": False}, {"allow_teams_consumer": True}]
    forward = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot(rows))]
    backward = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot(rows[::-1]))]
    assert len(forward) == len(set(forward)) == 2
    assert sorted(forward) == sorted(backward)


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
