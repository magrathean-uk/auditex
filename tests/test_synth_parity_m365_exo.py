"""Parity builders for the EXO, DNS and Security Suite sections: determinism, typing, boundary reach and the two views."""
from __future__ import annotations

import copy
import importlib
import json
import logging
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from synth_tenants.parity import m365_exo, m365_security, model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

SPEC = json.loads((REPO / "scripts/synth_tenants/specs/parity-small.json").read_text(encoding="utf-8"))["specs"][0]
RULES = json.loads((REPO / "configs/scuba-value-rules.json").read_text(encoding="utf-8"))["policies"]
MANUAL = "MS.SECURITYSUITE.5.2v1"
POLICIES = sorted(p for p in RULES if p.startswith(("MS.EXO.", "MS.SECURITYSUITE.")) and p != MANUAL)
MINE = {*m365_exo.EXO_SECTIONS, *m365_security.SECURITY_SECTIONS}
# Both paths read the sharing policy (57397358), so a clean tenant shows no lane B difference at all.
EXPORT_WITHHELD: set[str] = set()


@pytest.fixture(scope="module")
def m365_pools() -> pools.Pools:
    return pools.load_pools("m365")


@pytest.fixture(scope="module")
def spec():
    return parse_parity_spec(SPEC)


def test_builders_register_and_cover_the_33_policies() -> None:
    assert "m365_exo" in model.load_builders() and "m365_security" in model.load_builders()
    registered = {entry.section for entry in model.REGISTRY.entries("m365")}
    needed = {s for p in POLICIES for s in RULES[p]["sections"]} - {"scuba_config"}
    assert len(POLICIES) == 33 and needed <= registered and MINE <= registered
    assert {p for p in RULES if p.startswith(("MS.EXO.", "MS.SECURITYSUITE."))} == set(POLICIES) | {MANUAL}
    assert RULES[MANUAL]["kind"] == "manual_only"


def test_operation_table_matches_the_defender_adapters() -> None:
    defender = importlib.import_module("auditex.scuba_adapters_defender")
    expected = {s: name for s, (name, _) in {**defender.SECTION_KEYS, **defender.IPPS_SECTION_KEYS}.items()}
    assert m365_security.OPERATIONS == expected


def test_models_are_byte_identical_and_clean_tenants_keep_their_types(spec, m365_pools) -> None:
    first = [model.build_model(spec, i, m365_pools) for i in range(30)]
    assert [m.line() for m in first] == [model.build_model(spec, i, m365_pools).line() for i in range(30)]
    for tenant in (m for m in first if m.clean):
        assert MINE <= set(tenant.sections) | set(m365_security.DEFENDER_ONLY)
        for name in m365_security.LICENCE_SECTIONS:
            assert isinstance(tenant.sections[name], bool)
        for name, rows in tenant.sections.items():
            # only this slice's sections: other builders (AAD, collaboration) hold their own shapes
            if name in m365_security.LICENCE_SECTIONS or name not in MINE | set(m365_security.DEFENDER_ONLY):
                continue
            assert isinstance(rows, list) and all(isinstance(r, dict) for r in rows), name
            assert all(isinstance(r.get(k), str) for r in rows for k in m365_exo.IDENTITY_KEYS if k in r), name


def test_boundary_draws_reach_the_new_sections(spec, m365_pools) -> None:
    # boundary draws land in one or two focus sections per tenant, so this takes a wider index range
    wide = parse_parity_spec({**SPEC, "count": 600})
    models = [model.build_model(wide, i, m365_pools) for i in range(600)]
    hits = {(d["section"], d["mutator"]) for m in models if not m.clean for d in m.draws if d["origin"] == "boundary"}
    assert {s for s, _ in hits} >= {"spf_records", "dmarc_records", "anti_phish_policies", "protection_alerts"}
    assert len({mutator for _, mutator in hits}) >= 8
    # a licence flag is only ever a boolean: the sample derives it from collector operations, which hold no junk
    assert all(isinstance(m.sections[n], bool) for m in models for n in m365_security.LICENCE_SECTIONS if n in m.sections)


def test_without_licences_the_defender_sections_are_absent_and_the_dlp_lists_empty(spec, m365_pools) -> None:
    clean = next(model.build_model(spec, i, m365_pools) for i in range(0, 100, 5))
    sections = _unlicensed(clean.sections)
    sample = m365_security.sample_view(sections)["exchange_policy"]
    for name in ("atpPolicyForO365", "atpProtectionPolicyRules", "dlpCompliancePolicies", "dlpComplianceRules"):
        assert sample[name]["error_class"] == "license_required" and sample[name]["value"] == []
    assert sample["dlpLicense"]["value"] == [{"Count": 0}]
    assert not set(m365_security.DEFENDER_ONLY) & m365_security.export_view(sections).keys()


def _unlicensed(sections: dict) -> dict:
    sections = copy.deepcopy(sections)
    sections.update(defender_license=False, defender_dlp_license=False, dlp_compliance_policies=[], dlp_compliance_rules=[])
    for name in m365_security.DEFENDER_ONLY:
        sections.pop(name, None)
    return sections


def _lane_b(tmp: Path, sections: dict) -> dict:
    """Replay the sample view offline, assess the run and the export view, and return both per-policy verdicts.

    Logging is silenced for the replay only: left disabled, it empties caplog for every later test on the worker."""
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        return _lane_b_quiet(tmp, sections)
    finally:
        logging.disable(previous)


@pytest.mark.parametrize("level", [logging.NOTSET, logging.WARNING])
@pytest.mark.parametrize("fails", [False, True])
def test_lane_b_restores_logging_threshold(tmp_path, monkeypatch, level, fails) -> None:
    def quiet(*_args):
        assert logging.root.manager.disable == logging.CRITICAL
        if fails:
            raise ValueError("synthetic replay failure")
        return {}

    monkeypatch.setitem(globals(), "_lane_b_quiet", quiet)
    previous = logging.root.manager.disable
    logging.disable(level)
    try:
        if fails:
            with pytest.raises(ValueError, match="synthetic replay failure"):
                _lane_b(tmp_path, {})
        else:
            assert _lane_b(tmp_path, {}) == {}
        assert logging.root.manager.disable == level
    finally:
        logging.disable(previous)


def _view_verdicts(document: dict) -> dict:
    rows = document["policies"]
    assert Counter(row["policy_id"] for row in rows) == Counter([*POLICIES, MANUAL]), "unexpected parity policy IDs"
    out = {}
    for record in rows:
        claim = next(c for c in record["claims"] if c["id"] == "requirement_met")
        status = (claim["status"], claim["value"])
        if record["policy_id"] == MANUAL:
            assert record["rule_precheck"]["cell"] == "manual_check"
            assert record["rule_precheck"]["reason_code"] == "data_unavailable_manual_check"
            assert status == ("unknown", None)
        else:
            out[record["policy_id"]] = status
    return out


@pytest.mark.parametrize("change", ["reordered", "missing_manual", "extra", "duplicate_first", "duplicate_last"])
def test_parity_view_requires_exactly_the_scored_and_manual_rows(change) -> None:
    scored = [{"policy_id": policy, "claims": [{"id": "requirement_met", "status": "confirmed", "value": True}]}
              for policy in POLICIES]
    manual = {"policy_id": MANUAL, "claims": [{"id": "requirement_met", "status": "unknown", "value": None}],
              "rule_precheck": {"cell": "manual_check", "reason_code": "data_unavailable_manual_check"}}
    conflict = {**scored[0], "claims": [{"id": "requirement_met", "status": "confirmed", "value": False}]}
    rows = {
        "reordered": [manual, *reversed(scored)],
        "missing_manual": scored,
        "extra": [*scored, manual, {**scored[0], "policy_id": "MS.EXO.999.9v1"}],
        "duplicate_first": [conflict, *scored, manual],
        "duplicate_last": [*scored, manual, conflict],
    }[change]
    if change == "reordered":
        assert _view_verdicts({"policies": rows}) == {policy: ("confirmed", True) for policy in POLICIES}
    else:
        with pytest.raises(AssertionError, match="unexpected parity policy IDs"):
            _view_verdicts({"policies": rows})


def _lane_b_quiet(tmp: Path, sections: dict) -> dict:
    from auditex import scuba_projection as projection
    from auditex import scubagear_export as export
    from auditex.rule_assessment import assess_run, assess_scubagear_export
    from azure_tenant_audit import cli

    sample = json.loads((REPO / "examples/demo_tenant/demo_tenant.json").read_text(encoding="utf-8"))
    for key, value in m365_exo.merge_views(m365_exo.sample_view(sections), m365_security.sample_view(sections)).items():
        sample.setdefault(key, {}).update(value)
    (tmp / "sample.json").write_text(json.dumps(sample), encoding="utf-8")
    assert cli.main([
        "--offline", "--as-of", "2026-11-25", "--sample", str(tmp / "sample.json"),
        "--tenant-name", "synth", "--run-name", "r", "--out", str(tmp / "runs"),
    ]) == 0
    run = tmp / "runs" / "synth-r"
    assert json.loads((run / "validation.json").read_text(encoding="utf-8"))["valid"] is True
    exported = m365_exo.merge_views(m365_exo.export_view(sections), m365_security.export_view(sections))
    export_path = tmp / "export.json"
    export_path.write_text(json.dumps(exported), encoding="utf-8")
    reports = {
        "sample": projection.project_run(run, redact=False).report["sections"],
        "export": export.project_export(export.load_export(export_path), {
            p: RULES[p] for p in POLICIES}, redact=False)[0].report["sections"],
    }

    return {
        "sample": _view_verdicts(assess_run(run, policies=[*POLICIES, MANUAL])),
        "export": _view_verdicts(assess_scubagear_export(export_path, tmp / "out", policies=[*POLICIES, MANUAL])),
        "reports": reports,
    }


def test_clean_tenants_replay_to_a_valid_bundle_and_both_views_agree(tmp_path, spec, m365_pools) -> None:
    clean = [model.build_model(spec, i, m365_pools) for i in (0, 5, 10)]
    cases = [(f"t{m.index}", m.sections) for m in clean] + [("unlicensed", _unlicensed(clean[0].sections))]
    shaped = [s for s in MINE if s in {"accepted_domains", "dkim_config", "dkim_records", "dmarc_records", "org_config",
                                       "spf_records", "transport_config"}]
    for name, sections in cases:
        (tmp_path / name).mkdir()
        result = _lane_b(tmp_path / name, sections)
        differing = {p for p in POLICIES if result["sample"][p] != result["export"][p]}
        assert differing <= EXPORT_WITHHELD, (name, sorted(differing))
        for section in shaped:  # the sections with pack shape digests are projected on both paths
            assert result["reports"]["sample"][section]["status"] == "projected", (name, section)
            assert result["reports"]["export"][section]["status"] == "projected", (name, section)


def test_preset_rules_have_their_policies_and_junk_sections_are_export_only() -> None:
    from synth_tenants.parity import m365_exo as exo
    from synth_tenants.parity import m365_security as sec
    from synth_tenants.parity import model as pmodel
    from synth_tenants.parity.pools import load_pools
    from synth_tenants.spec import parse_parity_spec
    spec = parse_parity_spec({"family": "parity", "seed": 3, "provider": "m365", "count": 20, "as_of": "2026-11-25",
                              "mix": {"pool": 0.0, "default": 1.0, "boundary": 0.0}})
    pools = load_pools("m365")
    tied = 0
    for index in range(spec.count):
        sections = pmodel.build_model(spec, index, pools).sections
        for rule in sections["protection_policy_rules"]:
            for section, (link, _number, kind) in sec.PRESET_POLICIES.items():
                if kind == "eop":
                    assert [p["Identity"] for p in sections[section]].count(rule[link]) == 1
                    tied += 1
        assert exo.export_only(sections) == [] and sec.export_only(sections) == []
    assert tied
    assert exo.export_only({"transport_rule": None, "remote_domains": [1], "accepted_domains": []}) == [
        "remote_domains", "transport_rule"]


def test_rows_of_the_wrong_type_or_missing_a_property_are_export_only() -> None:
    good = {"spf_records": [{"domain": "a.example", "compliant": True, "message": "ok", "rdata": ["v=spf1 -all"]}],
            "remote_domains": [{"DomainName": "*", "AutoForwardEnabled": False}]}
    assert m365_exo.export_only(good) == []
    bad = copy.deepcopy(good)
    bad["spf_records"][0]["compliant"] = "true"
    del bad["remote_domains"][0]["AutoForwardEnabled"]
    assert m365_exo.export_only(bad) == ["remote_domains", "spf_records"]


def test_a_defender_licence_whose_operations_cannot_be_written_is_export_only() -> None:
    held = {"defender_license": True, "atp_policy_for_o365": None, "atp_policy_rules": []}
    assert m365_security.export_only(held) == ["atp_policy_for_o365", "defender_license"]
    assert m365_security.export_only({**held, "atp_policy_for_o365": [{"Identity": "Default"}]}) == []
    assert m365_security.export_only({"defender_license": False}) == []


def test_dns_domains_are_text_and_accepted_rows_stay_readable_across_boundary_tenants(m365_pools) -> None:
    """Boundary draws may break a row, but never into a non-text domain or an accepted row the sample cannot hold."""
    wide = parse_parity_spec({**SPEC, "count": 400, "mix": {"pool": 0.2, "default": 0.2, "boundary": 0.6}})
    seen = 0
    for index in range(wide.count):
        sections = model.build_model(wide, index, m365_pools).sections
        for name in m365_exo.DNS_SECTIONS:
            rows = sections.get(name)
            if isinstance(rows, list):
                assert all(isinstance(r["domain"], str) for r in rows if isinstance(r, dict) and "domain" in r), (index, name)
        accepted = sections.get("accepted_domains")
        if isinstance(accepted, list) and accepted:
            seen += 1
            assert all(isinstance(r, dict) and r.get("DomainName") and r.get("Name") for r in accepted), index
            assert len({r["Name"] for r in accepted}) == len(accepted), index
    assert seen


def test_keep_domains_and_accepted_rows_repair_only_the_broken_leaves() -> None:
    defaults = ["a.example", "b.example"]
    rows = [{"domain": None, "rdata": []}, {"domain": 5}, {"domain": "c.example"}, {"rdata": []}, "junk"]
    kept = m365_exo.keep_domains(rows, defaults, "domain")
    assert [r.get("domain") if isinstance(r, dict) else r for r in kept] == ["a.example", "b.example", "c.example", None, "junk"]
    assert m365_exo.keep_domains(None, defaults, "domain") is None
    fixed = m365_exo.keep_accepted_rows(
        [{"DomainName": None, "Name": "x"}, {"Name": "x"}, {"DomainName": "y", "Name": ""}, {"DomainName": "z", "Name": "z"}],
        defaults)
    assert all(r["DomainName"] and r["Name"] for r in fixed) and len({r["Name"] for r in fixed}) == 4
    assert [r["DomainName"] for r in fixed] == ["x", "x", "y", "z"]
    assert m365_exo.keep_accepted_rows([], defaults) == []


def test_a_sharing_entry_exchange_never_writes_is_export_only() -> None:
    # F1 lane B: the export withholds an entry outside <domain>:<action> (7facd9a8) while the sample read it.
    good = {"sharing_policy": [{"Name": "Default Sharing Policy",
                                "Domains": ["Anonymous:CalendarSharingFreeBusyReviewer",
                                            "*.partner.example:CalendarSharingFreeBusyDetail, ContactsSharing"]}]}
    assert m365_exo.export_only(good) == []
    for entry in ("*:CalendarSharing", "domain1", "domain1:ContactsSharing", "*:", "*:ContactsSharing, ContactsSharing"):
        bad = copy.deepcopy(good)
        bad["sharing_policy"][0]["Domains"].append(entry)
        assert m365_exo.export_only(bad) == ["sharing_policy"], entry


def test_an_empty_remote_domain_read_is_export_only() -> None:
    assert m365_exo.export_only({"remote_domains": []}) == ["remote_domains"]
    assert m365_exo.export_only({"transport_rule": []}) == []
