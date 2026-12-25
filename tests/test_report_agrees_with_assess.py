"""The baseline section of the report and ``auditex assess`` judge the same DNS answers (F-442 and what a second look found).

Both paths start here from one stub resolver: the posture collector, normalisation, findings and the shipped mappings on
one side, the value rules on the raw records of the same payload on the other. Synthetic domains only.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit.baselines import build_baseline_alignment, rule_inputs_gap
from azure_tenant_audit.collectors.dns_posture import DnsPostureCollector
from azure_tenant_audit.dns_lookup import DnsAnswer, parse_dmarc, parse_spf
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.value_rules import assess

OWN, INITIAL, ROUTING = "contoso.example", "contoso.onmicrosoft.com", "contoso.mail.onmicrosoft.com"
SPF = "v=spf1 include:spf.protection.outlook.com -all"
RUA = "rua=mailto:reports@dmarc.cyber.dhs.gov,mailto:d@contoso.example"
RUF = "ruf=mailto:d@contoso.example"
DMARC = f"v=DMARC1; p=reject; {RUA}; {RUF}"
CONTROLS = {"MS.EXO.2.2v3": "spf_records", "MS.EXO.4.1v1": "dmarc_records", "MS.EXO.4.2v1": "dmarc_records", "MS.EXO.4.4v1": "dmarc_records"}
VERDICT = {"pass": "met", "fail": "not_met", "not_assessed": "not_assessed"}


class _Resolver:
    def __init__(self, records: dict[str, list[str]]) -> None:
        self.records = records

    def query_detailed(self, name: str, kind: str) -> DnsAnswer:
        found = self.records.get(name, []) if kind == "TXT" else []
        return DnsAnswer(list(found), "answers" if found else "nxdomain")

    def query(self, name: str, kind: str) -> list[str]:
        return self.query_detailed(name, kind).records


class _Graph:
    def __init__(self, domains: tuple[str, ...], no_mail: tuple[str, ...] = ()) -> None:
        self.rows = [{"id": name, "isVerified": True, "isDefault": index == 0, "authenticationType": "Managed",
                      "supportedServices": ["OfficeCommunicationsOnline"] if name in no_mail else ["Email"]}
                     for index, name in enumerate(domains)]

    def get_all(self, _path: str, params: Any = None) -> list[dict[str, Any]]:
        return self.rows


def _payload(domains: tuple[str, ...], records: dict[str, list[str]], *, no_mail: tuple[str, ...] = (),
             accepted: Any = None) -> dict[str, Any]:
    context = {"client": _Graph(domains, no_mail), "top": 500, "dns_resolver": _Resolver(records), "exchange_accepted_domains": accepted}
    return DnsPostureCollector().run(context).payload


def _report(payload: dict[str, Any]) -> tuple[dict[str, str], list[dict[str, Any]]]:
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads={"dns_posture": payload})
    findings = build_findings([], normalized_snapshot=snapshot)
    ledger = [{"collector": "dns_posture", "coverage_status": "complete"}]
    alignment = build_baseline_alignment(findings, normalized_snapshot=snapshot, coverage_ledger=ledger)
    return {row["control_id"]: row["status"] for row in alignment["frameworks"]["cisa_scuba"]["controls"]}, findings


def _assessed(payload: dict[str, Any]) -> dict[str, str]:
    return {policy: assess(policy, {section: payload[section]["value"]})["verdict"] for policy, section in CONTROLS.items()}


def _zone(domain: str, spf: str | None = SPF, dmarc: str | None = DMARC) -> dict[str, list[str]]:
    return {**({domain: [spf]} if spf else {}), **({f"_dmarc.{domain}": [dmarc]} if dmarc else {})}


CASES = {
    "all good": ((OWN,), _zone(OWN)),
    "initial domain alone, no DMARC": ((INITIAL,), _zone(INITIAL, dmarc=None)),
    "initial domain alone, no SPF": ((INITIAL,), _zone(INITIAL, spf=None)),
    "initial domain alone, all good": ((INITIAL,), _zone(INITIAL)),
    "initial domain without DMARC beside a good one": ((OWN, INITIAL), {**_zone(OWN), **_zone(INITIAL, dmarc=None)}),
    "mail routing domain beside a good one": ((OWN, ROUTING), {**_zone(OWN), **_zone(ROUTING, dmarc=None)}),
    "SPF version without a space": ((OWN,), _zone(OWN, spf="v=spf1include:spf.protection.outlook.com -all")),
    "SPF version 10": ((OWN,), _zone(OWN, spf="v=spf10 mx -all")),
    "SPF version with a comma": ((OWN,), _zone(OWN, spf="v=spf1, mx -all")),
    "SPF after a space": ((OWN,), _zone(OWN, spf=" v=spf1 mx -all")),
    "DMARC version in lower case": ((OWN,), _zone(OWN, dmarc=f"v=dmarc1; p=reject; {RUA}; {RUF}")),
    "no failure report address": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; {RUA}")),
    "no aggregate report address": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; {RUF}")),
    "two policies, reject last": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=none; p=reject; {RUA}; {RUF}")),
    "two policies, none last": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; p=none; {RUA}; {RUF}")),
    "two aggregate lists": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; rua=mailto:x@a.example; {RUA}; {RUF}")),
    "two failure lists": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; {RUA}; ruf=; {RUF}")),
    "initial domain under a parent with a record": ((INITIAL,), {
        **_zone(INITIAL, dmarc=None), "_dmarc.onmicrosoft.com": [f"v=DMARC1; p=reject; sp=reject; {RUA}; {RUF}"]}),
    "only the CISA address for reports": ((OWN,), _zone(
        OWN, dmarc="v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov; ruf=mailto:reports@dmarc.cyber.dhs.gov")),
    "only the CISA address for aggregate reports": ((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov; {RUF}")),
    "subdomain with an ignored record under a good parent": ((OWN, "sub.contoso.example"), {
        **_zone(OWN), "sub.contoso.example": [SPF], "_dmarc.sub.contoso.example": ["v=dmarc1; p=none"]}),
    "subdomain without the semicolon under a good parent": ((OWN, "sub.contoso.example"), {
        **_zone(OWN), "sub.contoso.example": [SPF], "_dmarc.sub.contoso.example": ["v=DMARC1 p=none; rua=mailto:d@contoso.example"]}),
    "inherited, two subdomain policies": (("sub.contoso.example",), {
        "sub.contoso.example": [SPF], "_dmarc.contoso.example": [f"v=DMARC1; p=reject; sp=none; sp=reject; {RUA}; {RUF}"]}),
}


@pytest.mark.parametrize("name", CASES)
def test_the_report_and_assess_give_one_answer(name: str) -> None:
    payload = _payload(*CASES[name])
    controls, _ = _report(payload)

    assert {policy: VERDICT[controls[policy]] for policy in CONTROLS} == _assessed(payload)


@pytest.mark.parametrize(("zone", "policy", "assessed"), [
    # RFC 7208 section 4.6.1: names are case-insensitive. ScubaGear compares the version as written.
    (_zone(OWN, spf="V=SPF1 -all"), "MS.EXO.2.2v3", "not_met"),
    # RFC 7489 section 6.4 allows white space around "=". ScubaGear does not find such a record.
    (_zone(OWN, dmarc=f"v = DMARC1; p=reject; {RUA}; {RUF}"), "MS.EXO.4.2v1", "not_assessed"),
    # RFC 7489 section 6.3: a syntax error in the rest of the record is ignored.
    (_zone(OWN, dmarc=f"v=DMARC1; p=reject; junk; {RUA}; {RUF}"), "MS.EXO.4.2v1", "not_assessed"),
    # ScubaGear wants two aggregate addresses, CISA's and the agency's. Outside US agencies one contact is enough.
    (_zone(OWN, dmarc=f"v=DMARC1; p=reject; rua=mailto:d@contoso.example; {RUF}"), "MS.EXO.4.4v1", "not_met"),
    # RFC 7489 section 6.6.3: receivers discard a record whose version runs on, so the valid one beside it applies.
    ({OWN: [SPF], f"_dmarc.{OWN}": [DMARC, "v=DMARC1 p=none"]}, "MS.EXO.4.2v1", "not_assessed"),
])
def test_the_report_passes_where_assess_is_stricter_than_the_standard(zone: dict[str, list[str]], policy: str, assessed: str) -> None:
    """The known differences. A new one in this direction would be a pass that is not true."""
    payload = _payload((OWN,), zone)

    assert (_report(payload)[0][policy], _assessed(payload)[policy]) == ("pass", assessed)


@pytest.mark.parametrize("records", [
    [f" v=DMARC1; p=reject; {RUA}; {RUF}"],
    [DMARC, "v=dmarc1; p=none"],
])
def test_a_record_that_receivers_ignore_never_helps_a_control_to_pass(records: list[str]) -> None:
    """RFC 7489 section 6.6.3 discards a record that does not begin with ``v=DMARC1``. It shows that somebody meant to
    publish something else, so the report fails the controls where assess leaves them open."""
    payload = _payload((OWN,), {OWN: [SPF], f"_dmarc.{OWN}": records})

    assert {_report(payload)[0][policy] for policy in CONTROLS if policy != "MS.EXO.2.2v3"} == {"fail"}
    assert "met" not in {verdict for policy, verdict in _assessed(payload).items() if policy != "MS.EXO.2.2v3"}


def test_the_finding_for_an_ignored_record_says_that_there_is_one() -> None:
    _, findings = _report(_payload((OWN,), _zone(OWN, dmarc="v=dmarc1; p=reject")))

    (row,) = [row for row in findings if row["rule_id"].startswith("dns_posture.dmarc")]
    assert (row["rule_id"], row["returned_value"]) == ("dns_posture.dmarc_missing", "invalid_record")
    # Nobody looked at the parent domain, and "publish p=none" would weaken a policy that is inherited from it.
    assert "no parent domain" not in row["description"] and "v=DMARC1" in row["description"]
    assert "p=none" not in row["remediation"]
    _, findings = _report(_payload((OWN,), _zone(OWN, dmarc=None)))
    (row,) = [row for row in findings if row["rule_id"].startswith("dns_posture.dmarc")]
    assert "no parent domain" in row["description"] and "invalid_record" not in row["description"]


@pytest.mark.parametrize("rua", ["https://r.example/a", "https://r.example/a,https://s.example/b"])
def test_a_web_address_is_no_contact_for_aggregate_reports(rua: str) -> None:
    """Receivers send reports to ``mailto:`` addresses only (RFC 7489 section 6.2). assess leaves the control open."""
    payload = _payload((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; rua={rua}; {RUF}"))
    controls, findings = _report(payload)

    assert controls["MS.EXO.4.4v1"] == "fail" and _assessed(payload)["MS.EXO.4.4v1"] != "met"
    assert [row["rule_id"] for row in findings if "dmarc" in row["rule_id"]] == ["dns_posture.dmarc_rua_missing"]


def test_an_initial_domain_without_mail_is_judged_only_where_exchange_accepts_mail_for_it() -> None:
    """``assess`` reads the records of the accepted domains, or else of the domains that Graph lists with the Email service."""
    zone = _zone(OWN)
    payload = _payload((OWN, INITIAL), zone, no_mail=(INITIAL,))
    assert {policy: VERDICT[status] for policy, status in _report(payload)[0].items() if policy in CONTROLS} == _assessed(payload)
    assert set(_assessed(payload).values()) == {"met"}

    accepted = {"value": [{"DomainName": name, "IsCoexistenceDomain": False} for name in (OWN, INITIAL)], "status": "ok"}
    payload = _payload((OWN, INITIAL), zone, no_mail=(INITIAL,), accepted=accepted)
    assert {policy: VERDICT[status] for policy, status in _report(payload)[0].items() if policy in CONTROLS} == _assessed(payload)
    assert set(_assessed(payload).values()) == {"not_met"}

    alone = _payload((INITIAL,), {}, no_mail=(INITIAL,))
    assert {_report(alone)[0][policy] for policy in CONTROLS} == {"not_assessed"}


def test_a_mail_routing_domain_alone_leaves_dmarc_unjudged() -> None:
    """It cannot publish DMARC, so nothing was judged: that is no pass. SPF is judged on every domain."""
    controls, findings = _report(_payload((ROUTING,), _zone(ROUTING, dmarc=None)))

    assert [controls[policy] for policy in CONTROLS] == ["pass", "not_assessed", "not_assessed", "not_assessed"]
    assert not [row for row in findings if row["rule_id"].startswith("dns_posture.dmarc")]


def test_records_that_microsoft_runs_for_the_initial_domain_raise_nothing_and_pass_nothing() -> None:
    payload = _payload((INITIAL,), _zone(INITIAL))
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads={"dns_posture": payload})

    assert [row["rule_id"] for row in _report(payload)[1] if row["rule_id"].startswith("dns_posture.")] == []
    for rule in ("dkim_missing", "mta_sts_missing", "tls_rpt_missing", "bimi_logo_insecure"):
        assert rule_inputs_gap(f"dns_posture.{rule}", snapshot) == "no_domain_records", rule


@pytest.mark.parametrize("record", ["v=spf1include:x -all", "v=spf10 mx -all", "v=spf1, mx -all", " v=spf1 -all", "v=spf1\t-all"])
def test_only_the_exact_version_section_makes_an_spf_record(record: str) -> None:
    """RFC 7208 section 4.5: a record begins with ``v=spf1``, followed by a space or the end of the record."""
    assert parse_spf(record) is None


@pytest.mark.parametrize("address", ["d@contoso.example", "https://reports.contoso.example/ruf", "mailto:nobody"])
def test_the_finding_for_a_missing_failure_report_address_names_the_domain(address: str) -> None:
    """Receivers send reports to ``mailto:`` addresses only (RFC 7489 section 6.2)."""
    _, findings = _report(_payload((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; {RUA}; ruf={address}")))

    (row,) = [row for row in findings if row["rule_id"].startswith("dns_posture.dmarc")]
    assert (row["rule_id"], row["severity"], row["affected_objects"]) == ("dns_posture.dmarc_ruf_missing", "low", [OWN])
    assert row["remediation"] and row["impact"] and row["expected_value"]


def test_a_duplicated_tag_raises_no_finding_about_its_value() -> None:
    for tags in (f"p=reject; p=none; {RUA}; {RUF}", f"p=reject; {RUA}; rua=bad; {RUF}", f"p=reject; pct=100; pct=10; {RUA}; {RUF}"):
        _, findings = _report(_payload((OWN,), _zone(OWN, dmarc=f"v=DMARC1; {tags}")))
        assert [row["rule_id"] for row in findings if row["rule_id"].startswith("dns_posture.dmarc")] == [], tags


def test_an_unusable_report_address_raises_one_finding() -> None:
    payload = _payload((OWN,), _zone(OWN, dmarc=f"v=DMARC1; p=reject; rua=d@contoso.example; {RUF}"))
    controls, findings = _report(payload)

    assert [row["rule_id"] for row in findings if "dmarc" in row["rule_id"]] == ["dns_posture.dmarc_rua_invalid"]
    assert controls["MS.EXO.4.4v1"] == "fail"


@pytest.mark.parametrize("sample", ["demo_tenant.json", "demo_tenant_remediated.json"])
def test_the_demo_tenant_holds_what_the_collector_would_have_read(sample: str) -> None:
    rows = json.loads((Path(__file__).resolve().parents[1] / "examples" / "demo_tenant" / sample).read_text(encoding="utf-8"))
    published = [row["dmarc"] for row in rows["dns_posture"]["domainPosture"]["value"] if row["dmarc"].get("record")]

    assert published
    for section in published:
        parsed = parse_dmarc(section["record"])
        assert {key: section[key] for key in ("policy", "pct", "aggregate_addresses", "aggregate_addresses_invalid")} == {
            key: parsed[key] for key in ("policy", "pct", "aggregate_addresses", "aggregate_addresses_invalid")}
