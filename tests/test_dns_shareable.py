"""DNS-SHAREABLE: DNS posture reaches a shareable export or a customer pack only as pseudonymised domain ids and
fixed-vocabulary predicates.

A DMARC record names report mailboxes and an SPF record names the domains and addresses allowed to send; the posture's
domain, query names and the ids derived from them name the domain. The local report keeps the public TXT text; the
shareable, customer-pack and explainer profiles show allow-listed predicates computed from parsed values, mark a
wrong-typed or unreadable value ``unusable`` and pseudonymise every DNS name.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from azure_tenant_audit.dns_lookup import parse_dmarc
from azure_tenant_audit.dns_shareable import shareable_dns_record
from azure_tenant_audit.output_redaction import (
    PROFILE_CUSTOMER_PACK,
    PROFILE_EXPLAINER,
    PROFILE_LOCAL,
    RedactionContext,
    redact_output,
)

ROOT = Path(__file__).resolve().parents[1]
GOOGLE_SAMPLE = ROOT / "examples" / "google_workspace_sample.json"
M365_SAMPLE = ROOT / "examples" / "demo_tenant" / "demo_tenant.json"

MAILBOX_LOCAL = "zq-dmarc-reports"
MAILBOX_DOMAIN = "acme-synth.test"
MAILBOX = f"{MAILBOX_LOCAL}@{MAILBOX_DOMAIN}"
SPF_INCLUDE = "mail.zqsender-synth.test"
SPF_IP = "203.0.113.97"
DMARC = (f"v=DMARC1; p=reject; sp=quarantine; rua=mailto:{MAILBOX},mailto:reports@dmarc.cyber.dhs.gov; "
         f"ruf=mailto:{MAILBOX}")
SPF = f"v=spf1 include:_spf.google.com include:{SPF_INCLUDE} ip4:{SPF_IP} -all"
DKIM = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADzqsynthkey"
# Posture domains planted only in DNS posture rows, and a DNS name planted only in a DMARC query_domain.
GOOGLE_DOMAIN = "zq-posture-google.test"
GOOGLE_ALIAS = "zq-alias-google.test"
GOOGLE_DERIVED = "zq-derived-google.test"
GOOGLE_DUPLICATE = "zq-posture-duplicate.test"
GOOGLE_UNANSWERED = "zq-posture-unanswered.test"
DERIVED_QUERY = "_dmarc.zq-derived-receiver.test"
M365_DOMAIN = "zq-posture-m365.test"
M365_PCT_DOMAIN = "zq-pct-m365.test"
# Posture domains of every shape a DNS-derived id must never carry: internationalised, punycode, single-label,
# URL-shaped and with a trailing dot. Each has its own ASCII marker so an escaped spelling is still caught.
SHAPES = ("zq-idn-büro-{}.test", "xn--zq-puny-{}-6qa.test", "zq-single-{}", "https://zq-url-{}.test/private",
          "zq-dots-{}.test.", "https://zq-urlrule-{}.test/path:spf_missing:zq-private-tail")
# Text that must not appear in any shareable file: the mailbox in every spelling, the record text and what it names
# (the rule title "DMARC rua= URI list ..." is product text, so the tag is matched with its value).
NEEDLES = (MAILBOX_LOCAL, MAILBOX_DOMAIN, "v=DMARC1", "rua=mailto", "v=spf1", SPF_INCLUDE, SPF_IP, "DKIM1", "zqsynthkey",
           "_dmarc.", "zq-posture-", "zq-alias-", "zq-derived-", "zq-pct-", "zq-idn-", "büro", "zq-puny-", "zq-single-",
           "zq-url-", "zq-dots-", "zq-urlrule-", "zq-private-tail")
FORMATS = ("json", "md", "csv", "html", "sarif", "oscal")
PSEUDONYM = re.compile(r"Id [0-9a-f]{16}")


def _hits(root: Path) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            data = path.read_bytes().lower()
            found = [needle for needle in NEEDLES if needle.lower().encode() in data]
            if found:
                hits[str(path.relative_to(root))] = found
    return hits


def _google_posture(domain: str = "example.com") -> dict:
    return {
        "domain": domain, "isPrimary": True, "resolver_error": None,
        "spf": {"present": True, "all_qualifier": "-", "mechanisms": SPF.split()[1:], "raw": SPF,
                "multiple_records": False, "records": [SPF]},
        "dmarc": {"present": True, "policy": "reject", "subdomain_policy": "quarantine", "pct": 100,
                  "pct_partial": False, "aggregate_addresses": [f"mailto:{MAILBOX}", "mailto:reports@dmarc.cyber.dhs.gov"],
                  "aggregate_addresses_invalid": [], "forensic_addresses": [f"mailto:{MAILBOX}"],
                  "forensic_addresses_invalid": [], "raw": DMARC, "multiple_records": False,
                  "query_name": f"_dmarc.{domain}", "inherited": False, "records": [DMARC]},
        "dkim": {"selectors_present": ["google"], "selectors_missing": [], "selectors": {"google": [DKIM]}},
    }


def _exports(run_dir: Path, tmp_path: Path) -> tuple[Path, Path]:
    from auditex.cli import run_exporter, verify_customer_pack, write_customer_pack

    exports = tmp_path / "exports"
    for format_name in FORMATS:
        run_exporter(name=format_name, run_dir=str(run_dir), output_path=str(exports / f"export.{format_name}"))
    pack = tmp_path / "pack"
    write_customer_pack(str(run_dir), str(pack))
    verified = verify_customer_pack(str(pack))
    assert verified["valid"] is True, verified
    assert len(list(exports.iterdir())) == 6 and any(pack.rglob("*.json"))
    return exports, pack


def test_google_dns_posture_reaches_shareable_exports_and_the_pack_only_as_pseudonyms_and_predicates(
    tmp_path: Path,
) -> None:
    from auditex import cli as auditex_cli
    from auditex.reporting import render_report

    sample = json.loads(GOOGLE_SAMPLE.read_text(encoding="utf-8"))
    sample["google_dns_posture"]["domainPosture"]["value"] = [
        _google_posture(GOOGLE_DOMAIN),
        # A wrong-typed DMARC section on an alias row (no mapping-valued sibling).
        {"domain": GOOGLE_ALIAS, "alias": True, "resolver_error": False, "dmarc": DMARC},
        # An input-supplied query_domain in place of query_name.
        {"domain": GOOGLE_DERIVED, "alias": True, "resolver_error": False,
         "dmarc": {"present": True, "policy": "reject", "raw": DMARC, "query_domain": DERIVED_QUERY}},
        # Monitor-only DMARC on every domain shape, so each yields a finding whose id derives from the domain.
        *({"domain": shape.format("google"), "alias": True, "resolver_error": False,
           "dmarc": {"present": True, "policy": "none", "raw": "v=DMARC1; p=none"}} for shape in SHAPES),
        # A record that gives a tag twice: its finding is not named after a DNS rule.
        {"domain": GOOGLE_DUPLICATE, "alias": True, "resolver_error": False,
         "dmarc": {"present": True, "policy": "reject", "duplicate_tags": ["p"], "raw": "v=DMARC1; p=none; p=reject"}},
        # A domain without an answer: its read has a row in the call ledger.
        {"domain": GOOGLE_UNANSWERED, "alias": True, "resolver_error": "DNS resolver could not answer."},
    ]
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    assert auditex_cli.main([
        "google", "run", "--offline", "--sample", str(path), "--domain", "example.com", "--customer-id", "my_customer",
        "--tenant-name", "Example", "--run-name", "dns", "--out", str(tmp_path / "out"),
    ]) in (0, 1)
    run_dir = tmp_path / "out" / "Example-dns"

    exports, pack = _exports(run_dir, tmp_path)

    assert _hits(exports) == {}
    assert _hits(pack) == {}
    shared = json.loads((exports / "export.json").read_text(encoding="utf-8"))
    valid, alias, derived, *shaped, duplicate, _ = shared["sections"]["normalized"]["google_dns_posture"]["records"]
    (unknown,) = [row for row in shared["sections"]["findings"] if row["id"] == "google.evidence_unknown:dns_dmarc_policy"]
    assert unknown["affected_objects"] == unknown["returned_value"]["examples"] == [duplicate["domain"]]
    assert unknown["returned_value"]["rules_not_evaluated"] == ["google.dns_dmarc_monitor_only", "google.dns_dmarc_pct_partial"]
    assert PSEUDONYM.fullmatch(valid["domain"]) and valid["id"] == valid["domain"]
    assert valid["key"] == f"google_domain_posture:{valid['domain']}"
    assert valid["dmarc"]["record_text"] == "withheld"
    assert valid["dmarc"]["policy"] == "reject"
    assert valid["dmarc"]["rua_count"] == 2
    assert valid["dmarc"]["cisa_rua_present"] is True
    assert PSEUDONYM.fullmatch(valid["dmarc"]["query_domain"])
    assert valid["spf"] == {"record_text": "withheld", "present": True, "all_qualifier": "-",
                            "multiple_records": False, "mechanism_count": 4, "record_count": 1}
    assert alias["dmarc"] == "unusable" and alias["alias"] is True
    assert PSEUDONYM.fullmatch(derived["dmarc"]["query_domain"])
    # The wrong-typed DMARC section proves no weak policy; each shaped domain's finding id carries only its pseudonym.
    monitor = [row for row in shared["sections"]["findings"] if row["rule_id"] == "google.dns_dmarc_monitor_only"]
    assert len(shaped) == len(SHAPES) and len({row["domain"] for row in shaped}) == len(SHAPES)
    assert sorted(row["id"] for row in monitor) == sorted(f"google.dns_dmarc_monitor_only:{row['domain']}" for row in shaped)
    for row in shaped:
        assert PSEUDONYM.fullmatch(row["domain"]) and row["id"] == row["domain"]
        assert row["key"] == f"google_domain_posture:{row['domain']}"
    assert all(PSEUDONYM.fullmatch(row["affected_objects"][0]) for row in monitor)
    # The private local report keeps the public record text the operator queried.
    local = render_report(run_dir=str(run_dir), format_name="json", profile=PROFILE_LOCAL,
                          output_path=str(tmp_path / "local.json"))
    assert DMARC in Path(local["output_path"]).read_text(encoding="utf-8")


def test_m365_dns_posture_reaches_shareable_exports_and_the_pack_only_as_pseudonyms_and_predicates(
    tmp_path: Path,
) -> None:
    from azure_tenant_audit.cli import main as audit_main

    sample = json.loads(M365_SAMPLE.read_text(encoding="utf-8"))
    rows = sample["dns_posture"]["domainPosture"]["value"]
    posture = rows[0]
    # The advice for a domain without DMARC quotes an example record, which would hide a record that leaked.
    del rows[1:]
    posture["domain"] = M365_DOMAIN
    posture["spf"]["mechanisms"] = [f"include:{SPF_INCLUDE}", f"ip4:{SPF_IP}", "~all"]
    posture["spf"]["record"] = SPF
    posture["dmarc"]["record"] = DMARC
    posture["dmarc"]["aggregate_addresses"] = [f"mailto:{MAILBOX}", f"{MAILBOX_LOCAL}-bare@{MAILBOX_DOMAIN}"]
    posture["dmarc"]["aggregate_addresses_invalid"] = [f"{MAILBOX_LOCAL}-bare@{MAILBOX_DOMAIN}"]
    posture["tls_rpt"] = {"present": True, "rua": [f"mailto:{MAILBOX}"], "raw": f"v=TLSRPTv1; rua=mailto:{MAILBOX}"}
    # A wrong-typed percentage that holds the record text.
    rows.append(json.loads(json.dumps(posture)))
    rows[-1]["domain"] = M365_PCT_DOMAIN
    rows[-1]["dmarc"].update(present=True, policy="reject", pct=DMARC, pct_partial=True)
    # Monitor-only DMARC on every domain shape, so each yields a finding whose id derives from the domain.
    for shape in SHAPES:
        rows.append({"domain": shape.format("m365"), "managed_by_microsoft": False,
                     "spf": {"present": True, "all_qualifier": "-", "mechanisms": ["-all"]},
                     "dmarc": {"present": True, "policy": "none", "pct": 90, "pct_partial": True,
                               "aggregate_addresses": [], "aggregate_addresses_invalid": []},
                     "dkim": {"selectors_present": ["selector1"], "selectors_missing": []}})
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    assert audit_main(["--offline", "--sample", str(path), "--tenant-name", "t", "--out", str(tmp_path / "out")]) == 0
    (run_dir,) = [entry for entry in (tmp_path / "out").iterdir() if entry.is_dir()]
    bundle_findings = json.loads((run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))
    assert not [row for row in bundle_findings if row["rule_id"] == "dns_posture.dmarc_pct_partial"]

    exports, pack = _exports(run_dir, tmp_path)

    assert _hits(exports) == {}
    assert _hits(pack) == {}
    shared = json.loads((exports / "export.json").read_text(encoding="utf-8"))
    records = shared["sections"]["normalized"]["dns_posture_objects"]["records"]
    (record,) = [row for row in records if row.get("dmarc_pct") == 100]
    (pct_record,) = [row for row in records if row.get("dmarc_pct") == "unusable"]
    assert PSEUDONYM.fullmatch(record["domain"]) and record["id"] == record["domain"]
    assert record["key"] == f"dns_posture:{record['domain']}"
    assert record["dmarc_rua_count"] == 2
    assert record["dmarc_rua_invalid_count"] == 1
    assert record["dmarc_cisa_rua_present"] is False
    assert record["spf_mechanism_count"] == 3
    assert record["tls_rpt_rua_count"] == 1
    assert "dmarc_aggregate_addresses" not in record and "spf_mechanisms" not in record
    assert pct_record["dmarc_pct"] == "unusable" and pct_record["dmarc_pct_partial"] == "unusable"
    (invalid,) = [row for row in shared["sections"]["findings"]
                  if row["rule_id"] == "dns_posture.dmarc_rua_invalid" and record["domain"] in row["id"]]
    assert invalid["id"] == f"dns_posture:{record['domain']}:dmarc_rua_invalid"
    assert invalid["affected_objects"] == [record["domain"]]
    assert invalid["returned_value"] == 1
    assert invalid["evidence"]["domain"] == record["domain"]
    shaped = [row for row in records if row.get("dmarc_pct") == 90]
    assert len(shaped) == len(SHAPES) and len({row["domain"] for row in shaped}) == len(SHAPES)
    monitor = sorted(row["id"] for row in shared["sections"]["findings"]
                     if row["rule_id"] == "dns_posture.dmarc_monitor_only")
    for row in shaped:
        assert PSEUDONYM.fullmatch(row["domain"]) and row["id"] == row["domain"]
        assert row["key"] == f"dns_posture:{row['domain']}"
        assert f"dns_posture:{row['domain']}:dmarc_monitor_only" in monitor


@pytest.mark.parametrize("profile", ["shareable", PROFILE_CUSTOMER_PACK, PROFILE_EXPLAINER])
def test_every_shareable_profile_withholds_record_text_and_domains(profile: str) -> None:
    out = redact_output({"records": [_google_posture()]}, profile=profile)
    text = json.dumps(out)
    assert not [needle for needle in (*NEEDLES, "example.com") if needle in text]
    assert redact_output({"records": [_google_posture()]}, profile=PROFILE_LOCAL) == {"records": [_google_posture()]}


def _name(name: str) -> str:
    return name if name.startswith("Id ") else f"Id <{name.strip().lower().rstrip('.')}>"


def test_the_posture_is_allow_listed_and_every_dns_name_is_pseudonymised() -> None:
    record = {**_google_posture(), "kind": "google_domain_posture", "source": "google_dns_posture.domainPosture",
              "id": "Example.COM", "key": "google_domain_posture:example.com", "note": f"see {MAILBOX}",
              "verified_by": "zq-operator"}
    assert shareable_dns_record(record, _name) == {
        "domain": "Id <example.com>", "isPrimary": True, "resolver_error": None,
        "spf": {"record_text": "withheld", "present": True, "all_qualifier": "-", "multiple_records": False,
                "mechanism_count": 4, "record_count": 1},
        "dmarc": {"record_text": "withheld", "present": True, "policy": "reject", "subdomain_policy": "quarantine",
                  "subdomain_policy_present": True, "pct": 100, "pct_partial": False, "rua_count": 2,
                  "rua_invalid_count": 0, "cisa_rua_present": True, "ruf_count": 1, "ruf_invalid_count": 0,
                  "inherited": False, "multiple_records": False, "record_count": 1,
                  "query_domain": "Id <_dmarc.example.com>"},
        "dkim": {"record_text": "withheld", "selectors_present": ["google"], "selectors_missing": [],
                 "selector_record_count": 1},
        "kind": "google_domain_posture", "source": "google_dns_posture.domainPosture",
        "id": "Id <example.com>", "key": "google_domain_posture:Id <example.com>",
    }


def test_rewrite_is_idempotent() -> None:
    once = shareable_dns_record(_google_posture(), _name)
    assert shareable_dns_record(once, _name) == once
    flat = {"kind": "dns_posture", "source": "dns_posture.domainPosture", "id": "example.com",
            "key": "dns_posture:example.com", "domain": "example.com", "spf_mechanisms": ["-all"],
            "dmarc_policy": "reject", "dmarc_present": True, "dmarc_pct": 100, "dmarc_pct_partial": False,
            "dmarc_aggregate_addresses": ["mailto:reports@dmarc.cyber.dhs.gov"], "dmarc_aggregate_invalid": [],
            "tls_rpt_rua": None, "mta_sts_id": "20260101", "authentication_type": "Managed", "zq_extra": MAILBOX}
    flat_once = shareable_dns_record(flat, _name)
    assert flat_once == {"kind": "dns_posture", "source": "dns_posture.domainPosture", "id": "Id <example.com>",
                         "key": "dns_posture:Id <example.com>", "domain": "Id <example.com>",
                         "spf_mechanism_count": 1, "dmarc_policy": "reject", "dmarc_present": True, "dmarc_pct": 100,
                         "dmarc_pct_partial": False, "dmarc_rua_count": 1, "dmarc_cisa_rua_present": True,
                         "dmarc_rua_invalid_count": 0, "tls_rpt_rua_count": None, "mta_sts_id_present": True,
                         "authentication_type": "managed"}
    assert shareable_dns_record(flat_once, _name) == flat_once


@pytest.mark.parametrize(
    ("dmarc", "expected"),
    [
        # A missing semicolon folds the report address into the policy tag: never shown, never read as reject.
        ({"policy": f"reject rua=mailto:{MAILBOX}"}, {"policy": "unusable"}),
        ({"policy": ""}, {"policy": "unusable"}),
        ({"policy": None}, {"policy": None}),
        ({"policy": 1}, {"policy": "unusable"}),
        ({"policy": "REJECT"}, {"policy": "reject"}),
        ({"pct": "100"}, {"pct": "unusable"}),
        ({"pct": True}, {"pct": "unusable"}),
        ({"pct": 101}, {"pct": "unusable"}),
        ({"present": True, "pct": 50}, {"present": True, "pct": 50, "pct_partial": True}),
        # Asserted only beside a readable affirmative publication flag.
        ({"pct": 50}, {"pct": 50, "pct_partial": "unusable"}),
        ({"pct": 50, "pct_partial": False}, {"pct": 50, "pct_partial": "unusable"}),
        ({"present": False, "pct": 50, "pct_partial": False}, {"present": False, "pct": 50, "pct_partial": "unusable"}),
        ({"present": False, "pct": 50, "pct_partial": True}, {"present": False, "pct": 50, "pct_partial": "unusable"}),
        ({"present": "false", "pct": 50, "pct_partial": True},
         {"present": "unusable", "pct": 50, "pct_partial": "unusable"}),
        ({"present": None, "pct": 50}, {"present": None, "pct": 50, "pct_partial": "unusable"}),
        # Partial enforcement comes from a readable percentage, never from the flag beside an unreadable one.
        ({"pct": DMARC, "pct_partial": True}, {"pct": "unusable", "pct_partial": "unusable"}),
        ({"pct": None, "pct_partial": True}, {"pct": None, "pct_partial": "unusable"}),
        ({"present": True, "pct": 100, "pct_partial": True}, {"present": True, "pct": 100, "pct_partial": False}),
        ({"present": True, "pct": 40, "pct_partial": False}, {"present": True, "pct": 40, "pct_partial": True}),
        ({"present": "yes"}, {"present": "unusable"}),
        ({"aggregate_addresses": f"mailto:{MAILBOX}"}, {"rua_count": "unusable", "cisa_rua_present": "unusable"}),
        ({"aggregate_addresses": [None]}, {"rua_count": "unusable", "cisa_rua_present": "unusable"}),
        ({"aggregate_addresses": [""]}, {"rua_count": "unusable", "cisa_rua_present": "unusable"}),
        ({"aggregate_addresses": None}, {"rua_count": None, "cisa_rua_present": None}),
        ({"aggregate_addresses": []}, {"rua_count": 0, "cisa_rua_present": False}),
        ({"aggregate_addresses": ["MAILTO:Reports@DMARC.cyber.dhs.gov!10m"]}, {"rua_count": 1, "cisa_rua_present": True}),
        # Only a valid mailto: URI is a CISA contact: a bare address or a malformed size suffix is not.
        ({"aggregate_addresses": ["reports@dmarc.cyber.dhs.gov"]}, {"rua_count": 1, "cisa_rua_present": False}),
        ({"aggregate_addresses": ["mailto:reports@dmarc.cyber.dhs.gov!invalid"]},
         {"rua_count": 1, "cisa_rua_present": False}),
        ({"forensic_addresses": [7]}, {"ruf_count": "unusable"}),
        ({"query_name": ""}, {"query_domain": "unusable"}),
        ({"query_name": 7}, {"query_domain": "unusable"}),
        ({"query_domain": DERIVED_QUERY}, {"query_domain": f"Id <{DERIVED_QUERY}>"}),
        ({"query_domain": ["x"]}, {"query_domain": "unusable"}),
        ({"records": "v=DMARC1; p=reject"}, {"record_count": "unusable"}),
        ({"subdomain_policy": None}, {"subdomain_policy": None, "subdomain_policy_present": False}),
        # An incomplete or wrong-typed nested value never gives a definite predicate.
        ({"present": True, "pct_partial": True}, {"present": True, "pct_partial": "unusable"}),
        ({"present": True, "pct_partial": False}, {"present": True, "pct_partial": "unusable"}),
        ({"pct_partial": True}, {"pct_partial": "unusable"}),
        ({"present": False, "pct_partial": False}, {"present": False, "pct_partial": False}),
        ({"present": False, "pct_partial": True}, {"present": False, "pct_partial": "unusable"}),
        ({"subdomain_policy": []}, {"subdomain_policy": "unusable", "subdomain_policy_present": "unusable"}),
        ({"subdomain_policy": ""}, {"subdomain_policy": "unusable", "subdomain_policy_present": "unusable"}),
        ({"subdomain_policy": {}}, {"subdomain_policy": "unusable", "subdomain_policy_present": "unusable"}),
        ({"subdomain_policy": "reject"}, {"subdomain_policy": "reject", "subdomain_policy_present": True}),
    ],
)
def test_malformed_dmarc_values_never_become_predicates(dmarc: dict, expected: dict) -> None:
    out = shareable_dns_record({"domain": "example.com", "dmarc": dmarc}, _name)
    assert out == {"domain": "Id <example.com>", "dmarc": {"record_text": "withheld", **expected}}


@pytest.mark.parametrize(
    ("text", "invalid_count", "cisa"),
    [
        ("v=DMARC1; p=reject; rua=reports@dmarc.cyber.dhs.gov", 1, False),
        ("v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov!invalid", 0, False),
        ("v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov!10m", 0, True),
        ("v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov", 0, True),
    ],
)
def test_the_cisa_predicate_needs_a_valid_parsed_uri(text: str, invalid_count: int, cisa: bool) -> None:
    out = redact_output({"domain": "review.test", "dmarc": parse_dmarc(text)})["dmarc"]
    assert (out["rua_invalid_count"], out["cisa_rua_present"]) == (invalid_count, cisa)


@pytest.mark.parametrize(
    ("selectors", "count"),
    [({"google": 7}, "unusable"), ({"google": [None]}, "unusable"), ({"google": [""]}, "unusable"),
     ({"google": None}, "unusable"), ({"google": []}, 0), ({}, 0), ({"google": [DKIM], "s2": [DKIM]}, 2),
     (None, None), (7, "unusable")],
)
def test_unreadable_dkim_members_leave_the_record_count_unknown(selectors: object, count: object) -> None:
    out = shareable_dns_record({"domain": "example.com", "dkim": {"selectors": selectors}}, _name)
    assert out["dkim"] == {"record_text": "withheld", "selector_record_count": count}


def test_m365_selector_details_count_found_selectors() -> None:
    details = {"selector1": {"present": True, "key_type": "rsa", "raw": DKIM}, "selector2": {"present": True}}
    out = shareable_dns_record({"domain": "example.com", "dkim": {"selector_details": details}}, _name)
    assert out["dkim"] == {"record_text": "withheld", "selector_record_count": 2}
    bad = shareable_dns_record({"domain": "example.com", "dkim": {"selector_details": {"s": {"raw": DKIM}}}}, _name)
    assert bad["dkim"] == {"record_text": "withheld", "selector_record_count": "unusable"}


@pytest.mark.parametrize("value", ["v=DMARC1; p=reject", ["v=DMARC1"], 5])
def test_a_record_section_that_is_not_a_mapping_is_unusable_without_a_mapping_sibling(value: object) -> None:
    assert shareable_dns_record({"domain": "example.com", "alias": True, "dmarc": value}, _name) == {
        "domain": "Id <example.com>", "alias": True, "dmarc": "unusable",
    }
    out = redact_output({"records": [{"domain": "example.com", "alias": True, "dmarc": value}]})
    assert "DMARC1" not in json.dumps(out) and "example.com" not in json.dumps(out)


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"kind": "google_domain_posture", "domain": "legacy-probe.test", "source": []},
         {"kind": "google_domain_posture", "domain": "Id <legacy-probe.test>", "source": "unusable"}),
        ({"kind": {}, "domain": "legacy-probe.test", "dmarc": "v=DMARC1"},
         {"kind": "unusable", "domain": "Id <legacy-probe.test>", "dmarc": "unusable"}),
        ({"kind": ["dns_posture"], "domain": "legacy-probe.test", "dmarc_policy": "reject"},
         {"kind": "unusable", "domain": "Id <legacy-probe.test>", "dmarc_policy": "reject"}),
        ({"kind": "dns_posture", "domain": "legacy-probe.test", "source": {"x": 1}, "dmarc_present": True},
         {"kind": "dns_posture", "domain": "Id <legacy-probe.test>", "source": "unusable", "dmarc_present": True}),
        ({"kind": "dns_posture", "domain": ["legacy-probe.test"], "dmarc_policy": "reject", "id": 7},
         {"kind": "dns_posture", "domain": "unusable", "dmarc_policy": "reject", "id": "unusable",
          "record_text": "withheld"}),
    ],
)
def test_wrong_typed_posture_metadata_is_unusable_never_an_exception(record: dict, expected: dict) -> None:
    assert shareable_dns_record(record, _name) == expected
    text = json.dumps(redact_output({"records": [record]}))
    assert "legacy-probe" not in text and "DMARC1" not in text


@pytest.mark.parametrize("posture", [
    {"kind": "google_domain_posture", "dmarc": {"query_name": []}},
    {"kind": "google_domain_posture", "dmarc": []},
    {"kind": "dns_posture", "dmarc_present": True},
])
def test_an_unusable_dns_state_survives_reprojecting_a_serialised_posture(posture: dict) -> None:
    context = RedactionContext(key=bytes(range(32)))
    raw = {**posture, "domain": {}, "id": 4, "key": [], "resolver_error": {"message": "private.test"}}
    first = redact_output(raw, context=context)
    assert {first[key] for key in ("domain", "id", "key", "resolver_error")} == {"unusable"}
    if isinstance(posture.get("dmarc"), dict):
        assert first["dmarc"]["query_domain"] == "unusable"
    assert "private.test" not in json.dumps(first)
    assert redact_output(json.loads(json.dumps(first)), context=context) == first


def test_a_raw_dns_name_that_matches_the_unusable_marker_still_gets_pseudonymised() -> None:
    raw = {"kind": "google_domain_posture", "domain": "unusable", "id": "unusable",
           "resolver_error": "unusable", "dmarc": {"query_name": "unusable"}}
    first = shareable_dns_record(raw, _name)
    assert first["domain"] == first["id"] == first["dmarc"]["query_domain"] == "Id <unusable>"
    assert first["resolver_error"] is True
    disguised = {**first, "domain": "unusable-private.test"}
    assert shareable_dns_record(disguised, _name)["domain"] == "Id <unusable-private.test>"


def test_older_bundle_posture_without_record_text_still_renders() -> None:
    # The shipped sample's posture predates record text, counts and query names.
    out = shareable_dns_record({"domain": "example.com", "spf": {"present": False},
                                "dmarc": {"present": True, "policy": "none"},
                                "dkim": {"selectors_present": [], "selectors_missing": ["google"]}}, _name)
    assert out == {
        "domain": "Id <example.com>",
        "spf": {"record_text": "withheld", "present": False},
        "dmarc": {"record_text": "withheld", "present": True, "policy": "none"},
        "dkim": {"record_text": "withheld", "selectors_present": [], "selectors_missing": ["google"]},
    }


def test_mta_sts_tls_rpt_and_bimi_text_is_withheld() -> None:
    out = shareable_dns_record({
        "domain": "example.com", "managed_by_microsoft": False, "resolver_error": "DNS resolver could not answer at r.test.",
        "mta_sts": {"dns_present": True, "id": "zq2026", "raw": "v=STSv1; id=zq2026",
                    "policy": {"mode": "enforce", "fetch_status": "ok", "url": "https://mta-sts.example.com/x",
                               "mx": ["mx.example.com"]}},
        "tls_rpt": {"present": True, "rua": [f"mailto:{MAILBOX}"], "raw": f"v=TLSRPTv1; rua=mailto:{MAILBOX}"},
        "bimi": {"present": True, "logo_url": f"https://{MAILBOX_DOMAIN}/l.svg", "logo_url_is_https": True,
                 "authority_url": None, "authority_url_is_https": None, "raw": "v=BIMI1; l=x"},
    }, _name)
    assert out == {
        "domain": "Id <example.com>", "managed_by_microsoft": False, "resolver_error": True,
        "mta_sts": {"record_text": "withheld", "dns_present": True, "id_present": True, "policy_fetch_status": "ok",
                    "policy_mode": "enforce"},
        "tls_rpt": {"record_text": "withheld", "present": True, "rua_count": 1},
        "bimi": {"record_text": "withheld", "present": True, "logo_url_present": True, "logo_url_is_https": True,
                 "authority_url_present": False, "authority_url_is_https": None},
    }


def test_scuba_dns_rows_and_resolver_log_lose_their_answers_and_names() -> None:
    row = {"domain": "example.com", "rdata": [DMARC], "log": [
        {"query_name": "_dmarc.example.com", "query_method": "DoH", "query_result": "Query returned 1 txt records",
         "query_answers": [DMARC], "outcome": "answers"}]}
    out = redact_output(row, profile=PROFILE_CUSTOMER_PACK)
    text = json.dumps(out)
    assert not [needle for needle in (*NEEDLES, "example.com") if needle in text]
    assert out["rdata_count"] == 1
    assert out["log"][0]["query_answer_count"] == 1
    assert PSEUDONYM.fullmatch(out["log"][0]["query_domain"])


def test_dns_findings_and_proof_rows_carry_only_pseudonymised_ids_and_predicates() -> None:
    evidence = {"kind": "dns_posture", "domain": "example.com", "dmarc_pct": DMARC, "dmarc_pct_partial": True}
    finding = {"id": "dns_posture:example.com:dmarc_pct_partial", "rule_id": "dns_posture.dmarc_pct_partial",
               "title": "DMARC enforcement is partial (pct < 100)", "affected_objects": ["example.com"],
               "returned_value": DMARC, "evidence": evidence,
               "evidence_refs": [{"record_key": "dns_posture:example.com", "artifact_path": "normalized/x.json"}]}
    proof = {"finding_id": "dns_posture:example.com:dmarc_pct_partial", "id": "dns_posture:example.com:dmarc_pct_partial:1",
             "rule_id": "dns_posture.dmarc_pct_partial", "record_key": "dns_posture:example.com",
             "affected_objects": ["example.com"],
             "blast_radius": {"scope": "single_object", "affected_count": 1, "affected_objects": ["example.com"]}}
    google = {"id": "google.dns_spf_missing:example.com", "rule_id": "google.dns_spf_missing",
              "affected_objects": ["example.com"], "returned_value": "example.com"}
    out = redact_output({"findings": [finding, google], "proof_table": [proof],
                         "summary": "dns_posture:example.com:spf_missing and google_domain_posture:example.com"})
    text = json.dumps(out)
    assert "example.com" not in text and "DMARC1" not in text
    (domain,) = set(PSEUDONYM.findall(text))
    first, second = out["findings"]
    assert first["id"] == f"dns_posture:{domain}:dmarc_pct_partial"
    assert first["affected_objects"] == [domain]
    assert first["returned_value"] == "unusable"
    assert first["evidence"] == {"kind": "dns_posture", "domain": domain, "dmarc_pct": "unusable",
                                 "dmarc_pct_partial": "unusable"}
    assert first["evidence_refs"][0]["record_key"] == f"dns_posture:{domain}"
    assert second == {"id": f"google.dns_spf_missing:{domain}", "rule_id": "google.dns_spf_missing",
                      "affected_objects": [domain], "returned_value": domain}
    assert out["proof_table"][0]["finding_id"] == first["id"]
    assert out["proof_table"][0]["id"] == f"dns_posture:{domain}:dmarc_pct_partial:1"
    assert out["proof_table"][0]["blast_radius"]["affected_objects"] == [domain]
    assert out["summary"] == f"dns_posture:{domain}:spf_missing and google_domain_posture:{domain}"


@pytest.mark.parametrize("shape", SHAPES)
def test_every_domain_shape_leaves_dns_ids_keys_and_text_as_pseudonyms(shape: str) -> None:
    google, m365 = shape.format("google"), shape.format("m365")
    posture = {"kind": "google_domain_posture", "source": "google_dns_posture.domainPosture", "id": google,
               "key": f"google_domain_posture:{google}", "domain": google, "dmarc": {"present": True, "policy": "none"}}
    flat = {"kind": "dns_posture", "source": "dns_posture.domainPosture", "id": m365, "key": f"dns_posture:{m365}",
            "domain": m365, "dmarc_present": True, "dmarc_policy": "none"}
    google_finding = {"id": f"google.dns_dmarc_monitor_only:{google}", "rule_id": "google.dns_dmarc_monitor_only",
                      "affected_objects": [google], "returned_value": "none",
                      "evidence_refs": [{"record_key": f"google_domain_posture:{google}"}]}
    m365_finding = {"id": f"dns_posture:{m365}:dmarc_monitor_only", "rule_id": "dns_posture.dmarc_monitor_only",
                    "affected_objects": [m365], "returned_value": "none", "evidence": flat,
                    "evidence_refs": [{"record_key": f"dns_posture:{m365}"}]}
    proof = {"finding_id": f"dns_posture:{m365}:dmarc_monitor_only", "rule_id": "dns_posture.dmarc_monitor_only",
             "record_key": f"dns_posture:{m365}"}
    summary = (f"See dns_posture:{m365}:dmarc_monitor_only, google.dns_dmarc_monitor_only:{google} "
               f"(google_domain_posture:{google}) | dns_posture:{m365}.")
    out = redact_output({"records": [posture, flat], "findings": [google_finding, m365_finding],
                         "proof_table": [proof], "summary": summary, "rows": {f"dns_posture:{m365}": 1}})
    text = json.dumps(out, ensure_ascii=False)
    assert not [marker for marker in ("zq-", "büro", "https", "private") if marker in text], text
    g_rec, m_rec = out["records"]
    g, m = g_rec["domain"], m_rec["domain"]
    assert PSEUDONYM.fullmatch(g) and PSEUDONYM.fullmatch(m) and g != m
    assert (g_rec["id"], g_rec["key"]) == (g, f"google_domain_posture:{g}")
    assert (m_rec["id"], m_rec["key"]) == (m, f"dns_posture:{m}")
    first, second = out["findings"]
    assert first["id"] == f"google.dns_dmarc_monitor_only:{g}" and first["affected_objects"] == [g]
    assert first["evidence_refs"] == [{"record_key": f"google_domain_posture:{g}"}]
    assert second["id"] == f"dns_posture:{m}:dmarc_monitor_only" and second["affected_objects"] == [m]
    assert second["evidence"]["domain"] == m and second["evidence"]["key"] == f"dns_posture:{m}"
    assert second["evidence_refs"] == [{"record_key": f"dns_posture:{m}"}]
    assert out["proof_table"][0]["finding_id"] == second["id"]
    assert out["proof_table"][0]["record_key"] == f"dns_posture:{m}"
    # In free text a domain's own trailing dot stays outside the pseudonym, beside the sentence's full stop.
    dot = "." if shape.endswith(".") else ""
    assert out["summary"] == (f"See dns_posture:{m}:dmarc_monitor_only, google.dns_dmarc_monitor_only:{g}{dot} "
                              f"(google_domain_posture:{g}{dot}) | dns_posture:{m}{dot}.")
    assert out["rows"] == {f"dns_posture:{m}": 1}
    # Idempotent: a second pass leaves the rewritten output as it is.
    assert redact_output(out) == out


def test_every_m365_dns_rule_suffix_is_split_from_the_domain_part() -> None:
    from azure_tenant_audit.dns_shareable import _M365_DNS_RULES

    source = (ROOT / "src" / "azure_tenant_audit" / "findings.py").read_text(encoding="utf-8")
    assert set(re.findall(r'"dns_posture\.([a-z_]+)"', source)) <= _M365_DNS_RULES
    assert _M365_DNS_RULES == {
        "spf_missing", "spf_passthrough", "spf_multiple_records", "dmarc_missing", "dmarc_monitor_only",
        "dmarc_multiple_records", "dmarc_pct_partial", "dmarc_rua_invalid", "dkim_missing", "bimi_logo_insecure",
        "dmarc_policy_invalid", "dmarc_not_reject", "dmarc_rua_missing", "dmarc_ruf_missing",
        "mta_sts_missing", "mta_sts_policy_invalid", "mta_sts_testing_mode", "tls_rpt_missing"}


@pytest.mark.parametrize("dmarc", ["v=DMARC1; p=reject; rua=mailto:review@receiver-google-malformed.test", ["x"], 5])
def test_a_wrong_typed_google_section_asserts_no_dns_violation(dmarc: object) -> None:
    from auditex.google_workspace.findings import build_google_findings

    def dns_rules(posture: dict) -> set[str]:
        snapshot = {"snapshot": {}, "google_dns_posture": {"records": [posture]}}
        return {row["rule_id"] for row in build_google_findings(snapshot) if row["rule_id"].startswith("google.dns_")}

    base = {"kind": "google_domain_posture", "id": "review-dns-google.test", "domain": "review-dns-google.test"}
    assert dns_rules({**base, "alias": True, "dmarc": dmarc}) == set()
    assert dns_rules({**base, "spf": dmarc, "dmarc": dmarc, "dkim": dmarc}) == set()
    # A readable section still asserts what it shows.
    assert dns_rules({**base, "alias": True, "dmarc": {"present": True, "policy": "none"}}) == {
        "google.dns_dmarc_monitor_only"}
    assert dns_rules({**base, "alias": True, "dmarc": {"present": True, "policy": "rejected"}}) == {
        "google.dns_dmarc_monitor_only"}
    assert dns_rules({**base, "alias": True, "dmarc": {"present": True, "policy": {"p": "none"}}}) == set()
    assert dns_rules({**base, "spf": {"present": False}, "dmarc": {"present": True, "policy": "reject"},
                      "dkim": {"selectors_present": []}}) == {"google.dns_spf_missing", "google.dns_dkim_missing"}


def test_dmarc_monitor_only_finding_shows_only_a_policy_word() -> None:
    finding = {"rule_id": "dns_posture.dmarc_monitor_only", "returned_value": f"none rua=mailto:{MAILBOX}"}
    assert shareable_dns_record(finding, _name)["returned_value"] == "unusable"
    assert shareable_dns_record({**finding, "returned_value": "none"}, _name)["returned_value"] == "none"
    assert shareable_dns_record({**finding, "returned_value": None}, _name)["returned_value"] is None


@pytest.mark.parametrize(("rule", "value", "shown"), [
    ("dmarc_policy_invalid", f"rejected rua=mailto:{MAILBOX}", "unusable"),
    ("dmarc_policy_invalid", "absent", "absent"),
    ("dmarc_not_reject", "quarantine", "quarantine"),
    ("spf_passthrough", "absent", "absent"),
    ("mta_sts_missing", "invalid_record", "invalid_record"),
    ("tls_rpt_missing", None, None),
])
def test_a_dns_finding_returns_only_words_of_its_own_vocabulary(rule: str, value: object, shown: object) -> None:
    finding = {"rule_id": f"dns_posture.{rule}", "returned_value": value}
    assert shareable_dns_record(finding, _name)["returned_value"] == shown


# Every key the rewrite writes, as a person could be called: none is renamed by person redaction.
EMITTED_KEYS = (
    "record_text", "present", "all_qualifier", "multiple_records", "mechanism_count", "record_count",
    "policy", "subdomain_policy", "subdomain_policy_present", "pct", "pct_partial", "rua_count", "rua_invalid_count",
    "cisa_rua_present", "ruf_count", "ruf_invalid_count", "query_domain", "selectors_present", "selectors_missing",
    "selectors_unresolved", "selector_record_count", "dns_present", "id_present", "policy_fetch_status",
    "policy_mode", "logo_url_present", "logo_url_is_https", "authority_url_present", "authority_url_is_https",
    "spf_mechanism_count", "dmarc_rua_count", "dmarc_cisa_rua_present", "dmarc_rua_invalid_count",
    "tls_rpt_rua_count", "mta_sts_id_present", "dmarc_pct", "dmarc_pct_partial", "dmarc_present",
    "dmarc_record_count", "spf_present", "spf_multiple_records", "dmarc_multiple_records", "mta_sts_dns_present",
    "mta_sts_policy_fetch_status", "mta_sts_policy_http_status", "tls_rpt_present", "bimi_present", "bimi_logo_https",
    "dkim_selectors_present", "dkim_selectors_missing", "dkim_selectors_unresolved", "rdata_count", "query_answer_count",
    "unresolved_records", "record_invalid", "spf_all_missing", "dmarc_inherited", "dmarc_policy_absent",
    "mta_sts_record_invalid", "tls_rpt_record_invalid",
)


def _keys(value: object) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {key for item in value.values() for key in _keys(item)}
    if isinstance(value, list):
        return {key for item in value for key in _keys(item)}
    return set()


def _every_emitted_key() -> dict:
    return {"records": [
        {"domain": "review.test",
         "spf": {"present": True, "kind": "spf", "all_qualifier": "-", "multiple_records": False, "mechanisms": ["-all"],
                 "records": [SPF]},
         "dmarc": {"present": True, "kind": "dmarc", "policy": "reject", "subdomain_policy": "reject", "pct": 100,
                   "pct_partial": False, "aggregate_addresses": ["mailto:agg@receiver.test"],
                   "aggregate_addresses_invalid": [], "forensic_addresses": ["mailto:forensic@receiver.test"],
                   "forensic_addresses_invalid": [], "multiple_records": False, "records": [DMARC],
                   "query_name": "_dmarc.review.test"},
         "dkim": {"selectors_present": ["google"], "selectors_missing": [], "selectors_unresolved": [],
                  "selectors": {"google": [DKIM]}},
         "mta_sts": {"dns_present": True, "id": "x", "policy": {"fetch_status": "ok", "mode": "enforce"}},
         "tls_rpt": {"present": True, "rua": [], "record_invalid": True},
         "bimi": {"present": True, "logo_url": "https://review.test/l.svg", "logo_url_is_https": True,
                  "authority_url": None, "authority_url_is_https": None}},
        {"kind": "dns_posture", "domain": "review.test", "unresolved_records": ["bimi"], "spf_all_missing": True,
         "dmarc_inherited": True, "dmarc_policy_absent": True, "mta_sts_record_invalid": True,
         "tls_rpt_record_invalid": True, "spf_present": True, "spf_mechanisms": ["-all"],
         "spf_multiple_records": False, "dmarc_present": True, "dmarc_multiple_records": False, "dmarc_record_count": 1,
         "dmarc_pct": 100, "dmarc_pct_partial": False, "dmarc_aggregate_addresses": [], "dmarc_aggregate_invalid": [],
         "dkim_selectors_present": [], "dkim_selectors_missing": [], "dkim_selectors_unresolved": [],
         "mta_sts_dns_present": True, "mta_sts_id": "x", "mta_sts_policy_fetch_status": "ok",
         "mta_sts_policy_http_status": 200, "tls_rpt_present": True, "tls_rpt_rua": [], "bimi_present": False,
         "bimi_logo_https": None},
        {"domain": "review.test", "rdata": [], "log": [{"query_name": "x.review.test", "query_answers": []}]},
    ]}


def test_every_emitted_predicate_key_survives_a_matching_person_name() -> None:
    fixed_key = bytes(range(32))
    plain = redact_output(_every_emitted_key(), context=RedactionContext(key=fixed_key))
    assert _keys(plain) - {"domain", "kind", "log", "records", "spf", "dmarc", "dkim", "mta_sts", "tls_rpt", "bimi"} == set(
        EMITTED_KEYS)
    for key in EMITTED_KEYS:
        person = " ".join(word.capitalize() for word in key.split("_"))
        context = RedactionContext(key=fixed_key, protected_names=frozenset({person}))
        assert redact_output(_every_emitted_key(), context=context) == plain, person


def test_an_unreadable_percentage_is_never_partial_enforcement_and_never_a_pass() -> None:
    from azure_tenant_audit.baselines import build_baseline_alignment
    from azure_tenant_audit.findings import build_findings
    from azure_tenant_audit.normalize import build_normalized_snapshot

    def snapshot(dmarc: dict) -> dict:
        row = {"domain": "a.example", "managed_by_microsoft": False, "spf": {"present": True, "all_qualifier": "-"},
               "dmarc": dmarc,
               "dkim": {"selectors_present": ["selector1"], "selectors_missing": []},
               "mta_sts": {"dns_present": True, "policy": {"fetch_status": "ok", "mode": "enforce"}},
               "tls_rpt": {"present": True}, "bimi": {"present": False}}
        return build_normalized_snapshot(tenant_name="t", run_id="r",
                                         collector_payloads={"dns_posture": {"domainPosture": {"value": [row]}}})

    rule = "dns_posture.dmarc_pct_partial"
    flagged = {"present": True, "policy": "reject", "pct_partial": True}
    cases = [
        ({**flagged, "pct": DMARC}, False, "not_assessed"),
        ({**flagged, "pct": None}, False, "not_assessed"),
        ({**flagged, "pct": "50"}, False, "not_assessed"),
        ({**flagged, "pct": 50}, True, "fail"),
        ({**flagged, "pct": 100}, False, "pass"),
        # Half the mail enforced is partial whatever the companion flag says.
        ({"present": True, "policy": "reject", "pct": 50, "pct_partial": False}, True, "fail"),
        ({"present": True, "policy": "reject", "pct": 50}, True, "fail"),
        ({"present": True, "policy": "reject", "pct": 0, "pct_partial": False}, True, "fail"),
        ({"present": True, "policy": "reject", "pct": 100, "pct_partial": False}, False, "pass"),
        # DMARC data beside a missing presence flag is unreadable, never a pass.
        ({"policy": "reject", "pct": "invalid", "pct_partial": True}, False, "not_assessed"),
        ({"policy": "reject", "pct": 50, "pct_partial": False}, False, "not_assessed"),
        # Nothing published: nothing partial.
        ({"present": False}, False, "pass"),
        # The publication flag counts only as a real boolean: a string, null or missing flag is unreadable, whatever
        # the percentage and policy beside it say.
        ({"present": "false", "policy": "reject", "pct": 50, "pct_partial": False}, False, "not_assessed"),
        ({"present": "true", "policy": "reject", "pct": 100}, False, "not_assessed"),
        ({"present": None, "policy": "reject", "pct": 50}, False, "not_assessed"),
        ({"policy": "reject", "pct": None, "pct_partial": True}, False, "not_assessed"),
        ({"policy": "reject", "pct": 100}, False, "not_assessed"),
        # A published record passes only with a readable policy: without one there is nothing to evaluate.
        ({"present": True, "pct": 50, "pct_partial": True}, False, "not_assessed"),
        ({"present": True, "pct": 100}, False, "not_assessed"),
        ({"present": True, "policy": 7, "pct": 100}, False, "not_assessed"),
        ({"present": True, "policy": "none", "pct": 50}, False, "pass"),
    ]
    for dmarc, fires, status in cases:
        data = snapshot(dmarc)
        findings = build_findings([], normalized_snapshot=data)
        assert any(row["rule_id"] == rule for row in findings) is fires, dmarc
        alignment = build_baseline_alignment(
            findings, normalized_snapshot=data, coverage_ledger=[{"collector": "dns_posture",
                                                                  "coverage_status": "complete_exact_scope"}],
            mappings={rule: {"cis_m365_v7": ["T.1"]}},
        )
        statuses = {item["status"] for control in alignment["frameworks"]["cis_m365_v7"]["controls"]
                    for item in control["rule_statuses"] if item["rule_id"] == rule}
        assert statuses == {status}, dmarc


def test_a_url_shaped_domain_is_pseudonymised_as_its_host_and_never_in_part() -> None:
    rule = "dmarc_monitor_only"
    url = "HTTPS://user:secret@r3-url.test.:8443/path:spf_missing:r3-private-tail?q=1#frag"
    host = "r3-url.test"
    proof = {"finding_id": f"dns_posture:{url}:{rule}", "rule_id": f"dns_posture.{rule}",
             "record_key": f"dns_posture:{url}", "affected_objects": [url]}
    out = redact_output({"proof_table": [proof], "other": [{"finding_id": f"dns_posture:{host}:{rule}",
                                                            "rule_id": f"dns_posture.{rule}",
                                                            "affected_objects": [host]}]},
                        context=RedactionContext(key=bytes(range(32))))
    text = json.dumps(out)
    assert not [part for part in ("r3-private-tail", "spf_missing", "secret", "8443", "frag", "path", "https", host)
                if part.lower() in text.lower()], text
    (domain,) = set(PSEUDONYM.findall(text))
    assert out["proof_table"][0]["finding_id"] == f"dns_posture:{domain}:{rule}"
    assert out["proof_table"][0]["affected_objects"] == [domain]
    # The same host spelled plainly, in IDNA or in another case is the same pseudonym.
    assert out["other"][0]["finding_id"] == f"dns_posture:{domain}:{rule}"
    assert redact_output(out, context=RedactionContext(key=bytes(range(32)))) == out


def test_idna_and_unicode_spellings_of_a_host_share_one_pseudonym() -> None:
    context = RedactionContext(key=bytes(range(32)))
    first = redact_output({"affected_objects": ["büro.test"], "rule_id": "dns_posture.spf_missing"}, context=context)
    second = redact_output({"affected_objects": ["https://XN--BRO-HOA.test/x"], "rule_id": "dns_posture.spf_missing"},
                           context=context)
    assert first["affected_objects"] == second["affected_objects"]
    assert PSEUDONYM.fullmatch(first["affected_objects"][0])


def test_a_host_with_a_numeric_port_keeps_its_own_name_and_finding_id() -> None:
    rule = "spf_missing"
    context = RedactionContext(key=bytes(range(32)))

    def shared(host: str) -> dict:
        return redact_output({
            "id": f"dns_posture:{host}:{rule}",
            "rule_id": f"dns_posture.{rule}",
            "affected_objects": [host],
        }, context=context)

    expected = shared("büro.test")
    for form in ("BÜRO.TEST.", "büro.test:8443", "BÜRO.TEST.:8443/path", "https://xn--bro-hoa.test:8443/path"):
        assert shared(form) == expected
    other = shared("different.test:8443")
    for finding in (expected, other):
        [name] = finding["affected_objects"]
        assert PSEUDONYM.fullmatch(name)
        assert finding["id"] == f"dns_posture:{name}:{rule}"
    assert other["id"] != expected["id"]


@pytest.mark.parametrize(("addresses", "count", "listed"), [
    ([], 0, False),
    ([f"mailto:{MAILBOX}", f"mailto:{MAILBOX}"], 2, False),
    (["mailto:reports@dmarc.cyber.dhs.gov"], 1, True),
    ([None], "unusable", "unusable"),
    (None, None, None),
])
def test_flat_dns_source_lists_take_precedence_regardless_of_field_order(
    addresses: list | None, count: int | str | None, listed: bool | str | None,
) -> None:
    record = {
        "kind": "dns_posture", "domain": "example.com",
        "dmarc_aggregate_addresses": addresses, "dmarc_rua_count": 7, "dmarc_cisa_rua_present": True,
        "dmarc_aggregate_invalid": [], "dmarc_rua_invalid_count": 6,
        "spf_mechanisms": [], "spf_mechanism_count": 5,
        "tls_rpt_rua": [""], "tls_rpt_rua_count": 4,
        "mta_sts_id": "", "mta_sts_id_present": True,
    }
    expected = {
        "kind": "dns_posture", "domain": "Id <example.com>",
        "dmarc_rua_count": count, "dmarc_cisa_rua_present": listed, "dmarc_rua_invalid_count": 0,
        "spf_mechanism_count": 0, "tls_rpt_rua_count": "unusable", "mta_sts_id_present": False,
    }
    for ordered in (record, dict(reversed(record.items())), dict(sorted(record.items()))):
        assert shareable_dns_record(ordered, _name) == expected
    assert MAILBOX not in json.dumps(expected)
    assert shareable_dns_record(expected, _name) == expected


def test_the_shareable_pct_predicate_of_a_flat_record_needs_a_readable_affirmative_flag() -> None:
    flat = {"kind": "dns_posture", "source": "dns_posture.domainPosture", "domain": "example.com"}

    def partial(**fields: object) -> object:
        return shareable_dns_record({**flat, **fields}, _name).get("dmarc_pct_partial", "absent")

    assert partial(dmarc_present=True, dmarc_pct=50, dmarc_pct_partial=False) is True
    assert partial(dmarc_present=True, dmarc_pct=100, dmarc_pct_partial=True) is False
    assert partial(dmarc_present=False, dmarc_pct=50, dmarc_pct_partial=True) == "unusable"
    assert partial(dmarc_present=None, dmarc_pct=50, dmarc_pct_partial=False) == "unusable"
    assert partial(dmarc_pct=50, dmarc_pct_partial=True) == "unusable"
    assert partial(dmarc_present=False, dmarc_pct_partial=False) is False


@pytest.mark.parametrize(
    "dmarc",
    [None, {}, {"present": True}, {"present": "true", "policy": "none"}, {"policy": "none"}, {"present": None}],
)
def test_a_null_empty_or_incomplete_google_dmarc_section_asserts_no_dns_violation(dmarc: object) -> None:
    from auditex.google_workspace.findings import build_google_findings

    def dns_rules(posture: dict) -> set[str]:
        snapshot = {"snapshot": {}, "google_dns_posture": {"records": [posture]}}
        return {row["rule_id"] for row in build_google_findings(snapshot) if row["rule_id"].startswith("google.dns_")}

    base = {"kind": "google_domain_posture", "id": "r3-google-incomplete.test", "domain": "r3-google-incomplete.test",
            "alias": True, "resolver_error": False}
    assert dns_rules({**base, "dmarc": dmarc}) == set()
    # A complete section still asserts what it shows: nothing published, or a monitor-only policy.
    assert dns_rules({**base, "dmarc": {"present": False}}) == {"google.dns_dmarc_monitor_only"}
    assert dns_rules({**base, "dmarc": {"present": True, "policy": "none"}}) == {"google.dns_dmarc_monitor_only"}
    assert dns_rules({**base, "dmarc": {"present": True, "policy": "reject"}}) == set()


@pytest.mark.parametrize(("record", "expected"), [
    ("v=DMARC1; p=reject; pct=0", 0), ("v=DMARC1; p=Quarantine; pct=50", 50),
    ("v=DMARC1; p=reject; pct=100", None), ("v=DMARC1; p=reject", None), ("v=DMARC1; p=reject; pct=x", None),
    ("v=DMARC1; p=none; pct=0", None),  # already the monitor-only finding
])
def test_a_google_domain_with_partial_dmarc_enforcement_gets_a_finding(record: str, expected: int | None) -> None:
    from auditex.google_workspace.findings import build_google_findings
    from azure_tenant_audit.dns_lookup import _summarize_dmarc
    from azure_tenant_audit.dns_shareable import shareable_dns_record

    posture = {"kind": "google_domain_posture", "id": "pct-google.test", "domain": "pct-google.test", "alias": True,
               "resolver_error": False, "dmarc": _summarize_dmarc([record])}
    findings = [row for row in build_google_findings({"snapshot": {}, "google_dns_posture": {"records": [posture]}})
                if row["rule_id"] == "google.dns_dmarc_pct_partial"]
    assert [row["returned_value"] for row in findings] == ([] if expected is None else [expected])
    for row in findings:
        assert shareable_dns_record(row, lambda name: "domain")["returned_value"] == expected


def test_the_new_dmarc_fields_survive_sharing_without_the_text_of_the_record() -> None:
    from azure_tenant_audit.dns_lookup import _summarize_dmarc

    dmarc = _summarize_dmarc(["v=DMARC1; p=none; p=reject; secret-tag=a; secret-tag=b; ruf=mailto:ann@private.test"])
    assert dmarc["duplicate_tags"] == ["p"], "only the tags that a rule reads are named; any other tag is the domain's own text"
    raw = redact_output({"domain": "private.test", "managed_by_microsoft": False, "resolver_error": None, "dmarc": dmarc})
    flat = redact_output({"kind": "dns_posture", "domain": "private.test", "dmarc_present": True, "dmarc_duplicate_tags": ["p"],
                          "dmarc_ruf_count": 1})

    assert raw["dmarc"]["duplicate_tags"] == ["p"] and raw["dmarc"]["ruf_count"] == 1
    assert flat["dmarc_duplicate_tags"] == ["p"] and flat["dmarc_ruf_count"] == 1
    hostile = redact_output({"kind": "dns_posture", "domain": "private.test", "dmarc_present": True,
                             "dmarc_duplicate_tags": ["p", "ann@private.test"], "dmarc_ruf_count": "ann@private.test"})
    assert "ann" not in str(raw) + str(hostile) and "secret" not in str(raw)


def test_a_shared_record_claims_no_more_than_the_run_read() -> None:
    from azure_tenant_audit.dns_lookup import _summarize_dmarc
    from azure_tenant_audit.normalize import build_normalized_snapshot

    dmarc = _summarize_dmarc(["v=DMARC1; p=reject; rua=mailto:a@x.test; rua=mailto:reports@dmarc.cyber.dhs.gov; ruf=mailto:a@x.test; ruf=mailto:b@x.test"])
    def project(section: dict) -> tuple[dict, dict, dict]:
        record = {"domain": "x.test", "managed_by_microsoft": False, "dmarc": section}
        payload = {"dns_posture": {"domainPosture": {"value": [record]}}}
        snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads=payload)
        (local,) = snapshot["dns_posture_objects"]["records"]
        return local, redact_output(local), redact_output(record)["dmarc"]

    local, shared, nested = project(dmarc)
    assert local["dmarc_duplicate_tags"] == ["rua", "ruf"]
    flat_fields = ("dmarc_rua_count", "dmarc_rua_own_count", "dmarc_ruf_count",
                   "dmarc_rua_invalid_count", "dmarc_cisa_rua_present")
    nested_fields = ("rua_count", "ruf_count", "rua_invalid_count", "ruf_invalid_count", "cisa_rua_present")
    assert shared.keys().isdisjoint(flat_fields)
    assert {key: nested[key] for key in nested_fields} == dict.fromkeys(nested_fields)

    _local, shared, nested = project(_summarize_dmarc(["v=DMARC1; p=reject"]))
    for key in flat_fields[:3]:
        assert type(shared[key]) is int and shared[key] == 0
    for key in nested_fields[:4]:
        assert type(nested[key]) is int and nested[key] == 0
    assert nested["cisa_rua_present"] is False


# ---- Google Workspace: a rule that could not judge a domain says so, and its finding is not called resolved ------


def _google_run(tmp_path: Path, name: str, record: str) -> Path:
    from auditex.google_workspace.run import run_google_offline

    sample = json.loads((ROOT / "examples" / "google_workspace_sample.json").read_text(encoding="utf-8"))
    from azure_tenant_audit.dns_lookup import _summarize_dmarc

    for row in sample["google_dns_posture"]["domainPosture"]["value"]:
        row["dmarc"] = _summarize_dmarc([record])
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    assert run_google_offline(sample_path=path, out=tmp_path / "out", tenant_name="acme", run_name=name, domain="example.com", customer_id="C123") in (0, 1)
    (run_dir,) = [entry for entry in (tmp_path / "out").iterdir() if entry.name.endswith(name)]
    return run_dir


@pytest.mark.parametrize(("record", "raised", "unread"), [
    ("v=DMARC1; p=none; p=reject", set(), {"google.dns_dmarc_monitor_only", "google.dns_dmarc_pct_partial"}),
    ("v=DMARC1; p=reject; p=none", set(), {"google.dns_dmarc_monitor_only", "google.dns_dmarc_pct_partial"}),
    ("v=DMARC1; p=none; pct=50; pct=100", {"google.dns_dmarc_monitor_only"}, set()),
    ("v=DMARC1; p=reject; pct=50; pct=100", set(), {"google.dns_dmarc_pct_partial"}),
])
def test_a_google_dmarc_rule_that_could_not_judge_says_so(tmp_path: Path, record: str, raised: set[str], unread: set[str]) -> None:
    from auditex.compare import compare_runs
    from azure_tenant_audit.baselines import rule_inputs_gap

    before, after = _google_run(tmp_path, "before", "v=DMARC1; p=none"), _google_run(tmp_path, "after", record)
    findings = json.loads((after / "findings" / "findings.json").read_text(encoding="utf-8"))
    rules = {row["rule_id"] for row in findings if row["rule_id"].startswith("google.dns_dmarc")}
    said = {rule for row in findings if row["rule_id"] == "google.evidence_unknown" for rule in row["returned_value"]["rules_not_evaluated"]}
    posture = json.loads((after / "normalized" / "google_dns_posture.json").read_text(encoding="utf-8"))

    assert rules == raised
    assert {rule for rule in said if rule.startswith("google.dns_dmarc")} == unread
    for rule in ("google.dns_dmarc_monitor_only", "google.dns_dmarc_pct_partial"):
        gap = rule_inputs_gap(rule, {"snapshot": {}, "google_dns_posture": posture})
        assert gap == ("dmarc_record_unreadable" if rule in unread else None), rule
    for row in findings:
        if str(row["id"]).startswith("google.evidence_unknown:dns_"):
            # No scope and no second run changes the record; only the domain's owner can.
            assert "once" in row["remediation"] and "scope" not in row["remediation"]
    delta = _delta(compare_runs([str(before), str(after)]))
    gone = {name: {row["rule_id"] for row in delta[name]} & {"google.dns_dmarc_monitor_only"} for name in ("resolved", "not_reassessed")}
    expected = "" if raised else "not_reassessed" if "google.dns_dmarc_monitor_only" in unread else "resolved"
    assert {name for name, rules in gone.items() if rules} == ({expected} - {""})


def _delta(result: object) -> dict:
    """The finding delta, wherever the comparison keeps it."""
    if isinstance(result, dict):
        if "resolved" in result and "not_reassessed" in result and isinstance(result["resolved"], list):
            return result
        for value in result.values():
            found = _delta(value)
            if found:
                return found
    if isinstance(result, list):
        for value in result:
            found = _delta(value)
            if found:
                return found
    return {}


class _Zone:
    endpoint = "https://dns.example.net/dns-query"

    def __init__(self, records: dict[str, list[str]]) -> None:
        self.records = records

    def query(self, name: str, record_type: str) -> list[str]:
        return self.records.get(name, []) if record_type == "TXT" else []


@pytest.mark.parametrize(("own", "judged"), [
    (["v=DMARC1; p=none; p=reject"], False),
    (["v=DMARC1; p=none; p=none"], False),
    (["v=DMARC1; p=none; fo=1; fo=1"], False),
    (["v=DMARC1; p=none; junk"], False),
    (["v=DMARC1; p=none", "v=DMARC1; p=reject"], False),
    # Receivers discard this one and take the parent's policy, as ScubaGoggles does.
    (["v=dmarc1; p=none"], True),
    (["google-site-verification=x"], True),
    ([], True),
])
def test_a_google_subdomain_is_not_judged_by_its_parent_when_its_own_record_is_unclear(own: list[str], judged: bool) -> None:
    """ScubaGoggles passes over a record that it cannot read and takes the parent's. The rows for assess keep that choice,
    but the domain is not protected by it, so the findings leave it open."""
    from auditex.google_workspace.findings import build_google_findings
    from azure_tenant_audit.baselines import rule_inputs_gap
    from azure_tenant_audit.dns_lookup import dmarc_with_tree_walk

    zone = _Zone({"_dmarc.contoso.example": ["v=DMARC1; p=reject"], "_dmarc.eu.contoso.example": own})
    section = dmarc_with_tree_walk("eu.contoso.example", zone)
    posture = {"domain": "eu.contoso.example", "alias": True, "resolver_error": False, "dmarc": section}
    snapshot = {"snapshot": {}, "google_dns_posture": {"records": [posture]}}
    raised = {row["id"] for row in build_google_findings(snapshot) if "dmarc" in row["id"]}

    assert (section["query_name"], section["records"]) == ("_dmarc.contoso.example", ["v=DMARC1; p=reject"])
    assert raised == (set() if judged else {"google.evidence_unknown:dns_dmarc_policy"})
    for rule in ("google.dns_dmarc_monitor_only", "google.dns_dmarc_pct_partial"):
        assert rule_inputs_gap(rule, snapshot) == (None if judged else "dmarc_record_unreadable")


def test_a_shared_finding_on_a_failed_dns_read_names_no_domain() -> None:
    row = {
        "id": "google.collector_issue:google_dns_posture:posture", "rule_id": "google.collector_issue",
        "affected_objects": ["google_dns_posture:posture:x.test"], "blast_radius": {"affected_objects": ["google_dns_posture:posture:x.test"]},
        "returned_value": {"surface": "posture", "object_count": 1, "objects": ["x.test"]},
    }
    shared = redact_output(row)

    assert "x.test" not in json.dumps(shared)
    (name,) = shared["returned_value"]["objects"]
    assert PSEUDONYM.fullmatch(name) and shared["id"] == row["id"]
    assert shared["affected_objects"] == shared["blast_radius"]["affected_objects"] == [f"google_dns_posture:posture:{name}"]
    # A failure of the whole read has no domain, and another collector's finding is not a DNS finding.
    assert redact_output({**row, "affected_objects": ["google_dns_posture:domains"]})["affected_objects"] == ["google_dns_posture:domains"]
    other = {"id": "google.evidence_unknown:mobile_encryption", "rule_id": "google.evidence_unknown", "collector": "google_devices",
             "returned_value": {"check": "mobile_encryption", "examples": ["device-1"]}}
    assert redact_output(other)["returned_value"]["examples"] == ["device-1"]


@pytest.mark.parametrize("finding_id", [
    "dns_posture:x.test:dmarc_missing", "google.dns_dmarc_monitor_only:x.test", "google.evidence_unknown:dns_dmarc_policy",
    "google.collector_issue:google_dns_posture:posture",
])
def test_a_shared_next_action_names_no_domain(finding_id: str) -> None:
    """These rows name their finding by its id alone, without the rule."""
    objects = ["google_dns_posture:posture:x.test" if "collector_issue" in finding_id else "x.test"]
    shared = redact_output({"next_actions": [{"id": finding_id, "title": "t", "severity": "high", "affected_objects": objects}]})

    assert "x.test" not in json.dumps(shared)
    assert PSEUDONYM.search(shared["next_actions"][0]["affected_objects"][0])
    assert redact_output(shared) == shared
    # A read that covers all domains names none.
    for whole, objects in (("dns_posture:domains", ["/domains"]), ("dns_posture:spf_records", ["doh://records/spf"]), ("dns_posture:collector", ["dns_posture"])):
        row = {"id": whole, "title": "t", "affected_objects": objects}
        assert redact_output({"next_actions": [row]}) == {"next_actions": [row]}
    other = {"id": "google.stale_user:u-1", "affected_objects": ["OU Sales"]}
    assert redact_output({"next_actions": [other]})["next_actions"][0]["affected_objects"] == ["OU Sales"]


def test_a_google_run_with_dns_findings_first_shares_no_domain(tmp_path: Path) -> None:
    from auditex import cli as auditex_cli

    sample = {"google_dns_posture": json.loads(GOOGLE_SAMPLE.read_text(encoding="utf-8"))["google_dns_posture"]}
    sample["google_dns_posture"]["domainPosture"]["value"] = [
        _google_posture(GOOGLE_DOMAIN),
        {"domain": GOOGLE_DUPLICATE, "alias": True, "resolver_error": False,
         "dmarc": {"present": True, "policy": "reject", "duplicate_tags": ["p"], "raw": "v=DMARC1; p=none; p=reject"}},
        {"domain": GOOGLE_ALIAS, "alias": True, "resolver_error": False, "dmarc": {"present": True, "policy": "none"}},
    ]
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    auditex_cli.main([
        "google", "run", "--offline", "--sample", str(path), "--domain", "example.com", "--customer-id", "my_customer",
        "--tenant-name", "Example", "--run-name", "dns", "--out", str(tmp_path / "out"),
    ])
    run_dir = tmp_path / "out" / "Example-dns"
    actions = json.loads((run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))["next_actions"]
    assert {GOOGLE_DUPLICATE, GOOGLE_ALIAS} <= {name for row in actions for name in row["affected_objects"]}

    exports, pack = _exports(run_dir, tmp_path)

    assert _hits(exports) == {}
    assert _hits(pack) == {}


def test_the_shared_finding_for_an_ignored_dmarc_record_keeps_its_reason() -> None:
    row = {"id": "dns_posture:x.test:dmarc_missing", "rule_id": "dns_posture.dmarc_missing", "returned_value": "invalid_record"}

    assert redact_output(row)["returned_value"] == "invalid_record"
    assert redact_output({**row, "returned_value": "v=dmarc1; rua=mailto:a@x.test"})["returned_value"] == "unusable"


# ---- The ledger of calls: one row per domain read, named after the domain ---------------------------------------


@pytest.mark.parametrize(("text", "expected"), [
    ("posture:X.test", "posture:{}"),
    ("public_footprint:x.test", "public_footprint:{}"),
    ("dns_posture:posture:x.test:3", "dns_posture:posture:{}:3"),
    ("google_dns_posture:posture:x.test:1", "google_dns_posture:posture:{}:1"),
    ("collection_gap:dns_posture.public_footprint:x.test", "collection_gap:dns_posture.public_footprint:{}"),
    ("doh://x.test", "doh://{}"),
    ("doh://https://x.test/private", "doh://{}"),
    ("posture:https://x.test/private", "posture:{}"),
    ("https://login.microsoftonline.com/x.test/v2.0/.well-known/openid-configuration",
     "https://login.microsoftonline.com/{}/v2.0/.well-known/openid-configuration"),
    ("https://mta-sts.x.test/.well-known/mta-sts.txt", "https://mta-sts.{}/.well-known/mta-sts.txt"),
    ("exposure:x.test:federated_domain_metadata_public", "exposure:{}:federated_domain_metadata_public"),
    # The text of a transport error can quote a certificate with other names of the tenant, and is cut off after 300
    # characters. Its kind, a reason and the host are what is shared.
    ("ConnectionError: HTTPSConnectionPool(host='mta-sts.x.test', port=443): Max retries exceeded (Failed to resolve 'mta-sts.x.te",
     "ConnectionError: host name not found (mta-sts.{})"),
    ("SSLError: HTTPSConnectionPool(host='mta-sts.x.test', port=443): Max retries exceeded (Caused by SSLError(CertificateError(\"hostname "
     "'mta-sts.x.test' doesn't match either of 'www.x.test', 'other.test'\")))", "SSLError: certificate not valid for the host (mta-sts.{})"),
    ("certificate_error: HTTPSConnectionPool(host='mta-sts.x.test', port=443): certificate verify failed: Hostname mismatch, certificate is "
     "not valid for 'mta-sts.x.test'. (_ssl.c:1006)", "certificate_error: certificate not valid for the host (mta-sts.{})"),
    ("SSLError: HTTPSConnectionPool(host='mta-sts.x.test', port=443): certificate verify failed: self-signed certificate",
     "SSLError: certificate not accepted (mta-sts.{})"),
    ("ReadTimeout: HTTPSConnectionPool(host='mta-sts.x.test', port=443): Read timed out. (read timeout=5)", "ReadTimeout: timed out (mta-sts.{})"),
    ("ConnectionError: ('Connection aborted.', mta-sts.x.test)", "ConnectionError: details withheld (mta-sts.{})"),
    ("| ConnectionError: Failed to resolve 'mta-sts.x.test' | next cell |", "| ConnectionError: host name not found (mta-sts.{}) | next cell |"),
    ("certificate is not valid for 'mta-sts.x.test'.", "certificate is not valid for 'mta-sts.{}'."),
    # The record that was asked for stays readable, so that a reader sees which one failed.
    ("DoH query failed for TXT _dmarc.x.test at https://dns.example.net", "DoH query failed for TXT _dmarc.{} at https://dns.example.net"),
    ("DoH query failed for TXT _smtp._tls.x.test at https://dns.example.net", "DoH query failed for TXT _smtp._tls.{} at https://dns.example.net"),
    ("DoH query failed for TXT selector1._domainkey.x.test at https://dns.example.net",
     "DoH query failed for TXT selector1._domainkey.{} at https://dns.example.net"),
    ("DoH resolver at https://dns.example.net could not answer TXT x.test: SERVFAIL", "DoH resolver at https://dns.example.net could not answer TXT {}: SERVFAIL"),
    ("See posture:x.test, doh://x.test and public_footprint:x.test.", "See posture:{0}, doh://{0} and public_footprint:{0}."),
])
def test_the_name_and_address_of_a_dns_read_carry_the_pseudonym_of_the_domain(text: str, expected: str) -> None:
    context = RedactionContext()
    name = redact_output({"dns_posture_objects": [{"kind": "dns_posture", "domain": "x.test"}]}, context=context)["dns_posture_objects"][0]["domain"]
    shared = redact_output({"name": text}, context=context)

    assert PSEUDONYM.fullmatch(name) and shared == {"name": expected.format(name)}
    assert redact_output(shared, context=context) == shared
    assert redact_output(text, profile=PROFILE_LOCAL) == text


@pytest.mark.parametrize("text", [
    "posture", "google.collector_issue:google_dns_posture:posture", "doh://records/spf_records", "DNS posture: two domains failed.",
    "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration", "https://login.microsoftonline.com/",
    "Serve the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt", "The file mta-sts.txt", "Publish mta-sts.txt.", "exposure:tenant",
    "dns_posture:collector", "dns_posture:dohEndpoint:1",
    "dns_posture:spf_records", "dns_posture:spf_records:56", "dns_posture:domains:1", "dns_posture:public_footprint:55", "google_dns_posture:posture:3",
])
def test_a_read_that_names_no_domain_stays_readable(text: str) -> None:
    assert redact_output({"name": text}) == {"name": text}


@pytest.mark.parametrize("text", [
    "DoH query failed for TXT {} at https://dns.example.net (timeout)", "DoH response from https://dns.example.net carried no usable status for TXT {}",
    "DoH resolver at https://dns.example.net could not answer TXT {}: SERVFAIL",
])
def test_the_error_of_a_dns_read_names_no_domain(text: str) -> None:
    # A selector that a tenant chose can hold its name, so only the selectors that Auditex tries by itself stay readable.
    for query in ("_dmarc.x.test", "selector1._domainkey.x.test", "x.test", "selector1-x.test._domainkey.x.onmicrosoft.com"):
        shared = redact_output({"error": text.format(query)})["error"]
        assert "x.test" not in shared and PSEUDONYM.search(shared)
        assert shared.startswith(text.split("{}")[0]) and shared.endswith(text.split("{}")[1])
        assert redact_output({"error": shared})["error"] == shared


def test_a_long_unspaced_text_after_a_call_name_takes_no_time() -> None:
    """The IDNA encoding of one label takes time that grows with the square of its length, and no DNS name is that long."""
    import time

    text = "Security posture:" + "".join(chr(0x4E00 + index) for index in range(8000))
    start = time.perf_counter()
    shared = redact_output({"description": text})["description"]
    assert time.perf_counter() - start < 2 and PSEUDONYM.search(shared)


def test_a_live_run_shares_no_domain_that_only_its_dns_reads_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from graph_fakes import FakeGraph, run_collectors

    from azure_tenant_audit.collectors import dns_posture
    from azure_tenant_audit.dns_lookup import DnsAnswer, DohError

    failing = "zq-posture-failing.test"

    class Resolver:
        endpoint = "https://dns.example.net/dns-query"

        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def query_detailed(self, name: str, record_type: str) -> DnsAnswer:
            if name.endswith(failing):
                raise DohError(f"DoH resolver at https://dns.example.net could not answer {record_type} {name}: SERVFAIL")
            records = {M365_DOMAIN: [SPF], f"_dmarc.{M365_DOMAIN}": ["v=DMARC1; p=none"], f"_mta-sts.{M365_DOMAIN}": ["v=STSv1; id=1"]}.get(name, [])
            return DnsAnswer(list(records) if record_type == "TXT" else [], "answers" if records and record_type == "TXT" else "nxdomain")

    class Fetcher:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def get_text(self, url: str, *args: object, **kwargs: object) -> tuple[None, str, str]:
            host = url.split("/")[2]
            return None, "", (f"ConnectionError: HTTPSConnectionPool(host='{host}', port=443): Max retries exceeded with url: /x (Caused by "
                              f"NameResolutionError(\"HTTPSConnection(host='{host}', port=443): Failed to resolve '{host}'\"))")

    monkeypatch.setattr(dns_posture, "DohClient", Resolver)
    monkeypatch.setattr(dns_posture, "RequestsHttpsFetcher", Fetcher)
    domains = [{"id": name, "isVerified": True, "isDefault": index == 0, "authenticationType": kind, "supportedServices": ["Email"]}
               for index, (name, kind) in enumerate(((M365_DOMAIN, "Federated"), (failing, "Managed")))]
    _, run_dir = run_collectors(monkeypatch, tmp_path, FakeGraph(lists={"/domains": domains}, objects={}), "dns_posture")
    local = (run_dir / "findings" / "findings.json").read_text(encoding="utf-8")
    assert f"exposure:{M365_DOMAIN}:federated_domain_metadata_public" in local and f"host='mta-sts.{M365_DOMAIN}'" in local
    names = [row["name"] for row in json.loads((run_dir / "api-inventory.json").read_text(encoding="utf-8"))["observed_calls"]]
    assert {f"posture:{M365_DOMAIN}", f"posture:{failing}", f"public_footprint:{M365_DOMAIN}"} <= set(names)

    exports, pack = _exports(run_dir, tmp_path)

    named = {str(path.relative_to(tmp_path)): found for root in (exports, pack) for path in sorted(root.rglob("*")) if path.is_file()
             if (found := [name for name in (M365_DOMAIN, failing) if name in path.read_text(encoding="utf-8", errors="replace").lower()])}
    assert named == {}
    # One domain has one pseudonym in the ledger, the footprint and the findings, so a reader can still follow it.
    calls = json.loads((pack / "api-calls.json").read_text(encoding="utf-8"))["observed_calls"]
    shared = json.loads((exports / "export.json").read_text(encoding="utf-8"))["sections"]
    footprint = {row["domain"] for row in shared["public_footprint"]["domains"]}
    assert len(footprint) == 2 and all(PSEUDONYM.fullmatch(name) for name in footprint)
    assert {row["name"].partition(":")[2] for row in calls if row["name"].startswith("posture:")} == footprint
    (monitor,) = [row for row in shared["findings"] if row["rule_id"] == "dns_posture.dmarc_monitor_only"]
    assert set(monitor["affected_objects"]) < footprint
    (federated,) = [row for row in shared["findings"] if row["rule_id"] == "exposure.federated_domain_metadata_public"]
    assert federated["affected_objects"] == monitor["affected_objects"] == [federated["evidence"]["domain"]]
    assert federated["returned_value"] == {"authentication_type": "Federated", "tenant_id_public": False}


@pytest.mark.parametrize("name", ["Certificate", "Resolve"])
def test_a_word_of_a_transport_reason_is_no_field_name(name: str) -> None:
    """The list of product fields is collected from the source. A group or person with such a name is still masked as a key."""
    shared = redact_output({"users": [{"id": "u", "displayName": name, "userPrincipalName": "a@x.test"}], "counts": {name: 3}})

    assert name not in json.dumps(shared) and list(shared["counts"].values()) == [3]
