"""The breach proof harness: the small corpus proves out, and the harness fails when a miss, false alarm or wrongly clear gap is real."""
from __future__ import annotations

import argparse
import ast
import importlib
import json
import re
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
proof = importlib.import_module("breach-proof")
from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.spec import parse_spec  # noqa: E402

SPECS = SCRIPTS / "synth_tenants" / "specs"
SMALL = SPECS / "breach-small.json"
FULL = SPECS / "breach-full.json"
ASSESSED_SIGNALS = {
    "m365.app_credential",
    "m365.consent_grant",
    "m365.mail_forwarding_rule",
    "m365.domain_federation",
    "m365.ca_exclusion",
    "m365.partner_relationship",
    "m365.cross_tenant_sync",
    "m365.federation_configuration",
    "m365.inbox_rule_deletes_security_sender",
    "gws.dwd_client",
    "gws.oauth_scope",
    "gws.gmail_forwarding_filter",
    "gws.super_admin",
    "gws.token_authorize_spread",
    "gws.filter_trashes_security_sender",
}


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _one_tenant_corpus(tmp_path: Path, variant: str | list[str], provider: str = "m365", count: int = 1) -> Path:
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps({"seed": 9, "provider": provider, "count": count, "as_of": "2026-11-11", "users": [10, 12], "variants": variant if isinstance(variant, list) else [variant]}),
        encoding="utf-8",
    )
    corpus = tmp_path / "corpus"
    assert proof.generate_corpora(spec, corpus) == [corpus / f"s0-{provider}"]
    return corpus / f"s0-{provider}"


def _prove(tmp_path: Path, corpus: Path) -> tuple[int, dict]:
    out = tmp_path / "out"
    code = proof.main(["--corpus", str(corpus), "--out", str(out), "--work", str(tmp_path / "work")])
    return code, _read(out / "breach-proof.json")


def test_small_corpus_finds_every_plant_with_no_false_alarm_and_no_wrongly_clear(tmp_path: Path, monkeypatch) -> None:
    alias = tmp_path / "logical temp"
    alias.symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.setattr(proof.tempfile, "tempdir", str(alias))
    out = tmp_path / "out"
    assert proof.main(["--spec", str(SMALL), "--out", str(out)]) == 0
    report = _read(out / "breach-proof.json")
    totals = report["totals"]
    assert report["ok"] is True
    assert totals["found_rate"] == 1.0 and totals["found"] == totals["planted"] and totals["missed"] == 0
    assert totals["false_alarms"] == 0 and totals["wrongly_clear"] == 0 and totals["replay_failures"] == totals["gap_mismatches"] == 0
    assert totals["framework_passes"] == totals["clean_tenants_not_clear"] == 0
    assert totals["by_kind"] == {"clean": 2, "gap": 17, "single": 15, "trap": 14}
    assert {signal: row["planted"] for signal, row in report["signals"].items()} == {
        "m365.app_credential": 6,
        "m365.consent_grant": 4,
        "m365.mail_forwarding_rule": 6,
        "m365.domain_federation": 1,
        "m365.ca_exclusion": 4,
        "m365.partner_relationship": 1,
        "m365.cross_tenant_sync": 2,
        "m365.federation_configuration": 1,
        "m365.inbox_rule_deletes_security_sender": 1,
        "gws.dwd_client": 1,
        "gws.oauth_scope": 1,
        "gws.gmail_forwarding_filter": 1,
        "gws.super_admin": 1,
        "gws.token_authorize_spread": 1,
        "gws.filter_trashes_security_sender": 8,
    }
    assert all(row["missed"] == 0 and row["found_rate"] == 1.0 for row in report["signals"].values())
    assert report["gaps"]["m365.partner_relationship"] == {"not_assessed": 2}
    assert report["traps"]["existing_partner"] == {"tenants": 1, "false_alarms": 0}
    assert report["gaps"] and all(set(reads) <= {"partial", "not_assessed"} for reads in report["gaps"].values())
    assert not any(report["problems"].values())
    markdown = (out / "breach-proof.md").read_text(encoding="utf-8")
    assert "Result: **PASS**" in markdown and "## Signals" in markdown and "## Traps" in markdown and "## Gaps" in markdown
    for text in (json.dumps(report), markdown):
        assert not re.search(r"/Users/|/Volumes/", text)


def test_suite_corpus_labels_both_partner_audit_gaps(tmp_path: Path) -> None:
    m365_corpus, _ = proof.generate_corpora(SMALL, tmp_path)
    partner_gaps = [
        (gap["mode"], gap["status"], gap["reason"])
        for path in sorted(m365_corpus.glob("*/labels.json"))
        for gap in _read(path)["gaps"] if gap["signal"] == "m365.partner_relationship"
    ]
    assert sorted(partner_gaps) == [
        ("absent", "not_assessed", "section_absent"), ("short_span", "not_assessed", "audit_span_short:7"),
    ]


def test_a_planted_object_the_findings_do_not_cite_is_a_miss(tmp_path: Path) -> None:
    corpus = _one_tenant_corpus(tmp_path, "single:m365.consent_grant")
    labels = _read(corpus / "t00000" / "labels.json")
    labels["plants"][0]["object_ids"] = ["00000000-not-in-any-finding"]
    (corpus / "t00000" / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
    code, report = _prove(tmp_path, corpus)
    assert code == 1 and report["ok"] is False
    assert report["totals"]["missed"] == 1 and report["signals"]["m365.consent_grant"]["missed"] == 1
    miss = report["problems"]["misses"][0]
    assert (miss["seed"], miss["index"], miss["signal"]) == (9, 0, "m365.consent_grant")
    assert miss["miss"] == ["no_finding_cites_the_planted_object"]


def test_a_breach_finding_on_a_tenant_labelled_a_trap_is_a_false_alarm(tmp_path: Path) -> None:
    corpus = _one_tenant_corpus(tmp_path, "single:m365.consent_grant")
    meta = _read(corpus / "t00000" / "meta.json")
    meta["variant"] = "trap:verified_publisher_app"
    (corpus / "t00000" / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    labels = _read(corpus / "t00000" / "labels.json")
    labels["plants"] = []
    (corpus / "t00000" / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
    code, report = _prove(tmp_path, corpus)
    assert code == 1 and report["totals"]["false_alarms"] == 1
    assert report["traps"] == {"verified_publisher_app": {"tenants": 1, "false_alarms": 1}}
    assert report["problems"]["false_alarms"][0]["signals"] == ["m365.consent_grant"]


def test_ca_proof_rejects_the_wrong_severity_on_a_plant_and_a_trap() -> None:
    signal = "m365.ca_exclusion"
    rule = "breach.ca_exclusion_recent"
    label = {"signal": signal, "rule_ids": [rule], "object_ids": ["policy-1"]}
    finding = {"id": "breach:ca_exclusion_recent:policy-1", "rule_id": rule, "severity": "medium"}
    block = {"signals": [{"id": signal, "provider": "m365", "wave": 1, "status": "found"}]}
    run = {"valid": True, "findings": [finding], "block": block}
    meta = {"provider": "m365", "variant": "single:m365.ca_exclusion"}
    labels = {"breach_rule_ids": [rule], "plants": [{**label, "severity": "high"}]}
    row = proof.score_tenant("sample", meta, labels, run, 0, {signal: [rule]})
    assert row["plants"][0]["miss"] == ["no_cited_finding_at_expected_severity:high"]

    finding["severity"] = "high"
    meta["variant"] = "trap:old_ca_exclusion"
    labels = {"breach_rule_ids": [rule], "traps": [{**label, "trap": "old_ca_exclusion", "expected_severity": "medium"}]}
    row = proof.score_tenant("sample", meta, labels, run, 0, {signal: [rule]})
    assert row["plants"][0]["miss"] == ["no_cited_finding_at_expected_severity:medium"]
    assert row["false_alarms"] == [{"rule_ids": [rule], "signals": [signal]}]


def test_a_gap_that_reads_clear_is_wrongly_clear(tmp_path: Path) -> None:
    corpus = _one_tenant_corpus(tmp_path, "clean")
    meta = _read(corpus / "t00000" / "meta.json")
    meta["variant"] = "gap:m365.domain_federation"
    (corpus / "t00000" / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    labels = _read(corpus / "t00000" / "labels.json")
    labels["gaps"] = [{"signal": "m365.domain_federation", "status": "not_assessed", "reason": "section_absent"}]
    (corpus / "t00000" / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
    code, report = _prove(tmp_path, corpus)
    assert code == 1 and report["totals"]["wrongly_clear"] == 1 and report["gaps"] == {"m365.domain_federation": {"clear": 1}}


def test_clean_tenants_report_any_signal_that_is_not_clear() -> None:
    labels = {"breach_rule_ids": ["breach.sp_credential_added"], "plants": [], "traps": [], "gaps": []}
    meta = {"provider": "m365", "variant": "clean", "seed": 1, "index": 0}
    block = {"signals": [
        {"id": "m365.app_credential", "provider": "m365", "wave": 1, "status": "clear", "reason": None},
        {"id": "m365.domain_federation", "provider": "m365", "wave": 1, "status": "partial", "reason": "audit_span_short:3"},
        {"id": "m365.cross_tenant_sync", "provider": "m365", "wave": 2, "status": "not_assessed", "reason": "sync_section_absent"},
    ]}
    row = proof.score_tenant("t", meta, labels, {"valid": True, "findings": [], "block": block}, 0, {})
    assert row["non_clear"] == [
        {"signal": "m365.cross_tenant_sync", "status": "not_assessed", "reason": "sync_section_absent"},
        {"signal": "m365.domain_federation", "status": "partial", "reason": "audit_span_short:3"},
    ]
    assert not row["false_alarms"]
    assert proof.summarise([row], ["m365.app_credential"])["totals"]["clean_tenants_not_clear"] == 1


@pytest.mark.parametrize(("rows", "expected"), [
    ([("m365.consent_grant", "clear")], []),
    ([("m365.consent_grant", "partial")], [{"signal": "m365.consent_grant", "status": "partial", "reason": None}]),
    ([], [{"signal": "m365.consent_grant", "status": "absent", "reason": "signal_absent"}]),
])
def test_a_clean_tenant_that_does_not_read_clear_fails_the_proof(rows: list, expected: list[dict], capsys, monkeypatch, tmp_path) -> None:
    catalogue = {"m365.consent_grant": [], "gws.dwd_client": []}
    block = {"signals": [_signal(signal, status, None) for signal, status in rows]}
    clean = proof.score_tenant("c", {"provider": "m365", "variant": "clean"}, {}, {"valid": True, "findings": [], "block": block},
                               0, catalogue)
    assert clean["non_clear"] == expected
    plant = proof.score_tenant(
        "p", {"provider": "m365", "variant": "single:m365.consent_grant"},
        {"plants": [{"signal": "m365.consent_grant", "object_ids": ["app-1"], "rule_ids": ["breach.x"]}]},
        {"valid": True, "findings": [{"rule_id": "breach.x", "evidence": ["app-1"]}],
         "block": {"signals": [_signal("m365.consent_grant", "found", None)]}}, 0, catalogue,
    )
    report = {**proof.summarise([clean, plant], sorted(catalogue)), "timing": {"seconds": 0, "seconds_per_tenant": 0}}
    assert report["ok"] is not bool(expected)
    monkeypatch.setattr(proof, "prove", lambda *_args: report)
    assert proof.main(["--corpus", str(tmp_path), "--out", str(tmp_path / "out")]) == int(bool(expected))
    assert f"clean tenants not clear {len(expected)}," in capsys.readouterr().out



def _successful_plant():
    signal, rule = "m365.consent_grant", "breach.consent_granted_recent"
    meta = {"provider": "m365", "variant": f"single:{signal}"}
    labels = {"plants": [{"signal": signal, "object_ids": ["synthetic-app"], "rule_ids": [rule]}]}
    run = {"valid": True, "findings": [{"rule_id": rule, "evidence": ["synthetic-app"]}],
           "block": {"signals": [_signal(signal, "found", None)]}}
    plant = proof.score_tenant("positive", meta, labels, run, 0, {signal: [rule]})
    assert plant["plants"][0]["found"] is True
    return plant


def test_a_rule_the_sweep_could_not_judge_must_not_pass_a_framework_table(tmp_path: Path) -> None:
    rule = "breach.consent_granted_recent"
    pack = {
        "breach_sweep": {"signals": [{**_signal("m365.consent_grant", "partial", "unparsable"), "limits": ["unparsable", f"{rule}:unparsable"]}]},
        "baseline_alignment": {"frameworks": {"mcsb": {"controls": [{"rule_statuses": [{"rule_id": rule, "status": "pass"}]}]}}},
    }
    (tmp_path / "reports").mkdir()
    path = tmp_path / "reports" / "report-pack.json"
    meta = {"provider": "m365", "variant": "gap:m365.consent_grant"}

    def score() -> dict:
        path.write_text(json.dumps(pack), encoding="utf-8")
        return proof.score_tenant("t", meta, {}, proof.load_run(tmp_path), 0, {})

    plant = _successful_plant()
    row = score()
    assert row["framework_passes"] == [{"signal": "m365.consent_grant", "rule_id": rule, "frameworks": ["mcsb"]}]
    report = proof.summarise([plant, row], ["m365.consent_grant"])
    assert report["totals"]["found"] == report["totals"]["planted"] == 1
    assert report["ok"] is False and report["totals"]["framework_passes"] == 1
    pack["baseline_alignment"]["frameworks"]["mcsb"]["controls"][0]["rule_statuses"][0]["status"] = "not_assessed"
    corrected = score()
    assert corrected["framework_passes"] == []
    assert proof.summarise([plant, corrected], ["m365.consent_grant"])["ok"] is True


def test_a_clean_tenant_reading_partial_for_a_part_no_rule_checks_is_expected() -> None:
    labels = {"breach_rule_ids": [], "plants": [], "traps": [], "gaps": []}
    meta = {"provider": "gws", "variant": "clean", "seed": 1, "index": 0}
    block = {"signals": [{"id": "gws.oauth_scope", "provider": "gws", "wave": 1, "status": "partial",
                          "reason": "apps_script_not_assessed"}]}
    run = {"valid": True, "findings": [], "block": block}
    unchecked = proof.catalogue_unchecked()
    assert unchecked["gws.oauth_scope"] == ["apps_script_not_assessed"]
    assert proof.score_tenant("t", meta, labels, run, 0, {}, unchecked)["non_clear"] == []
    # Any other reason on that signal is still a clean tenant not reading clear.
    other = {**run, "block": {"signals": [{**block["signals"][0], "reason": "oauth_grants_unreadable"}]}}
    assert proof.score_tenant("t", meta, labels, other, 0, {}, unchecked)["non_clear"]


def test_a_crashed_replay_is_a_failure_not_a_pass() -> None:
    meta = {"provider": "m365", "variant": "single:m365.consent_grant", "seed": 1, "index": 0}
    row = proof.score_tenant("t", meta, {"plants": [{"signal": "m365.consent_grant", "object_ids": ["x"]}]}, None, None, {})
    plant = _successful_plant()
    assert proof.summarise([plant], ["m365.consent_grant"])["ok"] is True
    report = proof.summarise([plant, row], ["m365.consent_grant"])
    assert report["totals"]["found"] == report["totals"]["planted"] == 1
    assert report["ok"] is False and report["totals"]["replay_failures"] == 1


def test_usage_errors_exit_two(tmp_path: Path) -> None:
    out = ["--out", str(tmp_path / "o")]
    assert proof.main(["--spec", str(tmp_path / "missing.json"), *out]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"specs": [{"seed": 1, "provider": "m365", "count": 1, "as_of": "2026-11-11", "variants": ["single:nope"]}]}), encoding="utf-8")
    assert proof.main(["--spec", str(bad), *out]) == 2
    assert proof.main(["--spec", str(SMALL), "--limit", "0", *out]) == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    assert proof.main(["--corpus", str(empty), *out]) == 2
    with pytest.raises((SystemExit, argparse.ArgumentError)):
        proof.main(["--spec", str(SMALL), "--corpus", str(empty), *out])
    with pytest.raises((SystemExit, argparse.ArgumentError)):
        proof.main(["--sp", str(SMALL), *out])  # abbreviations are off


@pytest.mark.parametrize("keep", [[], ["--keep-corpus"]])
def test_a_work_directory_in_use_is_refused_and_left_as_it_was(keep: list[str], tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(proof, "generate_corpora", lambda *_: pytest.fail("a corpus was generated"))
    monkeypatch.setattr(proof, "prove", lambda *_, **__: pytest.fail("a replay was started"))
    work = tmp_path / "work"
    sentinels = {work / name: name for name in ("corpus/s0-m365/labels.json", "runs/earlier/report.json", "notes.txt")}
    for path, text in sentinels.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    before = sorted(work.rglob("*"))
    out = tmp_path / "out"
    assert proof.main(["--spec", str(SMALL), "--out", str(out), "--work", str(work), *keep]) == 2
    assert "--work must be absent or empty" in capsys.readouterr().err
    assert sorted(work.rglob("*")) == before
    assert {path: path.read_text(encoding="utf-8") for path in sentinels} == sentinels
    assert not out.exists()


def test_a_work_path_that_is_a_file_is_refused_and_left_as_it_was(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.write_text("mine", encoding="utf-8")
    assert proof.main(["--spec", str(SMALL), "--out", str(tmp_path / "out"), "--work", str(work)]) == 2
    assert work.read_text(encoding="utf-8") == "mine"


@pytest.mark.parametrize("prepared", [False, True])
@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("keep", [False, True])
def test_an_accepted_work_directory_loses_only_what_the_proof_made(
    prepared: bool, fails: bool, keep: bool, tmp_path: Path, monkeypatch,
) -> None:
    def prove(corpora: list[Path], work: Path, _limit: int | None) -> dict:
        assert corpora[0].is_dir()
        (work / "runs" / "left").mkdir(parents=True)
        if fails:
            raise proof.ProofError("stopped")
        report = proof.summarise([], [])
        return {**report, "timing": {"seconds": 0, "seconds_per_tenant": None}}

    monkeypatch.setattr(proof, "prove", prove)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"seed": 9, "provider": "m365", "count": 1, "as_of": "2026-11-11", "users": [10, 12], "variants": ["clean"]}), encoding="utf-8")
    work = tmp_path / "work"
    if prepared:
        work.mkdir()
    code = proof.main(["--spec", str(spec), "--out", str(tmp_path / "out"), "--work", str(work), *(["--keep-corpus"] if keep else [])])
    assert (code == 2) is fails
    assert sorted(path.name for path in work.iterdir()) == (["corpus", "runs"] if keep else [])


def test_the_specs_cover_every_signal_and_trap_and_the_full_one_is_about_500_tenants() -> None:
    for path, total in ((SMALL, None), (FULL, 500)):
        count, variants = 0, set()
        for raw in _read(path)["specs"]:
            module = gws if raw["provider"] == "gws" else m365
            spec = parse_spec(raw, module.signal_ids(), module.trap_names())
            count += spec.count
            variants |= {item.text for item in spec.variants}
        assert {f"{kind}:{signal}" for signal in ASSESSED_SIGNALS for kind in ("single", "gap")} <= variants
        assert {f"trap:{name}" for name in (*m365.trap_names(), *gws.trap_names())} >= {v for v in variants if v.startswith("trap:")}
        assert total is None or count == total
    assert {f"trap:{name}" for name in (*m365.trap_names(), *gws.trap_names())} <= variants


def test_the_harness_has_no_network_graph_google_or_bootstrap_imports() -> None:
    forbidden = re.compile(
        r"^(requests|httpx|urllib3|urllib\.request|http|socket|ssl|aiohttp|msal|azure|google|googleapiclient)(\.|$)"
        r"|graph|tenant[-_]bootstrap"
    )
    tree = ast.parse((SCRIPTS / "breach-proof.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names = [node.module or ""]
        else:
            continue
        for name in names:
            assert not forbidden.search(name), f"breach-proof.py imports {name}"


# ------------------------------------------------------------------------------------------ W10: gaps need the expected row


def _gap_row(label: dict, signals: list[dict], provider: str = "m365") -> dict:
    meta = {"provider": provider, "variant": f"gap:{label['signal']}", "seed": 1, "index": 0}
    labels = {"breach_rule_ids": [], "plants": [], "traps": [], "gaps": [label]}
    run = {"valid": True, "findings": [], "block": {"signals": signals}}
    return proof.score_tenant("t", meta, labels, run, 0, {})


def _signal(signal_id: str, status: str, reason: str | None, wave: int = 1, provider: str = "m365") -> dict:
    return {"id": signal_id, "provider": provider, "wave": wave, "status": status, "reason": reason}


FEDERATION_NOT_ASSESSED = {"signal": "m365.domain_federation", "status": "not_assessed", "reason": "collector_blocked:identity"}
FEDERATION_PARTIAL = {"signal": "m365.domain_federation", "status": "partial", "reason": "retention_limited:7"}


def test_a_gap_whose_signal_row_is_missing_is_rejected_not_passed() -> None:
    other = _signal("m365.app_credential", "clear", None)
    row = _gap_row(FEDERATION_NOT_ASSESSED, [other])
    assert row["gaps"][0]["status"] == "absent" and row["gaps"][0]["matched"] is False
    assert row["gaps"][0]["miss"] == ["signal_missing"]
    report = proof.summarise([_successful_plant(), row], ["m365.app_credential"])
    assert report["totals"]["found"] == report["totals"]["planted"] == 1
    assert report["ok"] is False
    assert report["totals"]["gap_mismatches"] == 1 and report["totals"]["wrongly_clear"] == 0
    assert report["problems"]["gap_mismatches"][0]["miss"] == ["signal_missing"]
    assert report["gaps"] == {"m365.domain_federation": {"absent": 1}}


def test_a_gap_row_from_another_provider_or_wave_does_not_stand_in_for_the_signal() -> None:
    wrong_wave = _signal("m365.domain_federation", "not_assessed", "collector_blocked:identity", wave=2)
    wrong_provider = _signal("m365.domain_federation", "not_assessed", "collector_blocked:identity", provider="gws")
    assert _gap_row(FEDERATION_NOT_ASSESSED, [wrong_wave, wrong_provider])["gaps"][0]["miss"] == ["signal_missing"]


def test_a_not_assessed_gap_passes_only_with_the_labelled_status_and_reason() -> None:
    good = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "not_assessed", "collector_blocked:identity")])
    assert good["gaps"][0]["matched"] is True and good["gaps"][0]["miss"] == []
    wrong_reason = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "not_assessed", "collector_not_run")])
    assert wrong_reason["gaps"][0]["miss"] == ["reason_collector_not_run_expected_collector_blocked:identity"]
    wrong_status = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "partial", "collector_blocked:identity")])
    assert wrong_status["gaps"][0]["miss"] == ["status_partial_expected_not_assessed"]
    no_reason = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "not_assessed", None)])
    assert no_reason["gaps"][0]["miss"] == ["reason_missing_expected_collector_blocked:identity"]


def test_a_partial_gap_passes_only_with_partial_and_the_labelled_reason_prefix() -> None:
    good = _gap_row(FEDERATION_PARTIAL, [_signal("m365.domain_federation", "partial", "retention_limited:7")])
    assert good["gaps"][0]["matched"] is True
    prefix = _gap_row({**FEDERATION_PARTIAL, "reason": "retention_limited"}, [_signal("m365.domain_federation", "partial", "retention_limited:7")])
    assert prefix["gaps"][0]["matched"] is True
    lookalike = _gap_row({**FEDERATION_PARTIAL, "reason": "retention"}, [_signal("m365.domain_federation", "partial", "retention_limited:7")])
    assert lookalike["gaps"][0]["miss"] == ["reason_retention_limited:7_expected_retention"]
    not_assessed = _gap_row(FEDERATION_PARTIAL, [_signal("m365.domain_federation", "not_assessed", "retention_limited:7")])
    assert not_assessed["gaps"][0]["miss"] == ["status_not_assessed_expected_partial"]


def test_a_gap_that_reads_clear_or_found_is_a_mismatch_and_clear_is_wrongly_clear() -> None:
    clear = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "clear", None)])
    assert clear["gaps"][0]["wrongly_clear"] is True and clear["gaps"][0]["matched"] is False
    found = _gap_row(FEDERATION_NOT_ASSESSED, [_signal("m365.domain_federation", "found", None)])
    assert found["gaps"][0]["wrongly_clear"] is False and found["gaps"][0]["miss"][0] == "status_found_expected_not_assessed"
    report = proof.summarise([_successful_plant(), clear, found], ["m365.domain_federation", "m365.consent_grant"])
    assert report["totals"]["found"] == report["totals"]["planted"] == 1
    assert report["ok"] is False and report["totals"]["wrongly_clear"] == 1 and report["totals"]["gap_mismatches"] == 2


def test_a_gap_label_without_status_or_reason_still_needs_the_row_and_forbids_clear() -> None:
    bare = {"signal": "m365.domain_federation"}
    assert _gap_row(bare, [_signal("m365.domain_federation", "partial", "x")])["gaps"][0]["matched"] is True
    assert _gap_row(bare, [_signal("m365.domain_federation", "not_assessed", None)])["gaps"][0]["matched"] is True
    assert _gap_row(bare, [])["gaps"][0]["miss"] == ["signal_missing"]
    assert _gap_row(bare, [_signal("m365.domain_federation", "clear", None)])["gaps"][0]["miss"] == ["status_clear_expected_not_clear"]
    assert _gap_row(bare, [_signal("m365.domain_federation", "weird", None)])["gaps"][0]["miss"] == ["status_weird_expected_not_clear"]


def test_a_known_positive_needs_its_signal_row_and_a_found_status() -> None:
    meta = {"provider": "m365", "variant": "single:m365.consent_grant", "seed": 1, "index": 0}
    labels = {"breach_rule_ids": ["breach.consent_grant"], "plants": [{"signal": "m365.consent_grant", "object_ids": ["app-1"],
                                                       "rule_ids": ["breach.consent_grant"]}], "traps": [], "gaps": []}
    finding = {"rule_id": "breach.consent_grant", "evidence": ["app-1"]}
    found = {"valid": True, "findings": [finding], "block": {"signals": [_signal("m365.consent_grant", "found", None)]}}
    row = proof.score_tenant("t", meta, labels, found, 0, {})
    assert row["plants"] == [{"signal": "m365.consent_grant", "kind": None, "found": True, "miss": [], "rule_ids": ["breach.consent_grant"]}]
    deleted = {**found, "block": {"signals": []}}
    row = proof.score_tenant("t", meta, labels, deleted, 0, {})
    assert row["plants"][0]["found"] is False and row["plants"][0]["miss"] == ["block_reads_absent"]
    partial = {**found, "block": {"signals": [_signal("m365.consent_grant", "partial", "collector_partial:app_consent")]}}
    assert proof.score_tenant("t", meta, labels, partial, 0, {})["plants"][0]["miss"] == ["block_reads_partial"]


def test_cross_tenant_sync_trap_expects_clear(tmp_path: Path) -> None:
    corpus = _one_tenant_corpus(tmp_path, "trap:partner_sync_disabled_or_absent")
    tenant = corpus / "t00000"
    trap, = _read(tenant / "labels.json")["traps"]
    assert (trap["signal"], trap["status"]) == ("m365.cross_tenant_sync", "clear")
    sample = _read(tenant / "sample.json")["cross_tenant_access"]
    partner, = [row for row in sample["partnerConfigurations"]["value"] if row["display_name"] == "No Synchronisation Policy"]
    sync_read, = [row for row in sample["partnerIdentitySynchronization"]["value"] if row["tenant_id"] == partner["tenant_id"]]
    assert (sync_read["read_status"], sync_read["is_sync_allowed"]) == ("read", False)


@pytest.mark.parametrize(("status", "expected", "summary"), [
    ("clear", [], (True, 0)),
    ("not_assessed", [{"signal": "m365.consent_grant", "status": "not_assessed", "expected": "clear"}], (False, 1)),
    (None, [{"signal": "m365.consent_grant", "status": "absent", "expected": "clear"}], (False, 1)),
])
def test_proof_requires_the_labelled_trap_status(status: str | None, expected: list[dict], summary: tuple[bool, int]) -> None:
    meta = {"provider": "m365", "variant": "trap:verified_publisher_app", "seed": 9, "index": 0}
    labels = {"traps": [{"signal": "m365.consent_grant", "status": "clear"}]}
    signals = [] if status is None else [_signal("m365.consent_grant", status, None)]
    run = {"valid": True, "findings": [], "block": {"signals": signals}}
    row = proof.score_tenant("t", meta, labels, run, 0, {})
    assert row["trap_mismatches"] == expected
    assert row["false_alarms"] == []

    plant = proof.score_tenant(
        "p", {"provider": "m365", "variant": "single:m365.consent_grant", "seed": 9, "index": 1},
        {"plants": [{"signal": "m365.consent_grant", "object_ids": ["app-1"], "rule_ids": ["breach.unverified_app_high_scope_consent"]}]},
        {"valid": True, "findings": [{"rule_id": "breach.unverified_app_high_scope_consent", "evidence": ["app-1"]}],
         "block": {"signals": [_signal("m365.consent_grant", "found", None)]}}, 0, {},
    )
    report = proof.summarise([row, plant], ["m365.consent_grant"])
    assert (report["ok"], report["totals"]["trap_mismatches"]) == summary


def test_deleting_one_signal_from_a_real_gap_replay_makes_the_proof_fail(tmp_path: Path) -> None:
    corpus = _one_tenant_corpus(tmp_path, ["single:m365.consent_grant", "gap:m365.domain_federation"], count=2)
    (tmp_path / "intact").mkdir()
    code, report = _prove(tmp_path / "intact", corpus)
    assert code == 0 and report["totals"]["gap_mismatches"] == 0 and report["totals"]["gap_reads"] == 1
    real = proof.load_run

    def without_signal(run: Path) -> dict:
        loaded = real(run)
        loaded["block"] = {**loaded["block"], "signals": [row for row in loaded["block"]["signals"] if row["id"] != "m365.domain_federation"]}
        return loaded

    proof.load_run = without_signal
    try:
        (tmp_path / "deleted").mkdir()
        code, report = _prove(tmp_path / "deleted", corpus)
    finally:
        proof.load_run = real
    assert code == 1 and report["ok"] is False
    assert report["totals"]["gap_mismatches"] == 1 and report["gaps"] == {"m365.domain_federation": {"absent": 1}}
    assert report["problems"]["gap_mismatches"][0]["miss"] == ["signal_missing"]
