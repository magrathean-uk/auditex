"""#221 and #220: outputs say which version they are, and the customer pack leads a pack-only reader through it.

Synthetic runs only; nothing here reads a live tenant.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path

import pytest
from gate_support import offline_run
from test_redaction_keyed_pseudonyms import _keyed, _keyless, _preview

from auditex.reporting import (
    CSV_ACTION_PLAN_NOTICE,
    render_enterprise_handoff_markdown,
    verify_enterprise_handoff_pack,
    write_enterprise_handoff_pack,
)
from azure_tenant_audit.output_redaction import TEMPORARY_KEY_NOTICE

# ------------------------------------------------------------------------------------------------ #221


def test_local_and_shareable_versions_are_distinguishable_on_opening(tmp_path: Path) -> None:
    run = _keyed(tmp_path / "run")
    for fmt, marker in (("md", "Handling: "), ("html", "<strong>Handling:</strong> ")):
        local = _preview(run, fmt, "local")["content"]
        shareable = _preview(run, fmt, "shareable")["content"]
        assert marker + "local profile" in local and marker + "shareable profile" in shareable
        assert marker + "shareable profile" not in local
        # The same default file name is written by both: what is inside must tell them apart at the top.
        first = lambda text: text.split("Result", 1)[0]  # noqa: E731
        assert "Reading masked values" not in first(local) and "Reading masked values" in first(shareable)


def test_masked_placeholder_and_absent_are_explained_before_the_first_register(tmp_path: Path) -> None:
    run = _keyed(tmp_path / "run")
    content = _preview(run, "md", "shareable")["content"]
    line = next(row for row in content.splitlines() if row.startswith("- Reading masked values:"))
    assert "masked value" in line and "run-local placeholder" in line and "absent evidence" in line
    assert content.index(line) < content.index("## ", content.index("## Run summary") + 4)


@pytest.mark.parametrize("fmt", ["md", "html"])
def test_temporary_key_warning_precedes_the_first_register_and_the_closing_notice_stays(tmp_path: Path, fmt: str) -> None:
    run = _keyless(tmp_path / "run")
    content = _preview(run, fmt, "shareable")["content"]
    warning = content.index("not stable across sessions")  # the opening line, first mention
    opening_label = "Pseudonym key"
    assert opening_label in content[:warning + 200]
    first_register = content.index("Executive Summary") if "Executive Summary" in content else len(content)
    assert warning < first_register
    # The contractual closing notice is still there, byte for byte.
    notice = TEMPORARY_KEY_NOTICE if fmt == "md" else __import__("html").escape(TEMPORARY_KEY_NOTICE)
    assert content.count(notice) == 1
    if fmt == "md":
        assert content.rstrip("\n").endswith(notice)
    keyed = _preview(_keyed(tmp_path / "keyed"), fmt, "shareable")["content"]
    assert "Pseudonym key" not in keyed.split("Result", 1)[0] and "not stable across sessions" not in keyed


def _action_plan_run(tmp_path: Path) -> Path:
    run = offline_run(tmp_path, "csv")
    pack = run / "reports" / "report-pack.json"
    payload = json.loads(pack.read_text())
    payload["action_plan"] = [
        {"id": "a-0", "title": "Low", "severity": "low", "status": "open", "rule_id": "r0"},
        {"id": "a-2", "title": "Second", "severity": "high", "status": "open", "rule_id": "r1"},
        {"id": "a-00", "title": "Other rule", "severity": "high", "status": "open", "rule_id": "r2"},
        {"id": "a-1", "title": "=SUM(1)", "severity": "high", "status": "open", "rule_id": "r1"},
    ]
    pack.write_text(json.dumps(payload))
    from gate_support import rehash

    rehash(run)
    return run


def test_csv_contract_is_unchanged_and_the_cli_names_an_action_plan_csv(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from auditex.cli import main
    from auditex.reporting import preview_report

    run = _action_plan_run(tmp_path)
    content = preview_report(run_dir=str(run), format_name="csv", exclude_sections=["findings"], profile="shareable")["content"]
    rows = list(csv.reader(io.StringIO(content)))
    assert rows[0][:2] == ["id", "title"] and rows[0][10] == "framework_mappings"  # the first eleven columns keep their place
    assert rows[-1][0] == "row_source" and rows[-1][1] == CSV_ACTION_PLAN_NOTICE  # closing marker stays
    assert [row[0] for row in rows[1:-1]] == ["a-1", "a-2", "a-00", "a-0"]
    assert rows[1][1] == "'=SUM(1)"
    capsys.readouterr()
    assert main(["export", "run", "csv", str(run), "--exclude-section", "findings"]) == 0
    seen = capsys.readouterr()
    receipt = json.loads(seen.out)  # stdout is still exactly the JSON receipt
    assert receipt["name"] == "csv"
    assert "action plan rows, not findings" in seen.err and "shareable profile" in seen.err
    assert main(["export", "run", "csv", str(run)]) == 0
    assert "action plan rows" not in capsys.readouterr().err


def test_render_command_says_local_profile_on_stderr_and_keeps_stdout_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from auditex.cli import main

    run = _action_plan_run(tmp_path)
    capsys.readouterr()
    assert main(["report", "render", str(run), "--format", "md"]) == 0
    seen = capsys.readouterr()
    assert json.loads(seen.out)["format"] == "md"
    assert "local profile" in seen.err and "not for sharing" in seen.err
    assert main(["export", "run", "md", str(run)]) == 0
    seen = capsys.readouterr()
    assert json.loads(seen.out)["name"] == "md" and "shareable profile" in seen.err


# ------------------------------------------------------------------------------------------------ #220


@pytest.fixture
def pack(tmp_path: Path) -> Path:
    run = offline_run(tmp_path, "pack")
    target = tmp_path / "pack-out"
    write_enterprise_handoff_pack(run, target)
    return target


def test_readme_opens_with_identity_and_leads_with_pack_verification(pack: Path) -> None:
    text = (pack / "README.md").read_text()
    head = text.split("## Generated files")[0]
    for label in ("- Run ID: ", "- Run date: ", "- Provider: ", "- Handling: customer pack profile", "- Status: ",
                  "- Readiness: ", "- Known limitations: "):
        assert label in head, label
    assert text.index("## Verify this pack first") < text.index("## Audit outcome") < text.index("## File guide")
    assert "auditex report verify-pack <pack-dir>" in text and "needs only this pack" in text
    assert "separate from the audit outcome" in text
    assert text.index("## Verify this pack first") < text.index("## Generated files")


def test_pack_readers_get_the_same_verification_steps_and_a_direct_file_index(pack: Path) -> None:
    readme = (pack / "README.md").read_text(encoding="utf-8")
    handoff = (pack / "handoff.md").read_text(encoding="utf-8")
    steps = readme.split("## Verify this pack first", 1)[1].split("## Audit outcome", 1)[0]
    assert steps == handoff.split("## Verify this pack first", 1)[1].split("## Pack summary", 1)[0]
    for option in ("--expect-manifest-sha256", "--expect-checksums-sha256", "--expect-pack-manifest-sha256"):
        assert option in steps
    assert "separate channel" in steps and "checksums.sha256" in steps
    assert "| File | What to check |" in readme
    assert "Reviewer prove-this rows" not in readme and "Review `report.md` for the report" not in readme


def test_every_file_named_by_an_instruction_is_in_the_pack_and_validation_resolves(pack: Path) -> None:
    text = (pack / "README.md").read_text()
    assert (pack / "source-artifacts" / "validation.json").is_file()
    assert "`source-artifacts/validation.json`" in text
    assert "Check `validation.json`" not in text
    for name in ("handoff.md", "report.md", "api-calls.md", "permissions.md", "proof-table.md", "checksums.sha256"):
        assert f"`{name}`" in text and (pack / name).is_file(), name
    assert ("`ce-plus-practice.md`" in text) == (pack / "ce-plus-practice.md").is_file()  # linked only when included
    assert verify_enterprise_handoff_pack(pack)["valid"]


@pytest.mark.parametrize(("platform", "provider"), [
    ("m365", "Microsoft 365"),
    ("google_workspace", "Google Workspace"),
    (None, "not recorded in this bundle"),
])
def test_omitted_validation_is_explicitly_unavailable_and_listed_apart(
    tmp_path: Path, platform: str | None, provider: str,
) -> None:
    from auditex.report_pack import _render_pack_readme
    from auditex.reporting import enterprise_handoff

    run = offline_run(tmp_path, "novalid")
    payload = enterprise_handoff(run)
    handoff = render_enterprise_handoff_markdown(payload, pack_included=["run-manifest.json"])
    assert "Validation result file: not included in this pack" in handoff
    assert "`source-artifacts/validation.json`" not in handoff
    assert "| validation.json | not included (original run only) |" in handoff
    manifest = {
        "handoff_status": "ready", "source": {"tenant": {"platform": platform} if platform else {}},
        "generated_files": [{"path": "handoff.md", "sha256": "0" * 64}],
        "source_artifacts": [
            {"source_path": "run-manifest.json", "present": True, "path": "source-artifacts/run-manifest.json", "sha256": "1" * 64},
            {"source_path": "validation.json", "present": False, "skipped_reason": "not_in_bundle_hashes", "purpose": "x"},
        ],
    }
    readme = _render_pack_readme(manifest)
    assert "Validation result file: not included in this pack" in readme and "`source-artifacts/validation.json`" not in readme
    assert "## Outside this pack" in readme and "not_in_bundle_hashes" in readme
    assert [line for line in readme.splitlines() if line.startswith("- Provider: ")] == [f"- Provider: {provider}"]


def test_handoff_leads_with_verification_and_limitations_before_inventory(pack: Path) -> None:
    text = (pack / "handoff.md").read_text()
    for label in ("- Run ID: ", "- Run date: ", "- Provider: ", "- Handling: customer pack profile", "- Readiness: "):
        assert label in text.split("## Verify this pack first")[0] or label in text[:1500], label
    verify = text.index("## Verify this pack first")
    summary = text.index("## Pack summary")
    commands = text.index("## Commands")
    received = text.index("## Files in this pack")
    assert verify < summary < commands < received
    assert text.index("## Outside this pack") > received
    # Each command states whether it needs the original run.
    section = text[commands:received]
    assert "needs only this pack" in section
    original = [row for row in section.splitlines() if row.startswith("- `auditex report") and "verify-pack" not in row]
    assert original and all("(needs the original run)" in row for row in original)
    assert "separate from the audit outcome" in text.split("## Pack summary")[0]


def test_pack_handoff_places_each_file_where_it_is_and_adds_no_evidence_files(tmp_path: Path) -> None:
    run = offline_run(tmp_path, "files")
    first, second = tmp_path / "p1", tmp_path / "p2"
    write_enterprise_handoff_pack(run, first)
    write_enterprise_handoff_pack(run, second)
    names = lambda root: sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())  # noqa: E731
    assert names(first) == names(second)  # nothing new is written and the file set is stable
    handoff = (first / "handoff.md").read_text()
    received = handoff.split("## Files in this pack")[1].split("## Outside this pack")[0]
    assert "Original SHA-256" in received
    copies = (first / "README.md").read_text().split("## Copies of run files")[1].split("## Outside this pack")[0]
    assert "SHA-256 in this pack" in copies
    different = False
    for row in (r for r in received.splitlines() if r.startswith("| ") and "source-artifacts/" in r):
        original, relative, _, _, digest = (cell.strip() for cell in row.split("|")[1:-1])
        assert digest == hashlib.sha256((run / original).read_bytes()).hexdigest()
        copy_digest = hashlib.sha256((first / relative).read_bytes()).hexdigest()
        assert f"| {relative} | {copy_digest} |" in copies
        different |= copy_digest != digest
    assert different  # the help must distinguish at least one transformed file from its original
    withheld = handoff.split("## Outside this pack")[1]
    for row in (r for r in withheld.splitlines() if "not included (original run only)" in r):
        name = row.split("|")[1].strip()
        assert not (first / "source-artifacts" / name).exists(), name
    for name in ("handoff.md", "README.md", "report.md", "checksums.sha256"):
        assert (first / name).read_bytes() == (second / name).read_bytes(), name


def test_operator_handoff_document_is_unchanged_without_a_pack(tmp_path: Path) -> None:
    from auditex.reporting import enterprise_handoff

    run = offline_run(tmp_path, "operator")
    text = render_enterprise_handoff_markdown(enterprise_handoff(run))
    assert "## Review Commands" in text and "## Review Artifacts" in text and "Verify this pack" not in text


def test_limitations_blockers_and_stale_risks_precede_the_inventory_in_the_pack_handoff(tmp_path: Path) -> None:
    from auditex.reporting import enterprise_handoff

    payload = dict(enterprise_handoff(offline_run(tmp_path, "limits")))
    payload["limitations"] = [{"surface": "mail", "message": "partial read"}]
    payload["blockers"] = [{"collector": "teams", "message": "scope missing"}]
    payload["accepted_risks"] = {"count": 1, "stale_count": 1, "stale": [{"id": "ar-1", "expires_on": "2026-01-01"}]}
    text = render_enterprise_handoff_markdown(payload, pack_included=["validation.json"])
    for heading in ("## Limitations", "## Blockers", "## Accepted Risk Review"):
        assert text.index("## Verify this pack first") < text.index(heading) < text.index("## Commands") < text.index("## Files in this pack")
    assert "Stale: ar-1" in text
    operator = render_enterprise_handoff_markdown(payload)
    assert operator.index("## Review Artifacts") < operator.index("## Limitations")  # the operator document keeps its order
