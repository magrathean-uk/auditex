"""M20 release trust: the tag-triggered PyPI publish workflow stays pinned, least-privileged and release-free."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
LINES = WORKFLOW.splitlines()


def _run_bodies() -> list[str]:
    """Every line of every `run:` script in the workflow."""
    bodies, indent = [], None
    for line in LINES:
        depth = len(line) - len(line.lstrip())
        if indent is not None and (not line.strip() or depth > indent):
            bodies.append(line)
            continue
        indent = None
        match = re.match(r"^(\s*)(?:- )?run: (.*)$", line)
        if match:
            if match.group(2).strip() in ("|", ">"):
                indent = len(match.group(1))
            else:
                bodies.append(match.group(2))
    return bodies


def test_every_action_is_pinned_to_a_full_commit_sha() -> None:
    uses = [line.strip() for line in LINES if re.match(r"^\s*(?:- )?uses: ", line)]
    assert len(uses) == 10, uses
    for line in uses:
        assert re.fullmatch(r"(?:- )?uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v\d+(?:\.\d+)*", line), line


def test_only_release_tags_trigger_it() -> None:
    trigger = WORKFLOW.split("\non:\n", 1)[1].split("\n\n", 1)[0]
    assert [line.strip() for line in trigger.strip().splitlines()] == [
        "push:", "tags:", '- "[0-9][0-9][0-9][0-9].[0-9]+.[0-9]+"']
    # GitHub's glob: [0-9]+ is one or more digits, '.' is literal. Releases are calendar versions from 2026.12.0 on;
    # the old vX.Y.Z tags are history and must not publish again. Local plan and milestone tags must never match.
    pattern = re.compile(r"[0-9][0-9][0-9][0-9]\.[0-9]+\.[0-9]+")
    assert pattern.fullmatch("2026.12.0") and pattern.fullmatch("2027.1.13")
    for tag in ("v3-M03", "v4-M00", "plan-v1", "M01", "v2.6", "v2.6.0rc1", "v2.7.1", "v2026.12.0", "2026.12",
                "2026.12.0rc1"):
        assert not pattern.fullmatch(tag), tag


def test_permissions_start_empty_and_each_job_asks_only_for_what_it_uses() -> None:
    assert "\npermissions: {}\n" in WORKFLOW
    jobs = re.split(r"\n  (?=[a-z]+:\n)", WORKFLOW.split("\njobs:\n", 1)[1])
    granted = {}
    for job in jobs:
        name = job.split(":", 1)[0].strip()
        if "\n    permissions: {}\n" in job:
            granted[name] = {}
            continue
        block = job.split("    permissions:\n", 1)[1]
        granted[name] = {m.group(1): m.group(2) for m in re.finditer(r"^      ([a-z-]+): (\w+)", block, re.M)
                         if not m.group(1).startswith(("name", "url"))}
    assert granted == {
        "gate": {"id-token": "write"},
        "build": {"contents": "read", "id-token": "write", "attestations": "write"},
        "install": {},
        "publish": {"id-token": "write"},
    }


def test_it_publishes_through_trusted_publishing_only_after_the_gate() -> None:
    assert "secrets." not in WORKFLOW and "password:" not in WORKFLOW
    assert WORKFLOW.count("if: needs.gate.outputs.ready == 'true'") == 3
    assert "https://pypi.org/_/oidc/mint-token" in WORKFLOW
    assert "invalid-publisher" in WORKFLOW
    publish = WORKFLOW.split("\n  publish:\n", 1)[1]
    assert "environment:\n      name: pypi" in publish
    assert "packages-dir: upload/" in publish and "attestations: true" in publish
    assert "cp dist/auditex-*.whl dist/auditex-*.tar.gz upload/" in publish


def test_it_builds_with_make_dist_checks_reproducibility_and_attests_the_sboms() -> None:
    build = WORKFLOW.split("\n  build:\n", 1)[1].split("\n  publish:\n", 1)[0]
    assert 'make dist PYTHON="${RUNNER_TEMP}/builder/bin/python"' in build
    # Review M20 L2: the repro builds are compared with the dist/ that is attested and uploaded, not only each other.
    assert 'scripts/check-reproducible-build.py --expect-sums dist/SHA256SUMS' in build
    # Review M20 H2: the release key signed the tag and its SHA-256 list is exactly this build.
    assert 'python3 scripts/release-tag.py check "${GITHUB_REF_NAME}" --dist dist' in build
    assert build.index("release-tag.py check") < build.index("actions/attest-build-provenance@")
    assert "subject-checksums: dist/SHA256SUMS" in build
    assert build.count("actions/attest-sbom@") == 2 and build.count(".cdx.json") == 2
    assert "is not an annotated tag" in build and "is not on main" in build


def test_nothing_is_uploaded_before_the_wheel_ran_on_both_ends_of_the_python_range() -> None:
    install, publish = WORKFLOW.split("\n  install:\n", 1)[1].split("\n  publish:\n", 1)
    assert "    needs: [gate, build]\n" in install and "    needs: [gate, build, install]\n" in publish
    assert 'python: ["3.11", "3.15"]' in install
    assert "--only-binary :all: dist/auditex-*.whl" in install
    for command in ("doctor --json", "run --offline", "demo --no-pause"):
        assert f'"${{RUNNER_TEMP}}/venv/bin/auditex" {command}' in install, command
    assert "continue-on-error" not in install


def test_both_workflows_use_the_same_pinned_actions_and_dependabot_watches_them() -> None:
    pins: dict[str, set[str]] = {}
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for action, pin in re.findall(r"uses: ([\w./-]+)@(\S+ # \S+)", path.read_text(encoding="utf-8")):
            pins.setdefault(action, set()).add(pin)
    assert {"actions/checkout", "actions/setup-python", "actions/upload-artifact"} <= set(pins)
    for action, found in pins.items():
        assert len(found) == 1 and re.fullmatch(r"[0-9a-f]{40} # v\d+\.\d+\.\d+", *found), (action, found)
    dependabot = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert '- package-ecosystem: "github-actions"\n    directories:\n      - "/"\n' in dependabot


def test_it_makes_no_github_release_and_interpolates_nothing_into_scripts() -> None:
    lowered = WORKFLOW.lower()
    assert "gh release" not in lowered and "action-gh-release" not in lowered and "contents: write" not in lowered
    bodies = _run_bodies()
    assert any("make dist" in line for line in bodies)
    assert not [line for line in bodies if "${{" in line]


def test_gate_masks_the_probe_token_and_fails_once_the_publisher_is_live() -> None:
    # Review M20 L3 and L5.
    gate = WORKFLOW.split("\n  gate:\n", 1)[1].split("\n  build:\n", 1)[0]
    assert 'echo "::add-mask::${minted}"' in gate
    assert gate.index('rm -f "${body}"') < gate.index('echo "ready=true"')
    assert "PUBLISHER_LIVE: ${{ vars.PYPI_PUBLISHER_LIVE }}" in gate
    live = gate.index('[ "${PUBLISHER_LIVE:-}" = "true" ]')
    assert live < gate.index('echo "ready=false"') and "exit 1" in gate[live:gate.index('echo "ready=false"')]
