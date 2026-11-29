"""The synthetic tenant generator: deterministic output, replayable samples, labels that match the planted objects."""
from __future__ import annotations

import ast
import importlib
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
synth = importlib.import_module("synth-tenants")
from synth_tenants import m365  # noqa: E402
from synth_tenants.spec import SpecError, parse_spec  # noqa: E402

AS_OF = "2026-11-11"
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
ALL_VARIANTS = [
    "clean",
    *[f"trap:{name}" for name in m365.trap_names()],
    *[f"single:{signal}" for signal in m365.signal_ids()],
    "pair:m365.app_credential+m365.ca_exclusion",
    "pair:m365.consent_grant+m365.domain_federation",
    *[f"gap:{signal}" for signal in m365.WAVE1_SIGNALS],
]


def _spec(tmp_path: Path, variants: list[str], *, seed: int = 7) -> Path:
    path = tmp_path / "spec.json"
    path.write_text(
        json.dumps({"seed": seed, "provider": "m365", "count": len(variants), "as_of": AS_OF, "users": [10, 12], "variants": variants}),
        encoding="utf-8",
    )
    return path


def _build(tmp_path: Path, name: str, variants: list[str], *, seed: int = 7) -> Path:
    out = tmp_path / name
    assert synth.main(["build", "--spec", str(_spec(tmp_path, variants, seed=seed)), "--out", str(out)]) == 0
    return out


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_same_seed_is_byte_identical_and_seed_matters(tmp_path: Path) -> None:
    first = _build(tmp_path, "a", ALL_VARIANTS)
    assert _files(first) == _files(_build(tmp_path, "b", ALL_VARIANTS))
    assert _files(first)["SHA256SUMS"] != _files(_build(tmp_path, "c", ALL_VARIANTS, seed=8))["SHA256SUMS"]
    sums = (first / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert len(sums) == 3 * len(ALL_VARIANTS)
    assert all(re.fullmatch(r"[0-9a-f]{64}  t\d{5}/\w+\.json", line) for line in sums)


def test_labels_name_the_planted_objects(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", ALL_VARIANTS)
    seen_signals: set[str] = set()
    for index, variant in enumerate(ALL_VARIANTS):
        tenant = out / f"t{index:05d}"
        sample_text = (tenant / "sample.json").read_text(encoding="utf-8")
        labels = _read(tenant / "labels.json")
        assert _read(tenant / "meta.json")["variant"] == variant
        kind, _, rest = variant.partition(":")
        if kind == "clean":
            assert not any(labels[key] for key in ("plants", "traps", "gaps", "stubs"))
        if kind == "trap":
            assert [row["trap"] for row in labels["traps"]] == [rest] and not labels["plants"]
        if kind in ("single", "pair"):
            planted = [row["signal"] for row in labels["plants"] + labels["stubs"]]
            assert sorted(planted) == sorted(rest.split("+"))
        if kind == "gap":
            assert [row["signal"] for row in labels["gaps"]] == [rest]
            assert labels["gaps"][0]["reason"].split(":")[0] in {
                "collector_partial", "collector_not_run", "section_absent", "audit_span_short",
            }
        for row in [*labels["plants"], *labels["traps"], *labels["stubs"]]:
            assert row["object_ids"] and all(object_id in sample_text for object_id in row["object_ids"])
            assert set(row.get("rule_ids", [])) <= set(labels["breach_rule_ids"])
            seen_signals.add(row["signal"])
    assert seen_signals == set(m365.signal_ids())
    for path in out.rglob("*.json"):
        assert not re.search(r"/Users/|/Volumes/", path.read_text(encoding="utf-8")), path


def test_recent_evidence_sits_inside_the_window_and_clean_has_none(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", ALL_VARIANTS)
    as_of = datetime.strptime(AS_OF, "%Y-%m-%d") + timedelta(hours=12)
    start = as_of - timedelta(days=m365.WINDOW_DAYS)

    def in_window(sample: dict) -> list[datetime]:
        stamps = [datetime.strptime(e["activityDateTime"], _STAMP) for e in sample["security"]["breachAudits"]["value"]]
        policies = sample["conditional_access"]["conditionalAccessPolicies"]["value"]
        stamps += [datetime.strptime(p["modifiedDateTime"], _STAMP) for p in policies if datetime.strptime(p["modifiedDateTime"], _STAMP) > start]
        return stamps

    for index, variant in enumerate(ALL_VARIANTS):
        if variant.startswith("gap:"):
            continue  # a gap removes or blocks sections on purpose
        stamps = in_window(_read(out / f"t{index:05d}" / "sample.json"))
        assert all(start < stamp <= as_of for stamp in stamps), variant
        assert bool(stamps) == variant.startswith(("single:m365.domain", "single:m365.ca", "trap:breakglass", "pair:")), variant
    assert not in_window(_read(out / "t00000" / "sample.json"))


@pytest.mark.parametrize("variant", ["clean", "trap:rotation", "single:m365.domain_federation", "single:m365.consent_grant"])
def test_samples_replay_to_a_valid_bundle(tmp_path: Path, variant: str) -> None:
    from azure_tenant_audit import cli

    out = _build(tmp_path, "corpus", [variant])
    rc = cli.main([
        "--offline", "--as-of", AS_OF, "--sample", str(out / "t00000" / "sample.json"),
        "--tenant-name", "synth", "--run-name", "r", "--out", str(tmp_path / "runs"),
    ])
    run = tmp_path / "runs" / "synth-r"
    assert rc == 0
    assert _read(run / "validation.json")["valid"] is True
    assert _read(run / "run-manifest.json")["overall_status"] == "ok"


def test_spec_errors_and_cli_flags(tmp_path: Path) -> None:
    signals, traps = m365.signal_ids(), m365.trap_names()
    good = {"seed": 1, "provider": "m365", "count": 1, "as_of": AS_OF, "variants": ["clean"]}
    assert parse_spec(good, signals, traps).users == (20, 40)
    for change in (
        {"variants": ["single:m365.nope"]}, {"variants": ["pair:m365.ca_exclusion+m365.ca_exclusion"]}, {"variants": ["trap:nope"]},
        {"variants": ["bogus"]}, {"as_of": "2026-02-30"}, {"count": 0}, {"seed": "x"}, {"users": [5, 9]}, {"extra": 1},
    ):
        with pytest.raises(SpecError):
            parse_spec({**good, **change}, signals, traps)
    with pytest.raises(SystemExit):
        synth.build_parser().parse_args(["build", "--sp", "x", "--out", "y"])
    out = tmp_path / "out"
    assert synth.main(["build", "--spec", str(_spec(tmp_path, ["clean"])), "--out", str(out)]) == 0
    assert synth.main(["build", "--spec", str(_spec(tmp_path, ["clean"])), "--out", str(out)]) == 2


def test_generator_has_no_network_graph_google_or_bootstrap_imports() -> None:
    forbidden = re.compile(
        r"^(requests|httpx|urllib3|urllib\.request|http|socket|ssl|aiohttp|msal|azure|google|googleapiclient)(\.|$)"
        r"|graph|tenant[-_]bootstrap"
    )
    files = [*(SCRIPTS / "synth_tenants").glob("*.py"), SCRIPTS / "synth-tenants.py"]
    assert len(files) >= 7
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert not forbidden.search(name), f"{path.name} imports {name}"
