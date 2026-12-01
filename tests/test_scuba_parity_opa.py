"""Check batching against OPA itself and reporter result mappings."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from scuba_parity.cisa_class import cisa_class  # noqa: E402
from scuba_parity.opa_batch import evaluate  # noqa: E402
from scuba_parity.pins import GOGGLES_REGO_SHA256  # noqa: E402

FIXTURES = ROOT / "tests/fixtures/scubagear-export"


def test_reporter_mapping():
    rows = json.loads((FIXTURES / "mocktenant-testresults.json").read_text())
    results = json.loads((FIXTURES / "mocktenant-scubaresults.json").read_text())["Results"]
    expected = {c["Control ID"]: c["Result"] for groups in results.values()
                for group in groups for c in group["Controls"]}
    # The synthetic pair includes an Error overlay that is not encoded in the Rego row.
    assert {r["PolicyId"]: cisa_class(r, provider="scubagear", missing_commands=r["PolicyId"].endswith("1.1v1"))
            for r in rows} == expected
    assert cisa_class({"Criticality": "Shall", "RequirementMet": True, "NoSuchEvent": True},
                      provider="scubagoggles") == "No events found"
    assert cisa_class({"Criticality": "Shall/Not-Implemented", "RequirementMet": False, "NoSuchEvent": True},
                      provider="scubagoggles") == "N/A"
    assert cisa_class({"Criticality": "May", "RequirementMet": False}, provider="scubagoggles") == "Warning"
    with pytest.raises(ValueError):
        cisa_class({"Criticality": "Shall", "RequirementMet": 1}, provider="scubagear")


def _single(opa, package, paths, tenant):
    command = [str(opa), "eval", "--format", "values", "--stdin-input"]
    for path in paths:
        command.extend(["--data", str(path)])
    command.append(f"data.{package}.tests")
    result = subprocess.run(command, input=json.dumps(tenant), text=True, capture_output=True, check=True)
    return json.loads(result.stdout)[0]


def _pinned_opa():
    value = os.getenv("AUDITEX_TEST_OPA")
    if not value or not Path(value).is_file():
        pytest.skip("set AUDITEX_TEST_OPA to OPA 1.20.2")
    result = subprocess.run([value, "version"], capture_output=True, text=True, check=True)
    if "Version: 1.20.2" not in result.stdout.splitlines():
        pytest.skip("OPA is not version 1.20.2")
    return Path(value)


def _verify(root, hashes):
    from hashlib import sha256
    if any(not (root / name).is_file() or sha256((root / name).read_bytes()).hexdigest() != digest
           for name, digest in hashes.items()):
        pytest.skip("upstream Rego does not match pinned digests")


def test_scubagear_batch():
    from auditex.scubagear_prune_proof import REGO_SHA256
    opa = _pinned_opa()
    checkout = os.getenv("AUDITEX_TEST_SCUBAGEAR")
    if not checkout:
        pytest.skip("set AUDITEX_TEST_SCUBAGEAR to the pinned checkout")
    rego = Path(checkout) / "Rego"
    _verify(rego, REGO_SHA256)
    tenants = [json.loads((FIXTURES / name).read_text()) for name in
               ("mocktenant-provider-export.json", "mocktenant-realformat-export.json")]
    for package, filename in {"aad": "AADConfig", "exo": "EXOConfig", "sharepoint": "SharepointConfig",
                              "teams": "TeamsConfig", "securitysuite": "SecuritySuiteConfig",
                              "powerplatform": "PowerPlatformConfig", "powerbi": "PowerBIConfig"}.items():
        paths = [rego / (filename + ".rego"), rego / "Utils"]
        start = time.perf_counter()
        batch = evaluate(opa, package, paths, tenants)
        elapsed = (time.perf_counter() - start) * 1000 / len(tenants)
        assert batch == [_single(opa, package, paths, tenant) for tenant in tenants]
        print(f"M365 {package}: {elapsed:.2f} ms/tenant/package (batch 2)")


def test_goggles_batch():
    opa = _pinned_opa()
    checkout = os.getenv("AUDITEX_TEST_SCUBAGOGGLES")
    if not checkout:
        pytest.skip("set AUDITEX_TEST_SCUBAGOGGLES to the pinned checkout")
    rego = Path(checkout) / "scubagoggles/rego"
    _verify(rego, GOGGLES_REGO_SHA256)
    # Synthetic provider-shaped inputs; actual driver outputs are added by the driver slice.
    tenants = [{"policies": {}, "orgunits": [], "domains": [], "events": [], "case": i} for i in range(20)]
    for name in GOGGLES_REGO_SHA256:
        if name == "Utils.rego":
            continue
        package = name.removesuffix(".rego").lower()
        paths = [rego / name, rego / "Utils.rego"]
        start = time.perf_counter()
        batch = evaluate(opa, package, paths, tenants)
        elapsed = (time.perf_counter() - start) * 1000 / len(tenants)
        assert batch == [_single(opa, package, paths, tenant) for tenant in tenants]
        print(f"GWS {package}: {elapsed:.2f} ms/tenant/package (batch 20)")


def test_batch_order_and_empty_rows(tmp_path):
    opa = _pinned_opa()
    rego = tmp_path / "test.rego"
    rego.write_text('package sample\ntests contains {"PolicyId": input.id} if { input.id != "empty" }\n')
    assert evaluate(opa, "sample", [rego], [{"id": "first"}, {"id": "empty"}, {"id": "last"}]) == [
        [{"PolicyId": "first"}], [], [{"PolicyId": "last"}]]
    assert evaluate(opa, "sample", [rego], []) == []
    with pytest.raises(ValueError):
        evaluate(opa, "sample; bad", [rego], [{}])


def test_clock_clause_and_as_of_instant():
    from scuba_parity.opa_batch import as_of_ns, clock
    assert clock(None) == ""
    assert clock(5) == " with time.now_ns as 5"
    with pytest.raises(ValueError):
        clock("5; data.x")  # only an integer reaches the query text
    # The instant our side evaluates at: 12:00 UTC on the as-of date (synth_tenants.core.as_of_instant, --as-of).
    assert as_of_ns("2026-11-25") == 1795608000 * 10**9


def test_pinned_clock_replaces_the_wall_clock_in_upstream_rego(tmp_path):
    """The 2SV enforcement date (Commoncontrols.rego ``Today := time.now_ns()``) is read against the pinned instant:
    an enforcement date after the as-of is not yet enforced on any run day, and one before it is."""
    opa = _pinned_opa()
    rego = tmp_path / "clock.rego"
    rego.write_text('package clock\nToday := time.now_ns()\ntests := [{"Today": Today, "x": input.x}]\n')
    from scuba_parity.opa_batch import as_of_ns
    pinned = as_of_ns("2026-11-25")
    rows = evaluate(opa, "clock", [rego], [{"x": 1}, {"x": 2}], now_ns=pinned)
    assert [r[0]["Today"] for r in rows] == [pinned, pinned]
    wall = evaluate(opa, "clock", [rego], [{"x": 1}])[0][0]["Today"]
    assert wall > pinned  # unpinned, the wall clock (after the as-of) is what upstream reads

    checkout = os.getenv("AUDITEX_TEST_SCUBAGOGGLES")
    if not checkout or not Path(checkout).is_dir():
        return
    goggles = Path(checkout) / "scubagoggles" / "rego"
    _verify(goggles, {name: GOGGLES_REGO_SHA256[name] for name in ("Commoncontrols.rego", "Utils.rego")})
    paths = [goggles / "Commoncontrols.rego", goggles / "Utils.rego"]
    query = "data.commoncontrols.Is2SVEnforced(input.when)"

    def enforced(when: str, now_ns: int | None) -> bool:
        from scuba_parity.opa_batch import clock
        command = [str(opa), "eval", "--format", "values", "--stdin-input"]
        for path in paths:
            command.extend(["--data", str(path)])
        command.append(query + clock(now_ns))
        out = subprocess.run(command, input=json.dumps({"when": when}), text=True, capture_output=True, check=True)
        return json.loads(out.stdout)[0]

    after, before = "2026-11-26T00:00:00Z", "2026-11-24T00:00:00Z"
    assert enforced(after, pinned) is False and enforced(before, pinned) is True
    assert enforced(after, None) is True  # the wall clock has passed it: the drift the pin removes
