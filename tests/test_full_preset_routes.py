"""The permission plan of a collector preset names what to grant. The guided run and the probe could not take the preset: the one
left granted permissions unused, the other never tried them, so that a missing one showed only in the full run."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph
from support import FAKE_CERTIFICATE_ARGS, use_fake_certificate
from test_review_setup_guided_cli import _doctor, _engine_spy, _guided_args, _setup_spy

from auditex import guided
from auditex.cli import main
from azure_tenant_audit.presets import load_collector_presets, preset_collectors

FULL = load_collector_presets()["full"]["include"]
ADDED = {"directory_relationships", "cross_tenant_access", "app_credentials", "intune_depth", "mailbox_forwarding"}


def _guided(tmp_path: Path, *extra: str) -> int:
    return guided.run_guided(guided.build_guided_parser().parse_args(_guided_args(tmp_path, *extra)))


def test_the_guided_run_hands_the_preset_to_the_engine(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _setup_spy(monkeypatch, _doctor())
    engine = _engine_spy(monkeypatch)
    assert _guided(tmp_path, "--collector-preset", "full") == 0
    argv = engine["argv"]
    assert argv[argv.index("--collector-preset") + 1] == "full" and "--collectors" not in argv
    assert _guided(tmp_path) == 0
    assert "--collector-preset" not in engine["argv"]


@pytest.mark.parametrize(("extra", "environment", "needs_exchange"), [
    (("--collector-preset", "full"), None, True),
    # The profile's own selection reads Exchange, this preset does not.
    (("--collector-preset", "identity-only"), None, False),
    # The order of the engine: the names, then the preset, then the environment, then the profile.
    (("--collector-preset", "full", "--collectors", "identity"), None, False),
    (("--collector-preset", "identity-only"), "exchange_policy", False),
    ((), "identity", False),
    ((), None, True),
    # A list without a name in it selects nothing, so the next in the order counts, as in the engine.
    (("--collector-preset", "full", "--collectors", ","), None, True),
    (("--collector-preset", "identity-only", "--collectors", " , "), None, False),
])
def test_the_guided_run_checks_the_tools_that_the_selection_needs(
    monkeypatch: pytest.MonkeyPatch, extra: tuple[str, ...], environment: str | None, needs_exchange: bool,
) -> None:
    monkeypatch.delenv("AUDIT_COLLECTORS", raising=False)
    if environment:
        monkeypatch.setenv("AUDIT_COLLECTORS", environment)
    selected = guided._selected_collectors(guided.build_guided_parser().parse_args(list(extra)))
    assert bool(selected & guided.POWERSHELL_COLLECTORS) is needs_exchange


def _probed(monkeypatch: pytest.MonkeyPatch, *extra: str) -> tuple[int, str | None]:
    seen: dict[str, Any] = {}

    def probe(cfg: Any) -> int:
        seen["surface"] = cfg.surface
        return 0

    monkeypatch.setattr("auditex.cli.run_live_probe", probe)
    code = main(["probe", "live", "--tenant-name", "acme", "--tenant-id", "t-1", "--client-id", "app", *FAKE_CERTIFICATE_ARGS, *extra])
    return code, seen.get("surface")


def test_the_probe_reads_what_the_preset_selects(monkeypatch: pytest.MonkeyPatch) -> None:
    code, surface = _probed(monkeypatch, "--collector-preset", "full")
    assert code == 0 and surface is not None and surface.split(",") == FULL and set(FULL) >= ADDED
    assert _probed(monkeypatch) == (0, "all")
    assert _probed(monkeypatch, "--surface", "identity") == (0, "identity")


@pytest.mark.parametrize("extra", [("--collector-preset", "everything"), ("--collector-preset", "full", "--surface", "identity")])
def test_an_unknown_preset_or_two_selections_stop_the_probe(monkeypatch: pytest.MonkeyPatch, extra: tuple[str, ...]) -> None:
    with pytest.raises(SystemExit) as stop:
        _probed(monkeypatch, *extra)
    assert stop.value.code == 2


def test_every_preset_names_only_surfaces_that_can_be_probed() -> None:
    from azure_tenant_audit.probe import _unknown_surfaces

    for name in load_collector_presets():
        assert _unknown_surfaces(",".join(preset_collectors(name)), "app")[0] == [], name


def test_a_probe_of_the_preset_shows_each_missing_permission(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing but the three permissions that the preset needs beyond the ``global-reader`` selection is refused."""
    from azure_tenant_audit import probe as probe_module

    refused = (403, "Forbidden")
    fake = FakeGraph(
        lists={"/users": [{"id": "u0", "userPrincipalName": "u0@contoso.example", "mail": "u0@contoso.example", "userType": "Member"}],
               "/domains": [{"id": "contoso.example", "isVerified": True}]},
        errors={"/users/u0/mailFolders/inbox/messageRules": refused, "/users/u0/mailboxSettings": refused,
                "/deviceAppManagement/mobileApps": refused, "beta:/deviceManagement/deviceManagementScripts": refused})
    use_fake_certificate(monkeypatch)
    monkeypatch.setattr(probe_module, "GraphClient", lambda auth, **kwargs: fake)
    monkeypatch.setattr(probe_module, "_probe_toolchain_statuses", lambda **_: [])
    monkeypatch.setattr("auditex.cli.preset_collectors", lambda name: sorted(ADDED))
    main(["probe", "live", "--tenant-name", "acme", "--tenant-id", "t-1", "--client-id", "app", *FAKE_CERTIFICATE_ARGS,
          "--collector-preset", "full", "--out", str(tmp_path), "--run-name", "p"])
    run_dir = next(path.parent for path in tmp_path.glob("*/run-manifest.json"))
    blockers = json.loads((run_dir / "blockers" / "blockers.json").read_text(encoding="utf-8"))
    assert {row["collector"] for row in blockers if row["error_class"] == "insufficient_permissions"} == {"mailbox_forwarding", "intune_depth"}


@pytest.mark.parametrize(("extra", "preset", "words"), [
    (("--mode", "response"), ["identity"], "--mode response"),
    # A preset of the operator's own (AUDITEX_RESOURCE_ROOT) that leaves nothing over must not become the default list.
    ((), [], "selects no collector"),
])
def test_a_preset_the_probe_cannot_take_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], extra: tuple[str, ...], preset: list[str], words: str,
) -> None:
    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")  # The parser knows the mode only then; the probe itself is a stand-in.
    monkeypatch.setattr("auditex.cli.preset_collectors", lambda name: preset)
    code, surface = _probed(monkeypatch, "--collector-preset", "full", *extra)
    message = capsys.readouterr().err
    assert (code, surface) == (2, None) and "--collector-preset" in message and words in message and "--surface" not in message


def test_the_mcp_tools_take_the_preset_as_the_commands_do() -> None:
    from auditex.cli import _build_probe_parser
    from auditex.mcp_server import build_cli_command, build_probe_command

    certificate = {"certificate_path": "reader.key.pem", "certificate_thumbprint": "A" * 40}
    audit = build_cli_command(tenant_name="acme", out_dir="out", collector_preset="full", **certificate)
    assert audit[audit.index("--collector-preset") + 1] == "full" and "--collectors" not in audit
    assert "--collector-preset" not in build_cli_command(tenant_name="acme", out_dir="out", **certificate)
    # The engine records the preset it is given, so it gets only the one that decides the selection.
    for names, passed in (("identity", False), (["identity", "security"], False), (",", True), ([], True)):
        both = build_cli_command(tenant_name="acme", out_dir="out", collectors=names, collector_preset="full", **certificate)
        assert ("--collector-preset" in both) is passed, names

    probe = build_probe_command(tenant_name="acme", out_dir="out", collector_preset="full", **certificate)
    parsed = _build_probe_parser().parse_args(probe[probe.index("live"):])
    assert (parsed.collector_preset, parsed.surface) == ("full", "all")
    plain = build_probe_command(tenant_name="acme", out_dir="out", surface="identity", **certificate)
    assert plain[plain.index("--surface") + 1] == "identity" and "--collector-preset" not in plain
    with pytest.raises(ValueError, match="surface or collector_preset"):
        build_probe_command(tenant_name="acme", out_dir="out", surface="identity", collector_preset="full", **certificate)


def test_the_mcp_tools_offer_the_preset() -> None:
    import inspect

    from auditex import mcp_server

    source = inspect.getsource(mcp_server)
    for tool in ("auditex_run_certificate_audit", "auditex_probe_live"):
        signature = source.partition(f"def {tool}(")[2].partition("->")[0]
        assert 'collector_preset: str = ""' in signature, tool


def test_a_preset_that_does_not_decide_the_selection_is_not_recorded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The explorer said of the preset's own collectors that they are not in it."""
    _setup_spy(monkeypatch, _doctor())
    engine = _engine_spy(monkeypatch)
    assert _guided(tmp_path, "--collector-preset", "full", "--collectors", "identity") == 0
    assert "--collector-preset" not in engine["argv"] and engine["argv"][engine["argv"].index("--collectors") + 1] == "identity"


def test_the_demo_prints_a_probe_of_the_plan_it_prints() -> None:
    import inspect

    from auditex import demo

    source = inspect.getsource(demo).replace('"\n                    "', "")
    probe = source[source.index("auditex probe live --tenant-name CONTOSO"):].partition('"')[0]
    assert "--collector-preset full" in probe
