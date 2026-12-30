"""Security regressions for every public parser, using constructed values only."""
from __future__ import annotations

import argparse

import pytest

from auditex import cli as product_cli
from auditex import mcp_server, rule_assessment
from auditex.command_runner import SENSITIVE_ARGS
from auditex.demo import build_demo_parser
from auditex.google_workspace.run import (
    _SENSITIVE_COMMAND_FLAGS,
)
from auditex.guided import build_guided_parser
from auditex.mcp_server import _build_mcp_parser
from auditex.mcp_server import main as mcp_main
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.auth_runtime import SENSITIVE_CLI_ARGS
from azure_tenant_audit.response import RESPONSE_SENSITIVE_ARGS
from azure_tenant_audit.secret_hygiene import (
    SENSITIVE_ARG_FLAGS,
)

SENSITIVE_FLAGS = sorted(SENSITIVE_ARG_FLAGS | SENSITIVE_CLI_ARGS | SENSITIVE_ARGS | RESPONSE_SENSITIVE_ARGS | _SENSITIVE_COMMAND_FLAGS)
BUILDERS = [
    engine_cli.build_parser, build_guided_parser, build_demo_parser, _build_mcp_parser,
    *(getattr(product_cli, name) for name in sorted(vars(product_cli)) if name.startswith("_build_") and name.endswith("_parser")),
]


def _abbreviation(flag: str) -> str:
    return {"--client-secret": "--client-sec", "--access-token": "--access-tok"}.get(flag, flag[:-1])


def _required_args(parser: argparse.ArgumentParser) -> list[str]:
    """Supply valid required syntax without executing any command handlers."""
    argv = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            name, child = next(iter(action.choices.items()))
            argv.extend([name, *_required_args(child)])
        elif action.required or (not action.option_strings and action.nargs not in ("?", "*")):
            if action.option_strings:
                argv.append(action.option_strings[0])
            if action.nargs != 0:
                value = str(next(iter(action.choices))) if action.choices else "1" if action.type in (int, float) else "constructed"
                argv.extend([value] * (action.nargs if isinstance(action.nargs, int) else 1))
    return argv


def _parsers(parser: argparse.ArgumentParser):
    yield parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                yield from _parsers(child)


@pytest.mark.parametrize("builder", BUILDERS, ids=lambda builder: f"{builder.__module__}.{builder.__name__}")
def test_every_parser_rejects_sensitive_abbreviations(builder, capsys, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")
    monkeypatch.chdir(tmp_path)
    for parser in _parsers(builder()):
        assert parser.allow_abbrev is False, parser.prog
        required = _required_args(parser)
        parser.parse_args(required)
        for flag in SENSITIVE_FLAGS:
            option = _abbreviation(flag)
            for extra in ([option, "constructed-canary-argv-zz9"], [f"{option}=constructed-canary-argv-zz9"]):
                with pytest.raises(SystemExit) as exc:
                    parser.parse_args([*required, *extra])
                assert exc.value.code == 2, parser.prog
                assert "error: invalid arguments" in capsys.readouterr().err, parser.prog
    assert not list(tmp_path.rglob("run-manifest.json"))


# The parser test above tries every sensitive flag; two are enough to show each entry point refuses before it acts.
@pytest.mark.parametrize("flag", ["--certificate-path", "--client-secret"])
@pytest.mark.parametrize("inline", [False, True])
@pytest.mark.parametrize("entry", ["engine", "legacy", "run", "guided", "probe", "google-run", "google-probe", "google-doctor", "setup-google", "response", "mcp", "setup", "doctor", "assess"])
def test_entrypoints_reject_before_bundle_creation(entry, flag, inline, monkeypatch, tmp_path, capsys) -> None:
    from azure_tenant_audit.output import AuditWriter

    def forbidden_writer(*args, **kwargs):
        pytest.fail("Rejected argv must never reach bundle creation")

    monkeypatch.setattr(AuditWriter, "__init__", forbidden_writer)
    # A future regression must fail safely before a handler can sign in, read
    # credentials, install tools or write an auth context.
    monkeypatch.setattr(engine_cli, "run_live", forbidden_writer)
    for name in ("run_guided", "run_live_probe", "run_response", "run_google_live", "run_google_probe", "google_doctor", "run_setup", "print_doctor_report", "build_setup_guide"):
        monkeypatch.setattr(product_cli, name, forbidden_writer)
    monkeypatch.setattr(rule_assessment, "assess_run", forbidden_writer)
    monkeypatch.setattr(mcp_server, "mcp_root", forbidden_writer)
    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")
    monkeypatch.chdir(tmp_path)
    entries = {
        "engine": (engine_cli.main, []),
        "legacy": (product_cli.main, []),
        "run": (product_cli.main, ["run"]),
        "guided": (product_cli.main, ["guided-run"]),
        "probe": (product_cli.main, ["probe", "live", "--tenant-name", "constructed"]),
        "google-run": (product_cli.main, ["google", "run", "--tenant-name", "constructed"]),
        "google-probe": (product_cli.main, ["google", "probe"]),
        "google-doctor": (product_cli.main, ["google", "doctor"]),
        "setup-google": (product_cli.main, ["setup-guide", "google"]),
        "response": (product_cli.main, ["response", "run", "--tenant-name", "constructed", "--action", "message_trace", "--intent", "constructed"]),
        "mcp": (mcp_main, []),
        "setup": (product_cli.main, ["setup"]),
        "doctor": (product_cli.main, ["doctor"]),
        "assess": (product_cli.main, ["assess", "constructed"]),
    }
    main, argv = entries[entry]
    option = _abbreviation(flag)
    extra = [f"{option}=constructed-canary-argv-zz9"] if inline else [option, "constructed-canary-argv-zz9"]
    with pytest.raises(SystemExit) as exc:
        main([*argv, *extra])
    assert exc.value.code == 2
    assert "error: invalid arguments" in capsys.readouterr().err
    assert not list(tmp_path.rglob("run-manifest.json"))


@pytest.mark.parametrize("argv", [
    ["auth", "login", "--client-secret", "{canary}"],
    ["auth", "import-token", "--token={canary}"],
    ["auth", "status"],
])
def test_removed_auth_command_refuses_without_echoing_or_creating_anything(argv, monkeypatch, tmp_path, capsys) -> None:
    """DEC-108 D4: auditex auth is gone; any form is refused with the certificate way and no value is echoed."""
    canary = "constructed-canary-argv-zz9"
    monkeypatch.chdir(tmp_path)
    assert product_cli.main([item.format(canary=canary) for item in argv]) == 2
    captured = capsys.readouterr()
    assert "auditex auth was removed" in captured.err and "--certificate-path" in captured.err
    assert canary not in captured.err + captured.out
    assert not list(tmp_path.rglob("*"))


_CERTIFICATE_FLAGS = ("--certificate-path", "--certificate-thumbprint", "--certificate-password-env", "--certificate-password-file")


def test_product_run_passes_certificate_flags_to_the_engine(monkeypatch) -> None:
    captured = []
    monkeypatch.setattr(product_cli, "tenant_audit_main", lambda argv: captured.append(argv) or 0)
    argv = ["--certificate-path", "constructed.pem", "--certificate-thumbprint", "A" * 40,
            "--certificate-password-file", "constructed.txt"]
    assert product_cli.main(["run", *argv]) == 0
    args = engine_cli.build_parser().parse_args(captured[-1])
    assert (args.certificate_path, args.certificate_thumbprint, args.certificate_password_file) == (
        "constructed.pem", "A" * 40, "constructed.txt")
