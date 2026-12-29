"""Security regressions for every public parser, using constructed values only."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path

import pytest

from auditex import cli as product_cli
from auditex import mcp_server, rule_assessment
from auditex.command_runner import SENSITIVE_ARGS
from auditex.demo import build_demo_parser
from auditex.google_workspace.run import (
    _SENSITIVE_COMMAND_FLAGS,
    scrub_google_command_line,
)
from auditex.guided import build_guided_parser
from auditex.mcp_server import _build_mcp_parser
from auditex.mcp_server import main as mcp_main
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.auth_runtime import SENSITIVE_CLI_ARGS
from azure_tenant_audit.response import RESPONSE_SENSITIVE_ARGS
from azure_tenant_audit.secret_hygiene import (
    SENSITIVE_ARG_FLAGS,
    collect_sensitive_argv_values,
    redact_argv,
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


@pytest.mark.parametrize("builder", [engine_cli.build_parser, build_guided_parser])
@pytest.mark.parametrize("flag", sorted(SENSITIVE_ARG_FLAGS))
@pytest.mark.parametrize("inline", [False, True])
def test_audit_parsers_redact_rejected_sensitive_arguments(builder, flag, inline, capsys) -> None:
    option = _abbreviation(flag)
    canary = "constructed-private-value-zz9"
    argv = [f"{option}={canary}"] if inline else [option, canary]
    with pytest.raises(SystemExit) as exc:
        builder().parse_args(argv)
    assert exc.value.code == 2
    diagnostic = capsys.readouterr().err
    assert "error: invalid arguments" in diagnostic
    assert canary not in diagnostic


@pytest.mark.parametrize("flag", SENSITIVE_FLAGS)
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


@pytest.fixture(scope="module")
def parser_construction_violations():
    root = Path(__file__).resolve().parents[1] / "src"
    abbreviating = []
    plain = []
    for path in root.rglob("*.py"):
        relative = str(path.relative_to(root))
        nodes = list(ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
        modules = {alias.asname or alias.name for node in nodes
                   if isinstance(node, ast.Import) for alias in node.names if alias.name == "argparse"}
        constructors = {alias.asname or alias.name for node in nodes
                        if isinstance(node, ast.ImportFrom) and node.module == "argparse"
                        for alias in node.names if alias.name == "ArgumentParser"}
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            location = (relative, node.lineno)
            if isinstance(func, ast.Attribute) and func.attr in {"ArgumentParser", "add_parser"}:
                if not any(
                    keyword.arg == "allow_abbrev" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False
                    for keyword in node.keywords
                ):
                    abbreviating.append(location)
                if func.attr == "ArgumentParser" and isinstance(func.value, ast.Name) and func.value.id in modules:
                    plain.append(location)
            elif isinstance(func, ast.Name) and func.id in constructors:
                plain.append(location)
    return abbreviating, plain


def test_all_parser_constructions_explicitly_disable_abbreviations(parser_construction_violations) -> None:
    abbreviating, _ = parser_construction_violations
    assert not abbreviating


def test_public_parsers_use_the_shared_redacting_factory(monkeypatch, parser_construction_violations) -> None:
    from azure_tenant_audit.secret_hygiene import DiagnosticRedactingArgumentParser

    _, plain = parser_construction_violations
    assert not plain
    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")
    for builder in BUILDERS:
        for parser in _parsers(builder()):
            assert isinstance(parser, DiagnosticRedactingArgumentParser), parser.prog
            assert parser.allow_abbrev is False, parser.prog


@pytest.mark.parametrize("entry", ["probe", "google-run"])
@pytest.mark.parametrize("equals", [False, True])
def test_other_product_parsers_hide_rejected_sensitive_user_paths(entry, equals, tmp_path, capsys):
    path = tmp_path / "confidential user path.json"
    prefix = (["probe", "live", "--tenant-name", "constructed"] if entry == "probe"
              else ["google", "run", "--tenant-name", "constructed"])
    extra = [f"--sensitive-users={path}"] if equals else ["--sensitive-users", str(path)]
    with pytest.raises(SystemExit) as caught:
        product_cli.main([*prefix, *extra])
    assert caught.value.code == 2
    diagnostic = capsys.readouterr().err
    assert "error: invalid arguments" in diagnostic
    assert str(path) not in diagnostic
    assert path.name not in diagnostic


@pytest.mark.parametrize("flag", SENSITIVE_FLAGS)
@pytest.mark.parametrize("inline", [False, True])
def test_all_sensitive_sets_redact_unique_prefixes(flag, inline) -> None:
    option = _abbreviation(flag)
    argv = [f"{option}=constructed-canary-argv-zz9"] if inline else [option, "constructed-canary-argv-zz9"]
    for flags in (SENSITIVE_ARG_FLAGS, SENSITIVE_CLI_ARGS, SENSITIVE_ARGS, RESPONSE_SENSITIVE_ARGS, _SENSITIVE_COMMAND_FLAGS):
        if flag in flags:
            assert "constructed-canary-argv-zz9" not in str(redact_argv(argv, sensitive_flags=flags))
            assert collect_sensitive_argv_values(argv, sensitive_flags=flags) == {"constructed-canary-argv-zz9"}
    if flag in _SENSITIVE_COMMAND_FLAGS:
        assert "constructed-canary-argv-zz9" not in str(scrub_google_command_line(argv))


@pytest.mark.parametrize("abbreviation", ["--as-o", "--as", "--as-"])
@pytest.mark.parametrize("inline", [False, True])
@pytest.mark.parametrize("entry", ["engine", "run", "google-run"])
def test_as_of_abbreviations_are_refused_on_offline_runs(entry, abbreviation, inline, monkeypatch, tmp_path, capsys) -> None:
    from azure_tenant_audit.output import AuditWriter

    def forbidden(*args, **kwargs):
        pytest.fail("An abbreviated --as-of must be refused before any run starts")

    monkeypatch.setattr(AuditWriter, "__init__", forbidden)
    for name in ("run_offline", "run_live"):
        monkeypatch.setattr(engine_cli, name, forbidden)
    for name in ("run_google_offline", "run_google_live"):
        monkeypatch.setattr(product_cli, name, forbidden)
    monkeypatch.chdir(tmp_path)
    main, prefix = {
        "engine": (engine_cli.main, ["--offline"]),
        "run": (product_cli.main, ["run", "--offline"]),
        "google-run": (product_cli.main, ["google", "run", "--offline", "--domain", "example.com"]),
    }[entry]
    extra = [f"{abbreviation}=2026-11-11"] if inline else [abbreviation, "2026-11-11"]
    with pytest.raises(SystemExit) as exc:
        main([*prefix, *extra])
    assert exc.value.code == 2
    assert "error: invalid arguments" in capsys.readouterr().err
    assert not list(tmp_path.rglob("run-manifest.json"))


def test_as_of_carries_no_secret_and_stays_out_of_every_redaction_set() -> None:
    assert "--as-of" not in SENSITIVE_FLAGS
    argv = ["--offline", "--as-of", "2026-11-11", "--as-of=2026-11-12"]
    for flags in (SENSITIVE_ARG_FLAGS, SENSITIVE_CLI_ARGS, SENSITIVE_ARGS, RESPONSE_SENSITIVE_ARGS, _SENSITIVE_COMMAND_FLAGS):
        assert redact_argv(argv, sensitive_flags=flags) == argv
        assert collect_sensitive_argv_values(argv, sensitive_flags=flags) == set()
    assert scrub_google_command_line(argv) == argv


_CERTIFICATE_FLAGS = ("--certificate-path", "--certificate-thumbprint", "--certificate-password-env", "--certificate-password-file")


def test_certificate_flags_are_in_the_redaction_inventory() -> None:
    assert set(_CERTIFICATE_FLAGS) <= set(SENSITIVE_FLAGS)
    assert set(_CERTIFICATE_FLAGS) <= SENSITIVE_ARG_FLAGS and set(_CERTIFICATE_FLAGS) <= SENSITIVE_CLI_ARGS


@pytest.mark.parametrize("builder", [engine_cli.build_parser, build_guided_parser])
@pytest.mark.parametrize("flag", _CERTIFICATE_FLAGS)
def test_certificate_flags_parse_in_full_and_refuse_every_abbreviation(builder, flag, capsys) -> None:
    parser = builder()
    assert getattr(parser.parse_args([flag, "constructed-value"]), flag[2:].replace("-", "_")) == "constructed-value"
    for length in range(3, len(flag)):
        for extra in ([flag[:length], "constructed-canary-argv-zz9"], [f"{flag[:length]}=constructed-canary-argv-zz9"]):
            with pytest.raises(SystemExit) as exc:
                parser.parse_args(extra)
            assert exc.value.code == 2
            assert "constructed-canary-argv-zz9" not in capsys.readouterr().err


def test_product_run_passes_certificate_flags_to_the_engine(monkeypatch) -> None:
    captured = []
    monkeypatch.setattr(product_cli, "tenant_audit_main", lambda argv: captured.append(argv) or 0)
    argv = ["--certificate-path", "constructed.pem", "--certificate-thumbprint", "A" * 40,
            "--certificate-password-file", "constructed.txt"]
    assert product_cli.main(["run", *argv]) == 0
    args = engine_cli.build_parser().parse_args(captured[-1])
    assert (args.certificate_path, args.certificate_thumbprint, args.certificate_password_file) == (
        "constructed.pem", "A" * 40, "constructed.txt")
