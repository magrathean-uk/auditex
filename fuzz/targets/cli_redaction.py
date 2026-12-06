"""CLI argv redaction: every secret-carrying flag, in every spelling, mixed with noise, through every redactor.

Entry points: `azure_tenant_audit.secret_hygiene.redact_argv` and `redact_command_string` (generic), `auth_runtime.scrub_command_line` (engine),
`auditex.command_runner.redact_command` and `run_cli_command` (product; the child process is replaced by one that echoes every secret on
stdout and stderr), `auditex.google_workspace.run.scrub_google_command_line`, `azure_tenant_audit.response._scrub_command_line`, and the
argument parsers of both CLIs (`azure_tenant_audit.cli.build_parser` and every `auditex.cli` parser builder), whose error and help text
must not repeat a secret.

Each input is an edit stream that builds a well-formed argv: noise units (positional words, benign flags with values) and secret
units, a flag from the redactor's own inventory (written here, not read from the product, so dropping a flag from a product set
fails) as `--flag value`, `--flag=value`, one token `--flag value` or a shortened spelling, carrying a unique canary wrapped in
quotes, spaces, `=`, `Bearer`, URL userinfo or JSON.

No NUL in a value: an operating-system argv cannot carry one. Expected exceptions: none from the redactors. A parser may exit (`SystemExit`) or raise `argparse.ArgumentError`. Oracles: any other
exception, a hang, and any canary anywhere in a redacted argv, a redacted command string, a `run_cli_command` result or a parser's
captured output, exit text or exception text. A unit's secret is not required to be hidden when the redactor's inventory does not name
its flag (the inventory is per redactor).
"""
from __future__ import annotations

import argparse
import contextlib
import io
import shlex
import subprocess
from typing import Any

from fuzz import common

common.bootstrap()

from auditex import cli as product_cli  # noqa: E402
from auditex import command_runner  # noqa: E402
from auditex.google_workspace.run import scrub_google_command_line  # noqa: E402
from azure_tenant_audit import cli as engine_cli  # noqa: E402
from azure_tenant_audit.auth_runtime import scrub_command_line  # noqa: E402
from azure_tenant_audit.response import (  # noqa: E402
    _scrub_command_line as scrub_response_command_line,
)
from azure_tenant_audit.secret_hygiene import redact_argv, redact_command_string  # noqa: E402

NAME = "cli_redaction"
EXPECTED: tuple[type[BaseException], ...] = ()
TIMEOUT = 30
_CERTIFICATE = ("--certificate-path", "--certificate-thumbprint", "--certificate-password-env", "--certificate-password-file")
_ENGINE = ("--client-secret", "--access-token", "--sensitive-users", "--partner-domains", "--env", "--break-glass-accounts",
           "--doh-endpoint")
_GOOGLE = ("--service-account-key", "--oauth-client", "--token-cache", "--sensitive-users", "--partner-domains", "--doh-endpoint")
_PRODUCT = (*_ENGINE, "--token", "--token-file", "--command-override", "--adapter-override", "--service-account-key",
            "--oauth-client", "--token-cache")
_GENERIC = (*_PRODUCT, "--secret", "--password")
_RESPONSE = ("--sensitive-users", "--partner-domains", "--command-override", "--adapter-override", "--access-token",
             "--client-secret", "--token")
# name -> (flags the redactor must hide, the redactor)
REDACTORS: dict[str, tuple[tuple[str, ...], Any]] = {
    "generic": ((*_GENERIC, *_CERTIFICATE), redact_argv),
    "engine": ((*_ENGINE, *_CERTIFICATE), scrub_command_line),
    "product": ((*_PRODUCT, *_CERTIFICATE), command_runner.redact_command),
    "google": ((*_GOOGLE, *_CERTIFICATE), scrub_google_command_line),
    "response": ((*_RESPONSE, *_CERTIFICATE), scrub_response_command_line),
}
_ORDER = tuple(REDACTORS)
_WRAPS = (("", ""), ("", ""), (" ", ""), ("", " "), ('"', '"'), ("'", "'"), ("a=", ""), ("Bearer ", ""), ("x y ", " z"),
          ("\n", ""), ("", "\n"), ("=", "="), (",", ","), ("https://user:", "@host/path"), ('{"k":"', '"}'),
          ("eyJhbGciOi.", ".sig"), ("\u202e", ""), ("--", ""), ("-", ""), ("C:\\", "\\k"), ("'; ", " #"))
_NOISE = (("run",), ("--tenant-name", "contoso"), ("--out", "outputs/x"), ("--non-interactive",), ("--run-name", "r1"),
          ("--collectors", "identity,mail"), ("report",), ("--format=json",), ("-v",), ("--", ), ("--tenant-id", "a.example"),
          ("--throttle-mode", "fast"), ("x=y",), ("--sample", "examples/s.json"))
_parsers: list[argparse.ArgumentParser] = []


class OracleFailure(AssertionError):
    """A secret survived redaction; `signature` is what the runner deduplicates on."""

    def __init__(self, message: str, signature: str | None = None) -> None:
        super().__init__(message)
        self.signature = signature


def setup() -> None:
    if _parsers:
        return
    _parsers.append(engine_cli.build_parser())
    for name in sorted(dir(product_cli)):
        if name.startswith(("_build", "build")) and "parser" in name:
            try:
                parser = getattr(product_cli, name)()
            except TypeError:
                continue
            if isinstance(parser, argparse.ArgumentParser):
                _parsers.append(parser)


def _flag_spelling(prov: common.Provider, flag: str) -> str:
    cut = prov.choice((0, 0, 0, 0, 1, 2, 3))
    return flag[:-cut] if cut and len(flag) - cut >= 5 else flag


def build_argv(prov: common.Provider, flags: tuple[str, ...], tag: str) -> tuple[list[str], list[str]]:
    """A well-formed argv and the canaries it carries."""
    argv: list[str] = []
    canaries: list[str] = []
    for index in range(1 + prov.below(7)):
        if prov.below(3) == 0:
            argv.extend(prov.choice(_NOISE))
            continue
        canary = f"FZ{tag}{index}{prov.take(6).hex()}"
        pre, post = prov.choice(_WRAPS)
        value = f"{pre}{canary}{post}"
        flag = _flag_spelling(prov, prov.choice(flags))
        form = prov.below(3)
        if form == 0 and not value.startswith("-"):
            argv.extend([flag, value])
        elif form == 1:
            argv.append(f"{flag}={value}")
        elif form == 2 and not value.startswith(("-", " ")) and "\n" not in value:
            argv.append(f"{flag} {value}")
        else:
            argv.append(f"{flag}={value}")
        canaries.append(canary)
    return argv, canaries


def _leak(texts: list[str], canaries: list[str], where: str) -> None:
    for text in texts:
        for canary in canaries:
            if canary in text:
                raise OracleFailure(f"{where}: a secret value survives redaction: {text[:120]!r}", f"{where}:leak")


def _echo(argv: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
    text = " ".join(str(item) for item in argv)
    return subprocess.CompletedProcess(argv, 0, stdout=text, stderr=text)


def _parse(parser: argparse.ArgumentParser, argv: list[str]) -> str:
    sink = io.StringIO()
    problem = ""
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            parser.parse_args(argv)
        except SystemExit as stop:
            problem = str(stop.code)
        except argparse.ArgumentError as error:
            problem = str(error)
    return sink.getvalue() + problem


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _parsers:
        setup()
    prov = common.Provider(data)
    with common.sandbox():
        for name in _ORDER:
            flags, redactor = REDACTORS[name]
            argv, canaries = build_argv(prov, flags, name[:2])
            _leak(list(redactor(argv)), canaries, name)
            if name == "generic":
                _leak([redact_command_string(shlex.join(argv))], canaries, "command-string")
            if name == "product":
                original = command_runner._run_process
                command_runner._run_process = _echo  # type: ignore[assignment]
                try:
                    result = command_runner.run_cli_command(["auditex", *argv])
                finally:
                    command_runner._run_process = original
                _leak([str(result)], canaries, "run-cli-command")
        generic_flags = REDACTORS["generic"][0]
        argv, canaries = build_argv(prov, generic_flags, "ps")
        parser = prov.choice(_parsers)
        _leak([_parse(parser, argv)], canaries, "parser")
