from __future__ import annotations

import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .features import response_disabled_message, response_enabled

SUPPORTED_PLANES = ("inventory", "full", "export")
SUPPORTED_PROBE_MODES = ("app", "response")
SUPPORTED_GOOGLE_COMMANDS = ("doctor", "probe", "run")
SUPPORTED_GOOGLE_AUTH = ("domain-delegation", "oauth")


def _python_executable(value: str | None = None) -> str:
    return value or sys.executable


# ``-P`` keeps the working directory off the child's import path. That directory is also where run folders, imported
# exports and customer packs are kept, so a folder or file there must never be imported as a module.
_SAFE_PATH = "-P"


def _add_option(command: list[str], flag: str, value: object | None) -> None:
    if value is None:
        return
    text = str(value)
    if text:
        command.extend([flag, text])


def _add_bool(command: list[str], flag: str, enabled: bool) -> None:
    if enabled:
        command.append(flag)


def _csv(value: str | Sequence[str] | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value or None
    tokens = (str(item).strip() for item in value)
    rendered = ",".join(filter(None, tokens))
    return rendered or None


@dataclass(frozen=True)
class AuditRunCommandSpec:
    tenant_name: str
    out_dir: str
    tenant_id: str | None = None
    auditor_profile: str = "global-reader"
    plane: str = "inventory"
    # The reader app (DEC-107): its client ID (else AZURE_CLIENT_ID), the certificate key file path, its SHA-1
    # thumbprint and at most one password source (an environment variable name or a file); never a secret.
    client_id: str | None = None
    certificate_path: str | None = None
    certificate_thumbprint: str | None = None
    certificate_password_env: str | None = None
    certificate_password_file: str | None = None
    collectors: str | Sequence[str] | None = None
    collector_preset: str | None = None
    since: str | None = None
    until: str | None = None
    offline: bool = False
    sample_path: str = "examples/sample_audit_bundle/sample_result.json"
    python_executable: str | None = None


def _certificate_options(spec: AuditRunCommandSpec | ProbeCommandSpec) -> list[str]:
    """The reader app's options; a live Microsoft 365 command always carries the certificate (DEC-107)."""
    if not (spec.certificate_path and spec.certificate_thumbprint):
        raise ValueError(
            "A live Microsoft 365 command needs the reader app's certificate: certificate_path and certificate_thumbprint."
        )
    if spec.certificate_password_env and spec.certificate_password_file:
        raise ValueError("Name one certificate password source: an environment variable or a file.")
    options: list[str] = []
    _add_option(options, "--client-id", spec.client_id)
    _add_option(options, "--certificate-path", spec.certificate_path)
    _add_option(options, "--certificate-thumbprint", spec.certificate_thumbprint)
    _add_option(options, "--certificate-password-env", spec.certificate_password_env)
    _add_option(options, "--certificate-password-file", spec.certificate_password_file)
    return options


def build_audit_run_command(spec: AuditRunCommandSpec) -> list[str]:
    if spec.plane not in SUPPORTED_PLANES:
        raise ValueError(f"Unsupported plane '{spec.plane}'. Supported planes: {', '.join(SUPPORTED_PLANES)}")
    command = [_python_executable(spec.python_executable), _SAFE_PATH, "-m", "azure_tenant_audit", "--tenant-name", spec.tenant_name, "--out", spec.out_dir]
    _add_option(command, "--tenant-id", spec.tenant_id)
    _add_option(command, "--auditor-profile", spec.auditor_profile)
    _add_option(command, "--plane", spec.plane)
    collectors = _csv(spec.collectors)
    _add_option(command, "--collectors", collectors)
    # The engine records the preset it is given, so it gets only the one that decides the selection.
    if not any(name.strip() for name in (collectors or "").split(",")):
        _add_option(command, "--collector-preset", spec.collector_preset)
    _add_option(command, "--since", spec.since)
    _add_option(command, "--until", spec.until)
    if spec.offline:
        command.extend(["--offline", "--sample", spec.sample_path])
        return command
    command.extend(_certificate_options(spec))
    return command


@dataclass(frozen=True)
class GoogleRunCommandSpec:
    tenant_name: str
    out_dir: str
    google_command: str = "run"
    auth: str = "domain-delegation"
    domain: str | None = None
    customer_id: str | None = None
    subject: str | None = None
    service_account_key: str | None = None
    oauth_client: str | None = None
    token_cache: str | None = None
    collector_preset: str | None = "core-security"
    collectors: str | Sequence[str] | None = None
    exclude: str | Sequence[str] | None = None
    top: int | None = None
    page_size: int | None = None
    since: str | None = None
    until: str | None = None
    run_name: str | None = None
    offline: bool = False
    sample_path: str = "examples/google_workspace_sample.json"
    json_output: bool = False
    python_executable: str | None = None


def _add_google_selection(command: list[str], spec: GoogleRunCommandSpec) -> None:
    _add_option(command, "--collector-preset", spec.collector_preset)
    _add_option(command, "--collectors", _csv(spec.collectors))
    _add_option(command, "--exclude", _csv(spec.exclude))


def build_google_run_command(spec: GoogleRunCommandSpec) -> list[str]:
    if spec.google_command not in SUPPORTED_GOOGLE_COMMANDS:
        raise ValueError(f"Unsupported Google command '{spec.google_command}'. Supported commands: {', '.join(SUPPORTED_GOOGLE_COMMANDS)}")
    if spec.auth not in SUPPORTED_GOOGLE_AUTH:
        raise ValueError(f"Unsupported Google auth '{spec.auth}'. Supported auth modes: {', '.join(SUPPORTED_GOOGLE_AUTH)}")
    if spec.google_command == "probe" and spec.offline:
        raise ValueError("Google probes require a live audit connection. Use the run command for offline samples.")
    command = [
        _python_executable(spec.python_executable),
        _SAFE_PATH,
        "-m",
        "auditex",
        "google",
        spec.google_command,
        "--auth",
        spec.auth,
    ]
    _add_option(command, "--domain", spec.domain)
    _add_option(command, "--customer-id", spec.customer_id)
    _add_option(command, "--subject", spec.subject)
    _add_option(command, "--service-account-key", spec.service_account_key)
    _add_option(command, "--oauth-client", spec.oauth_client)
    _add_option(command, "--token-cache", spec.token_cache)
    if spec.google_command == "doctor":
        _add_google_selection(command, spec)
        _add_bool(command, "--json", spec.json_output)
        return command
    _add_option(command, "--tenant-name", spec.tenant_name)
    _add_option(command, "--out", spec.out_dir)
    _add_option(command, "--run-name", spec.run_name)
    _add_google_selection(command, spec)
    _add_option(command, "--top", spec.top)
    _add_option(command, "--page-size", spec.page_size)
    _add_option(command, "--since", spec.since)
    _add_option(command, "--until", spec.until)
    if spec.google_command == "run":
        _add_bool(command, "--offline", spec.offline)
        if spec.offline:
            _add_option(command, "--sample", spec.sample_path)
    return command


@dataclass(frozen=True)
class ProbeCommandSpec:
    tenant_name: str
    out_dir: str
    tenant_id: str | None = None
    auditor_profile: str = "global-reader"
    mode: str = "app"
    surface: str = "all"
    collector_preset: str | None = None
    since: str | None = None
    until: str | None = None
    allow_lab_response: bool = False
    client_id: str | None = None
    certificate_path: str | None = None
    certificate_thumbprint: str | None = None
    certificate_password_env: str | None = None
    certificate_password_file: str | None = None
    python_executable: str | None = None


def build_probe_command(spec: ProbeCommandSpec) -> list[str]:
    if spec.mode not in SUPPORTED_PROBE_MODES:
        raise ValueError(f"Unsupported probe mode '{spec.mode}'. Supported modes: {', '.join(SUPPORTED_PROBE_MODES)}")
    if spec.mode == "response" and not response_enabled():
        raise ValueError(response_disabled_message())
    command = [_python_executable(spec.python_executable), _SAFE_PATH, "-m", "auditex", "probe", "live", "--tenant-name", spec.tenant_name, "--out", spec.out_dir]
    _add_option(command, "--tenant-id", spec.tenant_id)
    command.extend(["--auditor-profile", spec.auditor_profile, "--mode", spec.mode])
    if spec.collector_preset and spec.surface != "all":
        raise ValueError("Name either surface or collector_preset: both select what the probe tries.")
    command.extend(["--collector-preset", spec.collector_preset] if spec.collector_preset else ["--surface", spec.surface])
    _add_option(command, "--since", spec.since)
    _add_option(command, "--until", spec.until)
    _add_bool(command, "--allow-lab-response", spec.allow_lab_response)
    if spec.mode == "app":
        command.extend(_certificate_options(spec))
    return command


@dataclass(frozen=True)
class ResponseCommandSpec:
    tenant_name: str
    out_dir: str
    action: str
    tenant_id: str | None = None
    auditor_profile: str = "exchange-reader"
    target: str | None = None
    intent: str = ""
    since: str | None = None
    until: str | None = None
    run_name: str | None = None
    execute: bool = False
    allow_write: bool = False
    allow_lab_response: bool = False
    adapter_override: str | None = None
    command_override: str | None = None
    allow_adapter_override: bool = False
    allow_command_override: bool = False
    python_executable: str | None = None


def build_response_command(spec: ResponseCommandSpec, *, supported_actions: Iterable[str] | None = None) -> list[str]:
    if supported_actions is None:
        from azure_tenant_audit.response import response_actions

        supported_actions = response_actions()
    supported = set(supported_actions)
    if spec.action not in supported:
        raise ValueError(f"Unsupported response action '{spec.action}'. Supported actions: {', '.join(sorted(supported))}")
    command = [
        _python_executable(spec.python_executable),
        _SAFE_PATH,
        "-m",
        "auditex",
        "response",
        "run",
        "--tenant-name",
        spec.tenant_name,
        "--out",
        spec.out_dir,
        "--action",
        spec.action,
        "--intent",
        spec.intent,
    ]
    _add_option(command, "--tenant-id", spec.tenant_id)
    _add_option(command, "--auditor-profile", spec.auditor_profile)
    _add_option(command, "--target", spec.target)
    _add_option(command, "--since", spec.since)
    _add_option(command, "--until", spec.until)
    _add_option(command, "--run-name", spec.run_name)
    _add_bool(command, "--execute", spec.execute)
    _add_bool(command, "--allow-write", spec.allow_write)
    _add_bool(command, "--allow-lab-response", spec.allow_lab_response)
    _add_bool(command, "--allow-adapter-override", spec.allow_adapter_override)
    _add_bool(command, "--allow-command-override", spec.allow_command_override)
    _add_option(command, "--adapter-override", spec.adapter_override)
    _add_option(command, "--command-override", spec.command_override)
    return command
