"""MCP tools take no bearer token or client secret, and every filesystem argument is confined to one root."""
from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest

from auditex.mcp_paths import (
    MCP_ROOT_ENV,
    McpPathError,
    confine_handler,
    confine_path,
    confine_value,
    mcp_root,
)
from auditex.mcp_registry import (
    TOOL_REGISTRY,
    McpToolEntry,
    iter_tool_specs,
    register_mcp_tools,
)
from auditex.mcp_server import tool_handlers

FORBIDDEN_ARGUMENTS = {
    "token", "access_token", "client_secret", "bearer_token", "refresh_token", "secret", "password",
    "auth_context", "use_azure_cli_token", "certificate_password",
}


class _FakeMCPServer:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **metadata: Any):
        def decorator(func: Any) -> Any:
            self.tools[metadata["name"]] = (func, metadata)
            return func

        return decorator


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    base = tmp_path / "mcp-root"
    base.mkdir()
    monkeypatch.setenv(MCP_ROOT_ENV, str(base))
    return base.resolve()


@pytest.fixture
def registered(monkeypatch: pytest.MonkeyPatch) -> _FakeMCPServer:
    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")
    server = _FakeMCPServer()
    register_mcp_tools(server, tool_handlers(), include_active=True)
    return server


def test_no_tool_takes_a_bearer_token_or_client_secret() -> None:
    for name, handler in tool_handlers().items():
        offending = FORBIDDEN_ARGUMENTS & set(inspect.signature(handler).parameters)
        assert not offending, f"{name} takes {sorted(offending)}"


def test_microsoft_365_tools_take_the_certificate_and_no_sign_in_mode() -> None:
    handlers = tool_handlers()
    for name in ("auditex_run_certificate_audit", "auditex_probe_live"):
        parameters = inspect.signature(handlers[name]).parameters
        assert {"client_id", "certificate_path", "certificate_thumbprint"} <= set(parameters), name
        assert "mode" not in parameters and "include_exchange" not in parameters, name
    assert "mode" not in inspect.signature(handlers["auditex_setup_guide"]).parameters
    assert "auditex_run_delegated_audit" not in handlers


def test_certificate_run_without_a_certificate_is_blocked_before_any_command(root: Path, registered: _FakeMCPServer) -> None:
    run, _ = registered.tools["auditex_run_certificate_audit"]
    probe, _ = registered.tools["auditex_probe_live"]

    for tool in (run, probe):
        result = tool(tenant_name="acme", certificate_path="", certificate_thumbprint="")
        assert result["status"] == "blocked"
        assert "certificate_path and certificate_thumbprint" in result["error"]


def test_every_registry_entry_has_a_handler_and_declared_path_arguments_exist(registered: _FakeMCPServer) -> None:
    handlers = tool_handlers()
    names = {entry.name for entry in TOOL_REGISTRY}
    assert names <= set(handlers), sorted(names - set(handlers))
    assert set(registered.tools) == {item["name"] for item in iter_tool_specs(include_response=True, include_active=True)}
    for entry in TOOL_REGISTRY:
        parameters = inspect.signature(handlers[entry.name]).parameters
        for argument in (*entry.path_args, *entry.resource_args):
            assert argument in parameters, (entry.name, argument)


def test_every_filesystem_argument_of_every_tool_is_declared_for_confinement() -> None:
    suffixes = ("_dir", "_path", "_paths", "_dirs", "_key", "_cache", "oauth_client")
    allowed_unconfined = {
        ("auditex_setup_guide", "service_account_key"),  # rendered into guide text, never opened
        ("auditex_setup_guide", "oauth_client"),
        ("auditex_setup_guide", "token_cache"),
        ("auditex_rules_inventory", "path_prefix"),  # a rule-id prefix, not a filesystem path
    }
    handlers = tool_handlers()
    entries = {entry.name: entry for entry in TOOL_REGISTRY}
    for name, handler in handlers.items():
        declared = set(entries[name].path_args) | set(entries[name].resource_args)
        for argument in inspect.signature(handler).parameters:
            looks_like_path = argument.endswith(suffixes) or argument in {"run_a", "run_b", "oauth_client", "token_cache"}
            if looks_like_path and (name, argument) not in allowed_unconfined:
                assert argument in declared, f"{name}.{argument} is a path argument that is not confined"


def test_read_only_annotations_survive_registration(registered: _FakeMCPServer) -> None:
    for entry in TOOL_REGISTRY:
        _, metadata = registered.tools[entry.name]
        assert metadata["annotations"] == {"readOnlyHint": entry.read_only_hint}
    assert registered.tools["auditex_api_inventory"][1]["annotations"]["readOnlyHint"] is True
    assert registered.tools["auditex_summarize_run"][1]["annotations"]["readOnlyHint"] is True
    assert registered.tools["auditex_run_certificate_audit"][1]["annotations"]["readOnlyHint"] is False


def test_specs_list_the_confined_arguments() -> None:
    by_name = {item["name"]: item for item in iter_tool_specs(include_response=True, include_active=True)}

    assert by_name["auditex_summarize_run"]["pathArguments"] == ["run_dir"]
    assert by_name["auditex_list_profiles"]["pathArguments"] == []
    assert "auditex_auth_import_token" not in by_name and "auditex_auth_inspect_token" not in by_name


# --- confine_path ------------------------------------------------------------------------------


def test_relative_paths_resolve_inside_the_root(root: Path) -> None:
    assert confine_path("runs/a") == str(root / "runs" / "a")
    assert confine_path(".") == str(root)


@pytest.mark.parametrize("value", ["../outside", "runs/../../outside", "a/b/../../../etc", "..", "runs/.."])
def test_traversal_is_rejected(root: Path, value: str) -> None:
    with pytest.raises(McpPathError):
        confine_path(value)


@pytest.mark.parametrize("value", ["/etc/passwd", "/tmp", "/", "~/audits", "~", "\x00x", "runs/\x00"])
def test_absolute_paths_outside_the_root_and_odd_strings_are_rejected(root: Path, value: str) -> None:
    with pytest.raises(McpPathError):
        confine_path(value)


def test_absolute_path_inside_the_root_is_accepted(root: Path) -> None:
    assert confine_path(str(root / "runs" / "a")) == str(root / "runs" / "a")
    assert confine_path(str(root)) == str(root)


def test_a_sibling_directory_with_the_same_prefix_is_outside(root: Path) -> None:
    sibling = root.parent / (root.name + "-evil")
    sibling.mkdir()
    with pytest.raises(McpPathError):
        confine_path(str(sibling))


def test_a_symlink_that_leaves_the_root_is_rejected(root: Path, tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (root / "link").symlink_to(outside)
    with pytest.raises(McpPathError):
        confine_path("link/secret.json")
    with pytest.raises(McpPathError):
        confine_path("link")


def test_a_symlink_inside_the_root_is_left_for_the_descriptor_guard(root: Path) -> None:
    (root / "real").mkdir()
    (root / "alias").symlink_to(root / "real")
    assert confine_path("alias/x") == str(root / "alias" / "x")


def test_default_root_is_the_working_directory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv(MCP_ROOT_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    assert mcp_root() == tmp_path.resolve()
    assert confine_path("outputs/x") == str(tmp_path.resolve() / "outputs" / "x")


def test_confine_value_handles_lists_and_empty_values(root: Path) -> None:
    assert confine_value("") == ""
    assert confine_value(None) is None
    assert confine_value(["a", "b/c"]) == [str(root / "a"), str(root / "b" / "c")]
    with pytest.raises(McpPathError):
        confine_value(["a", "../b"])
    with pytest.raises(McpPathError):
        confine_path(5)  # type: ignore[arg-type]


# --- the registered handlers ---------------------------------------------------------------------


def test_registered_handler_rejects_traversal_and_outside_paths(root: Path, registered: _FakeMCPServer) -> None:
    summarize, _ = registered.tools["auditex_summarize_run"]

    with pytest.raises(McpPathError):
        summarize(run_dir="../../etc")
    with pytest.raises(McpPathError):
        summarize("/etc")
    with pytest.raises(McpPathError):
        summarize(run_dir=str(root.parent))


def test_registered_handler_receives_the_resolved_path(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    def auditex_summarize_run(run_dir: str) -> dict[str, Any]:
        seen.append(run_dir)
        return {}

    entry = next(item for item in TOOL_REGISTRY if item.name == "auditex_summarize_run")
    confine_handler(entry, auditex_summarize_run)("runs/a")
    confine_handler(entry, auditex_summarize_run)(run_dir=str(root / "runs" / "b"))

    assert seen == [str(root / "runs" / "a"), str(root / "runs" / "b")]


def test_defaults_of_path_arguments_are_confined_too(root: Path) -> None:
    seen: dict[str, Any] = {}

    def auditex_run_certificate_audit(
        tenant_name: str, certificate_path: str = "keys/reader.key.pem", certificate_password_file: str = "",
        out_dir: str = "outputs/live",
    ) -> dict[str, Any]:
        seen.update(tenant_name=tenant_name, out_dir=out_dir, certificate_path=certificate_path)
        return {}

    entry = next(item for item in TOOL_REGISTRY if item.name == "auditex_run_certificate_audit")
    confine_handler(entry, auditex_run_certificate_audit)("acme")

    assert seen["out_dir"] == str(root / "outputs" / "live")
    assert seen["certificate_path"] == str(root / "keys" / "reader.key.pem")


def test_list_arguments_are_confined_element_by_element(root: Path, registered: _FakeMCPServer) -> None:
    compare, _ = registered.tools["auditex_compare_runs"]

    with pytest.raises(McpPathError):
        compare(run_dirs=["runs/a", "../b"])


def test_shipped_resource_defaults_pass_but_other_values_are_confined(root: Path, registered: _FakeMCPServer) -> None:
    list_collectors, _ = registered.tools["auditex_list_collectors"]
    schema_manifest, _ = registered.tools["auditex_contract_schema_manifest"]

    default_result = list_collectors()  # default config_path is the shipped file, resolved as before
    assert default_result["provider"] == "m365" or "error" in default_result
    with pytest.raises(McpPathError):
        list_collectors(config_path="/etc/passwd")
    with pytest.raises(McpPathError):
        list_collectors(config_path="../configs/collector-definitions.json")
    with pytest.raises(McpPathError):
        schema_manifest(schema_dir="/tmp")


def test_credential_paths_are_confined(root: Path, registered: _FakeMCPServer) -> None:
    doctor, _ = registered.tools["auditex_google_doctor"]

    with pytest.raises(McpPathError):
        doctor(service_account_key="/Users/someone/.secrets/key.json")
    with pytest.raises(McpPathError):
        doctor(oauth_client="../client.json")
    with pytest.raises(McpPathError):
        doctor(token_cache="~/.cache/token.json")
    for name in ("auditex_run_certificate_audit", "auditex_probe_live"):
        tool, _ = registered.tools[name]
        with pytest.raises(McpPathError):
            tool(tenant_name="acme", certificate_path="/Users/someone/reader.key.pem", certificate_thumbprint="A" * 40)
        with pytest.raises(McpPathError):
            tool(tenant_name="acme", certificate_path="keys/reader.key.pem", certificate_thumbprint="A" * 40,
                 certificate_password_file="../reader.pw")


def test_confine_handler_refuses_an_entry_that_names_an_unknown_argument() -> None:
    entry = McpToolEntry(name="x", description="", read_only_hint=True, path_args=("nope",))

    def handler(run_dir: str) -> dict[str, Any]:
        return {}

    with pytest.raises(TypeError):
        confine_handler(entry, handler)


def test_handlers_without_path_arguments_are_returned_unwrapped() -> None:
    entry = McpToolEntry(name="x", description="", read_only_hint=True)

    def handler() -> dict[str, Any]:
        return {}

    assert confine_handler(entry, handler) is handler


def test_confined_handler_keeps_its_signature_for_schema_generation(registered: _FakeMCPServer) -> None:
    wrapped, _ = registered.tools["auditex_summarize_run"]
    original = tool_handlers()["auditex_summarize_run"]

    # Read-only tools gain result_page (the response budget, mcp_text.fit_result) after their own arguments.
    assert list(inspect.signature(wrapped).parameters) == [*inspect.signature(original).parameters, "result_page"]
    assert wrapped.__name__ == "auditex_summarize_run"


# --- bypasses found in review ---------------------------------------------------------------------


def test_tenant_and_run_names_are_validated_by_the_registered_handlers(root: Path, registered: _FakeMCPServer) -> None:
    from auditex.mcp_paths import confine_name

    seen: list[Any] = []

    def auditex_run_google_workspace_audit(tenant_name: str = "google-workspace", run_name: str = "") -> dict[str, Any]:
        seen.append((tenant_name, run_name))
        return {}

    entry = McpToolEntry(name="auditex_run_google_workspace_audit", description="", read_only_hint=False, name_args=("tenant_name", "run_name"))
    wrapped = confine_handler(entry, auditex_run_google_workspace_audit)

    wrapped(tenant_name="Acme", run_name="2026-10")
    wrapped(tenant_name="Acme")  # an empty run name means none
    assert seen == [("Acme", "2026-10"), ("Acme", "")]
    for bad in ("../../../escape/pwned", "a/b", "..", "x\\y", "bad\x00"):
        with pytest.raises(McpPathError):
            wrapped(tenant_name=bad)
        with pytest.raises(McpPathError):
            wrapped(tenant_name="Acme", run_name=bad)
        with pytest.raises(McpPathError):
            confine_name(bad)
    assert confine_name("") == "" and confine_name("Acme Ltd") == "Acme Ltd"

    registered_tool, _ = registered.tools["auditex_run_offline_validation"]
    with pytest.raises(McpPathError):
        registered_tool(tenant_name="../../../escape/pwned")


def test_every_tool_that_takes_a_tenant_or_run_name_declares_it() -> None:
    handlers = tool_handlers()
    entries = {entry.name: entry for entry in TOOL_REGISTRY}
    for name, handler in handlers.items():
        for argument in inspect.signature(handler).parameters:
            if argument in {"tenant_name", "run_name"} and name != "auditex_setup_guide":  # the guide only renders the name into text
                assert argument in entries[name].name_args, f"{name}.{argument} is not validated as a name"


def test_a_traversing_tenant_name_through_the_handler_creates_nothing_outside_the_root(root: Path, registered: _FakeMCPServer) -> None:
    tool, _ = registered.tools["auditex_run_offline_validation"]

    with pytest.raises(McpPathError):
        tool(tenant_name="../../../escape/pwned", out_dir="outputs/offline")

    assert not (root.parent / "escape").exists()
    assert list(root.iterdir()) == []


def test_the_root_may_not_be_the_filesystem_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(MCP_ROOT_ENV, "/")
    with pytest.raises(McpPathError) as explicit:
        mcp_root()
    assert "confines nothing" in str(explicit.value)

    monkeypatch.delenv(MCP_ROOT_ENV, raising=False)
    monkeypatch.chdir("/")
    with pytest.raises(McpPathError):
        mcp_root()
    with pytest.raises(McpPathError):
        confine_path("etc/passwd")


def test_an_unset_root_may_not_fall_back_to_the_home_directory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv(MCP_ROOT_ENV, raising=False)
    monkeypatch.chdir(home)

    with pytest.raises(McpPathError) as caught:
        mcp_root()
    assert MCP_ROOT_ENV in str(caught.value)
    with pytest.raises(McpPathError):
        confine_path("audits/run1")

    # A project directory under the home directory is fine, and so is an explicit choice of the home directory.
    project = home / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    assert mcp_root() == project.resolve()
    monkeypatch.chdir(home)
    monkeypatch.setenv(MCP_ROOT_ENV, str(home))
    assert mcp_root() == home.resolve()


def test_the_server_refuses_to_start_with_a_root_that_confines_nothing(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    from auditex.mcp_server import main

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv(MCP_ROOT_ENV, raising=False)
    monkeypatch.chdir(home)

    assert main([]) == 2
    error = capsys.readouterr().err
    assert "auditex-mcp:" in error and MCP_ROOT_ENV in error

    monkeypatch.setenv(MCP_ROOT_ENV, "/")
    assert main([]) == 2


def test_the_server_gets_past_the_root_check_with_a_project_directory(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    from auditex.mcp_server import main

    monkeypatch.setenv(MCP_ROOT_ENV, str(tmp_path))
    for name in ("mcp", "mcp.server", "mcp.server.mcpserver"):  # the optional extra is absent (even if another test loaded it)
        monkeypatch.setitem(__import__("sys").modules, name, None)  # main stops at that, after the root check

    assert main([]) == 2
    assert "pip install" in capsys.readouterr().err


# R023: an empty path is not "not given" for a run, pack or output directory; with a root that is not the working
# directory it would read or write the server's working directory, outside the root.
EMPTY_PATH_CALLS = (
    ("auditex_run_offline_validation", {"tenant_name": "acme", "out_dir": ""}),
    ("auditex_summarize_run", {"run_dir": ""}),
    ("auditex_local_answer", {"run_dir": ""}),
    ("auditex_proof_table", {"run_dir": ""}),
    ("auditex_report_analyze", {"run_dir": ""}),
    ("auditex_list_blockers", {"run_dir": ""}),
    ("auditex_diff_runs", {"run_a": "", "run_b": "runs/b"}),
    ("auditex_diff_runs", {"run_a": "runs/a", "run_b": ""}),
    ("auditex_verify_customer_pack", {"pack_dir": ""}),
    ("auditex_normalize_external_assessment", {"source": "scubagear", "input_path": ""}),
    ("auditex_run_certificate_audit", {"tenant_name": "acme", "certificate_path": "k.pem", "certificate_thumbprint": "A" * 40, "out_dir": ""}),
    ("auditex_google_probe", {"tenant_name": "acme", "out_dir": ""}),
)


@pytest.mark.parametrize(("tool_name", "arguments"), EMPTY_PATH_CALLS, ids=[f"{n}-{'-'.join(a)}" for n, a in EMPTY_PATH_CALLS])
def test_an_empty_run_or_output_path_is_refused_when_the_root_is_not_the_working_directory(
    root: Path, registered: _FakeMCPServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool_name: str, arguments: dict[str, Any],
) -> None:
    elsewhere = tmp_path / "server-cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    tool, _ = registered.tools[tool_name]

    with pytest.raises(McpPathError, match="must not be empty"):
        tool(**arguments)
    assert list(elsewhere.iterdir()) == []


def test_empty_optional_credential_paths_still_mean_not_given(root: Path) -> None:
    seen: dict[str, Any] = {}

    def auditex_google_doctor(service_account_key: str = "", oauth_client: str = "", token_cache: str = "") -> dict[str, Any]:
        seen.update(service_account_key=service_account_key, oauth_client=oauth_client, token_cache=token_cache)
        return {}

    def auditex_compare_external_assessments(assessment_paths: list[str], run_dir: str | None = None) -> dict[str, Any]:
        seen.update(run_dir=run_dir)
        return {}

    entries = {item.name: item for item in TOOL_REGISTRY}
    confine_handler(entries["auditex_google_doctor"], auditex_google_doctor)(service_account_key="", oauth_client="", token_cache="")
    confine_handler(entries["auditex_compare_external_assessments"], auditex_compare_external_assessments)(["a.json"], run_dir="")

    assert seen == {"service_account_key": "", "oauth_client": "", "token_cache": "", "run_dir": ""}


def test_an_empty_resource_override_is_refused_when_the_root_is_not_the_working_directory(
    root: Path, registered: _FakeMCPServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review round 1: an empty resource argument is not its shipped default; it would list the working directory."""
    elsewhere = tmp_path / "server-cwd"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    for name, arguments in (
        ("auditex_contract_schema_manifest", {"schema_dir": ""}),
        ("auditex_list_collectors", {"config_path": ""}),
        ("auditex_run_offline_validation", {"tenant_name": "acme", "sample_path": ""}),
    ):
        tool, _ = registered.tools[name]
        with pytest.raises(McpPathError, match="must not be empty"):
            tool(**arguments)

@pytest.mark.parametrize(("name", "arguments", "expected"), [
    ("auditex_summarize_run", {"run_dir": "~x"}, "run_dir must not start with '~'; give a path relative to the MCP root"),
    ("auditex_summarize_run", {"run_dir": "/"}, "run_dir is outside the MCP root"),
    ("auditex_summarize_run", {"run_dir": "/root"}, "run_dir is outside the MCP root"),
    ("auditex_summarize_run", {"run_dir": ""}, "run_dir must not be empty; give a path relative to the MCP root"),
    ("auditex_list_collectors", {"config_path": ""}, "config_path must not be empty; omit it for the shipped default or give a path relative to the MCP root"),
])
def test_path_errors_do_not_disclose_root(root: Path, registered: _FakeMCPServer, name: str, arguments: dict[str, Any], expected: str) -> None:
    tool, _ = registered.tools[name]
    with pytest.raises(McpPathError) as error:
        tool(**arguments)
    assert str(error.value) == expected
    assert str(root) not in str(error.value)


def test_host_path_scrub_masks_a_root_or_prefix_holding_a_space_or_bracket() -> None:
    from auditex.mcp_registry import _scrub_host_paths

    root = "/srv/mcp root [1]"
    text = "Input is absent: /srv/mcp root [1]/a.json; root /srv/mcp root [1]; python /opt/py env/lib/x.py"
    assert _scrub_host_paths(text, root, ("/opt/py env",)) == (
        "Input is absent: a.json; root [host path]; python [host path]/lib/x.py"
    )
    assert _scrub_host_paths({"json_pointer": "/checks/0/id"}, root, ("/opt/py env",)) == {"json_pointer": "/checks/0/id"}
