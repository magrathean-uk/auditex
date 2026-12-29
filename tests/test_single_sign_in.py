"""No interactive sign-in on the audit run path (DEC-065, DEC-107: the reader app's certificate is the one way).

The run path is driven for real (``cli.run_live`` over a real ``GraphClient``); only the network edge is faked:
msal (counting every interactive call and public client), the HTTP session and the certificate client. Static
checks over ``src/`` close what a run cannot show: no interactive token call anywhere, no ``az login`` on the run
path and no ``Connect-*`` without an access token.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import types
from collections.abc import Iterator
from pathlib import Path

import pytest
import requests

from azure_tenant_audit import certificate_auth
from azure_tenant_audit import cli as tenant_cli
from azure_tenant_audit.adapters.powershell_graph import PowerShellGraphAdapter
from azure_tenant_audit.collectors.base import CollectorResult
from azure_tenant_audit.collectors.exchange_policy import (
    COMPLIANCE_SCOPE,
    EXCHANGE_ONLINE_SCOPE,
    _exchange_session,
)
from azure_tenant_audit.config import CollectorConfig
from azure_tenant_audit.graph import GraphClient
from azure_tenant_audit.power_bi import POWERBI_SCOPE
from azure_tenant_audit.power_platform import BAP_SCOPE

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
UPN = "auditor@constructed.onmicrosoft.com"
TEAMS_SCOPE = "48ac35b8-9aa8-4d74-927d-1f4a14a0b239/.default"
SERVICE_SCOPES = (EXCHANGE_ONLINE_SCOPE, COMPLIANCE_SCOPE, POWERBI_SCOPE, BAP_SCOPE, TEAMS_SCOPE)


# The network edge -------------------------------------------------------------------------------

class FakeMsal:
    """Stands in for the msal module: counts interactive sign-ins, public clients and token caches."""

    def __init__(self, *, silent_refuses: tuple[str, ...] = ()) -> None:
        self.interactive_calls: list[list[str]] = []
        self.silent_calls: list[list[str]] = []
        self.caches: list[object] = []
        self.public_clients: list[object] = []
        self.silent_refuses = silent_refuses
        fake = self

        class TokenCache:
            def __init__(self) -> None:
                fake.caches.append(self)
                self.accounts: list[dict] = []

        class PublicClientApplication:
            def __init__(self, client_id, authority=None, token_cache=None, **kwargs):  # noqa: ANN001
                assert token_cache is not None, "the delegated run needs its one shared in-memory cache"
                fake.public_clients.append(self)
                self.cache = token_cache

            def get_accounts(self):
                return list(self.cache.accounts)

            def acquire_token_interactive(self, scopes, **kwargs):  # noqa: ANN001
                fake.interactive_calls.append(list(scopes))
                self.cache.accounts = [{"username": UPN}]
                return {"access_token": "delegated-graph-token"}

            def acquire_token_silent(self, scopes, account=None, **kwargs):  # noqa: ANN001
                fake.silent_calls.append(list(scopes))
                if account is None or not self.cache.accounts or scopes[0] in fake.silent_refuses:
                    return None
                return {"access_token": f"delegated:{scopes[0]}"}

        self.module = types.SimpleNamespace(TokenCache=TokenCache, PublicClientApplication=PublicClientApplication)

    @property
    def interactive_count(self) -> int:
        return len(self.interactive_calls)


def _response(payload: dict, status: int = 200) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    return response


class FakeSession:
    """Graph reads answer an empty page; a token POST (there should be none) is recorded."""

    def __init__(self) -> None:
        self.token_posts: list[str] = []

    def request(self, method, url, **kwargs):  # noqa: ANN001
        if url.endswith("/me"):
            return _response({"displayName": "Constructed Auditor", "userPrincipalName": UPN, "id": "constructed"})
        if "/domains" in url:
            return _response({"value": [{"id": "constructed.onmicrosoft.com", "isInitial": True}]})
        return _response({"value": []})

    def post(self, url, data=None, **kwargs):  # noqa: ANN001
        self.token_posts.append(str((data or {}).get("scope")))
        return _response({"access_token": f"app:{(data or {}).get('scope')}", "expires_in": 3600})


class FakeConfidential:
    def __init__(self) -> None:
        self.scopes: list[str] = []

    def acquire_token_for_client(self, scopes):  # noqa: ANN001
        self.scopes.append(scopes[0])
        return {"access_token": f"certificate:{scopes[0]}", "expires_in": 3600}


class TokenProbe:
    """A collector that asks for every service token the shipped collectors ask for, as they ask for it."""

    def __init__(self, name: str, seen: dict) -> None:
        self.name = name
        self.seen = seen

    def run(self, context):  # noqa: ANN001
        client = context["client"]
        client.get_json("/organization")
        self.seen["app"] = {scope: client.app_token_for(scope) for scope in SERVICE_SCOPES}
        self.seen["exchange_session"] = _exchange_session(client, None)
        return CollectorResult(name=self.name, status="ok", payload={}, item_count=0)


def _no_sign_in_subprocess(monkeypatch) -> list[list[str]]:  # noqa: ANN001
    """Any az login, m365 login or Connect-* without an access token reached through subprocess fails the test."""
    calls: list[list[str]] = []
    real = subprocess.run

    def guarded(argv, *args, **kwargs):  # noqa: ANN001
        words = [str(part) for part in (argv if isinstance(argv, (list, tuple)) else [argv])]
        text = " ".join(words)
        calls.append(words)
        if words[:2] in (["az", "login"], ["m365", "login"]) or _tokenless_connects(text):
            pytest.fail(f"interactive sign-in subprocess on the run path: {words[:2]}")
        return real(argv, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded)
    return calls


@pytest.fixture
def edge(monkeypatch):  # noqa: ANN001
    msal = FakeMsal()
    monkeypatch.setitem(sys.modules, "msal", msal.module)
    session = FakeSession()
    confidential = FakeConfidential()
    monkeypatch.setattr(certificate_auth, "build_confidential_client", lambda *args, **kwargs: confidential)
    monkeypatch.setattr(tenant_cli, "GraphClient", lambda auth, **kwargs: GraphClient(auth, session=session, **kwargs))
    monkeypatch.setattr(tenant_cli.run_core, "collector_pause_seconds", lambda _: 0)
    seen: dict = {}
    config = CollectorConfig.from_path(ROOT / "configs" / "collector-definitions.json")
    monkeypatch.setattr(tenant_cli, "REGISTRY", {name: TokenProbe(name, seen) for name in config.default_order})
    _no_sign_in_subprocess(monkeypatch)
    for key in ("AZURE_CLIENT_SECRET", "AZURE_ACCESS_TOKEN", "M365_CLI_APP_ID", "M365_CLI_CLIENT_ID", "AZURE_CLIENT_ID"):
        monkeypatch.delenv(key, raising=False)
    return types.SimpleNamespace(msal=msal, session=session, confidential=confidential, seen=seen)


def _run(tmp_path, *mode_args: str) -> int:  # noqa: ANN001
    args = tenant_cli.build_parser().parse_args([
        "--tenant-name", "acme", "--tenant-id", "constructed.onmicrosoft.com", "--out", str(tmp_path),
        "--run-name", "one-sign-in", "--collectors", "identity", "--no-probe-first", *mode_args,
    ])
    return tenant_cli.run_live(args)


# Run path: interactive sign-ins per mode ------------------------------------------------------------

def test_app_only_certificate_run_never_signs_in_interactively(edge, tmp_path, certificate_material) -> None:  # noqa: ANN001
    assert _run(
        tmp_path, "--client-id", "constructed-app",
        "--certificate-path", str(certificate_material.pem), "--certificate-thumbprint", certificate_material.thumbprint,
    ) == 0
    assert edge.msal.interactive_count == 0
    assert edge.msal.public_clients == []
    assert edge.session.token_posts == []  # every app token from the one certificate client
    assert edge.seen["app"] == {
        EXCHANGE_ONLINE_SCOPE: f"certificate:{EXCHANGE_ONLINE_SCOPE}",
        COMPLIANCE_SCOPE: f"certificate:{COMPLIANCE_SCOPE}",
        POWERBI_SCOPE: f"certificate:{POWERBI_SCOPE}",
        BAP_SCOPE: f"certificate:{BAP_SCOPE}",
        TEAMS_SCOPE: f"certificate:{TEAMS_SCOPE}",
    }
    assert set(edge.seen["app"]) <= set(edge.confidential.scopes)
    assert edge.seen["exchange_session"]["access_token"] == f"certificate:{EXCHANGE_ONLINE_SCOPE}"


# The Exchange connect carries only the app token and the organisation ----------------------------------------

@pytest.mark.parametrize("session", [
    {"kind": "exchange_online", "access_token": "constructed-token", "user_principal_name": UPN},
    {"kind": "exchange_online", "access_token": "constructed-token", "organization": "constructed.onmicrosoft.com",
     "user_principal_name": UPN},
])
def test_exchange_connect_never_carries_a_signed_in_user(session) -> None:  # noqa: ANN001
    env: dict[str, str] = {}
    prelude = PowerShellGraphAdapter._session_prelude(session, env)
    assert "-UserPrincipalName" not in prelude and "AUDITEX_EXO_USER_PRINCIPAL_NAME" not in env
    if "organization" not in session:
        assert prelude == "" and env == {}
    else:
        assert "-Organization 'constructed.onmicrosoft.com'" in prelude
        assert env == {"AUDITEX_EXO_ACCESS_TOKEN": "constructed-token"}


# Static checks over src/ ----------------------------------------------------------------------------

def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                ids.add(id(first.value))
    return ids


def _string_parts(tree: ast.AST) -> list[tuple[int, str]]:
    skip = _docstring_nodes(tree)
    return [(node.lineno, node.value) for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip]


_CONNECT = re.compile(r"\bConnect-[A-Za-z][A-Za-z0-9-]*")
_ACCESS_TOKEN = re.compile(r"\s-AccessToken(?=\s|:|$)", re.IGNORECASE)


def _tokenless_connects(text: str) -> list[str]:
    missing = []
    for segment in re.split(r"[;\r\n|]", text):
        cmdlets = list(_CONNECT.finditer(segment))
        for index, cmdlet in enumerate(cmdlets):
            end = cmdlets[index + 1].start() if index + 1 < len(cmdlets) else len(segment)
            if not _ACCESS_TOKEN.search(segment[cmdlet.end():end]):
                missing.append(cmdlet[0])
    return missing


def connect_without_token(tree: ast.AST) -> list[int]:
    """Lines of string literals that call a Connect-* cmdlet without -AccessToken in that command."""
    return [line for line, text in _string_parts(tree) for _cmdlet in _tokenless_connects(text)]


def _is_az_login(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Tuple)):
        return [item.value for item in node.elts[:2] if isinstance(item, ast.Constant)] == ["az", "login"]
    return isinstance(node, ast.Call) and any(
        isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.strip().startswith("az login")
        for arg in node.args
    )


def az_login_sites(tree: ast.Module) -> list[str]:
    """Functions (or <module>) holding an az login invocation: an argv literal starting az, login, or a command string."""
    sites = {function.name for function in ast.walk(tree) if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
             and any(_is_az_login(node) for node in ast.walk(function))}
    top = [statement for statement in tree.body if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if any(_is_az_login(node) for statement in top for node in ast.walk(statement)):
        sites.add("<module>")
    return sorted(sites)


def m365_sign_in_lines(tree: ast.AST) -> list[int]:
    """Lines starting a CLI for Microsoft 365 sign-in or setup: a command string, or an argv literal m365, login|setup."""
    lines = {line for line, text in _string_parts(tree) if re.match(r"\s*m365\s+(login|setup)\b", text)}
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            words = [item.value for item in node.elts[:2] if isinstance(item, ast.Constant)]
            if words in (["m365", "login"], ["m365", "setup"]):
                lines.add(node.lineno)
    return sorted(lines)


# Interactive or delegated token calls: msal's public client and its interactive, silent and device flows, the Azure
# CLI token command and the removed GraphClient delegated helpers.
_INTERACTIVE_CALL = re.compile(
    r"acquire_token_(interactive|silent|by_device_flow|by_username_password)|PublicClientApplication|initiate_device_flow"
    r"|get-access-token|delegated_token_for|signed_in_username|_interactive_token"
)


def interactive_call_sites(tree: ast.AST) -> list[int]:
    """Lines outside docstrings and comments that name an interactive or delegated token call."""
    docstrings = _docstring_nodes(tree)
    lines = set()
    for node in ast.walk(tree):
        if id(node) in docstrings:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and _INTERACTIVE_CALL.search(node.value):
            lines.add(node.lineno)
        elif isinstance(node, ast.Attribute) and _INTERACTIVE_CALL.fullmatch(node.attr):
            lines.add(node.lineno)
        elif isinstance(node, ast.Name) and _INTERACTIVE_CALL.fullmatch(node.id):
            lines.add(node.lineno)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _INTERACTIVE_CALL.fullmatch(node.name):
            lines.add(node.lineno)
    return sorted(lines)


def _source_trees() -> Iterator[tuple[str, ast.Module]]:
    for path in sorted(SRC.rglob("*.py")):
        name = str(path.relative_to(ROOT))
        yield name, ast.parse(path.read_text(encoding="utf-8"), filename=name)


def test_no_interactive_sign_in_anywhere_in_src() -> None:
    checks = (connect_without_token, az_login_sites, m365_sign_in_lines, interactive_call_sites)
    offenders: dict[str, dict[str, list[int] | list[str]]] = {}
    for path, tree in _source_trees():
        for check in checks:
            if found := check(tree):
                offenders.setdefault(check.__name__, {})[path] = found
    assert offenders == {}


def test_static_checks_catch_a_planted_sign_in() -> None:
    planted = (
        "import subprocess\n"
        "def login(t):\n    return subprocess.run(['az', 'login', '--tenant', t])\n"
        "def shell():\n    return subprocess.run('az login --use-device-code', shell=True)\n"
        "SCRIPT = 'Import-Module ExchangeOnlineManagement; Connect-ExchangeOnline -UserPrincipalName x'\n"
        "IPPS = 'Connect-IPPSSession -AccessToken $t'\n"
        "ARGV = ('az', 'login')\n"
    )
    tree = ast.parse(planted)
    assert az_login_sites(tree) == ["<module>", "login", "shell"]
    assert connect_without_token(tree) == [6]
    interactive = (
        '"""Docstrings may say acquire_token_interactive."""\n'
        "import msal\n"
        "app = msal.PublicClientApplication('x')\n"
        "token = app.acquire_token_interactive(scopes=['User.Read'])\n"
        "ARGV = ['az', 'account', 'get-access-token']\n"
        "def delegated_token_for(scope):\n    return None\n"
    )
    assert interactive_call_sites(ast.parse(interactive)) == [3, 4, 5, 6]
    m365 = (
        "import subprocess\n"
        "subprocess.run(['m365', 'login', '--authType', 'browser'])\n"
        "SETUP = ('m365', 'setup')\n"
        "LOGIN = 'm365 login --authType secret'\n"
        "READ = 'm365 purview hold list --output json'\n"
    )
    assert m365_sign_in_lines(ast.parse(m365)) == [2, 3, 4]


@pytest.mark.parametrize("separator", ["; ", "\n"], ids=["semicolon", "newline"])
@pytest.mark.parametrize("order", [("ExchangeOnline", "IPPSSession"), ("IPPSSession", "ExchangeOnline")])
def test_static_connect_check_requires_a_token_in_each_command(separator, order) -> None:  # noqa: ANN001
    first, second = (f"Connect-{cmdlet}" for cmdlet in order)
    for missing, text in (
        (first, f"{first}{separator}{second} -AccessToken $token"),
        (second, f"{first} -AccessToken $token{separator}{second}"),
    ):
        assert _tokenless_connects(text) == [missing]
        assert connect_without_token(ast.parse(f"SCRIPT = {text!r}")) == [1]
    complete = f"{first} -AccessToken $first{separator}{second} -AccessToken $second"
    assert connect_without_token(ast.parse(f"SCRIPT = {complete!r}")) == []


def test_static_checks_ignore_commands_in_docstrings() -> None:
    tree = ast.parse('''"""m365 login; Connect-ExchangeOnline; acquire_token_interactive; az login"""
def sample():
    """m365 setup; Connect-IPPSSession; initiate_device_flow"""
''')
    assert connect_without_token(tree) == []
    assert az_login_sites(tree) == []
    assert m365_sign_in_lines(tree) == []
    assert interactive_call_sites(tree) == []


# The opt-in SharePoint admin read (M08-T12) -----------------------------------------------------------------

# A renamed tenant: the initial domain (--tenant-id) stays constructed.onmicrosoft.com; Graph's root site names the
# current host, and every token scope and request goes there.
SHAREPOINT_ORIGIN = "https://renamed-admin.sharepoint.com"


class SharePointAdminEdge:
    """Graph answers the root site's current SharePoint host; the admin host answers one tenant settings object."""

    def __init__(self, session: FakeSession) -> None:
        self.gets: list[tuple[str, str]] = []
        real = session.request

        def request(method, url, **kwargs):  # noqa: ANN001
            if url.split("?", 1)[0].endswith("/sites/root"):
                return _response({"id": "constructed", "siteCollection": {"hostname": "renamed.sharepoint.com"}})
            return real(method, url, **kwargs)

        session.request = request

    def session(self):  # noqa: ANN201
        edge = self

        class Session:
            def get(self, url, headers=None, **kwargs):  # noqa: ANN001
                edge.gets.append((url, headers["Authorization"]))
                response = _response({"d": {"ODBSharingCapability": 0, "EmailAttestationRequired": True}})
                response.headers["Content-Type"] = "application/json;odata=verbose"
                response._content_consumed = True  # iter_content then streams the constructed body
                return response

            def close(self) -> None:
                return None

        return Session()


@pytest.fixture
def sharepoint_admin(edge, monkeypatch):  # noqa: ANN001
    from azure_tenant_audit.collectors import sharepoint_admin as spa

    admin = SharePointAdminEdge(edge.session)
    collector = spa.SharePointAdminCollector()
    collector.session_factory = admin.session
    monkeypatch.setitem(tenant_cli.REGISTRY, "sharepoint_admin", collector)
    # The constructed tokens are opaque; the gate is proved in tests/test_sharepoint_admin_collector.py.
    monkeypatch.setattr(spa, "token_fits", lambda token, origin: token == f"certificate:{origin}/.default")
    return admin


def _run_sharepoint_admin(tmp_path, *mode_args: str) -> int:  # noqa: ANN001
    args = tenant_cli.build_parser().parse_args([
        "--tenant-name", "acme", "--tenant-id", "constructed.onmicrosoft.com", "--out", str(tmp_path),
        "--run-name", "sharepoint-admin", "--collectors", "sharepoint_admin", "--no-probe-first", *mode_args,
    ])
    return tenant_cli.run_live(args)


def test_certificate_sharepoint_admin_read_never_prompts(edge, sharepoint_admin, tmp_path, certificate_material) -> None:  # noqa: ANN001
    assert _run_sharepoint_admin(
        tmp_path, "--client-id", "constructed-app",
        "--certificate-path", str(certificate_material.pem), "--certificate-thumbprint", certificate_material.thumbprint,
    ) == 0
    assert edge.msal.interactive_count == 0 and edge.msal.public_clients == []
    assert SHAREPOINT_ORIGIN + "/.default" in edge.confidential.scopes and edge.session.token_posts == []
    assert sharepoint_admin.gets == [(SHAREPOINT_ORIGIN + "/_api/SPO.Tenant", f"Bearer certificate:{SHAREPOINT_ORIGIN}/.default")]
