#!/usr/bin/env python3
"""Run ScubaGoggles' own Provider and PolicyAPI offline on an Auditex Google Workspace sample.

The upstream checkout (fetched by scripts/scuba-upstream-fetch.py, never vendored) runs unmodified in a child
process: its venv's interpreter with ``python -I``, an empty environment, and an audit hook that ends the child on
any socket, HTTP, mail, subprocess or exec attempt, even if upstream catches the exception. In the child, the four
points where upstream reaches Google or DNS are replaced by fakes that serve the sample's raw rows:
``googleapiclient.discovery.build`` (Admin SDK Directory and Reports, Groups Settings, Licensing), ``GwsAuth``,
``google.auth.transport.requests.AuthorizedSession`` (the Policy API, Directory org units and groups, Inbound SSO)
and the DNS resolver behind ``RobustDNSClient`` (DoH retry off, as upstream's ``--skipdoh``). Everything between
those points, including PolicyAPI's reduction, defaults and parsers and Provider's DNS selection, is upstream's.

This module imports only the standard library: the same source is executed in the child, where upstream modules
are reached through ``sys.modules`` and ``importlib``. No CLI flag carries a secret.
"""

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUIREMENTS = HERE / "goggles-requirements.txt"
INSTALLED = "auditex-requirements.sha256"  # in a driver venv: the requirements it was built from, written last
PRODUCTS = ("assuredcontrols", "calendar", "chat", "classroom", "commoncontrols", "drive", "gemini", "gmail",
            "groups", "meet", "sites")
ROOT_NAME = "Root"
REPORT_UUID = "offline-parity"
_URL_DIRECTORY = "https://admin.googleapis.com/admin/directory/v1/"
_URL_IDENTITY = "https://cloudidentity.googleapis.com/v1/"

_BOOTSTRAP = r'''
import json
import os
import sys

_BLOCKED = ("socket.", "urllib.Request", "http.client.", "ftplib.", "smtplib.", "poplib.", "imaplib.", "nntplib.",
            "telnetlib.", "webbrowser.", "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
            "os.fork", "pty.spawn")

def _local(event, args):
    # Creating a socket object or reading the host name sends nothing; urllib3 probes IPv6 at import by binding
    # one to loopback, and dnspython's Resolver() reads the host name.
    if event in ("socket.__new__", "socket.gethostname"):
        return True
    return event == "socket.bind" and isinstance(args[1], tuple) and args[1][:1] in (("::1",), ("127.0.0.1",))

def deny_network(event, args):
    if event.startswith(_BLOCKED) and not _local(event, args):
        os.write(2, f"offline driver: {event} blocked\n".encode())
        os._exit(71)

sys.addaudithook(deny_network)
_request = json.loads(sys.stdin.read())
exec(compile(_request["code"], "<offline-adapter>", "exec"),
     {"__name__": "__goggles_child__", "__file__": "<offline-adapter>", "PAYLOAD": _request.get("payload")})
'''


def _run_isolated(python: Path, code: str, payload=None, *, timeout: int = 600) -> dict:
    """Run ``code`` under the blocking hook with no inherited environment; it prints one JSON object."""
    proc = subprocess.run(
        [str(python), "-I", "-c", _BOOTSTRAP], input=json.dumps({"code": code, "payload": payload}), text=True,
        capture_output=True, env={}, timeout=timeout, check=False,
    )
    if proc.returncode:
        raise RuntimeError(f"offline child failed ({proc.returncode}): {proc.stderr.strip()[-4000:]}")
    result = json.loads(proc.stdout)
    if not isinstance(result, dict):
        raise ValueError("offline child did not return an object")
    return result


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _requirements_digest() -> str:
    return hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest()


def _installed_digest(venv: Path) -> str | None:
    """The digest a finished install recorded in ``venv``; None when there is none."""
    try:
        return (venv / INSTALLED).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return None


def ready_python(venv: Path) -> Path:
    """The interpreter of a driver venv whose install finished with the current requirements; any other is refused."""
    python = venv_python(venv)
    if not python.is_file() or _installed_digest(venv) != _requirements_digest():
        raise ValueError("the driver venv is not a finished install of the current requirements: "
                         "build it with goggles_driver.py venv")
    return python


def build_venv(venv: Path, base_python: Path) -> Path:
    """Create the driver's own venv from the hashed requirements; reuse it when it holds a finished install of them.

    A venv built from other requirements is replaced, and only once the new one is complete, so a failed or interrupted
    install leaves it as it was. The new venv is built beside the old one and moved: the driver starts its interpreter by
    path, which a move does not break. A directory without a recorded install may be anyone's, so it is refused."""
    digest = _requirements_digest()
    if venv_python(venv).is_file() and _installed_digest(venv) == digest:
        return venv_python(venv)
    replaces = venv.exists() and any(venv.iterdir())
    if replaces and _installed_digest(venv) is None:
        raise ValueError("the venv directory is not empty and records no finished install: delete it or name another one")
    venv.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{venv.name}.", dir=venv.parent))
    try:
        fresh, old = work / "new", work / "old"
        subprocess.run([str(base_python), "-m", "venv", str(fresh)], check=True)
        subprocess.run([str(venv_python(fresh)), "-m", "pip", "install", "--quiet", "--require-hashes", "--no-deps",
                        "--disable-pip-version-check", "-r", str(REQUIREMENTS)], check=True)
        (fresh / INSTALLED).write_text(digest + "\n", encoding="ascii")
        try:
            if venv.exists():
                os.replace(venv, old)
            os.replace(fresh, venv)
        except BaseException:  # the old one goes back before the work directory is removed
            if old.exists() and not venv.exists():
                os.replace(old, venv)
            raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return venv_python(venv)


def verify_checkout(checkout: Path) -> None:
    """Refuse a ScubaGoggles checkout that is not the pinned commit with an unmodified tree."""
    from scuba_parity.pins import SCUBAGOGGLES_COMMIT

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True,
                              check=True).stdout.strip()

    if git("rev-parse", "HEAD") != SCUBAGOGGLES_COMMIT or git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError(f"{checkout} is not an unmodified ScubaGoggles checkout at {SCUBAGOGGLES_COMMIT}")


def run_providers(samples: list[dict], *, checkout: Path, python: Path, timeout: int = 600) -> list[dict]:
    """Return upstream's provider dict for each sample, in order, from one isolated child.

    Each provider dict carries upstream's own ``successful_calls``, ``unsuccessful_calls`` and
    ``missing_policies`` plus the keys the upstream orchestrator adds before Rego. The upstream RuntimeWarnings
    raised while a sample ran are under the extra key ``driver_warnings`` (Rego ignores it). A call the fakes do
    not serve fails the whole run; an upstream exception on one sample becomes that sample's only data key,
    ``driver_error`` (exception and upstream file:line), so one malformed tenant does not stop a batch.
    """
    if not samples:
        return []
    verify_checkout(checkout)
    code = Path(__file__).read_text(encoding="utf-8") + "\n_child_main(PAYLOAD)\n"
    payload = {"checkout": str(Path(checkout).resolve()), "samples": samples}
    result = _run_isolated(python, code, payload, timeout=timeout)
    providers = result.get("providers")
    if not isinstance(providers, list) or len(providers) != len(samples):
        raise ValueError("offline child returned the wrong number of provider outputs")
    return providers


def run_provider(sample: dict, *, checkout: Path, python: Path, timeout: int = 600) -> dict:
    return run_providers([sample], checkout=checkout, python=python, timeout=timeout)[0]


def evaluate_rego(opa: Path, checkout: Path, providers: list[dict], *,
                  now_ns: int | None = None) -> list[dict[str, list[dict]]]:
    """Upstream Rego rows per product for each provider dict, through S0's batched OPA runner; ``now_ns`` is the
    instant Commoncontrols.rego's ``Today`` reads (the spec's as-of, so the 2SV enforcement date does not move with the
    wall clock)."""
    from scuba_parity.opa_batch import evaluate

    rego = Path(checkout) / "scubagoggles" / "rego"
    rows: list[dict[str, list[dict]]] = [{} for _ in providers]
    for product in PRODUCTS:
        name = product.capitalize() + ".rego"
        for index, product_rows in enumerate(evaluate(opa, product, [rego / name, rego / "Utils.rego"], providers,
                                                               now_ns=now_ns)):
            rows[index][product] = product_rows
    return rows


# --- child side: everything below runs inside the isolated upstream venv -------------------------------------


def _rows(sample: dict, section: str, key: str) -> list[dict]:
    value = (sample.get(section) or {}).get(key) or {}
    rows = value.get("value") if isinstance(value, dict) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


class _Unserved(Exception):
    """A Google or DNS call the sample-backed fakes do not serve."""


class _ReadFailed(Exception):
    """The sample records this read as failed (the collector's error envelope): upstream gets the API error."""


# Reads whose failure envelope in the sample is served to upstream as a failed call, so ScubaGoggles takes its own
# error path (privileged_users_error, inbound_sso_assignments_error, a failed users/list prerequisite) instead of
# judging an empty list as a complete read.
_FAILABLE = {"users": ("google_directory", "users"), "roles": ("google_directory", "roles"),
             "roleAssignments": ("google_directory", "roleAssignments"),
             "groupMembers": ("google_directory", "groupMembers"),
             "sso": ("google_sso_assignments", "inboundSsoAssignments")}


def _failed(sample: dict, section: str, key: str) -> bool:
    value = (sample.get(section) or {}).get(key)
    return isinstance(value, dict) and not isinstance(value.get("value"), list) and bool(
        value.get("error") or value.get("error_class"))


class _Tenant:
    """The raw Google API responses for one sample, served to upstream through the fakes."""

    def __init__(self, sample: dict):
        self.errors: list[str] = []
        self.unread = {name for name, (section, key) in _FAILABLE.items() if _failed(sample, section, key)}
        self.users = _rows(sample, "google_directory", "users")
        self.roles = _rows(sample, "google_directory", "roles")
        self.assignments = _rows(sample, "google_directory", "roleAssignments")
        self.members = _rows(sample, "google_directory", "groupMembers")
        self.domains = (_rows(sample, "google_directory", "domains")
                        or _rows(sample, "google_dns_posture", "domains"))
        self.aliases = [alias for domain in self.domains for alias in domain.get("domainAliases") or ()
                        if isinstance(alias, dict)]
        self.policies = (_rows(sample, "google_policies", "policySettings")
                         or _rows(sample, "google_policies", "twoStepVerificationPolicies"))
        self.sso = _rows(sample, "google_sso_assignments", "inboundSsoAssignments")
        self.group_settings = {str(row.get("email", "")).lower(): row
                               for row in _rows(sample, "google_groups_settings", "groupSettings")}
        groups = _rows(sample, "google_directory", "groups")
        known = {str(group.get("email", "")).lower() for group in groups}
        # A settings row without a Directory row still names a group that exists; list it so upstream reads it.
        self.groups = groups + [{"id": email, "email": row.get("email")}
                                for email, row in self.group_settings.items() if email and email not in known]
        self.customer = self._customer_id()
        self.org_units = self._org_units(_rows(sample, "google_directory", "orgUnits"))
        self.activities = self._activities(sample)
        self.dns, self.dns_failures = self._dns(_rows(sample, "google_dns_posture", "domainPosture"))

    def fail(self, message: str):
        self.errors.append(message)
        raise _Unserved(message)

    def _customer_id(self) -> str:
        for policy in self.policies:
            customer = str(policy.get("customer", ""))
            if customer.startswith("customers/") and len(customer) > len("customers/"):
                return customer.removeprefix("customers/")
        return "C0offline"

    def _org_units(self, rows: list[dict]) -> list[dict]:
        """Directory org units with the parent, as ``type=allIncludingParent`` returns them."""
        if any(row.get("orgUnitPath") == "/" for row in rows):
            return rows
        ids = {str(row.get("orgUnitId", "")).removeprefix("id:") for row in rows}
        parents = {str(row.get("parentOrgUnitId", "")).removeprefix("id:") for row in rows
                   if row.get("parentOrgUnitPath") == "/" and row.get("parentOrgUnitId")}
        if not parents:
            parents = {str(policy.get("policyQuery", {}).get("orgUnit", "")).removeprefix("orgUnits/")
                       for policy in self.policies} - ids - {""}
        root = sorted(parents)[0] if len(parents) == 1 else "root-offline"
        return [{"orgUnitId": f"id:{root}", "name": ROOT_NAME, "orgUnitPath": "/"}, *rows]

    @staticmethod
    def _activities(sample: dict) -> list[dict]:
        seen, items = set(), []
        for row in (*_rows(sample, "google_setting_events", "settingEvents"),
                    *_rows(sample, "google_reports", "adminActivities")):
            key = json.dumps(row, sort_keys=True)
            if key not in seen:
                seen.add(key)
                items.append(row)
        # The Reports API returns the newest activity first.
        return sorted(items, key=lambda row: str((row.get("id") or {}).get("time", "")), reverse=True)

    @staticmethod
    def _dns(posture: list[dict]) -> tuple[dict[str, list[str]], set[str]]:
        answers: dict[str, list[str]] = {}
        failures: set[str] = set()
        for row in posture:
            domain = str(row.get("domain", "")).lower()
            if not domain:
                continue
            if row.get("resolver_error"):
                failures.add(domain)
                continue
            spf = row.get("spf") or {}
            answers.setdefault(domain, []).extend(spf.get("records") or [])
            for selector, records in ((row.get("dkim") or {}).get("selectors") or {}).items():
                answers.setdefault(f"{selector}._domainkey.{domain}", []).extend(records or [])
            dmarc = row.get("dmarc") or {}
            name = str(dmarc.get("query_name") or f"_dmarc.{domain}").lower()
            answers.setdefault(name, [])
            for record in dmarc.get("records") or []:
                if record not in answers[name]:
                    answers[name].append(record)
        return answers, failures

    # Admin SDK and other discovery-built services ----------------------------------------------------------

    def read(self, name: str) -> None:
        if name in self.unread:
            raise _ReadFailed(f"{name}: the read failed (403 insufficient permissions)")

    def call(self, service: str, collection: str, method: str, kwargs: dict) -> dict:
        if (service, collection, method) in {("directory", "users", "list"), ("directory", "roles", "list"),
                                             ("directory", "roleAssignments", "list")}:
            self.read(collection)
        if (service, collection, method) == ("directory", "groups", "list") and "userKey" in kwargs:
            self.read("groupMembers")
        if (service, collection, method) == ("directory", "users", "list"):
            users = self.users
            if kwargs.get("query") == "isAdmin=True":
                users = [user for user in users if user.get("isAdmin") is True]
            return {"users": users}
        if (service, collection, method) == ("directory", "roles", "list"):
            return {"items": self.roles}
        if (service, collection, method) == ("directory", "roleAssignments", "list"):
            return {"items": self.assignments}
        if (service, collection, method) == ("directory", "groups", "list"):
            if "userKey" in kwargs:
                user = str(kwargs["userKey"]).lower()
                emails = {str(m.get("groupEmail", "")).lower() for m in self.members
                          if str(m.get("email", "")).lower() == user}
                return {"groups": [g for g in self.groups if str(g.get("email", "")).lower() in emails]}
            return {"groups": self.groups}
        if (service, collection, method) == ("directory", "domains", "list"):
            return {"domains": self.domains}
        if (service, collection, method) == ("directory", "domainAliases", "list"):
            return {"domainAliases": self.aliases}
        if (service, collection, method) == ("directory", "orgunits", "list"):
            return {"organizationUnits": self.org_units}
        if (service, collection, method) == ("directory", "customers", "get"):
            return {"id": self.customer}
        if (service, collection, method) == ("reports", "activities", "list"):
            event = kwargs.get("eventName")
            return {"items": [row for row in self.activities
                              if event is None or any(isinstance(e, dict) and e.get("name") == event
                                                      for e in row.get("events") or ())]}
        if (service, collection, method) == ("groupssettings", "groups", "get"):
            email = str(kwargs.get("groupUniqueId", ""))
            return self.group_settings.get(email.lower(), {"email": email})
        if (service, collection, method) == ("licensing", "licenseAssignments", "listForProduct"):
            return {"items": []}
        return self.fail(f"unserved Google API call {service}.{collection}.{method}")

    def http_get(self, url: str, params: dict | None) -> dict:
        if url == _URL_IDENTITY + "policies":
            return {"policies": copy.deepcopy(self.policies)}
        if url == _URL_IDENTITY + "inboundSsoAssignments":
            self.read("sso")
            return {"inboundSsoAssignments": self.sso}
        if url == _URL_DIRECTORY + "customer/my_customer/orgunits":
            return {"organizationUnits": self.org_units}
        if url == _URL_DIRECTORY + "groups":
            return {"groups": self.groups}
        return self.fail(f"unserved HTTP GET {url}")


class _Request:
    def __init__(self, tenant: _Tenant, path: tuple, kwargs: dict):
        self._tenant, self._path, self._kwargs = tenant, path, kwargs

    def execute(self, *args, **kwargs) -> dict:
        return copy.deepcopy(self._tenant.call(*self._path, self._kwargs))


class _Collection:
    """A discovery Resource collection: a context manager with list/get methods and a single page."""

    def __init__(self, tenant: _Tenant, service: str, name: str):
        self._tenant, self._service, self._name = tenant, service, name

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

    @staticmethod
    def list_next(previous_request, previous_response):
        return None

    def __getattr__(self, method: str):
        if method.startswith("_"):
            raise AttributeError(method)
        return lambda **kwargs: _Request(self._tenant, (self._service, self._name, method), kwargs)


class _Service:
    def __init__(self, tenant: _Tenant, name: str):
        self._tenant, self._name = tenant, name

    def close(self):
        pass

    def __getattr__(self, collection: str):
        if collection.startswith("_"):
            raise AttributeError(collection)
        return lambda: _Collection(self._tenant, self._name, collection)


_SERVICES = {("admin", "directory_v1"): "directory", ("admin", "reports_v1"): "reports",
             ("groupssettings", "v1"): "groupssettings", ("licensing", "v1"): "licensing"}


class _Response:
    status_code = 200
    ok = True

    def __init__(self, payload: dict):
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self) -> dict:
        return copy.deepcopy(self._payload)

    def raise_for_status(self):
        pass


class _Credentials:
    scopes: list = []
    token = None


class _FakeAuth:
    """Stands in for upstream's GwsAuth; no credential file is read."""

    def __init__(self, *args, **kwargs):
        self.credentials = _Credentials()
        self.dasa_credentials = _Credentials()


class _Answer:
    def __init__(self, text: str):
        self._text = text

    def to_text(self) -> str:
        return '"' + self._text + '"'


def _upstream_error(exc: BaseException, checkout: str) -> str:
    """The exception and the innermost upstream frame, relative to the checkout."""
    import traceback

    frames = [frame for frame in traceback.extract_tb(exc.__traceback__) if frame.filename.startswith(checkout)]
    where = f" at {Path(frames[-1].filename).relative_to(checkout)}:{frames[-1].lineno}" if frames else ""
    return f"{type(exc).__name__}: {exc}{where}"


def _child_main(payload: dict) -> None:
    import contextlib
    import importlib
    import warnings

    sys.dont_write_bytecode = True
    sys.path.insert(0, payload["checkout"])
    outputs = []
    with contextlib.redirect_stdout(sys.stderr):
        provider_module = importlib.import_module("scubagoggles.provider")
        policy_module = importlib.import_module("scubagoggles.policy_api")
        md_parser = importlib.import_module("scubagoggles.reporter.md_parser")
        resolver = sys.modules["scubagoggles.robust_dns"].resolver
        parser = md_parser.MarkdownParser(Path(payload["checkout"]) / "scubagoggles" / "baselines")
        parser.parse_baselines(set(PRODUCTS))
        constants = {"baseline_suffix": parser.default_version, "baseline_versions": parser.policy_version_map,
                     "break_glass_accounts": [], "imap_exclusions": [], "sites_exclusions": [],
                     "report_uuid": REPORT_UUID}
        for sample in payload["samples"]:
            tenant = _Tenant(sample)

            def build(service_name, version, *args, tenant=tenant, **kwargs):
                name = _SERVICES.get((service_name, version))
                return _Service(tenant, name) if name else tenant.fail(f"unserved service {service_name} {version}")

            class Session:
                def __init__(self, credentials, *args, tenant=tenant, **kwargs):
                    self._tenant = tenant

                def get(self, url, params=None, **kwargs):
                    return _Response(self._tenant.http_get(url, dict(params or {})))

                def close(self):
                    pass

            class Resolver:
                def __init__(self, tenant=tenant):
                    self._tenant = tenant

                def resolve(self, qname, rdtype="A", *args, **kwargs):
                    name = str(qname).lower().rstrip(".")
                    if rdtype != "TXT":
                        self._tenant.fail(f"unserved DNS {rdtype} query")
                    if any(name == d or name.endswith("." + d) for d in self._tenant.dns_failures):
                        raise resolver.LifetimeTimeout(timeout=0.0, errors=[])
                    if name not in self._tenant.dns:
                        known = any(name.endswith("." + d) or name == d for d in self._tenant.dns
                                    if not d.startswith("_"))
                        raise resolver.NoAnswer() if known else resolver.NXDOMAIN()
                    if not self._tenant.dns[name]:
                        raise resolver.NoAnswer()
                    return [_Answer(text) for text in self._tenant.dns[name]]

            provider_module.build = build
            provider_module.GwsAuth = _FakeAuth
            policy_module.requests.AuthorizedSession = Session
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                try:
                    with provider_module.Provider("my_customer", Path("offline-credentials.json"),
                                                  skip_doh=True) as provider:
                        provider._dns_client.resolver = Resolver()
                        result = provider.call_gws_providers(list(PRODUCTS), True)
                        result["successful_calls"] = sorted(provider.successful_calls)
                        result["unsuccessful_calls"] = sorted(provider.unsuccessful_calls)
                        result["missing_policies"] = sorted(provider.missing_policies)
                except Exception as exc:  # noqa: BLE001 - an upstream crash on this sample is a result, not ours
                    if tenant.errors:
                        raise
                    result = {"driver_error": _upstream_error(exc, payload["checkout"])}
            if tenant.errors:
                raise SystemExit("offline driver: " + "; ".join(tenant.errors))
            if "driver_error" not in result:
                result.update(constants)
            result["driver_warnings"] = [str(w.message) for w in caught if issubclass(w.category, RuntimeWarning)]
            outputs.append(json.loads(json.dumps(result, default=list)))
    sys.stdout.write(json.dumps({"providers": outputs}))
    sys.stdout.flush()


# --- command line --------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    # The parent's CLI only (main never runs in the child, which imports the standard library alone).
    from azure_tenant_audit.argument_parser import build_argument_parser

    parser = build_argument_parser(prog="goggles-driver", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    venv = commands.add_parser("venv", help="create the driver venv from the hashed requirements",
                               allow_abbrev=False)
    venv.add_argument("--venv", type=Path, required=True, help="venv directory outside the repository")
    venv.add_argument("--python", type=Path, default=Path(sys.executable), help="base interpreter, 3.11 to 3.14")
    run = commands.add_parser("run", help="write upstream provider output for GWS samples", allow_abbrev=False)
    run.add_argument("--venv", type=Path, required=True, help="driver venv")
    run.add_argument("--checkout", type=Path, required=True, help="pinned ScubaGoggles checkout")
    run.add_argument("--out", type=Path, required=True, help="output directory for provider JSON files")
    run.add_argument("samples", type=Path, nargs="+", help="Auditex Google Workspace sample JSON files")
    args = parser.parse_args(argv)
    try:
        python = build_venv(args.venv, args.python) if args.command == "venv" else ready_python(args.venv)
    except ValueError as exc:
        print(f"goggles-driver: {exc}", file=sys.stderr)
        return 2
    if args.command == "venv":
        print(python)
        return 0
    samples = [json.loads(path.read_text(encoding="utf-8")) for path in args.samples]
    providers = run_providers(samples, checkout=args.checkout, python=python)
    args.out.mkdir(parents=True, exist_ok=True)
    for path, provider in zip(args.samples, providers, strict=True):
        with tempfile.NamedTemporaryFile("w", dir=args.out, delete=False, encoding="utf-8") as handle:
            json.dump(provider, handle, indent=1, sort_keys=True)
        os.replace(handle.name, args.out / f"{path.stem}.provider.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
