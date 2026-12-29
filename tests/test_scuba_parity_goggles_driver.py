"""The ScubaGoggles offline driver: process boundary always; upstream runs when the pinned checkout is given."""

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from scuba_parity import goggles_driver as driver  # noqa: E402

SAMPLE = ROOT / "examples/google_workspace_sample.json"


def test_child_is_isolated_and_strips_environment(monkeypatch):
    monkeypatch.setenv("AUDITEX_OFFLINE_SENTINEL", "not inherited")
    environment = driver._run_isolated(Path(sys.executable),
                                       'import json, os; print(json.dumps(dict(os.environ)))')
    assert "AUDITEX_OFFLINE_SENTINEL" not in environment


@pytest.mark.parametrize("attempt", [
    "import socket\nsocket.socket().connect(('192.0.2.1', 443))",
    "import socket\nsocket.getaddrinfo('example.com', 443)",
    "import urllib.request\nurllib.request.urlopen('https://example.com')",
    "import subprocess\nsubprocess.run(['true'])",
])
def test_network_attempt_fails_the_run_even_if_caught(attempt):
    code = "try:\n" + "".join(f"    {line}\n" for line in attempt.splitlines()) + "except BaseException:\n    pass\n"
    with pytest.raises(RuntimeError, match="blocked"):
        driver._run_isolated(Path(sys.executable), code + 'print("{}")')


def test_tenant_fakes_serve_the_sample_rows():
    tenant = driver._Tenant(json.loads(SAMPLE.read_text()))
    assert tenant.org_units[0] == {"orgUnitId": "id:root-ou", "name": driver.ROOT_NAME, "orgUnitPath": "/"}
    assert tenant.call("directory", "users", "list", {"query": "isAdmin=True"}) == {
        "users": [u for u in tenant.users if u["isAdmin"]]}
    assert [a["domainAliasName"] for a in tenant.aliases] == ["example.net"]
    assert tenant.dns["_dmarc.example.com"] == [] and "google._domainkey.example.com" in tenant.dns
    with pytest.raises(driver._Unserved):
        tenant.http_get("https://example.invalid/", None)
    assert tenant.errors == ["unserved HTTP GET https://example.invalid/"]


def test_a_failed_read_in_the_sample_is_a_failed_call_upstream():
    """A collector failure envelope reaches upstream as a failed call, never as an empty but complete list."""
    sample = json.loads(SAMPLE.read_text())
    blocked = {"error": "Forbidden", "error_class": "insufficient_permissions"}
    sample["google_directory"]["groupMembers"] = dict(blocked)
    sample["google_sso_assignments"]["inboundSsoAssignments"] = dict(blocked)
    tenant = driver._Tenant(sample)
    with pytest.raises(driver._ReadFailed):
        tenant.http_get(driver._URL_IDENTITY + "inboundSsoAssignments", {})
    with pytest.raises(driver._ReadFailed):
        tenant.call("directory", "groups", "list", {"userKey": "admin@example.com"})
    assert tenant.call("directory", "groups", "list", {})["groups"]  # the group list itself was read
    assert tenant.call("directory", "users", "list", {})["users"]
    assert tenant.errors == []  # a served failure is the sample's state, not a driver error


@pytest.fixture
def installs(tmp_path, monkeypatch):
    """The driver venv's two install steps, faked: every install leaves a package file, unless ``fail`` names its step."""
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("one==1\n", encoding="utf-8")
    monkeypatch.setattr(driver, "REQUIREMENTS", requirements)
    state = {"count": 0, "fail": None}

    def run(command, check):
        assert check
        step = command[2]
        if step == "venv":
            python = driver.venv_python(Path(command[3]))
            python.parent.mkdir(parents=True)
            python.write_text("", encoding="utf-8")
        elif state["fail"] != "pip":
            (Path(command[0]).parent / "package").write_text(requirements.read_text(encoding="utf-8"), encoding="utf-8")
            state["count"] += 1
        if state["fail"] == step:
            raise state["error"]

    monkeypatch.setattr(driver.subprocess, "run", run)
    return requirements, state


def test_the_driver_venv_is_reused_only_for_the_requirements_it_holds(tmp_path, installs):
    requirements, state = installs
    venv = tmp_path / "venv"
    python = driver.build_venv(venv, Path("base"))
    assert python == driver.venv_python(venv) == driver.ready_python(venv) and state["count"] == 1
    assert driver.build_venv(venv, Path("base")) == python and state["count"] == 1  # the same requirements: reused
    requirements.write_text("one==2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="current requirements"):
        driver.ready_python(venv)
    assert driver.build_venv(venv, Path("base")) == driver.ready_python(venv) and state["count"] == 2
    assert (python.parent / "package").read_text(encoding="utf-8") == "one==2\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["requirements.txt", "venv"]


@pytest.mark.parametrize("step", ["venv", "pip"])
@pytest.mark.parametrize("error", [subprocess.CalledProcessError(1, "x"), KeyboardInterrupt()], ids=["failed", "interrupted"])
def test_an_unfinished_driver_install_is_never_reused(tmp_path, installs, step, error):
    requirements, state = installs
    venv = tmp_path / "venv"
    state.update(fail=step, error=error)
    with pytest.raises(type(error)):
        driver.build_venv(venv, Path("base"))
    assert not venv.exists()  # nothing to reuse
    state["fail"] = None
    python = driver.build_venv(venv, Path("base"))
    # A working venv survives a failed replacement as it was.
    requirements.write_text("one==2\n", encoding="utf-8")
    state["fail"] = step
    with pytest.raises(type(error)):
        driver.build_venv(venv, Path("base"))
    assert (python.parent / "package").read_text(encoding="utf-8") == "one==1\n"
    requirements.write_text("one==1\n", encoding="utf-8")
    assert driver.ready_python(venv) == python
    assert sorted(p.name for p in tmp_path.iterdir()) == ["requirements.txt", "venv"]


def test_an_interrupted_swap_puts_the_old_driver_venv_back(tmp_path, installs, monkeypatch):
    requirements, _ = installs
    venv = tmp_path / "venv"
    python = driver.build_venv(venv, Path("base"))
    requirements.write_text("one==2\n", encoding="utf-8")
    replace = os.replace

    def interrupted(source, target):
        if Path(source).name == "new":
            raise KeyboardInterrupt
        replace(source, target)

    monkeypatch.setattr(driver.os, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        driver.build_venv(venv, Path("base"))
    assert (python.parent / "package").read_text(encoding="utf-8") == "one==1\n"


def test_a_venv_without_a_recorded_install_is_refused_and_kept(tmp_path, installs, capsys):
    """An older or interrupted install, or a venv that is not the driver's at all: it is not known, so not replaced."""
    venv = tmp_path / "venv"
    python = driver.venv_python(venv)
    python.parent.mkdir(parents=True)
    python.write_text("kept", encoding="utf-8")
    with pytest.raises(ValueError, match="delete it"):
        driver.build_venv(venv, Path("base"))
    with pytest.raises(ValueError, match="current requirements"):
        driver.ready_python(venv)
    assert driver.main(["venv", "--venv", str(venv)]) == 2
    assert driver.main(["run", "--venv", str(venv), "--checkout", str(tmp_path), "--out", str(tmp_path / "out"),
                        str(SAMPLE)]) == 2
    assert capsys.readouterr().err.count("goggles-driver: the ") == 2
    assert python.read_text(encoding="utf-8") == "kept" and installs[1]["count"] == 0


def test_a_real_venv_still_starts_after_it_is_moved_into_place(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("", encoding="utf-8")  # nothing to install, so no network
    monkeypatch.setattr(driver, "REQUIREMENTS", requirements)
    python = driver.build_venv(tmp_path / "venv", Path(sys.executable))
    answer = driver._run_isolated(python, "import json, sys, pip; print(json.dumps({'at': sys.prefix, 'pip': pip.__file__}))")
    assert Path(answer["at"]).resolve() == (tmp_path / "venv").resolve() and str(tmp_path / "venv") in answer["pip"]


def test_cli_rejects_abbreviations(tmp_path):
    with pytest.raises(SystemExit):
        driver.main(["run", "--ven", str(tmp_path), "--checkout", str(tmp_path), "--out", str(tmp_path), "x.json"])


# --- gated: the pinned upstream checkout and the driver venv --------------------------------------------------


def _upstream():
    checkout, venv = os.getenv("AUDITEX_TEST_SCUBAGOGGLES"), os.getenv("AUDITEX_TEST_SCUBAGOGGLES_VENV")
    if not checkout or not venv:
        pytest.skip("set AUDITEX_TEST_SCUBAGOGGLES (pinned checkout) and AUDITEX_TEST_SCUBAGOGGLES_VENV")
    driver.verify_checkout(Path(checkout))
    return Path(checkout), driver.venv_python(Path(venv))


def _named(sample):
    # Google returns every address list with its name; the example omits it.
    for row in sample["google_policies"]["policySettings"]["value"]:
        for entry in row["setting"]["value"].get("emailAddressList", ()):
            entry.setdefault("name", "Sample list")
    return sample


def _policy(kind, value, ou="root-ou", order=1, group=None):
    query = {"orgUnit": f"orgUnits/{ou}", "sortOrder": order} | ({"group": f"groups/{group}"} if group else {})
    return {"customer": "customers/C123", "policyQuery": query, "setting": {"type": f"settings/{kind}",
                                                                           "value": value}, "type": "ADMIN"}


def _event(name, time, **params):
    return {"id": {"time": time, "uniqueQualifier": f"{name}-{time}"}, "events": [
        {"name": name, "parameters": [{"name": key, "value": value} for key, value in params.items()]}]}


def _variants() -> list[dict]:
    """Twenty raw samples: the named example and nineteen single-area changes upstream reads differently."""
    base = _named(json.loads(SAMPLE.read_text()))
    posture = {row["domain"]: row for row in base["google_dns_posture"]["domainPosture"]["value"]}

    def policies(*rows):
        return lambda s: s["google_policies"]["policySettings"]["value"].extend(rows)

    def events(*rows):
        return lambda s: s["google_setting_events"]["settingEvents"]["value"].extend(rows)

    def dns(domain, **changes):
        def apply(s):
            row = next(r for r in s["google_dns_posture"]["domainPosture"]["value"] if r["domain"] == domain)
            for key, value in changes.items():
                row[key] = value
        return apply

    assert {"example.com", "example.org", "example.net"} <= set(posture)
    changes = [
        lambda s: None,
        dns("example.com", spf={"present": True, "records": ["v=spf1 include:_spf.google.com -all"]},
            dkim={"selectors": {"google": ["v=DKIM1; k=rsa; p=AAAA"], "selector1": [], "selector2": []}},
            dmarc={"query_name": "_dmarc.example.com", "records": ["v=DMARC1; p=reject; rua=mailto:d@example.com"]}),
        dns("example.org", resolver_error=True),
        dns("example.net", dmarc={"query_name": "_dmarc.net", "inherited": True,
                                  "records": ["v=DMARC1; p=quarantine; psd=y"]}),
        policies(_policy("chat.service_status", {"serviceState": "ENABLED"}, order=5),
                 _policy("chat.service_status", {"serviceState": "DISABLED"}, ou="sales-ou", order=6)),
        policies(_policy("drive_and_docs.external_sharing", {"externalSharingMode": "ALLOWED",
                                                             "warnForExternalSharing": False}, order=9)),
        policies(_policy("gmail.mail_delegation", {"enableMailDelegation": True}, order=9)),
        events(_event("CHANGE_APPLICATION_SETTING", "2026-10-05T10:00:00Z", APPLICATION_NAME="Gmail",
                      SETTING_NAME="ENABLE_EMAIL_AUTOFORWARDING", NEW_VALUE="true", ORG_UNIT_NAME="Root")),
        lambda s: s["google_policies"]["policySettings"].update(value=[]),
        policies(_policy("gmail.mail_delegation", {"enableMailDelegation": True}, order=9, group="g-all")),
        lambda s: [user.update(isAdmin=False) for user in s["google_directory"]["users"]["value"]],
        lambda s: (s["google_directory"]["domains"].update(value=[]), s["google_dns_posture"]["domains"].update(value=[])),
        lambda s: s["google_sso_assignments"]["inboundSsoAssignments"]["value"].__setitem__(
            0, {"targetOrgUnit": "orgUnits/root-ou", "ssoMode": "SAML_SSO",
                "samlSsoInfo": {"inboundSamlSsoProfile": "inboundSamlSsoProfiles/p1"}}),
        lambda s: s["google_groups_settings"]["groupSettings"]["value"][0].update(allowExternalMembers="false"),
        policies(_policy("security.two_step_verification_enforcement", {"enforcedFrom": "2021-01-01T00:00:00Z"},
                         order=9)),
        policies(_policy("calendar.primary_calendar_max_allowed_external_sharing",
                         {"maxAllowedExternalSharing": "EXTERNAL_ALL_INFO_READ_WRITE"}, order=9)),
        policies(_policy("meet.safety_access", {"meetingsAllowedToJoin": "ALL"}, order=9),
                 _policy("meet.safety_domain", {"usersAllowedToJoin": "ALL"}, order=9)),
        policies(_policy("sites.service_status", {"serviceState": "ENABLED"}, order=9)),
        events(_event("DELETE_APPLICATION_SETTING", "2026-10-06T10:00:00Z", APPLICATION_NAME="Google Meet",
                      SETTING_NAME="SafetyDomainLockProto users_allowed_to_join", ORG_UNIT_NAME="Root")),
        lambda s: (s["google_directory"]["roles"]["value"].append(
            {"roleId": "role-users", "roleName": "Custom users", "rolePrivileges": [{"privilegeName": "USERS_ALL"}]}),
            s["google_directory"]["roleAssignments"]["value"].append({"roleId": "role-users", "assignedTo": "u-user"})),
    ]
    samples = []
    for change in changes:
        sample = copy.deepcopy(base)
        change(sample)
        samples.append(sample)
    return samples


def test_example_sample_runs_upstream_offline():
    checkout, python = _upstream()
    raw, named = driver.run_providers([json.loads(SAMPLE.read_text()), _named(json.loads(SAMPLE.read_text()))],
                                      checkout=checkout, python=python)
    # Upstream's Gmail parser requires the list name Google always sends; its crash is reported, not raised.
    assert raw["driver_error"] == "KeyError: 'name' at scubagoggles/parsers/gmail_rules_parser.py:265"
    assert named["unsuccessful_calls"] == [] and named["driver_warnings"] == []
    assert named["tenant_info"] == {"ID": "C123", "domain": "example.com", "topLevelOU": driver.ROOT_NAME}
    assert named["policies"]["Root"]["chat_service_status"] == {"serviceState": "DISABLED"}
    assert [u["primaryEmail"] for u in named["super_admins"]] == ["admin@example.com"]
    assert {r["domain"] for r in named["dmarc_records"]} == {"example.com", "example.org", "example.net"}
    assert len(named["group_settings"]) == 2 and named["baseline_suffix"] == "v1"
    status = subprocess.run(["git", "-C", str(checkout), "status", "--porcelain"], capture_output=True, text=True)
    assert status.stdout == ""


def test_twenty_provider_outputs_cover_every_policy_and_batch_like_single_eval():
    checkout, python = _upstream()
    opa = os.getenv("AUDITEX_TEST_OPA")
    if not opa:
        pytest.skip("set AUDITEX_TEST_OPA to OPA 1.20.2")
    providers = driver.run_providers(_variants(), checkout=checkout, python=python)
    assert [p.get("driver_error") for p in providers] == [None] * 20
    assert all(p["unsuccessful_calls"] == [] for p in providers)
    assert len({json.dumps(p, sort_keys=True) for p in providers}) == 20
    policy_ids = json.loads((ROOT / "configs/scuba-gws-value-rules.json").read_text())["policy_ids"]
    rego = checkout / "scubagoggles/rego"
    rows = driver.evaluate_rego(Path(opa), checkout, providers)
    for product in driver.PRODUCTS:
        paths = [rego / (product.capitalize() + ".rego"), rego / "Utils.rego"]
        for provider, tenant_rows in zip(providers, rows, strict=True):
            single = subprocess.run([opa, "eval", "--format", "values", "--stdin-input", *sum(
                (["--data", str(p)] for p in paths), []), f"data.{product}.tests"], input=json.dumps(provider),
                text=True, capture_output=True, check=True)
            assert tenant_rows[product] == json.loads(single.stdout)[0]
    for tenant_rows in rows:
        ids = sorted(row["PolicyId"] for product_rows in tenant_rows.values() for row in product_rows)
        assert ids == sorted(policy_ids)
