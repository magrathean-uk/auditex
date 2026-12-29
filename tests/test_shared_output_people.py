"""People in what is shared (a customer pack, every export, an MCP comparison), from runs with synthetic tenants: names
in the shapes that free-text matching cannot follow, permanent account ids, and the operator's own paths."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import NOW, FakeGraph, load, run_collectors

from auditex.cli import main, run_exporter, verify_customer_pack, write_customer_pack
from azure_tenant_audit import break_glass
from azure_tenant_audit import output_redaction as redaction

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
FORMATS = ("json", "md", "csv", "html", "sarif", "oscal")
# The export scan needs aliases distinct from ordinary words and rule IDs that appear in the same files.
# The names cover a bracketed qualifier, two characters, a separator, and a plain full name.
PEOPLE = {"rashdown": "Robin Ashdown (External)", "auditfixturewli": "李伟", "kfarrow": "Kim Farrow / HR", "dana.whitlock": "Dana Whitlock"}
LEAVERS = {"mbrandreth": "Morgan Brandreth (Payroll)", "ocastle": "Oakley Castleton"}  # a personal site, no directory user


def _oid(number: int) -> str:
    return f"{number:08x}-5b3d-4c6a-9e21-0d4b8a7c6f15"


def _shared(run_dir: Path, out: Path) -> dict[str, str]:
    """Every text file that leaves the operator's machine for one run, by name; the pack has to verify."""
    write_customer_pack(str(run_dir), str(out / "pack"))
    assert verify_customer_pack(str(out / "pack"))["valid"] is True
    for name in FORMATS:
        run_exporter(name=name, run_dir=str(run_dir), output_path=str(out / "exports" / f"e.{name}"))
    files = [path for root in ("pack", "exports") for path in (out / root).rglob("*") if path.is_file()]
    return {str(path.relative_to(out)): path.read_text(encoding="utf-8") for path in files}


def _holding(shared: dict[str, str], needle: str) -> list[str]:
    escaped = json.dumps(needle)[1:-1]
    return sorted(name for name, text in shared.items() if needle in text or escaped in text)


def _encoded(*object_ids: str) -> str:
    """The way Microsoft Graph writes the id of a role assignment or a consent: base64url of the object GUIDs."""
    return base64.urlsafe_b64encode(b"".join(uuid.UUID(value).bytes_le for value in object_ids)).decode().rstrip("=")


ASSIGNMENT = _encoded(GLOBAL_ADMIN, _oid(4)) + "-1"
GRANT = _encoded(_oid(50), _oid(51), _oid(4))


@pytest.fixture(scope="module")
def microsoft(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, str]]:
    out = tmp_path_factory.mktemp("m365")
    users = [{"id": _oid(number), "displayName": name, "userPrincipalName": f"{alias}@contoso.example", "mail": f"{alias}@contoso.example",
              "accountEnabled": True, "userType": "Member", "createdDateTime": "2024-01-01T00:00:00Z", "lastPasswordChangeDateTime": NOW}
             for number, (alias, name) in enumerate(PEOPLE.items(), start=1)]
    group = {"id": _oid(99), "displayName": "Tier 0 / HR", "securityEnabled": True, "mailEnabled": False, "groupTypes": [], "isAssignableToRole": True}
    sites = [{"id": f"contoso-my.sharepoint.com,{_oid(200 + number)},{_oid(300 + number)}", "name": name, "displayName": name,
              "webUrl": f"https://contoso-my.sharepoint.com/personal/{alias.replace('.', '_')}_contoso_example"}
             for number, (alias, name) in enumerate({**PEOPLE, **LEAVERS}.items())]
    team = {"id": f"contoso.sharepoint.com,{_oid(400)},{_oid(500)}", "name": "Finance / HR", "displayName": "Finance / HR",
            "webUrl": "https://contoso.sharepoint.com/sites/finance"}
    lists: dict[str, Any] = {
        "/users": users, "/domains": [{"id": "contoso.example", "isVerified": True, "isDefault": True, "authenticationType": "Managed"}],
        "/groups": [group], f"/groups/{group['id']}/members": [{**users[0], "@odata.type": "#microsoft.graph.user"}],
        "/roleManagement/directory/roleDefinitions": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "isBuiltIn": True}],
        "/roleManagement/directory/roleAssignments": [
            {"id": "ra1", "principalId": group["id"], "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"},
            {"id": ASSIGNMENT, "principalId": _oid(4), "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"}],
        "/sites": [*sites, team],
        "/servicePrincipals": [
            {"id": _oid(50), "appId": _oid(60), "displayName": "Mail Sync", "servicePrincipalType": "Application", "accountEnabled": True},
            {"id": _oid(51), "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "servicePrincipalType": "Application"}],
        "/oauth2PermissionGrants": [{"id": GRANT, "clientId": _oid(50), "consentType": "Principal", "principalId": _oid(4), "resourceId": _oid(51),
                                     "scope": "Mail.ReadWrite Directory.ReadWrite.All"}],
    }
    objects = {"/admin/sharepoint/settings": {"sharingCapability": "externalUserAndGuestSharing"}}
    with pytest.MonkeyPatch.context() as patch:
        _, run_dir = run_collectors(patch, out, FakeGraph(lists, objects=objects), "identity,directory_relationships,onedrive_posture,app_consent")
    return run_dir, _shared(run_dir, out)


@pytest.mark.parametrize("name", [*PEOPLE.values(), *LEAVERS.values()])
def test_no_shared_file_holds_a_persons_name(microsoft: tuple[Path, dict[str, str]], name: str) -> None:
    assert _holding(microsoft[1], name) == []


@pytest.mark.parametrize("alias", [alias.replace(".", "_") for alias in (*PEOPLE, *LEAVERS)])
def test_no_onedrive_address_holds_the_account_name(microsoft: tuple[Path, dict[str, str]], alias: str) -> None:
    assert _holding(microsoft[1], alias) == []


def test_the_pack_counts_each_person_once(microsoft: tuple[Path, dict[str, str]]) -> None:
    """Three people of the directory and the leaver with a qualifier; their OneDrive sites are not further people."""
    assert "4 directory people have names" in microsoft[1]["pack/report.md"]


def test_the_local_run_folder_keeps_the_names(microsoft: tuple[Path, dict[str, str]]) -> None:
    rows = load(microsoft[0], "normalized/onedrive_posture_objects.json")["records"]
    assert {row["site_name"] for row in rows} >= {*PEOPLE.values(), *LEAVERS.values()}


def test_a_person_has_one_pseudonym_in_every_section_and_other_names_stay(microsoft: tuple[Path, dict[str, str]]) -> None:
    sections = json.loads(microsoft[1]["exports/e.json"])["sections"]["normalized"]
    rows = {name: sections[name]["records"] for name in ("users", "translation_catalog", "onedrive_posture_objects", "groups")}
    assert all(row["display_name"].startswith("User ") for row in rows["users"]) and len(rows["users"]) == len(PEOPLE)
    catalogue = [row["display_name"] for row in rows["translation_catalog"]]

    assert {row["display_name"] for row in rows["users"]} <= set(catalogue)
    assert {row["site_name"] for row in rows["onedrive_posture_objects"] if "/personal/" in str(row["web_url"])} >= {
        row["display_name"] for row in rows["users"]}
    # The names of a group, a team site and an application are not people's names.
    assert {"Tier 0 / HR", "Finance / HR"} <= set(catalogue)
    assert [row["site_name"] for row in rows["onedrive_posture_objects"]
            if row.get("web_url") == "https://contoso.sharepoint.com/sites/finance"] == ["Finance / HR"]
    assert [row["display_name"] for row in rows["groups"]] == ["Tier 0 / HR"]


@pytest.mark.parametrize("value", [ASSIGNMENT, GRANT])
def test_an_encoded_object_id_is_masked(microsoft: tuple[Path, dict[str, str]], value: str) -> None:
    assert _holding(microsoft[1], value) == []


# ---- Google Workspace --------------------------------------------------------------------------------------------

ADMIN, OUTSIDER, CLIENT = "104857261938475610293", "117263549081726354908", "108899001122334455667"


@pytest.fixture(scope="module")
def google(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    out = tmp_path_factory.mktemp("google")
    sample = json.loads(Path("examples/google_workspace_sample.json").read_text(encoding="utf-8"))
    sample["google_directory"]["users"]["value"].append({
        "id": ADMIN, "primaryEmail": "dana.whitlock@example.com", "name": {"fullName": "Dana Whitlock"}, "isAdmin": True, "isDelegatedAdmin": False,
        "isEnrolledIn2Sv": False, "isEnforcedIn2Sv": False, "suspended": False, "orgUnitPath": "/", "creationTime": "2024-01-01T00:00:00.000Z",
        "lastLoginTime": NOW})
    sample["google_directory"]["groupMembers"]["value"].append(
        {"groupEmail": "all@example.com", "id": OUTSIDER, "email": "robin.ashdown@gmail.com", "role": "MEMBER", "type": "USER", "status": "ACTIVE"})
    path = out / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    main(["google", "run", "--offline", "--sample", str(path), "--tenant-name", "acme", "--out", str(out), "--run-name", "r"])
    assert any(ADMIN in file.read_text(encoding="utf-8") for file in (out / "acme-r" / "findings").rglob("*.json"))
    return _shared(out / "acme-r", out)


@pytest.mark.parametrize("account", [ADMIN, OUTSIDER])
def test_no_shared_file_holds_a_google_account_id(google: dict[str, str], account: str) -> None:
    assert _holding(google, account) == []


# ---- The redactor itself -----------------------------------------------------------------------------------------


def _record(**fields: Any) -> dict[str, Any]:
    return redaction.redact_output({"rows": [fields]})["rows"][0]


@pytest.mark.parametrize("fields", [
    {"object_type": "#microsoft.graph.user", "object_id": _oid(1), "object_display_name": "Robin Ashdown (External)"},
    {"sendAsEmail": "robin@gmail.test", "displayName": "Robin Ashdown (External)"},
    {"object_kind": "identity.userSignInActivity", "object_id": _oid(1), "display_name": "Robin Ashdown (External)", "source_section": "identity.x"},
    {"kind": "site", "web_url": "https://contoso-my.sharepoint.com/personal/robin_contoso_example", "display_name": "Robin Ashdown (External)"},
    {"webUrl": "https://CONTOSO-MY.sharepoint.us/Personal/robin_contoso_example/", "name": "Robin Ashdown (External)"},
])
def test_a_structured_name_of_a_person_is_masked_whole(fields: dict[str, Any]) -> None:
    masked = json.dumps(_record(**fields), ensure_ascii=False)
    assert "Ashdown" not in masked and "External" not in masked and "User " in masked


@pytest.mark.parametrize("fields", [
    {"object_type": "#microsoft.graph.group", "object_id": _oid(1), "object_display_name": "Tier 0 / HR"},
    {"object_kind": "identity.group", "object_id": _oid(1), "display_name": "Tier 0 / HR", "source_section": "identity.groups"},
    {"kind": "site", "web_url": "https://contoso.sharepoint.com/sites/personal", "display_name": "Tier 0 / HR"},
    {"kind": "site", "web_url": "https://contoso-my.sharepoint.com/", "display_name": "Tier 0 / HR"},
])
def test_the_name_of_something_else_stays(fields: dict[str, Any]) -> None:
    assert "Tier 0 / HR" in _record(**fields).values()


@pytest.mark.parametrize("address", [
    "https://contoso-my.sharepoint.com/personal/ocastle_contoso_example", "contoso-my.sharepoint.com/personal/OCastle_contoso_example/Documents/plan.docx?web=1",
    "https%3A%2F%2Fcontoso-my.sharepoint.com%2Fpersonal%2Focastle_contoso_example%2FDocuments",
    "https://contoso-my.sharepoint.com/my?id=%2Fpersonal%2Focastle%5Fcontoso%5Fexample",
])
def test_a_onedrive_address_in_text_hides_its_owner(address: str) -> None:
    once = redaction.redact_output(f"see {address}.")
    # Only the account name changes: the rest of the address stays as it was written.
    owner = re.search(r"ocastle(?:_|%5F)contoso(?:_|%5F)example", address, re.IGNORECASE)
    assert owner is not None
    assert re.sub(r"user-[0-9a-f]{16}", "OWNER", once) == f"see {address.replace(owner[0], 'OWNER')}."
    assert redaction.redact_output(once) == once


@pytest.mark.parametrize("address", [
    "https://contoso.sharepoint.com/sites/personal/plans", "https://example.com/personal/finance", "https://contoso-my.sharepoint.com/personal/",
    "https://bank.example/personal/current_account_overview", "GET /drives/personal/shared_with_me_items", "CA20 Windows/Personal/Unmanaged block",
])
def test_another_address_stays(address: str) -> None:
    """Also beside a OneDrive address: a rendered report is one string."""
    onedrive = "https://contoso-my.sharepoint.com/personal/ocastle_contoso_example"
    masked = redaction.redact_output(f"see {address} now, {onedrive} and {address}.")
    assert masked.startswith(f"see {address} now, ") and masked.endswith(f" and {address}.") and "ocastle" not in masked


def test_a_client_id_that_is_no_account_stays_readable() -> None:
    value = {"rows": [{"kind": "google_user", "id": ADMIN, "primary_email": "d@example.com"}, {"client_id": CLIENT}, f"client {CLIENT}, user {ADMIN}"]}
    rows = redaction.redact_output(value)["rows"]
    assert rows[1] == {"client_id": CLIENT} and CLIENT in rows[2] and ADMIN not in json.dumps(rows)


def test_masking_many_account_ids_stays_quick() -> None:
    accounts = [str(10**20 + number) for number in range(50_000)]
    value = {"rows": [{"kind": "google_user", "id": account} for account in accounts], "text": " ".join(accounts[:20_000])}
    started = time.perf_counter()
    masked = json.dumps(redaction.redact_output(value))
    assert time.perf_counter() - started < 20
    assert not any(account in masked for account in accounts[::997])


# ---- The operator's list of emergency accounts -------------------------------------------------------------------


def test_the_environment_variable_reads_a_file_as_the_flag_does(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed = tmp_path / "accounts.txt"
    listed.write_text("bg1@contoso.example\nBreak Glass / Accounts\n", encoding="utf-8")
    monkeypatch.setenv(break_glass.ENV_VAR, f"@{listed}")
    assert break_glass.configured_accounts() == ["bg1@contoso.example", "Break Glass / Accounts"]


@pytest.mark.parametrize("value", ["/home/op/clients/acme/bg.txt", r"C:\clients\acme\bg.txt", "~/bg.txt", "./bg.txt", "../acme/bg.txt", r"\\files\acme\bg.txt"])
def test_a_path_is_no_account(value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    base = ["run", "--offline", "--sample", "examples/sample_audit_bundle/sample_result.json", "--tenant-name", "acme", "--out", str(tmp_path / "out")]
    assert main([*base, "--run-name", "a", "--break-glass-accounts", value]) == 2
    monkeypatch.setenv(break_glass.ENV_VAR, value)
    assert main([*base, "--run-name", "b"]) == 2
    assert not (tmp_path / "out").exists()
    assert "@" in caplog.text and value not in caplog.text


def test_the_name_of_a_file_that_exists_is_no_account(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "accounts.txt").write_text("bg1@contoso.example\n", encoding="utf-8")
    with pytest.raises(OSError, match="@"):
        break_glass.load_accounts_argument("accounts.txt")


# ---- A name as it was recorded, in text: Exchange uses the name of a mailbox as its id ----------------------------


def _with_people(*names: str, text: str, **extra: Any) -> str:
    people = [{"kind": "user", "id": _oid(number), "display_name": name} for number, name in enumerate(names, start=1)]
    return redaction.redact_output({"people": people, "text": text, **extra})["text"]


@pytest.mark.parametrize("name", ["Robin Ashdown (External)", "Kim Farrow / HR", "Ashdown, Robin (Payroll)", "李伟", "Robin + Kim Ashdown", "(Ext) Robin Ashdown"])
@pytest.mark.parametrize("text", ["exchange:{}:mailbox_forwarding", "Mailbox {} forwards.", "{}", "a {}, b {}", "exchange_policy_object:{}"])
def test_a_recorded_spelling_is_masked_in_text(name: str, text: str) -> None:
    masked = _with_people(name, text=text.replace("{}", name))
    assert not any(part in masked for part in ("Ashdown", "Robin", "Farrow", "Payroll", "External", "李伟")), masked
    assert masked.count("User ") == text.count("{}")
    assert _with_people(name.upper(), text=text.replace("{}", name)).count("User ") == text.count("{}")


def test_a_recorded_spelling_is_no_part_of_a_longer_word() -> None:
    assert _with_people("Kim / Lee", text="Kim / Leeds, xKim / Lee") == "Kim / Leeds, xKim / Lee"
    assert _with_people("李伟", text="李伟明") == "李伟明"


@pytest.mark.parametrize("separator", ["@", "%40", r"\u0040", r"\U0040", "&#64;", "＠"])
def test_plain_and_encoded_addresses_are_masked_in_prose(separator: str) -> None:
    text = f"Contact example-user{separator}example.invalid for details."
    assert redaction.redact_output(text) == f"Contact ***{separator}example.invalid for details."


@pytest.mark.parametrize("name", ["Finance / HR", "Al", "7 / 7 / 77"])
def test_a_spelling_that_is_no_safe_key_stays(name: str) -> None:
    """A group of the same name, a name of two Latin letters, and one without a letter."""
    groups = [{"principal_type": "group", "display_name": "Finance / HR"}]
    assert _with_people(name, text=f"see {name}.", groups=groups) == f"see {name}."


def test_many_recorded_spellings_stay_quick() -> None:
    names = [f"Smith, Person{number} (Department {number % 40})" for number in range(30_000)]
    text = " ".join(f"see {name};" for name in names[:20_000])
    started = time.perf_counter()
    masked = _with_people(*names, text=text)
    assert time.perf_counter() - started < 20
    assert "Person" not in masked and masked.count("User ") == 20_000


# ---- Cases from the review of this change ------------------------------------------------------------------------


@pytest.mark.parametrize(("names", "text", "leaked"), [
    # A longer name of somebody with the same first name must not end the search.
    (["Robin Ashdown (External)", "Robin Farrow (Contractor, Payroll)"], "exchange:Robin Ashdown (External)", "Ashdown"),
    # The longest name wins, whichever way it is found.
    (["Zoë", "Zoë Ashdown"], "exchange:Zoë Ashdown:mail zoë.ashdown", "Ashdown"),
    (["李伟", "李伟 Marlowe"], "李伟 Marlowe", "Marlowe"),
    # The address inside a name is masked first.
    (["Robin Ashdown (robin@partner.example)"], "exchange:Robin Ashdown (robin@partner.example):x", "Ashdown"),
    (["Kim Marlow <kim@partner.example>"], "of Kim Marlow <kim@partner.example>.", "Marlow"),
])
def test_the_whole_recorded_name_is_masked(names: list[str], text: str, leaked: str) -> None:
    for order in (names, names[::-1]):
        masked = _with_people(*order, text=text)
        assert leaked.lower() not in masked.lower(), masked


@pytest.mark.parametrize("name", ["ＩＴ", "IT\u00a0", "＊HR", "ＥＸＯ", "It"])
def test_a_short_name_never_rewrites_ordinary_words(name: str) -> None:
    text = "Review it, then MS.EXO.4.1v1 and the HR report. IT covers it."
    assert _with_people(name, text=text) == text


@pytest.mark.parametrize("fields", [
    {"sendAsEmail": "q@partner.example", "displayName": "Quinn Hollis (quinn@partner.example)"},
    {"object_type": "#microsoft.graph.user", "object_id": _oid(1), "object_display_name": "Quinn Hollis (quinn@partner.example)"},
    {"object_kind": "identity.user", "source_section": "identity.users", "display_name": "Quinn Hollis (quinn@partner.example)"},
    {"web_url": "https://contoso-my.sharepoint.com/personal/q_contoso_example", "site_name": "Quinn Hollis (quinn@partner.example)"},
])
def test_a_name_field_that_holds_an_address_too_is_masked_whole(fields: dict[str, Any]) -> None:
    assert "Hollis" not in json.dumps(_record(**fields))


@pytest.mark.parametrize("account", [
    "morgan%5Fbrandreth%5Fcontoso%5Fexample", "morgan_brandreth_contoso_example", "fran%C3%A7ois_leroux_contoso_example", "robin-ashdown_contoso_example",
    "anna-smith-jones_contoso_example", "sean_o'leroux_contoso_example", "sean_o%27leroux_contoso_example", "kim_o'leroux_north-west_co_example",
])
@pytest.mark.parametrize("address", [
    "https://contoso-my.sharepoint.com/personal/{}/Documents", "https://contoso-my.sharepoint.com/my?id=%2Fpersonal%2F{}%2FDocuments", "folder /personal/{}/Documents",
])
def test_the_whole_account_name_goes_from_a_onedrive_address(account: str, address: str) -> None:
    masked = _with_people("Robin", "Anna Smith", text=address.format(account))
    assert not any(part in masked.lower() for part in ("brandreth", "leroux", "ashdown", "jones", "%5f", "%c3", "contoso_", "_example")), masked
    assert _with_people("Robin", "Anna Smith", text=masked) == masked and masked.endswith("Documents")


def test_a_person_keeps_one_pseudonym_across_onedrive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The site list of SharePoint gives the account name as the title, OneDrive the display name, in the word order of
    the person's profile; the directory may write the name another way. The owner stays one person in all of them."""
    directory = {"alice.smith": "Alice Smith", "priya.kovalenko": "Kovalenko, Priya", "jane.doe": "Dr. Jane Doe", "kfarrow": "Kim Farrow / HR"}
    titles = {"alice.smith": "Alice Smith", "priya.kovalenko": "Priya Kovalenko", "jane.doe": "Jane Doe", "kfarrow": "Kim Farrow / HR"}
    users = [{"id": _oid(number), "displayName": name, "userPrincipalName": f"{alias}@contoso.example", "mail": f"{alias}@contoso.example",
              "accountEnabled": True, "userType": "Member"} for number, (alias, name) in enumerate(directory.items(), start=1)]
    segments = {alias: f"{alias.replace('.', '_')}_contoso_example" for alias in directory}
    sites = [{"id": f"contoso-my.sharepoint.com,{_oid(200 + number)},{_oid(300 + number)}", "name": segments[alias], "displayName": titles[alias],
              "webUrl": f"https://contoso-my.sharepoint.com/personal/{segments[alias]}"} for number, alias in enumerate(directory)]
    _, run_dir = run_collectors(monkeypatch, tmp_path, FakeGraph({"/users": users, "/sites": sites}), "identity,onedrive_posture,sharepoint")
    shared = _shared(run_dir, tmp_path)
    sections = json.loads(shared["exports/e.json"])["sections"]["normalized"]
    people = {row["display_name"] for row in sections["users"]["records"]}

    assert len(people) == 4
    for section, field in (("onedrive_posture_objects", "site_name"), ("sites", "display_name")):
        rows = sections[section]["records"]
        assert len(rows) == len(people), section
        assert {row[field] for row in rows} == people, section
        for row in rows:
            owner = row[field].removeprefix("User ")
            assert row["web_url"] == f"https://contoso-my.sharepoint.com/personal/user-{owner}", section
    assert "1 directory people have names" in shared["pack/report.md"]


def test_an_address_from_before_a_domain_change_keeps_its_owner() -> None:
    value = [{"kind": "user", "id": _oid(1), "display_name": "Alice Smith", "user_principal_name": "alice.smith@newbrand.example"},
             "https://contoso-my.sharepoint.com/personal/alice_smith_oldbrand_example"]
    user, address = redaction.redact_output(value)
    assert address == "https://contoso-my.sharepoint.com/personal/user-" + user["display_name"].removeprefix("User ")


@pytest.mark.parametrize("fields", [
    {"webUrl": "https://contoso-my.sharepoint.com/personal/a_b_c", "displayName": ["Alice Smith"]}, {"webUrl": "https://contoso-my.sharepoint.com/personal/a_b_c", "name": {"x": 1}},
    {"object_kind": "x", "source_section": "y", "display_name": ["a"]}, {"object_kind": ["user"], "source_section": 1, "display_name": 3, "object_id": ["a"]},
    {"sendAsEmail": ["a@b"], "displayName": None}, {"kind": "google_user", "id": 104857261938475610293}, {"kind": ["google_user"], "id": None},
    {"object_type": 1, "object_display_name": 2}, {"webUrl": 5, "siteUrl": None},
])
def test_a_malformed_record_stops_no_export(fields: dict[str, Any]) -> None:
    assert _record(**fields)


def test_the_catalogue_keeps_the_names_of_things() -> None:
    people = [{"kind": "user", "id": _oid(number), "display_name": name} for number, name in enumerate(("Finance", "Office", "Al"), start=1)]
    kinds = ("conditional_access_policy", "policy", "#microsoft.graph.ipNamedLocation", "onedrive_posture_object", "role_definition")
    rows = [{"object_kind": kind, "object_id": f"x-{kind}", "source_section": "s", "display_name": name} for kind in kinds for name in ("Finance", "Office", "Al")]
    # A group of the same name holds the role too: the id tells them apart, not the name.
    rows += [{"object_kind": kind, "object_id": _oid(50), "source_section": "s", "display_name": "Al"} for kind in ("effective_admin", "directoryRelationship")]
    named = [{"object_kind": kind, "object_id": _oid(3).upper(), "source_section": "s", "display_name": "Al"}
             for kind in ("effective_admin", "mailbox", "security.directoryAudit", "anything")]
    masked = redaction.redact_output({"people": people, "rows": rows, "named": named})
    assert [row["display_name"] for row in masked["rows"]] == [row["display_name"] for row in rows]
    assert {row["display_name"] for row in masked["named"]} == {masked["people"][2]["display_name"]}


@pytest.mark.parametrize("suffix", ["", "-1", "-e", "-1-e"])
def test_an_encoded_id_is_masked_with_any_suffix(suffix: str) -> None:
    value = _encoded(GLOBAL_ADMIN, _oid(4)) + suffix
    masked = redaction.redact_output({"rows": [{"kind": "role_eligibility_schedule", "id": value}], "text": f"role_eligibility_schedule:{value}"})
    assert value[:40] not in json.dumps(masked)


def test_many_lengths_after_one_first_word_stay_quick() -> None:
    names = [f"Kim ({'é' * number} Farrow)" for number in range(1, 240)] + ["Kim / " + "x" * 2_000]
    started = time.perf_counter()
    _with_people(*names, text="Kim söd Kim " * 20_000)
    assert time.perf_counter() - started < 10


@pytest.mark.parametrize("value", [" @{}", "\n@{}\n", "'@{}'", '"@{}"', "“@{}”", "`@{}`"])
def test_white_space_and_quotes_around_a_file_do_not_matter(value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed = tmp_path / "accounts.txt"
    listed.write_text("bg1@contoso.example\n", encoding="utf-8")
    monkeypatch.setenv(break_glass.ENV_VAR, value.format(listed))
    assert break_glass.configured_accounts() == break_glass.load_accounts_argument(value.format(listed)) == ["bg1@contoso.example"]


@pytest.mark.parametrize("value", [
    "bg1@contoso.example,@/home/op/bg.txt", "bg1@contoso.example;@bg.txt", "clients/acme/bg.txt", "file:///home/op/bg.txt", "$HOME/acme/bg.txt",
    r"%USERPROFILE%\acme\bg.txt", "${HOME}/bg", "bg1@contoso.example,/usr/share/bg", "Clients/Acme Ltd/bg.txt", "bg1@contoso.example;x@/home/op/bg",
])
def test_every_shape_of_a_path_is_refused(value: str) -> None:
    with pytest.raises(OSError, match="@"):
        break_glass.load_accounts_argument(value)


@pytest.mark.parametrize("value", ["~Emergency Access", "/Tier 0 admins", "\\Break Glass", "Tier 0 / Emergency", "Ops/IT", "$ Break Glass", "50% rule", "Tier0/Break.Glass", "SG-CA/Excl.v2",
    "/Tier 0/Break Glass", "CORP\\bg.admin", "File: Emergency", _oid(1), "x_y#EXT#@contoso.example"])
def test_a_group_name_with_an_odd_character_is_accepted(value: str) -> None:
    assert break_glass.load_accounts_argument(value) == [value]


def _people_in(sections: dict[str, Any]) -> set[str]:
    return set(re.findall(r"[Uu]ser[ -]([0-9a-f]{16})", json.dumps(sections)))


def test_the_demo_tenant_has_one_pseudonym_for_each_person(tmp_path: Path) -> None:
    """Its OneDrive sites are called "OneDrive - Gareth Pryce"."""
    main(["run", "--offline", "--sample", "examples/demo_tenant/demo_tenant.json", "--tenant-name", "demo", "--out", str(tmp_path), "--run-name", "r"])
    run_exporter(name="json", run_dir=str(tmp_path / "demo-r"), output_path=str(tmp_path / "e.json"))
    sections = json.loads((tmp_path / "e.json").read_text(encoding="utf-8"))["sections"]["normalized"]
    rows = [*sections["onedrive_posture_objects"]["records"],
            *(row for row in sections["translation_catalog"]["records"] if "onedrive" in row["object_kind"].lower())]
    owners = [row for row in rows if "/personal/" in str(row.get("web_url"))]
    assert owners and all(row["site_name"].removeprefix("User ") == row["web_url"].rpartition("/user-")[2] for row in owners)
    assert _people_in(rows) <= _people_in(sections["users"]["records"])


@pytest.mark.parametrize(("directory", "alias", "title", "in_text"), [
    ("Zoe Smyth-Farrow", "zsmyth", "Zoe Smyth", True), ("Alice Smith", "alice.smith", "Alice Smith (Finance)", True),
    ("Alice Smith", "alice.smith", "OneDrive - Alice Smith", True), ("Sean O'Neil", "sean.o'neil", "Sean O'Neil", True),
    (None, "ocastleton", "Oakley Castleton", True), (None, "sean.o'neil", "Sean O'Neil", True), (None, "ocastleton", "OneDrive - Oakley Castleton", True),
    # A title the account is not made from is no name to look for in text.
    ("Alice Smith", "asmith", "Projects", False), ("Alice Smith", "alice.smith", "OneDrive - Contoso Ltd", False), ("李伟", "wli", "Li Wei", True),
    (None, "ocastleton", "Projects", False), (None, "ocastleton", "Conditional Access", False), (None, "ocastleton", "Contoso Ltd", False),
])
def test_a_onedrive_row_carries_the_one_pseudonym_of_its_owner(directory: str | None, alias: str, title: str, in_text: bool) -> None:
    site = {"kind": "site", "id": "contoso-my.sharepoint.com,1,2", "site_name": title, "name": f"{alias.replace('.', '_')}_contoso_example",
            "web_url": f"https://contoso-my.sharepoint.com/personal/{alias.replace('.', '_')}_contoso_example"}
    entry = {"object_kind": "onedrive_posture.site", "object_id": site["id"], "source_section": "s", "display_name": title}
    people = [{"kind": "user", "id": _oid(1), "display_name": directory, "user_principal_name": f"{alias}@contoso.example"}] if directory else []
    shown = title.removeprefix("OneDrive - ")
    masked = redaction.redact_output({"rows": [site, entry, *people], "text": f"Exclusion for {shown}. All projects were read."})
    owner = masked["rows"][0]["web_url"].rpartition("/user-")[2]
    assert masked["rows"][0]["site_name"] == masked["rows"][0]["name"] == masked["rows"][1]["display_name"] == f"User {owner}"
    assert not people or masked["rows"][2]["display_name"] == f"User {owner}"
    assert masked["text"].replace("user-", "User ") == f"Exclusion for {f'User {owner}' if in_text else shown}. All projects were read."


@pytest.mark.parametrize(("user", "account", "title"), [
    # A domain of many parts: the address has more words than a key of the text pass can hold.
    ("jsmith@students.north-lincs-college.ac.example", "jsmith_students_north-lincs-college_ac_example", "John Smith"),
    # The sign-in name or the domain changed after the site was made.
    ("john.smith@contoso.example", "jsm_contoso_example", "John Smith"), ("john.smith@contoso.example", "john_smith_old_example", "John Smith (Finance)"),
    ("john.smith@contoso.example", "john_smith_old_example", "Projects"),
])
def test_an_account_the_directory_writes_another_way_keeps_its_person(user: str, account: str, title: str) -> None:
    people = [{"kind": "user", "id": _oid(1), "display_name": "John Smith", "user_principal_name": user}]
    site = {"kind": "site", "id": "s", "site_name": title, "web_url": f"https://contoso-my.sharepoint.com/personal/{account}"}
    masked = redaction.redact_output({"people": people, "sites": [site], "text": f"see {site['web_url']}/Documents"})
    assert len(_people_in(masked)) == 1, masked


def test_a_site_below_a_onedrive_is_no_person() -> None:
    root = "https://contoso-my.sharepoint.com/personal/ocastleton_contoso_example"
    sites = [{"kind": "site", "id": "contoso-my.sharepoint.com,1,2", "site_name": "Oakley Castleton", "web_url": root},
             {"kind": "site", "id": "contoso-my.sharepoint.com,1,3", "site_name": "Evidence", "web_url": f"{root}/evidence"}]
    masked = redaction.redact_output({"sites": sites, "text": "Oakley Castleton. No evidence was read."})
    owner = masked["sites"][0]["site_name"]
    assert masked["sites"][1]["site_name"] == "Evidence" and masked["sites"][1]["web_url"].endswith(owner.replace("User ", "/user-") + "/evidence")
    assert masked["text"] == f"{owner}. No evidence was read."


def test_a_long_account_name_stays_quick() -> None:
    started = time.perf_counter()
    redaction.redact_output("https://x-my.sharepoint.com/personal/" + "a_" * 8_000)
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize("entry", ["/usr/share/clients/acme/bg.txt", r"C:\clients\acme\bg.txt", "@more.txt", "~/bg.txt"])
def test_a_path_inside_the_file_is_no_account_either(entry: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed = tmp_path / "accounts.txt"
    listed.write_text(f"bg1@contoso.example\n{entry}\n", encoding="utf-8")
    with pytest.raises(OSError, match="object ID") as refused:
        break_glass.load_accounts_argument(f"@{listed}")
    assert entry not in str(refused.value)
    monkeypatch.setenv(break_glass.ENV_VAR, f"@{listed}")
    with pytest.raises(OSError, match="object ID"):
        break_glass.configured_accounts()


@pytest.mark.parametrize("value", ["/usr/share/bg.txt", "@/usr/share/no-such-list.txt"])
def test_the_demo_refuses_a_list_it_cannot_use(value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """It replays its sample without the command line of ``auditex run``, so the list is checked there too."""
    monkeypatch.setenv(break_glass.ENV_VAR, value)
    assert main(["demo", "--no-pause", "--out", str(tmp_path / "demo")]) != 0
    printed = capsys.readouterr()
    assert "Traceback" not in printed.err and "exit 2" in printed.out
    assert not list(tmp_path.glob("demo/runs/*"))


@pytest.mark.parametrize(("account", "title", "in_text"), [
    # How an account name is made from a name: whole words, initials, a shortened word, any order.
    ("john_smith_nhs_uk", "Johnny Smith", True), ("jlee_contoso_example", "John Lee", True), ("leej_contoso_example", "John Lee", True),
    ("ocastle_contoso_example", "Oakley Castleton", True), ("wli_contoso_example", "Li Wei", True), ("alice_smith_contoso_co_uk", "Alice Smith", True),
    ("jsmith2_contoso_example", "John Smith", True), ("adm-jsmith01_contoso_example", "John Smith", True), ("007_contoso_example", "John Smith", False),
    # A title anybody can give a site: no name of the owner, although letters or the domain agree.
    ("ocastleton_contoso_example", "Castle", False), ("alice_smith_contoso_example", "Alice", False), ("ocastleton_contoso_example", "Contoso Ltd", False),
    ("alice_smith_contoso_co_uk", "Contoso Ltd", False), ("ca_contoso_example", "Conditional Access", False), ("bartlett_contoso_example", "Art Department", False),
])
@pytest.mark.parametrize("known_domain", [True, False])
def test_a_title_is_looked_for_in_text_only_when_the_account_is_made_from_it(account: str, title: str, in_text: bool, known_domain: bool) -> None:
    domain = "contoso.co.uk" if account.endswith("co_uk") else "nhs.uk" if account.endswith("nhs_uk") else "contoso.example"
    domain = domain if known_domain else "another.example"
    colleague = {"kind": "user", "id": _oid(1), "display_name": "Robin Ashdown", "user_principal_name": f"robin.ashdown@{domain}"}
    site = {"kind": "site", "id": "s", "site_name": title, "web_url": f"https://contoso-my.sharepoint.com/personal/{account}"}
    masked = redaction.redact_output({"people": [colleague], "sites": [site], "text": f"About {title}."})
    assert masked["sites"][0]["site_name"].startswith("User ")
    assert (masked["text"] != f"About {title}.") is in_text


def test_the_pseudonym_of_an_owner_does_not_depend_on_the_order_of_the_records() -> None:
    """Two records of one person write the name two ways, and the address has too many words for the text pass."""
    def person(name: str) -> tuple:
        return (name, (name,), "", "", ("asmith@students.north-lincs-college.ac.example",), (_oid(1), "asmith@students.north-lincs-college.ac.example"))

    both = [person("Alice Smith"), person("Smith, Alice")]
    accounts = [redaction._build_index(order, frozenset()).accounts for order in (both, both[::-1])]
    assert accounts[0] == accounts[1] and set(accounts[0].values()) == {"Alice Smith"}
