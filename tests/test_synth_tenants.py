"""The synthetic tenant generator: deterministic output, replayable samples, labels that match the planted objects."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib
import json
import random
import re
import string
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from azure_tenant_audit import breach

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SPECS = SCRIPTS / "synth_tenants" / "specs"
sys.path.insert(0, str(SCRIPTS))
synth = importlib.import_module("synth-tenants")
from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.core import as_of_instant, tenant_rng  # noqa: E402
from synth_tenants.plants_gws import PLANTS  # noqa: E402
from synth_tenants.spec import SpecError, parse_spec  # noqa: E402

AS_OF = "2026-11-11"
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
ALL_VARIANTS = [
    "clean",
    *[f"trap:{name}" for name in m365.trap_names()],
    *[f"single:{signal}" for signal in m365.signal_ids()],
    "pair:m365.app_credential+m365.ca_exclusion",
    "pair:m365.consent_grant+m365.domain_federation",
    *[f"gap:{signal}" for signal in m365.WAVE1_SIGNALS],
    "gap:m365.partner_relationship",
]


def _spec(tmp_path: Path, variants: list[str], *, seed: int = 7, provider: str = "m365") -> Path:
    path = tmp_path / "spec.json"
    path.write_text(
        json.dumps({"seed": seed, "provider": provider, "count": len(variants), "as_of": AS_OF, "users": [10, 12], "variants": variants}),
        encoding="utf-8",
    )
    return path


def _build(tmp_path: Path, name: str, variants: list[str], *, seed: int = 7, provider: str = "m365") -> Path:
    out = tmp_path / name
    assert synth.main(["build", "--spec", str(_spec(tmp_path, variants, seed=seed, provider=provider)), "--out", str(out)]) == 0
    return out


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_same_seed_is_byte_identical_and_seed_matters(tmp_path: Path) -> None:
    first = _build(tmp_path, "a", ALL_VARIANTS)
    assert _files(first) == _files(_build(tmp_path, "b", ALL_VARIANTS))
    assert _files(first)["SHA256SUMS"] != _files(_build(tmp_path, "c", ALL_VARIANTS, seed=8))["SHA256SUMS"]
    sums = (first / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert len(sums) == 3 * len(ALL_VARIANTS)
    assert all(re.fullmatch(r"[0-9a-f]{64}  t\d{5}/\w+\.json", line) for line in sums)


@pytest.mark.parametrize("count", [521, 5000])
def test_more_users_than_plain_names_still_terminates_with_unique_handles(tmp_path: Path, count: int) -> None:
    import subprocess  # a process, so that a loop that never ends fails the test instead of hanging the suite

    spec = tmp_path / "large.json"
    spec.write_text(json.dumps({"seed": 7, "provider": "m365", "count": 1, "as_of": AS_OF, "users": [count, count],
                                "variants": ["clean"]}), encoding="utf-8")
    subprocess.run([sys.executable, str(SCRIPTS / "synth-tenants.py"), "build", "--spec", str(spec),
                    "--out", str(tmp_path / "out")], check=True, capture_output=True, timeout=60)
    users = _read(tmp_path / "out" / "t00000" / "sample.json")["identity"]["users"]["value"]
    assert len(users) == count + 2  # and the two emergency access accounts
    assert len({user["userPrincipalName"] for user in users}) == len({user["id"] for user in users}) == len(users)
    assert all(user["mail"] in (user["userPrincipalName"], "") for user in users)
    plain = [user for user in users if re.match(r"[a-z]+\.[a-z]+@", user["userPrincipalName"])]
    assert len(plain) == 520  # a number is added only once every plain name is used


def test_small_fixtures_keep_their_users() -> None:
    spec = next(s for s in _read(SPECS / "breach-small.json")["specs"] if s["provider"] == "m365")
    tenants = m365.generate(parse_spec(spec, m365.signal_ids(), m365.trap_names()))
    users = [files["sample.json"]["identity"]["users"] for _, files in tenants]
    assert hashlib.sha256(json.dumps(users, sort_keys=True).encode()).hexdigest() == (
        "e5fa7f7ce16252f07c7797636c5ba57983a11c76f91eea629e62fe74f2118fc9")


def test_named_sender_traps_carry_the_flag_in_every_breach_spec() -> None:
    from azure_tenant_audit.collectors.mailbox_forwarding import (
        _limited_to_named_senders,
    )

    for name in ("breach-small", "breach-w2-5", "breach-full"):
        spec = next(s for s in _read(SPECS / f"{name}.json")["specs"] if s["provider"] == "m365")
        trapped = 0
        for _, files in m365.generate(parse_spec(spec, m365.signal_ids(), m365.trap_names())):
            rules = files["sample.json"].get("mailbox_forwarding", {}).get("messageRules", {}).get("value", [])
            assert all(rule["limited_to_named_senders"] is _limited_to_named_senders(rule["conditions"]) for rule in rules)
            ids = {i for trap in files["labels.json"]["traps"] if trap["trap"] == "rule_deletes_newsletters" for i in trap["object_ids"]}
            named = [rule for rule in rules if rule["rule_id"] in ids]
            assert all(rule["limited_to_named_senders"] is True for rule in named)
            trapped += len(named)
        assert trapped, name


def test_the_mail_refresh_rereads_the_named_sender_flag(tmp_path: Path) -> None:
    from synth_tenants.mutations_m365 import refresh_mail_derivations

    base = _read(_build(tmp_path, "corpus", ["trap:rule_deletes_newsletters"]) / "t00000" / "sample.json")
    for conditions, limited in (
        ({"fromAddresses": [{"emailAddress": {"address": "news@mailer.example"}}]}, True),
        ({"senderContains": ["news"]}, False), ({}, False),
    ):
        changed = copy.deepcopy(base)
        rule = next(r for r in changed["mailbox_forwarding"]["messageRules"]["value"] if r["delete_action"])
        assert rule["limited_to_named_senders"] is True
        rule["conditions"] = conditions
        refresh_mail_derivations(base, changed)
        assert rule["limited_to_named_senders"] is limited, conditions


def test_labels_name_the_planted_objects(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", ALL_VARIANTS)
    seen_signals: set[str] = set()
    for index, variant in enumerate(ALL_VARIANTS):
        tenant = out / f"t{index:05d}"
        sample_text = (tenant / "sample.json").read_text(encoding="utf-8")
        labels = _read(tenant / "labels.json")
        assert _read(tenant / "meta.json")["variant"] == variant
        kind, _, rest = variant.partition(":")
        if kind == "clean":
            assert not any(labels[key] for key in ("plants", "traps", "gaps", "stubs"))
        if kind == "trap":
            assert [row["trap"] for row in labels["traps"]] == [rest] and not labels["plants"]
        if kind in ("single", "pair"):
            planted = {row["signal"] for row in labels["plants"] + labels["stubs"]}
            assert planted == set(rest.split("+"))
        if kind == "gap":
            assert [row["signal"] for row in labels["gaps"]] == [rest]
            assert labels["gaps"][0]["reason"].split(":")[0] in {
                "collector_blocked", "collector_not_run", "section_absent", "retention_limited", "audit_span_short",
            }
            assert labels["gaps"][0]["status"] in {"not_assessed", "partial"}
        for row in [*labels["plants"], *labels["traps"], *labels["stubs"]]:
            assert row["object_ids"] and all(object_id in sample_text for object_id in row["object_ids"])
            assert set(row.get("rule_ids", [])) <= set(labels["breach_rule_ids"])
            seen_signals.add(row["signal"])
    assert seen_signals == set(m365.signal_ids())
    for path in out.rglob("*.json"):
        assert not re.search(r"/Users/|/Volumes/", path.read_text(encoding="utf-8")), path


def test_recent_evidence_sits_inside_the_window_and_clean_has_none(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", ALL_VARIANTS)
    as_of = datetime.strptime(AS_OF, "%Y-%m-%d") + timedelta(hours=12)
    start = as_of - timedelta(days=m365.WINDOW_DAYS)

    def in_window(sample: dict) -> list[datetime]:
        stamps = [datetime.strptime(e["activityDateTime"], _STAMP) for e in sample["security"]["breachAudits"]["value"]]
        policies = sample["conditional_access"]["conditionalAccessPolicies"]["value"]
        stamps += [datetime.strptime(p["modifiedDateTime"], _STAMP) for p in policies if datetime.strptime(p["modifiedDateTime"], _STAMP) > start]
        return stamps

    for index, variant in enumerate(ALL_VARIANTS):
        if variant.startswith("gap:"):
            continue  # a gap removes or blocks sections on purpose
        stamps = in_window(_read(out / f"t{index:05d}" / "sample.json"))
        if variant == "trap:old_consent":
            assert len(stamps) == 1 and stamps[0] < start
            continue
        assert all(start < stamp <= as_of for stamp in stamps), variant
        assert bool(stamps) == variant.startswith((
            "single:m365.domain", "single:m365.ca", "single:m365.partner_relationship",
            "single:m365.cross_tenant_sync", "trap:breakglass", "trap:existing_partner", "pair:",
            "trap:old_ca_exclusion", "trap:unparsable_ca_exclusion", "single:m365.consent",
            "single:m365.app_credential", "trap:app_certificate_update", "trap:federated_credential_removed",
        )), variant
    assert not in_window(_read(out / "t00000" / "sample.json"))


def _check_replay(out: Path, run: Path) -> None:
    """The replayed bundle is valid, every planted rule fired, no trapped rule did beyond the severity its label
    expects, and the breach block agrees."""
    labels = _read(out / "t00000" / "labels.json")
    assert _read(run / "validation.json")["valid"] is True
    findings_path = run / "findings" / "findings.json"
    findings = _read(findings_path) if findings_path.exists() else []
    raised = {row["rule_id"] for row in findings}
    sweep = {row["id"]: row for row in _read(run / "reports" / "report-pack.json")["breach_sweep"]["signals"]}
    for plant in labels["plants"]:
        assert set(plant["rule_ids"]) <= raised, plant
        assert sweep[plant["signal"]]["status"] == "found", plant
    kept = {trap["signal"] for trap in labels["traps"] if trap.get("expected_severity")}
    for trap in labels["traps"]:
        severities = {row["severity"] for row in findings if row["rule_id"] in trap["rule_ids"]}
        assert severities == ({trap["expected_severity"]} if "expected_severity" in trap else set()), trap
    for gap in labels["gaps"]:
        row = sweep[gap["signal"]]
        assert (row["status"], str(row["reason"]).startswith(gap["reason"])) == (gap["status"], True), (gap, row)
    if not labels["plants"] and not labels["gaps"]:
        # A signal with a part no wave 1 rule checks (Apps Script on the Google OAuth signal) reads partial, never clear.
        unchecked = {s["id"]: (s.get("parameters") or {}).get("not_assessed_reasons") for s in breach.catalogue()}
        for row in (row for row in sweep.values() if row["wave"] == 1 or row["id"] == "m365.partner_relationship"):
            expected = ("partial", unchecked[row["id"]][0]) if unchecked.get(row["id"]) else (
                ("found", None) if row["id"] in kept else ("clear", None))
            assert (row["status"], row["reason"]) == expected, row


@pytest.mark.parametrize(
    "variant",
    [
        "clean", "trap:rotation", "trap:verified_publisher_app", "single:m365.app_credential", "single:m365.consent_grant",
        "single:m365.mail_forwarding_rule", "single:m365.domain_federation", "single:m365.ca_exclusion",
        "gap:m365.domain_federation", "gap:m365.mail_forwarding_rule", "pair:m365.consent_grant+m365.domain_federation",
        "single:m365.partner_relationship", "trap:existing_partner", "gap:m365.partner_relationship",
        "trap:old_consent", "trap:app_certificate_update", "trap:federated_credential_removed",
    ],
)
def test_samples_replay_to_a_valid_bundle(tmp_path: Path, variant: str) -> None:
    from azure_tenant_audit import cli

    out = _build(tmp_path, "corpus", [variant])
    rc = cli.main([
        "--offline", "--as-of", AS_OF, "--sample", str(out / "t00000" / "sample.json"),
        "--tenant-name", "synth", "--run-name", "r", "--out", str(tmp_path / "runs"),
    ])
    assert rc in (0, 1) if variant.startswith("gap:") else rc == 0
    run = tmp_path / "runs" / "synth-r"
    if not variant.startswith("gap:"):
        assert _read(run / "run-manifest.json")["overall_status"] == "ok"
    _check_replay(out, run)


@pytest.mark.parametrize(("variant", "severity"), [
    ("trap:rule_deletes_newsletters", "medium"),  # one newsletter filed away
    ("single:m365.mail_forwarding_rule", "high"),  # hides mail by subject, from any sender
    ("single:m365.inbox_rule_deletes_security_sender", "high"),  # a named sender, but a security one
])
def test_hiding_rules_replay_with_the_severity_of_their_senders(tmp_path: Path, variant: str, severity: str) -> None:
    from azure_tenant_audit import cli

    out = _build(tmp_path, "corpus", [variant])
    assert cli.main([
        "--offline", "--as-of", AS_OF, "--sample", str(out / "t00000" / "sample.json"),
        "--tenant-name", "synth", "--run-name", "r", "--out", str(tmp_path / "runs"),
    ]) == 0
    run = tmp_path / "runs" / "synth-r"
    _check_replay(out, run)
    hiding = [row for row in _read(run / "findings" / "findings.json") if row["rule_id"] == "mailbox_forwarding.hide_from_user"]
    assert {row["severity"] for row in hiding} == {severity}


def test_the_audit_section_is_the_collectors_shape_with_allowlisted_rows(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", ["single:m365.domain_federation"])
    section = _read(out / "t00000" / "sample.json")["security"]["breachAudits"]
    assert {"retention_days", "covered_start", "retention_limited", "activities", "window_start", "window_end"} <= set(section)
    assert [(row["activity"], row["status"]) for row in section["activities"]] == [
        ("Add unverified domain", "ok"), ("Add verified domain", "ok"), ("Verify domain", "ok"),
        ("Set domain authentication", "ok"), ("Set federation settings on domain", "ok"), ("Add partner to company", "ok"),
        ("Update conditional access policy", "ok"), ("Consent to application", "ok"),
        ("Update application", "ok"), ("Update service principal", "ok"),
        ("Update application - Certificates and secrets management", "ok"),
        ("Update application \u2013 Certificates and secrets management ", "ok"),
        ("Add service principal credentials", "ok"),
        ("Add a partner to cross-tenant access setting", "ok"),
    ]
    for row in section["value"]:
        assert set(row) <= {"id", "activityDateTime", "activityDisplayName", "category", "result", "initiatedBy", "targetResources"}
        assert set(row["initiatedBy"]["user"]) == {"id"}
        assert all(set(target) <= {"id", "modifiedProperties"} for target in row["targetResources"])


def test_spec_errors_and_cli_flags(tmp_path: Path) -> None:
    signals, traps = m365.signal_ids(), m365.trap_names()
    good = {"seed": 1, "provider": "m365", "count": 1, "as_of": AS_OF, "variants": ["clean"]}
    assert parse_spec(good, signals, traps).users == (20, 40)
    for change in (
        {"variants": ["single:m365.nope"]}, {"variants": ["pair:m365.ca_exclusion+m365.ca_exclusion"]}, {"variants": ["trap:nope"]},
        {"variants": ["bogus"]}, {"as_of": "2026-02-30"}, {"count": 0}, {"seed": "x"}, {"users": [5, 9]}, {"extra": 1},
    ):
        with pytest.raises(SpecError):
            parse_spec({**good, **change}, signals, traps)
    with pytest.raises(SystemExit):
        synth.build_parser().parse_args(["build", "--sp", "x", "--out", "y"])
    out = tmp_path / "out"
    assert synth.main(["build", "--spec", str(_spec(tmp_path, ["clean"])), "--out", str(out)]) == 0
    assert synth.main(["build", "--spec", str(_spec(tmp_path, ["clean"])), "--out", str(out)]) == 2


def test_generator_has_no_network_graph_google_or_bootstrap_imports() -> None:
    forbidden = re.compile(
        r"^(requests|httpx|urllib3|urllib\.request|http|socket|ssl|aiohttp|msal|azure|google|googleapiclient)(\.|$)"
        r"|graph|tenant[-_]bootstrap"
    )
    files = [*(SCRIPTS / "synth_tenants").glob("*.py"), SCRIPTS / "synth-tenants.py"]
    assert len(files) >= 10
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert not forbidden.search(name), f"{path.name} imports {name}"


GWS_VARIANTS = [
    "clean",
    *[f"trap:{name}" for name in gws.trap_names()],
    *[f"single:{signal}" for signal in gws.signal_ids()],
    "pair:gws.dwd_client+gws.super_admin",
    *[f"gap:{signal}" for signal in gws.WAVE1_SIGNALS],
]


def _gws_events(sample: dict) -> list[dict]:
    return sample["google_breach_events"]["breachEvents"]["value"]


def test_gws_corpus_is_deterministic_and_labels_name_the_planted_objects(tmp_path: Path) -> None:
    out = _build(tmp_path, "a", GWS_VARIANTS, provider="gws")
    assert _files(out) == _files(_build(tmp_path, "b", GWS_VARIANTS, provider="gws"))
    assert _files(out)["SHA256SUMS"] != _files(_build(tmp_path, "c", GWS_VARIANTS, seed=8, provider="gws"))["SHA256SUMS"]
    seen: set[str] = set()
    for index, variant in enumerate(GWS_VARIANTS):
        tenant = out / f"t{index:05d}"
        text = (tenant / "sample.json").read_text(encoding="utf-8")
        labels, meta = _read(tenant / "labels.json"), _read(tenant / "meta.json")
        assert meta["variant"] == variant and meta["provider"] == "gws" and meta["domain"].endswith(".example")
        kind, _, rest = variant.partition(":")
        if kind == "clean":
            assert not any(labels[key] for key in ("plants", "traps", "gaps", "stubs"))
            assert not _gws_events(_read(tenant / "sample.json"))
        if kind in ("single", "pair"):
            assert {row["signal"] for row in labels["plants"]} == set(rest.split("+"))
        if kind == "gap":
            assert [row["signal"] for row in labels["gaps"]] == [rest] and not labels["plants"]
        for row in [*labels["plants"], *labels["traps"]]:
            assert row["object_ids"] and all(object_id in text for object_id in row["object_ids"])
            assert set(row["rule_ids"]) <= set(labels["breach_rule_ids"]) | set(labels["mapped_rule_ids"])
            seen.add(row["signal"])
        assert not re.search(r"/Users/|/Volumes/", text)
        assert all(slot["token"] in text for slot in meta["slots"])
    assert seen == set(gws.signal_ids())


def _scanned_tags(rng: random.Random, count: int) -> list[str]:
    """The tags as the generator drew them while it also searched every earlier tag for a substring."""
    used: list[str] = []
    while len(used) < count:
        tag = "".join(rng.choice(string.ascii_lowercase) for _ in range(5))
        if tag not in used and not any(tag in u or u in tag for u in used):
            used.append(tag)
    return used


class _ThreeLetters(random.Random):
    """Draws from three letters only: 243 possible tags, so most draws collide and are retried."""

    draws = 0

    def choice(self, seq):
        self.draws += 1
        return super().choice(seq[:3])


@pytest.mark.parametrize(("source", "count"), [(random.Random, 600), (_ThreeLetters, 230)])
def test_gws_tags_keep_their_seeded_sequence_without_scanning_earlier_tags(source: type, count: int) -> None:
    class Unscanned(set):
        def __iter__(self):
            raise AssertionError("a new tag must not walk the tags already used")

    for seed in (7, 11):
        ours, reference = source(seed), source(seed)
        tokens = gws.Tokens(ours)
        tokens.used = Unscanned()
        tags = [tokens.tag() for _ in range(count)]
        assert {len(tag) for tag in tags} == {5} and len(set(tags)) == count
        assert tags == _scanned_tags(reference, count)
        assert ours.getstate() == reference.getstate()  # the values drawn after the tags stay the same too
        if source is _ThreeLetters:
            assert ours.draws > 5 * count  # some tags were retried


def test_gws_events_sit_inside_or_outside_the_window_as_planted(tmp_path: Path) -> None:
    out = _build(tmp_path, "corpus", GWS_VARIANTS, provider="gws")
    as_of = datetime.strptime(AS_OF, "%Y-%m-%d") + timedelta(hours=12)
    start = as_of - timedelta(days=gws.WINDOW_DAYS)
    for index, variant in enumerate(GWS_VARIANTS):
        sample = _read(out / f"t{index:05d}" / "sample.json")
        if "google_breach_events" not in sample or variant.startswith("gap:"):
            continue
        section = sample["google_breach_events"]["breachEvents"]
        assert datetime.strptime(section["window_end"], _STAMP) == as_of
        stamps = [datetime.strptime(e["id"]["time"], _STAMP) for e in section["value"]]
        assert all(section["window_start"] <= e["id"]["time"] <= section["window_end"] for e in section["value"])
        in_window = [stamp > start for stamp in stamps]
        expect = {"trap:dwd_old_grant": [False], "trap:old_super_admin": [False], "trap:dwd_cancelled": [True, True], "clean": []}
        if variant in expect:
            assert sorted(in_window) == sorted(expect[variant]), variant
        elif variant == "single:gws.super_admin" and not stamps:
            [plant] = _read(out / f"t{index:05d}" / "labels.json")["plants"]
            assert plant["kind"] == "new_account"
            users = sample["google_directory"]["users"]["value"]
            [admin] = [user for user in users if user["id"] in plant["object_ids"]]
            assert admin["isAdmin"] is True and start <= datetime.fromisoformat(admin["creationTime"]).replace(tzinfo=None) <= as_of
        elif variant.startswith(("single:gws.dwd", "single:gws.super", "pair:")):
            assert in_window and all(in_window), variant
        assert {name for e in section["value"] for ev in e["events"] for name in [ev["name"]]} <= {
            "AUTHORIZE_API_CLIENT_ACCESS", "REMOVE_API_CLIENT_ACCESS", "GRANT_ADMIN_PRIVILEGE", "ASSIGN_ROLE",
        }


@pytest.mark.parametrize(
    "variant",
    [
        "clean", "trap:internal_forward", "trap:dwd_cancelled", "single:gws.dwd_client", "single:gws.oauth_scope",
        "single:gws.gmail_forwarding_filter", "single:gws.super_admin", "gap:gws.dwd_client", "gap:gws.oauth_scope",
    ],
)
def test_gws_samples_replay_to_a_valid_bundle(tmp_path: Path, variant: str) -> None:
    from auditex import cli

    out = _build(tmp_path, "corpus", [variant], provider="gws")
    domain = _read(out / "t00000" / "meta.json")["domain"]
    rc = cli.main([
        "google", "run", "--offline", "--as-of", AS_OF, "--sample", str(out / "t00000" / "sample.json"), "--domain", domain,
        "--tenant-name", "synth", "--run-name", "r", "--out", str(tmp_path / "runs"),
    ])
    assert rc in (0, 1) if variant.startswith("gap:") else rc == 0
    run = tmp_path / "runs" / "synth-r"
    _check_replay(out, run)
    findings = _read(run / "findings" / "findings.json") if (run / "findings" / "findings.json").exists() else []
    rule_ids = {row["rule_id"] for row in findings}
    if variant in ("clean", "trap:internal_forward"):
        assert not rule_ids & {"google.oauth_high_risk_scope", *_read(out / "t00000" / "labels.json")["mapped_rule_ids"]}


def _tenant_with_one_mailbox(index: int) -> gws.Tenant:
    """A tenant whose only regular user has the only mailbox read, with one filter of its own: every plant lands there."""
    rng = tenant_rng("one-mailbox", index)
    t = gws.Tenant(index=index, rng=rng, tok=gws.Tokens(rng), as_of=as_of_instant(AS_OF), slug="t00000",
                   domain="one-mailbox.example", customer="C00000000", other="partner.example")
    gws.add_user(t, admin=True)
    user = gws.add_user(t)["primaryEmail"]
    gws.add_mailbox(t, user, forward_filter=gws.label_filter(t, user))
    return t


@pytest.mark.parametrize("forwarding_first", [False, True])
def test_forwarding_and_security_filters_share_one_mailbox_row(forwarding_first: bool) -> None:
    signals = ["gws.filter_trashes_security_sender", "gws.gmail_forwarding_filter"]
    if forwarding_first:
        signals.reverse()

    def planted(index: int) -> tuple[gws.Tenant, str]:
        t = _tenant_with_one_mailbox(index)
        own = t.mailboxes[0]["filters"][0]["id"]
        for signal in signals:
            PLANTS[signal](t)
        return t, own

    kinds = set()
    for index in range(20):
        t, own = planted(index)
        [box] = t.mailboxes
        assert t.mailboxes == planted(index)[0].mailboxes
        [forwarding] = [row for row in t.labels.plants if row["signal"] == "gws.gmail_forwarding_filter"]
        security = {i for row in t.labels.plants if row is not forwarding for i in row["object_ids"]}
        assert len(security) == 8
        [target] = [i for i in forwarding["object_ids"] if i.startswith("relay-")]
        forwards = [f["id"] for f in box["filters"] if f["action"].get("forward") == target]
        if forwarding["kind"] == "auto_forward":
            assert box["autoForwarding"] == {"enabled": True, "emailAddress": target} and not forwards
            assert [row["forwardingEmail"] for row in box["forwardingAddresses"]] == [target]
        else:
            assert len(forwards) == 1
        assert set(forwarding["object_ids"]) == {box["userEmail"], target, *forwards}
        assert sorted(f["id"] for f in box["filters"]) == sorted({own, *security, *forwards})
        kinds.add(forwarding["kind"])
    assert kinds == {"hidden_filter", "forward_filter", "auto_forward"}


def test_gws_spec_rejects_m365_ids_and_providers_do_not_cross(tmp_path: Path) -> None:
    assert synth.main(["build", "--spec", str(_spec(tmp_path, ["single:m365.ca_exclusion"], provider="gws")), "--out", str(tmp_path / "x")]) == 2
    with pytest.raises(ValueError):
        gws.generate(parse_spec({"seed": 1, "provider": "m365", "count": 1, "as_of": AS_OF, "variants": ["clean"]}, m365.signal_ids(), m365.trap_names()))
    with pytest.raises(ValueError):
        m365.generate(parse_spec({"seed": 1, "provider": "gws", "count": 1, "as_of": AS_OF, "variants": ["clean"]}, gws.signal_ids(), gws.trap_names()))
